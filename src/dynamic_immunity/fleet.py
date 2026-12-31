"""Several machines, one defence.

    node A ──┐                      verdicts about clients     every machine -> every machine
    node B ──┼──  hub (defender)    rules                      hub -> nodes
    node C ──┘                      evidence and counts        nodes -> hub

Every machine keeps judging by itself, from its own store, with nothing on the network between a
request and its answer. What they share travels beside the traffic, a few seconds behind it:

* A client one machine blocked, quarantined or released is blocked, quarantined or released on the
  others.
* Rules are written in one place, the hub, where the AI defender runs. Nodes hold a copy of the
  hub's rules and do not write their own.
* What a node recorded (requests that were flagged, incidents, its sample of normal traffic, how
  often each rule matched and who disputed it) goes to the hub, so that the defender there sees an
  attack wherever it arrived, and checks a rule against what is normal on every machine.

A node calls the hub (``immunity fleet join URL``), never the other way round, so only the hub needs
an address the others can reach. Every call is signed with a secret all machines share. What a node
sends contains recorded requests: use ``https`` (``--certfile`` on the hub) unless the machines talk
over a network nobody else can read.

The exchange is one request and its answer, repeated every few seconds::

    POST /fleet/sync
    {"node": "a", "seq": 17, "have": {"verdicts": 120, "rules": 1797009031.2},
     "push": {"verdicts": [...], "events": [...], "incidents": [...], "samples": [...], "counts": {...}}}

    {"ok": true, "seq": 17, "verdicts": {"serial": 134, "items": [...]}, "rules": {...} or null}

A node keeps a batch until the hub has acknowledged it and sends the same batch again after a
failure; the hub takes in each numbered batch once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from . import notify
from .engine import RANK, STRONG_REFLEXES, Engine
from .rules import REGEX_ORIGINS, lint

TOKEN_ENV = "IMMUNITY_FLEET_TOKEN"
MIN_TOKEN = 32
MAX_BODY = 8 * 1024 * 1024
EVENTS_AT_ONCE = 500
SAMPLES_AT_ONCE = 200
VERDICTS_AT_ONCE = 1000
WORKING = 300.0         # seconds without a sign of life after which a defender or a hub counts as gone
READ_AT_ONCE = 1024 * 1024
HEAD = 256                      # bytes at the start of the alert file that tell one file from the next
SETTLE = 5.0                    # an event is sent once it is this old, so that its outcome is in it
KEEP_VERDICTS = 7 * 86400.0     # how long the hub remembers what was decided about a client
STAGES = ("watch", "quarantine", "blocked")
Send = Callable[[bytes], dict[str, Any]]


def token_of(engine: Engine) -> str:
    """The secret every machine of the fleet signs with."""
    token = os.environ.get(TOKEN_ENV) or str((engine.config.get("fleet") or {}).get("token") or "")
    if len(token) < MIN_TOKEN:
        raise ValueError(f"the fleet needs a shared secret of at least {MIN_TOKEN} characters: set {TOKEN_ENV} "
                         'or "fleet": {"token": ...} in config.json, the same on every machine')
    return token


def _receipt(token: str, request: str, nonce: str, response: bytes) -> str:
    """Bind the exact response bytes to this node's authenticated request and fresh challenge."""
    prefix = f"di.fleet.reply.v1\n{request}\n{nonce}\n".encode("ascii")
    return hmac.new(token.encode("utf-8"), prefix + response, hashlib.sha256).hexdigest()


def node_name(engine: Engine) -> str:
    return str((engine.config.get("fleet") or {}).get("node") or socket.gethostname())[:64]


def sign(token: str, when: str, node: str, body: bytes) -> str:
    return hmac.new(token.encode("utf-8"), f"{when}\n{node}\n".encode("utf-8") + body, hashlib.sha256).hexdigest()


# ── what this machine decided about clients ───────────────
def _new_alerts(engine: Engine, place: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Alerts written since ``place``. The alert file is the one record of every stage a client reached
    and every release, whoever caused it and in whichever process."""
    path = engine.home / "alerts.jsonl"
    try:
        size = path.stat().st_size
    except OSError:
        return [], place
    offset = int(place.get("offset", 0))
    records: list[dict[str, Any]] = []
    with open(path, "rb") as handle:
        head = hashlib.sha256(handle.read(HEAD)).hexdigest()
        if offset > size or (offset and place.get("head") not in (None, head) and size >= HEAD):
            offset = 0      # another file than the one that was being read
        handle.seek(offset)
        data = handle.read(READ_AT_ONCE)
    end = data.rfind(b"\n") + 1
    for line in data[:end].splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records, {"offset": offset + end, "head": head if size >= HEAD else place.get("head")}


def own_verdicts(engine: Engine, place: dict[str, Any], now: float) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """What this machine decided about clients since ``place``, for the other machines.

    Decisions that arrived from the fleet are left out: they are recorded with ``by: fleet``, and
    sending them on would go round for ever.
    """
    records, place = _new_alerts(engine, place)
    verdicts = []
    for record in records:
        kind, principal = record.get("kind"), record.get("principal")
        if not isinstance(principal, str) or not principal or record.get("by") == "fleet":
            continue
        if record.get("judged") is False:
            continue        # patrol only has a question about this client
        if kind == "release":
            verdicts.append({"principal": principal, "stage": "released", "by": str(record.get("by", "operator"))})
        elif kind in ("stage", "escalate") and record.get("stage") in STAGES:
            verdict = {"principal": principal, "stage": record["stage"], "ttl": 0.0,
                       "why": str(record.get("why", ""))[:300], "by": str(record.get("by", "engine")),
                       "incident": str(record.get("incident", ""))}
            if record["stage"] == "blocked":
                verdict["ttl"] = engine.store.principal(principal)["blocked_until"] - now
                if verdict["ttl"] <= 0:
                    continue        # released or run out since
            verdicts.append(verdict)
    return verdicts, place


def apply_verdict(engine: Engine, verdict: dict[str, Any], origin: str) -> bool:
    """Do here what another machine decided about a client."""
    principal, stage = verdict.get("principal"), verdict.get("stage")
    if not isinstance(principal, str) or not principal or len(principal) > 200:
        return False
    if stage == "released":
        engine.release(principal, source="fleet")
        return True
    if stage not in STAGES:
        return False
    seconds = None
    if stage == "blocked":
        try:
            seconds = float(verdict.get("ttl", 0))
        except (TypeError, ValueError):
            return False
        if seconds <= 0:
            return False
    why = f"{origin}: {str(verdict.get('why', ''))[:240]}"
    engine.escalate(principal, stage=stage, seconds=seconds, reason=why, source="fleet")
    return True


# ── a node ────────────────────────────────────────────────
def left_to_hub(engine: Engine, what: str) -> bool:
    """Whether this machine is a node and the hub sees to ``what`` ("incidents" or "source"). If nothing was heard from the hub
    for a while, the machine works by itself again."""
    hub = (engine.store.get("fleet_link") or {}).get("hub") or {}
    return hub.get(what) is True and 0 <= engine.clock() - hub.get("at", 0) < WORKING


class Link:
    """A node's side: tell the hub what happened here, take what the fleet decided."""

    def __init__(self, engine: Engine, send: Send, node: str | None = None) -> None:
        self.engine = engine
        self.send = send
        self.node = node or node_name(engine)

    def step(self) -> dict[str, int]:
        """One exchange. Raises what ``send`` raises; the batch then stays and is sent again."""
        store = self.engine.store
        waiting = store.get("fleet_outbox")
        if waiting:
            batch, state = waiting["batch"], waiting["state"]
        else:
            state = dict(store.get("fleet_link", {}))
            batch = self._collect(state)
            state["seq"] = int(state.get("seq", 0)) + 1
            store.put("fleet_outbox", {"batch": batch, "state": state})
        message = {"node": self.node, "seq": state["seq"], "push": batch,
                   "have": {"verdicts": state.get("verdicts", 0), "rules": state.get("rules")}}
        reply = self.send(json.dumps(message, ensure_ascii=False).encode("utf-8"))
        if not isinstance(reply, dict) or not reply.get("ok"):
            raise ValueError(f"the hub refused the exchange: {str(reply)[:200]}")
        result = {"sent": sum(len(batch[key]) for key in batch), "verdicts": 0, "rules": 0}
        verdicts = reply.get("verdicts") or {}
        for item in verdicts.get("items") or []:
            result["verdicts"] += apply_verdict(self.engine, item, str(item.get("node", "hub")))
        state["verdicts"] = int(verdicts.get("serial", state.get("verdicts", 0)))
        rules = reply.get("rules")
        if isinstance(rules, dict):
            result["rules"] = self._mirror(rules.get("antibodies") or [], state)
            state["rules"] = rules.get("version")
        works = reply.get("works") if isinstance(reply.get("works"), dict) else {}
        state["hub"] = {"at": self.engine.clock(), **{k: works.get(k) is True for k in ("incidents", "source")}}
        store.put("fleet_link", state)
        store.put("fleet_outbox", None)
        return result

    def _collect(self, state: dict[str, Any]) -> dict[str, Any]:
        """Everything recorded here since the last batch. Moves the places in ``state`` forward."""
        store, now = self.engine.store, self.engine.clock()
        verdicts, state["alerts"] = own_verdicts(self.engine, state.get("alerts") or {}, now)
        events = store.events_after(int(state.get("events", 0)), now - SETTLE, EVENTS_AT_ONCE)
        if events:
            state["events"] = events[-1]["row"]
        # Not before its events: the defender on the hub would look at an incident with nothing in it.
        incidents = store.incidents_after(float(state.get("incidents", 0.0)), now - SETTLE)
        if incidents:
            state["incidents"] = incidents[-1]["updated"]
        samples = store.corpus_after(int(state.get("corpus", 0)), SAMPLES_AT_ONCE)
        if samples:
            state["corpus"] = samples[-1]["id"]
        counted, disputed = state.setdefault("counts", {}), state.setdefault("disputes", {})
        counts: dict[str, Any] = {}
        for record in store.antibodies(states=("active", "observing")):
            if not record["rule"].get("fleet"):
                continue        # a rule of this machine's own; the hub does not know it
            key = record["id"]
            current = [record["hits"], record["hostile_matches"], record["benign_matches"]]
            before = counted.get(key, [0, 0, 0])
            who = [p for p in record["rule"].get("disputed_by", []) if p not in disputed.get(key, [])]
            if current != before or who:
                counts[key] = {"hits": max(0, current[0] - before[0]), "hostile": max(0, current[1] - before[1]),
                               "benign": max(0, current[2] - before[2]), "expires": record["expires"], "disputes": who}
                counted[key] = current
                disputed[key] = (disputed.get(key, []) + who)[-50:]
        keep = ("id", "ts", "surface", "kind", "principal", "action", "danger", "rules", "stage", "payload",
                "outcome", "flagged", "incident")
        return {"verdicts": verdicts, "events": [{k: e[k] for k in keep} for e in events],
                "incidents": [{k: i[k] for k in ("id", "principal", "surface", "opened", "updated", "events",
                                                 "danger", "stage", "rules")} for i in incidents],
                "samples": [{k: s[k] for k in ("ts", "surface", "payload", "principal", "event", "vouched")}
                            for s in samples],
                "counts": counts}

    def _mirror(self, records: list[Any], state: dict[str, Any]) -> int:
        """Make the rules here what the hub's are. Rules of this machine's own are left alone."""
        store = self.engine.store
        mine = {record["id"]: record for record in store.antibodies()}
        counted, disputed = state.setdefault("counts", {}), state.setdefault("disputes", {})
        held = set()
        for record in records[:2000]:
            if not isinstance(record, dict) or record.get("origin") == "cve" or not isinstance(record.get("rule"), dict) or \
                    record.get("state") not in ("active", "observing"):
                continue
            rule = {**record["rule"], "fleet": True}
            candidate = {**rule, "id": record.get("id"), "state": record["state"], "origin": record.get("origin")}
            if lint(candidate, allow_regex=record.get("origin") in REGEX_ORIGINS):
                continue        # the hub's word is taken for what the rules are, not for whether one is well formed
            key = str(record["id"])
            local = mine.get(key)
            if local is not None and not local["rule"].get("fleet"):
                continue        # the same name as a rule of this machine's own
            store.save_antibody({
                "id": key, "state": record["state"], "origin": record["origin"],
                "surface": str(record.get("surface", rule.get("surface", "any"))), "rule": rule,
                "signature": str(record.get("signature", "")), "created": float(record.get("created") or time.time()),
                "expires": float(record.get("expires") or 0), "observe_started": float(record.get("observe_started") or 0),
                "hits": local["hits"] if local else 0, "hostile_matches": local["hostile_matches"] if local else 0,
                "benign_matches": local["benign_matches"] if local else 0,
                "evidence": [str(e) for e in (record.get("evidence") or [])][:20], "note": str(record.get("note", ""))[:300]})
            # Who disputed a rule arrives with the rule; those are not this machine's news to report.
            disputed[key] = [str(p) for p in rule.get("disputed_by", [])][-50:]
            counted.setdefault(key, [0, 0, 0])
            held.add(key)
        for key, local in mine.items():
            if local["rule"].get("fleet") and key not in held and local["state"] in ("active", "observing"):
                local["state"], local["note"] = "retired", "withdrawn by the hub"
                store.save_antibody(local, retirement="fleet")
                counted.pop(key, None)
                disputed.pop(key, None)
        self.engine.bump_rules()
        return len(held)


# ── the hub ───────────────────────────────────────────────
class Hub:
    """The hub's side: take in what nodes recorded, hand out verdicts and rules."""

    def __init__(self, engine: Engine, node: str | None = None) -> None:
        self.engine = engine
        self.node = node or node_name(engine)
        self._lock = threading.Lock()

    def handle(self, node: str, message: dict[str, Any]) -> dict[str, Any]:
        engine, store = self.engine, self.engine.store
        now = engine.clock()
        seq = int(message.get("seq", 0))
        have = message.get("have") if isinstance(message.get("have"), dict) else {}
        with self._lock:
            nodes = store.get("fleet_nodes", {})
            known = nodes.get(node, {})
            if seq > int(known.get("seq", 0)):
                push = message.get("push") if isinstance(message.get("push"), dict) else {}
                taken = self._take(node, push, now)
                nodes[node] = {"seq": seq, "seen": now, "taken": taken}
            else:
                nodes[node] = {**known, "seen": now}      # a batch that was already taken in, sent again
            store.put("fleet_nodes", nodes)
            self.collect(now)
            after = int(have.get("verdicts", 0) or 0)
            rows = store.verdicts_after(after, VERDICTS_AT_ONCE)
            items = []
            for row in rows:
                if row["node"] == node:
                    continue
                if row.get("stage") == "blocked":
                    row["ttl"] = float(row.get("ttl", 0)) - (now - row["ts"])
                    if row["ttl"] <= 0:
                        continue
                items.append(row)
            version = store.get("rules_version", 0)
            rules = None
            if have.get("rules") != version:
                keep = ("id", "state", "origin", "surface", "rule", "signature", "created", "expires",
                        "observe_started", "evidence", "note")
                rules = {"version": version,
                         "antibodies": [{k: record[k] for k in keep}
                                        for record in store.antibodies(states=("active", "observing"))
                                        if record["origin"] != "cve"]}
        return {"ok": True, "seq": seq, "rules": rules, "works": self._works(now),
                "verdicts": {"serial": rows[-1]["serial"] if rows else after, "items": items}}

    def _works(self, now: float) -> dict[str, bool]:
        """What the defender on the hub sees to, so that no machine pays a model for the same once more."""
        from . import weak_spots
        lease = self.engine.store.get("defender_worker") or {}
        able = bool(self.engine.store.get("defender_able")) and bool(lease.get("owner")) and abs(now - lease.get("ts", 0)) < WORKING
        return {"incidents": able, "source": able and weak_spots.source(self.engine) is not None}

    def collect(self, now: float | None = None) -> int:
        """Put what the hub itself decided about clients into the log the nodes read."""
        store = self.engine.store
        now = self.engine.clock() if now is None else now
        verdicts, place = own_verdicts(self.engine, store.get("fleet_alerts", {}), now)
        for verdict in verdicts:
            store.add_verdict(now, self.node, verdict)
        store.put("fleet_alerts", place)
        if verdicts:
            store.trim_verdicts(now - KEEP_VERDICTS)
        return len(verdicts)

    def _take(self, node: str, push: dict[str, Any], now: float) -> dict[str, int]:
        engine, store = self.engine, self.engine.store
        learning = engine.config["learning"]
        taken = {"verdicts": 0, "events": 0, "incidents": 0, "samples": 0, "counts": 0}
        strong = {rule.id for rule in engine.rules if rule.origin in ("innate", "operator") and RANK[rule.action] == 2}
        strong.update(STRONG_REFLEXES)
        # Verdicts go through the engine, which takes its own lock first and the store's second. They
        # stay outside the one transaction the rest is written in, which holds the store's.
        for verdict in _dicts(push.get("verdicts"))[:VERDICTS_AT_ONCE]:
            if apply_verdict(engine, verdict, node):
                store.add_verdict(now, node, {k: verdict[k] for k in ("principal", "stage", "ttl", "why", "by",
                                                                     "incident") if k in verdict})
                taken["verdicts"] += 1
        with store.batch():
            for event in _dicts(push.get("events"))[:EVENTS_AT_ONCE]:
                try:
                    rules = [str(r) for r in event["rules"]][:60]
                    store.add_event(id=str(event["id"])[:64], ts=float(event["ts"]), surface=str(event["surface"])[:16],
                                    kind=str(event["kind"])[:40], principal=str(event["principal"])[:200],
                                    action=str(event["action"])[:16], danger=float(event["danger"]), rules=rules,
                                    stage=str(event["stage"])[:16], payload=str(event["payload"])[:262144],
                                    flagged=bool(event["flagged"]), drill=False, incident=str(event.get("incident", ""))[:40])
                except (KeyError, TypeError, ValueError):
                    continue
                if event.get("outcome"):
                    store.set_outcome(str(event["id"])[:64], str(event["outcome"])[:16])
                if event["flagged"] and strong.intersection(rules):
                    # As on the machine that saw it: what this client sent before is no sample of normal traffic, but
                    # evidence of what it got through, also on the other machines.
                    store.take_corpus(str(event["principal"])[:200], str(event.get("incident", ""))[:40])
                taken["events"] += 1
            for incident in _dicts(push.get("incidents"))[:EVENTS_AT_ONCE]:
                try:
                    store.merge_incident({
                        "id": str(incident["id"])[:40], "principal": str(incident["principal"])[:200],
                        "surface": str(incident["surface"])[:16], "opened": float(incident["opened"]),
                        "updated": float(incident["updated"]), "events": int(incident["events"]),
                        "danger": float(incident["danger"]), "stage": str(incident["stage"])[:16],
                        "rules": [str(r) for r in incident["rules"]][:40]})
                except (KeyError, TypeError, ValueError):
                    continue
                taken["incidents"] += 1
            for sample in _dicts(push.get("samples"))[:SAMPLES_AT_ONCE]:
                try:
                    store.add_corpus(str(sample["surface"])[:16], str(sample["payload"])[:262144],
                                     int(learning["corpus_size"]), principal=str(sample.get("principal", ""))[:200],
                                     event=str(sample.get("event", ""))[:64], vouched=bool(sample.get("vouched")),
                                     per_principal=int(learning["corpus_per_client"]), ts=float(sample["ts"]),
                                     window=float(learning["normal_window_seconds"]),
                                     windows=int(learning["corpus_windows"]))
                except (KeyError, TypeError, ValueError):
                    continue
                taken["samples"] += 1
        counts = push.get("counts") if isinstance(push.get("counts"), dict) else {}
        for key, count in list(counts.items())[:2000]:
            if not isinstance(count, dict) or store.antibody(str(key)) is None:
                continue
            try:
                who = [str(p)[:200] for p in count.get("disputes") or []][:50]
                hits, hostile, benign = int(count.get("hits", 0)), int(count.get("hostile", 0)), int(count.get("benign", 0))
                expires = float(count.get("expires") or 0)
            except (TypeError, ValueError):
                continue
            for principal in who:
                # Counts one match and one match by a client in good standing, as it did on the node.
                engine.dispute(str(key), principal)
            store.add_antibody_counts(str(key), max(0, hits - len(who)), max(0, hostile), max(0, benign - len(who)), expires)
            taken["counts"] += 1
        return taken


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


# ── over HTTP ─────────────────────────────────────────────
class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity-fleet"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _reply(self, status: int, body: dict[str, Any], *, request: str = "", nonce: str = "") -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if request and nonce:
            self.send_header("X-Immunity-Response", _receipt(self.server.token, request, nonce, data))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/fleet/health":
            self._reply(200, {"ok": True})
        else:
            self._reply(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        hub: Hub = self.server.hub  # type: ignore[attr-defined]
        token: str = self.server.token  # type: ignore[attr-defined]
        skew: float = self.server.skew  # type: ignore[attr-defined]
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            length = -1
        if self.path != "/fleet/sync" or not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self._reply(404 if self.path != "/fleet/sync" else 413, {"ok": False, "error": "not accepted"})
            return
        body = self.rfile.read(length)
        node = self.headers.get("X-Immunity-Node", "")
        when = self.headers.get("X-Immunity-Time", "")
        given = self.headers.get("X-Immunity-Signature", "")
        nonce = self.headers.get("X-Immunity-Challenge", "")
        if not given.isascii() or (nonce and (len(nonce) != 48 or not nonce.isascii() or not nonce.isalnum())):
            self._reply(403, {"ok": False})
            return
        try:
            fresh = abs(time.time() - float(when)) <= skew
        except ValueError:
            fresh = False
        # The signature is compared before anything else is said: whoever cannot sign learns nothing.
        if not node or not hmac.compare_digest(sign(token, when, node, body), given) or not fresh:
            self._reply(403, {"ok": False, "error": "not signed with this fleet's secret, or the clocks differ too much"})
            return
        try:
            message = json.loads(body)
            if not isinstance(message, dict) or message.get("node") != node:
                raise ValueError("not a message of this node")
            reply = hub.handle(node[:64], message)
        except (ValueError, RecursionError) as exc:
            self._reply(400, {"ok": False, "error": type(exc).__name__})
            return
        except Exception as exc:
            notify.emit(hub.engine.home, "guard-failure", {"where": "fleet hub", "error": type(exc).__name__})
            self._reply(500, {"ok": False, "error": type(exc).__name__})
            return
        self._reply(200, reply, request=given, nonce=nonce)


def make_server(engine: Engine, listen: tuple[str, int], token: str, *, certfile: str = "",
                keyfile: str = "", hub=None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(listen, _Handler)
    server.daemon_threads = True
    server.hub = Hub(engine) if hub is None else hub  # type: ignore[attr-defined]
    server.token = token  # type: ignore[attr-defined]
    server.skew = float((engine.config.get("fleet") or {}).get("max_clock_skew_seconds", 300))  # type: ignore[attr-defined]
    if certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile or None)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def http_sender(url: str, token: str, node: str, *, cafile: str = "", timeout: float = 15.0) -> Send:
    """A ``send`` for ``Link`` that posts to a hub."""
    target = url.rstrip("/") + "/fleet/sync"
    context = ssl.create_default_context(cafile=cafile or None) if target.startswith("https://") else None

    def send(body: bytes) -> dict[str, Any]:
        when = repr(time.time())
        nonce = secrets.token_hex(24)
        signed = sign(token, when, node, body)
        request = urllib.request.Request(target, data=body, method="POST", headers={
            "Content-Type": "application/json", "X-Immunity-Node": node, "X-Immunity-Time": when,
            "X-Immunity-Signature": signed, "X-Immunity-Challenge": nonce})
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                data = response.read(MAX_BODY + 1)
                receipt = response.headers.get("X-Immunity-Response", "")
                if len(data) > MAX_BODY or not receipt.isascii() or not hmac.compare_digest(
                        _receipt(token, signed, nonce, data), receipt):
                    raise ValueError("invalid or missing fleet response authentication")
                return json.loads(data)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ValueError(f"the hub answered {exc.code}") from exc

    return send


def join(engine: Engine, url: str, *, cafile: str = "", stop: threading.Event | None = None,
         report: Callable[[str], None] = lambda line: None) -> None:
    """Keep this machine in step with the hub until ``stop`` is set."""
    node, token = node_name(engine), token_of(engine)
    link = Link(engine, http_sender(url, token, node, cafile=cafile), node)
    interval = max(1.0, float((engine.config.get("fleet") or {}).get("interval_seconds", 5)))
    stop = stop or threading.Event()
    failing = 0.0
    while not stop.is_set():
        try:
            result = link.step()
            if failing:
                report("in step with the hub again")
                failing = 0.0
            if any(result.values()):
                report(f"sent {result['sent']}, took {result['verdicts']} verdicts and {result['rules']} rules")
        except Exception as exc:        # the hub being away must not stop this machine from judging
            if time.time() - failing >= 60:
                failing = time.time()
                notify.emit(engine.home, "guard-failure", {"where": "fleet", "error": f"{type(exc).__name__}: {exc}"[:200]})
                report(f"cannot reach the hub: {type(exc).__name__}: {exc}"[:200])
        stop.wait(interval)


def status(engine: Engine) -> dict[str, Any]:
    store = engine.store
    link = store.get("fleet_link", {})
    return {"node": node_name(engine),
            "hub": {"nodes": store.get("fleet_nodes", {})},
            "link": {"batches": link.get("seq", 0), "waiting": bool(store.get("fleet_outbox")),
                     "verdicts_taken_up_to": link.get("verdicts", 0), "rules": link.get("rules")}}
