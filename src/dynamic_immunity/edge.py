"""The engine's side of an enforcement point that stands in front of it.

    client -> nginx -> edge -> immunity authz        (only for requests the edge cannot settle)
                        ^  |
          policy.json --'  '--> passed.jsonl         (what it settled by itself, afterwards)

The engine judges a request in tens of microseconds, but it is one process, and every request has to
reach it through an HTTP server written in Python. An edge is a small fast program that answers the
two questions which need no judgement:

* Is this client blocked? Then refuse it.
* Would the engine have nothing at all to say about this request? Then let it pass.

Everything else it hands to the engine and repeats the engine's answer. For that it needs to know
what the engine knows, and the engine needs to hear about the requests it was not asked about.

``snapshot`` is the first half: who is blocked, who is under suspicion (their requests always go to the
engine), the decoy paths and credentials, and every rule in force. Any rule, whatever it would do: the
edge does not act on a rule that matches, it asks.

``ingest`` is the second half. The edge writes down how many requests it passed for each address and
a sample of them. The counts become the client's history. The samples are judged again here, by the
engine's own rules: one that should not have passed is acted on and reported, and the others are
candidates for the sample of normal traffic, as if the engine had been asked.

The file formats are described in docs/edge.md. An implementation is in ``edge/`` (Rust).
"""

from __future__ import annotations

import hashlib
import html.entities
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import notify
from .engine import Engine
from .events import SECRET_HEADERS, SECRET_PARAMS, beside, http_event, stored_view

FORMAT = 1
DIR_NAME = "edge"
POLICY_NAME = "policy.json"
PASSED_NAME = "passed.jsonl"
SHADOW_NAME = "shadow.jsonl"
CROSSINGS_NAME = "crossings.jsonl"   # answers that were not for whoever asked, as the edge's proxy found them
HEARTBEAT = 10.0               # the policy is rewritten at least this often, so its age says the engine is alive
READ_AT_ONCE = 4 * 1024 * 1024
HEAD = 256                     # bytes at the start of the file that tell one file from the next
# html.unescape replaces these names after "&" even when no ";" follows. An edge needs the list to tell
# which requests it reads exactly as the engine does.
LEGACY_ENTITIES = sorted(name for name in html.entities.html5 if not name.endswith(";"))
# The parts of the configuration a request is judged with. The rest (the defender's providers, the
# channels and their addresses) is of no use to an edge and is not written where it reads.
ENGINE_CONFIG = ("mode", "stages", "fever", "server", "learning", "notify", "honeytokens")


def needs_virtual_guard(engine):
    # Standalone snapshots cannot enforce an Arena approval's deadline or limited cohort.
    return (bool(getattr(engine, "_contracts", None))
            or any(isinstance(plan, dict) and plan.get("target") == "web.request"
                for plan in (engine.config.get("virtual_patches") or {}).values())
            or any(getattr(rule, "_arena_managed", False) for rule in engine.rules)
            or any(isinstance(c, dict) and "arena_response" in c
                   for c in engine.config.get("learning", {}).get("contracts", [])))


def snapshot(engine: Engine, now: float | None = None) -> dict[str, Any]:
    """What an edge may decide by itself, and what it must leave to the engine."""
    now = engine.clock() if now is None else now
    # With an edge in front the engine is asked about few requests, and it is on a request that it
    # notices rules another process changed. So look now.
    engine._refresh(now)
    config = engine.config
    server = config["server"]
    refer_all: list[str] = []
    virtual = needs_virtual_guard(engine)
    if virtual:
        refer_all.append("temporary protection requires the local approval and health store")
    profile = getattr(engine, "_web_profile", None)
    contracts = getattr(engine, "_contracts", None)
    if contracts:
        refer_all.append("the approved input contract is judged by the engine")
    if profile:
        refer_all.append("the approved web profile needs the full request stream")
    if config.get("mode", "enforce") == "observe":
        refer_all.append("observe mode: nothing is refused and everything is recorded")
    blocked: dict[str, float] = {}
    suspect: list[str] = []
    half_life = float(config["stages"]["half_life_seconds"])
    lowest = float(config["stages"]["watch"]) / max(1.0, float(config["fever"]["multiplier"]))
    for state in engine.store.principals_noted(now, lowest):
        state["danger"] *= 0.5 ** (max(0.0, now - (state["updated"] or now)) / half_life)
        stage = engine.stage_of(state, now)
        if stage == "normal":
            continue
        key = state["key"]
        if key.startswith("ip:"):
            if stage == "blocked":
                blocked[key[3:]] = state["blocked_until"]
            # Also while it is blocked: when the block runs out the client is still under suspicion, and
            # the edge would otherwise pass its requests until the next policy arrives.
            suspect.append(key[3:])
        elif key.startswith("fp:") and "escalated" in state["labels"]:
            reason = "a client fingerprint is escalated, and an edge does not work fingerprints out"
            if reason not in refer_all:
                refer_all.append(reason)
    decoys = sorted(engine._decoy_paths) if server.get("decoys", {}).get("enabled") else []
    result = {
        "format": 2 if profile else FORMAT,
        "generated": now,
        "refer_all": refer_all,
        "blocked": blocked,
        "suspect": sorted(suspect),
        "decoys": decoys,
        "tokens": engine._token_forms(),
        "burst": {"requests": int(server["burst"]["requests"]), "seconds": float(server["burst"]["seconds"])},
        "rules": [{"id": rule.id, "match": rule.match} for rule in engine.rules if rule.applies_to("server")],
        "legacy_entities": LEGACY_ENTITIES,
        "secret_headers": sorted(SECRET_HEADERS),
        "secret_params": list(SECRET_PARAMS),
        # For an edge that judges by itself (``immunity-edge check`` and ``proxy``): everything the
        # request path of the engine works with, as this engine holds it now.
        "rules_version": engine._version,
        "config": {key: config[key] for key in ENGINE_CONFIG if key in config},
        "engine": {
            **({"web_profile": profile.export()} if profile else {}),
            "rules": [{**rule.to_dict(), "labels": list(rule.labels), "taxonomy": list(rule.taxonomy)}
                      for rule in engine.rules if rule.applies_to("server")],
            "decoy_paths": sorted(engine._decoy_paths),
            "sensitive": list(engine._sensitive),
            "token_forms": engine._token_forms(),
        },
    }
    if virtual or contracts:
        # A standalone reader cannot recheck the live grant. Only referral is supported.
        del result["engine"]
    return result


def write(policy: dict[str, Any], path: Path) -> None:
    """Replace the policy file in one step. It names the decoy credentials, so only the owner may read it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(policy, out, ensure_ascii=False, separators=(",", ":"))
    os.replace(temporary, path)


def ingest(engine: Engine, path: Path) -> dict[str, int]:
    """Take in what the edge passed since the last call. Returns what was read.

    A line is either a count, ``{"t": 1797009031.2, "ip": "203.0.113.7", "n": 14}``, or a sampled request
    with ``method``, ``target`` and ``headers`` as well. The edge starts the file again when it grows
    large; a file that is shorter than the place reading stopped, or that begins differently, is read
    from its start.

    What is in the file was copied from requests, so a line is never trusted to be well formed: one
    that cannot be used is skipped, and reading always moves on. A line read twice would count twice.
    """
    result = {"lines": 0, "requests": 0, "samples": 0, "missed": 0}
    counts: dict[str, list[float]] = {}
    for raw in _new_lines(engine, path, "edge_passed"):
        try:
            record = json.loads(raw)
            ip, seen = str(record["ip"]), float(record.get("t") or 0.0)
            result["lines"] += 1
            if "target" in record:
                result["samples"] += 1
                event = http_event(str(record.get("method", "GET")), str(record["target"]),
                                   {str(k): str(v) for k, v in dict(record.get("headers") or {}).items()}, b"", ip)
                if engine.sample_passed(event):
                    result["missed"] += 1
            else:
                entry = counts.setdefault(ip, [0, seen])
                entry[0] += max(0, int(record["n"]))
                entry[1] = min(entry[1], seen) if seen else entry[1]
        except Exception:
            continue
    for ip, (count, first) in counts.items():
        if count:
            try:
                engine.note_passed(f"ip:{ip}", int(count), first or None)
                result["requests"] += int(count)
            except Exception:
                continue
    if result["missed"]:
        # The edge passes only what no rule matches. A sample that a rule does match means the two do
        # not read requests the same way, or the edge is working from an old policy.
        notify.emit(engine.home, "edge-missed", {"samples": result["samples"], "missed": result["missed"]})
    return result


def _new_lines(engine: Engine, path: Path, key: str) -> list[bytes]:
    """The lines an edge has written to ``path`` since the last call. Where reading stopped is kept in
    the store under ``key``, and it has moved on before the lines are returned, whatever becomes of them."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    place = engine.store.get(key, {})
    offset, head = int(place.get("offset", 0)), str(place.get("head", ""))
    with open(path, "rb") as handle:
        start = handle.read(HEAD)
        known = bytes.fromhex(head) if head else b""
        if size < offset or not start.startswith(known):
            offset = 0
        if size == offset:
            return []
        handle.seek(offset)
        data = handle.read(READ_AT_ONCE)
    end = data.rfind(b"\n") + 1            # a line that is still being written waits for the next call
    if not end and len(data) == READ_AT_ONCE:
        end = len(data)                    # no line is this long: skip what cannot be one
    engine.store.put(key, {"offset": offset + end, "head": start.hex()})
    return data[:end].splitlines()


def view_digest(view: dict[str, Any]) -> str:
    """One number for everything a view holds that is kept: what two readers must agree on."""
    return hashlib.sha256(json.dumps(stored_view(view), ensure_ascii=False).encode("utf-8")).hexdigest()


def verify(engine: Engine, path: Path) -> dict[str, int]:
    """Check an edge that judges by itself against this engine, on requests it really had.

    Such an edge reads requests and evaluates rules with code of its own. Tests compare the two on
    requests somebody thought of; this compares them on the requests that arrive. The edge writes down
    one request in so many: what was sent, a digest of the view it read, and the rules that matched.
    Here the same request is read and the same rules are tried, and a difference is an alert
    (``edge-diverged``) with the request in it.

    A line is ``{"method", "target", "headers": [[name, value], ...], "digests": {name: digest}, "ip",
    "rules_version", "view", "matched": [rule ids]}``. Requests with a body or with a credential in the
    query are never written, and the value of a header that carries a credential is left out: its
    digest, which is all the engine keeps of it, stands in ``digests``.
    """
    result = {"lines": 0, "checked": 0, "view": 0, "rules": 0}
    examples: list[dict[str, Any]] = []
    rules = [rule for rule in engine.rules if rule.applies_to("server")]
    for raw in _new_lines(engine, path, "edge_shadow"):
        result["lines"] += 1
        try:
            record = json.loads(raw)
            method, target = str(record["method"]), str(record["target"])
            headers = {str(name): str(value) for name, value in record["headers"]}
            event = http_event(method, target, headers, b"", str(record["ip"]))
            view = {**event.view, **beside(event)}
            for name, digest in dict(record.get("digests") or {}).items():
                if name in SECRET_HEADERS and name in view["headers"]:
                    view["headers"][name] = str(digest)
            same_view = view_digest(view) == record["view"]
            same_rules = True
            if record.get("rules_version") == engine._version:      # else the rules have changed since
                same_rules = [rule.id for rule in rules if rule.matches(view)] == list(record.get("matched") or [])
        except Exception:
            continue
        result["checked"] += 1
        result["view"] += not same_view
        result["rules"] += not same_rules
        if not (same_view and same_rules) and len(examples) < 3:
            examples.append({"method": method[:16], "target": target[:300],
                             "differs": "view" if not same_view else "rules"})
    if examples:
        notify.emit(engine.home, "edge-diverged", {"checked": result["checked"], "view": result["view"],
                                                   "rules": result["rules"], "examples": examples})
    return result


def crossings(engine: Engine, path: Path) -> int:
    """Take in what the edge's proxy found in answers that is not for whoever asked (``owners``), for the list of weak spots.

    The edge learns from answers and judges them by itself, on the same tables of the store. It raises the alert too. What this side
    adds is what becomes of the page: a weak spot, which a repair can be drafted for."""
    from . import weak_spots
    taken = 0
    for raw in _new_lines(engine, path, "edge_crossings"):
        try:
            record = json.loads(raw)
            stored, kind = record["event"], record["kind"]
            if kind not in ("owner", "role"):
                continue
            event = SimpleNamespace(id=str(record["id"]), ts=float(record["ts"]), view=dict(stored["view"]), respelled=[str(x) for x in stored.get("respelled") or []])
            weak_spots.crossed(engine, event, str(record["why"])[:400], int(record["answer"]), kind=kind, title=str(record["title"])[:200],
                               passed=record["passed"] is True, withheld=record["withheld"] is True)
            taken += 1
        except Exception:       # what is in the file was copied from requests: one line that cannot be used is no reason to stop
            continue
    return taken


def owners_key(engine: Engine) -> None:
    """The key that values and clients are kept under. The edge reads it and does not make one."""
    if ((engine.config.get("server") or {}).get("owners") or {}).get("mode") in ("observe", "enforce"):
        from .immune.web_users import _key
        _key(engine.home)


def release_binary() -> Path:
    name = "immunity-edge.exe" if os.name == "nt" else "immunity-edge"
    return Path(__file__).resolve().parents[2] / "edge" / "target" / "release" / name


def binary(engine: Engine) -> Path | None:
    """Where the edge is: named in the environment or the configuration, on the path, or built in
    the checkout this code runs from."""
    if needs_virtual_guard(engine):
        return None
    candidates = [os.environ.get("IMMUNITY_EDGE"), (engine.config.get("edge") or {}).get("binary"),
                  shutil.which("immunity-edge"), release_binary()]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


def _take_counters(engine: Engine, listen: tuple[str, int], target: str = "/immunity/edge") -> None:
    """Make this process's counters those of the edge, so that the dashboard beside it shows what the
    edge did. The edge reports them on its own port: the endpoint under a path, the proxy, whose
    paths all belong to the application, under a target that is no path, and only to this machine."""
    import http.client
    try:
        connection = http.client.HTTPConnection("127.0.0.1" if listen[0] in ("0.0.0.0", "") else listen[0], listen[1], timeout=2)
        connection.request("GET", target)
        counted = json.loads(connection.getresponse().read())
        connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        return
    for name in ("judged", "refused", "refused_from_memory", "not_judged", "not_recorded"):
        if isinstance(counted.get(name), int):
            engine.counters[name] = counted[name]


def judge(engine: Engine, listen: tuple[str, int], *, upstream: str = "", alone: bool = True, shadow: int = 1000,
          waf_pin: str | None = None, waf_approval: str | None = None) -> int:
    """Have the edge judge for this installation, and stay beside it until it ends.

    Writes the policy, starts ``immunity-edge check`` on ``listen`` (or, with ``upstream``,
    ``immunity-edge proxy`` in front of that server), and does what the edge leaves to
    the Python side: rewriting the policy when the edge narrowed a rule, and reading the requests it
    wrote down for comparison. With ``alone=False`` the defender's worker runs in this process and
    does both on every pass. Returns the edge's exit code; the edge is stopped when this function
    is left for any reason.
    """
    if needs_virtual_guard(engine):
        raise FileNotFoundError("virtual web protection requires --engine python or the referral edge")
    program = binary(engine)
    if program is None:
        raise FileNotFoundError("immunity-edge was not found: build it (cargo build --release in edge/) or name it "
                                'in IMMUNITY_EDGE or in config.json ("edge": {"binary": ...})')
    directory = engine.home / DIR_NAME
    write(snapshot(engine), directory / POLICY_NAME)
    owners_key(engine)
    command = ["proxy", "--upstream", upstream] if upstream else ["check"]
    if waf_pin:
        if not upstream:
            raise ValueError("WAF observation requires a proxy")
        command.extend(["--waf-pin", waf_pin])
        if waf_approval:
            command.extend(["--waf-approval", waf_approval])
    # Windows TerminateProcess cannot run finally. The pipe is inherited at
    # creation, without the attach-after-spawn race of a separate watchdog.
    if os.name == "nt":
        command.insert(1, "--parent-stdin")
    child = subprocess.Popen([str(program), *command, "--home", str(engine.home), "--listen", f"{listen[0]}:{listen[1]}",
                              "--shadow", str(shadow)], stdin=subprocess.PIPE if os.name == "nt" else None)
    complained = 0.0

    def leave(*_: Any) -> None:
        raise SystemExit(0)
    try:
        # However this process is told to stop, the edge it started must stop with it: left running,
        # it would keep the port and judge with rules nobody keeps current.
        signal.signal(signal.SIGTERM, leave)
    except ValueError:
        pass        # not the main thread: whoever called is in charge of stopping
    try:
        while True:
            try:
                return child.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            _take_counters(engine, listen, "immunity:edge" if upstream else "/immunity/edge")
            if alone:
                try:
                    engine.sync_policy()
                    verify(engine, directory / SHADOW_NAME)
                    crossings(engine, directory / CROSSINGS_NAME)
                except Exception as exc:        # the edge keeps judging with the rules it has
                    if time.time() - complained >= 60:
                        complained = time.time()
                        notify.emit(engine.home, "guard-failure", {"where": "beside the edge", "error": type(exc).__name__})
    finally:
        if child.stdin is not None:
            child.stdin.close()
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


class Companion:
    """Keeps the policy file current and takes in what the edge passed, on a thread of its own."""

    def __init__(self, engine: Engine, directory: Path | None = None, interval: float = 1.0) -> None:
        self.engine = engine
        self.directory = Path(directory) if directory else engine.home / DIR_NAME
        self.interval = interval
        self._written: tuple[str, float] = ("", 0.0)
        self._publishing_took = 0.0
        self._stop = threading.Event()

    def step(self) -> dict[str, Any]:
        """Take in what the edge passed, then publish. Publishing does not depend on the first half:
        an edge that is not told who was blocked passes them."""
        engine = self.engine
        try:
            taken = ingest(engine, self.directory / PASSED_NAME)
        except Exception as exc:
            taken = {"lines": 0, "requests": 0, "samples": 0, "missed": 0}
            self._failed("edge-ingest", exc)
        try:
            verify(engine, self.directory / SHADOW_NAME)
        except Exception as exc:
            self._failed("edge-verify", exc)
        started = time.monotonic()
        policy = snapshot(engine)
        body = json.dumps({k: v for k, v in policy.items() if k != "generated"}, sort_keys=True)
        published = body != self._written[0] or policy["generated"] - self._written[1] >= HEARTBEAT
        if published:
            write(policy, self.directory / POLICY_NAME)
            self._written = (body, policy["generated"])
        self._publishing_took = time.monotonic() - started
        return {"published": published, **taken}

    def _failed(self, where: str, exc: Exception) -> None:
        if self.engine.behavior.once(where, time.time(), 60.0):
            notify.emit(self.engine.home, "guard-failure", {"where": where, "error": type(exc).__name__})

    def run(self) -> None:
        while not self._stop.is_set():
            self._publishing_took = 0.0
            try:
                self.step()
            except Exception as exc:        # the edge keeps its last policy; the engine keeps answering
                self._failed("edge-policy", exc)
            # Listing who is under suspicion reads through the stored clients. Never let that take more
            # than a small part of the time, however many there are.
            self._stop.wait(max(self.interval, 20.0 * self._publishing_took))

    def start(self) -> threading.Thread:
        thread = threading.Thread(target=self.run, name="immunity-edge", daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self._stop.set()
