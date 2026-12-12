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
import threading
import time
from pathlib import Path
from typing import Any

from . import notify
from .engine import Engine
from .events import SECRET_HEADERS, SECRET_PARAMS, http_event

FORMAT = 1
DIR_NAME = "edge"
POLICY_NAME = "policy.json"
PASSED_NAME = "passed.jsonl"
HEARTBEAT = 10.0               # the policy is rewritten at least this often, so its age says the engine is alive
READ_AT_ONCE = 4 * 1024 * 1024
HEAD = 256                     # bytes at the start of the file that tell one file from the next
# html.unescape replaces these names after "&" even when no ";" follows. An edge needs the list to tell
# which requests it reads exactly as the engine does.
LEGACY_ENTITIES = sorted(name for name in html.entities.html5 if not name.endswith(";"))
# The parts of the configuration a request is judged with. The rest (the defender's providers, the
# channels and their addresses) is of no use to an edge and is not written where it reads.
ENGINE_CONFIG = ("mode", "stages", "fever", "server", "learning", "notify", "honeytokens")


def snapshot(engine: Engine, now: float | None = None) -> dict[str, Any]:
    """What an edge may decide by itself, and what it must leave to the engine."""
    now = engine.clock() if now is None else now
    # With an edge in front the engine is asked about few requests, and it is on a request that it
    # notices rules another process changed. So look now.
    engine._refresh(now)
    config = engine.config
    server = config["server"]
    refer_all: list[str] = []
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
    return {
        "format": FORMAT,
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
            "rules": [{**rule.to_dict(), "labels": list(rule.labels), "taxonomy": list(rule.taxonomy)}
                      for rule in engine.rules if rule.applies_to("server")],
            "decoy_paths": sorted(engine._decoy_paths),
            "sensitive": list(engine._sensitive),
            "token_forms": engine._token_forms(),
        },
    }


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
    try:
        size = path.stat().st_size
    except OSError:
        return result
    place = engine.store.get("edge_passed", {})
    offset, head = int(place.get("offset", 0)), str(place.get("head", ""))
    with open(path, "rb") as handle:
        start = handle.read(HEAD)
        known = bytes.fromhex(head) if head else b""
        if size < offset or not start.startswith(known):
            offset = 0
        if size == offset:
            return result
        handle.seek(offset)
        data = handle.read(READ_AT_ONCE)
    end = data.rfind(b"\n") + 1            # a line that is still being written waits for the next call
    if not end and len(data) == READ_AT_ONCE:
        end = len(data)                    # no line is this long: skip what cannot be one
    # Reading has moved on before anything is done with the lines, whatever happens to them.
    engine.store.put("edge_passed", {"offset": offset + end, "head": start.hex()})
    counts: dict[str, list[float]] = {}
    for raw in data[:end].splitlines():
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
