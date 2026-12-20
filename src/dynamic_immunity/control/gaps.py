"""Join a local activity ledger, explicit tool decisions and independent verdicts.

A missing join is never a negative decision. Neither the original decisions nor
the supplemental results are treated as ground truth.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path

from .model import FACTS, HEX, NAME, canonical, digest, exact, parse, require

MAX_EVENTS = 50_000
MAX_TOOLS = 16
LIMIT = 100
DECISIONS = ("alert", "block", "clear", "unknown", "na")
VERDICTS = ("incident", "normal", "unknown")


def alias(value):
    require(type(value) is str and HEX.fullmatch(value), "expected a pseudonymous reference")
    return value


def _file(path):
    require(not path.is_symlink() and path.is_file(), f"expected regular file {path.name}")
    return path.open("rb")


def read_object(path, limit=16384):
    with _file(Path(path)) as f:
        return parse(f.read(limit + 1), limit)


def _rows(path, fields, limit):
    with _file(path) as f:
        n = 0
        while raw := f.readline(2049):
            n += 1
            require(n <= limit, f"too many rows in {path.name}")
            row = parse(raw, 2048)
            exact(row, fields)
            yield row


def manifest(scope, tools):
    alias(scope)
    require(type(tools) is list and 1 <= len(tools) <= MAX_TOOLS)
    require(all(type(t) is str and NAME.fullmatch(t) for t in tools), "invalid tool alias")
    require(len(tools) == len(set(tools)), "duplicate tool")
    return dict(format="di.gaps.v1", scope=scope, tools=sorted(tools))


@dataclass
class Event:
    id: str
    at: int
    actor: str
    fact: str
    decisions: dict = field(default_factory=dict)
    verdict: str = "unknown"
    reviewed_at: int = 0

    @property
    def status(self):
        values = self.decisions.values()
        if "alert" in values or "block" in values:
            return "detected"
        if "unknown" in values or "clear" not in values:
            return "unresolved"
        return "clear"


@dataclass
class Batch:
    manifest: dict
    events: list[Event]
    fingerprint: str
    end: int


def load(folder, now):
    folder = Path(folder)
    stack = read_object(folder / "stack.json")
    exact(stack, ("format", "scope", "tools"))
    meta = manifest(stack["scope"], stack["tools"])
    require(stack["format"] == meta["format"], "unsupported stack version")
    by_id = {}

    def checked(filename, keys, limit=MAX_EVENTS):
        for row in _rows(folder / filename, ("scope", "id", *keys), limit):
            require(row["scope"] == meta["scope"], "scope mismatch")
            alias(row["id"])
            yield row

    for row in checked("events.jsonl", ("at", "actor", "fact")):
        at, key = row["at"], row["id"]
        require(key not in by_id, "duplicate event")
        require(type(at) is int and 0 < at < now, "events must have closed")
        require(row["fact"] in FACTS, "unsupported event type")
        by_id[key] = Event(key, at, alias(row["actor"]), row["fact"])
    require(by_id, "empty event ledger")
    for row in checked("decisions.jsonl", ("tool", "decision"), len(by_id) * len(meta["tools"])):
        event = by_id.get(row["id"])
        tool, decision = row["tool"], row["decision"]
        require(event is not None and tool in meta["tools"], "unknown event or tool")
        require(tool not in event.decisions and decision in DECISIONS, "invalid or duplicate decision")
        event.decisions[tool] = decision
    for row in checked("reviews.jsonl", ("reviewed_at", "verdict"), len(by_id)):
        event = by_id.get(row["id"])
        require(event is not None and not event.reviewed_at, "unknown or duplicate review")
        at = row["reviewed_at"]
        require(type(at) is int and event.at < at < now, "review must follow the event and be closed")
        require(row["verdict"] in VERDICTS, "invalid review")
        event.reviewed_at, event.verdict = at, row["verdict"]
    events = sorted(by_id.values(), key=lambda e: (e.at, e.id))
    for event in events:
        for tool in meta["tools"]:
            event.decisions.setdefault(tool, "unknown")
    return _batch(meta, events)


def _batch(meta, events):
    # Commit to the effective evidence, independent of file order or whitespace.
    import hashlib
    h = hashlib.sha256(canonical(meta))
    for event in events:
        h.update(b"\n" + canonical(vars(event)))
    end = max(events[-1].at, max(e.reviewed_at for e in events))
    return Batch(meta, events, h.hexdigest(), end)


def append(earlier, later):
    """Once a round closes, its holdout may enter the next round's training history."""
    separate(earlier, later)
    require(len(earlier.events) + len(later.events) <= MAX_EVENTS, "history full")
    return _batch(earlier.manifest, earlier.events + later.events)


def separate(earlier, later):
    require(earlier.manifest == later.manifest, "scope or tool set changed")
    require(earlier.end < later.events[0].at, "later data must follow all earlier reviews")
    require({e.id for e in earlier.events}.isdisjoint(e.id for e in later.events), "reused event reference")


def histories(events):
    """Latest strictly earlier occurrence of each signal for the same actor."""
    prior = defaultdict(dict)
    for _, rows in groupby(events, key=lambda e: e.at):
        simultaneous = list(rows)
        for e in simultaneous:
            yield e, prior[e.actor]
        for e in simultaneous:
            prior[e.actor][e.fact] = e


def tally(events, detected):
    totals = Counter()
    for e in events:
        status = detected(e)
        totals[status, e.verdict] += 1
    return {status: {v: totals[status, v] for v in VERDICTS}
            for status in ("detected", "clear", "unresolved")}


def audit(batch, *, references=False):
    events = batch.events
    tools = {}
    for name in batch.manifest["tools"]:
        counts = Counter(e.decisions[name] for e in events)
        tools[name] = dict(
            decisions={k: counts[k] for k in DECISIONS},
            incidents_cleared=sum(e.verdict == "incident" and e.decisions[name] == "clear" for e in events),
            rescued_by_other=sum(e.verdict == "incident" and e.decisions[name] == "clear"
                                 and e.status == "detected" for e in events),
        )
    misses = [e for e in events if e.status == "clear" and e.verdict == "incident"]
    summary = dict(mode="gap_audit", enforcement=False, fingerprint=batch.fingerprint,
                   events=len(events), tools=tools, baseline=tally(events, lambda e: e.status),
                   confirmed_misses=len(misses), missed_actors=len({e.actor for e in misses}),
                   by_fact=dict(sorted(Counter(e.fact for e in misses).items())))
    if references:
        summary["misses"] = [dict(id=e.id, fact=e.fact, at=e.at) for e in misses[:LIMIT]]
        summary["omitted"] = max(0, len(misses) - LIMIT)
    return summary

def write_new(path, payload):
    """Never overwrite a previous evidence package or follow an output symlink."""
    import os
    with open(path, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
        f.write(payload)


def write_batch(folder, stack, events, decisions, reviews):
    folder = Path(folder)
    folder.mkdir(mode=0o700)
    write_new(folder / "stack.json", canonical(stack) + b"\n")
    for name, rows in (("events", events), ("decisions", decisions), ("reviews", reviews)):
        write_new(folder / (name + ".jsonl"), b"".join(canonical(r) + b"\n" for r in rows))


def export_cases(store, folder, tools, start, end, now):
    """Export central observer cases without inferring external decisions from DI."""
    from .observation import owner

    tenant = owner(store)
    scope = digest(["di.gaps.scope.v1", tenant])
    stack = manifest(scope, tools)
    require(0 < start < end <= now, "invalid export interval")
    rows = store._all(
        "SELECT id, actor, ts, fact, label, reviewed_at FROM sensor_cases "
        "WHERE tenant=? AND ts>=? AND ts<? ORDER BY ts,id LIMIT ?",
        (tenant, start, end, MAX_EVENTS + 1),
    )
    require(0 < len(rows) <= MAX_EVENTS, "empty or oversized export")
    events, reviews = [], []
    for row in rows:
        require(row["fact"] in FACTS and type(row["ts"]) is int)
        ref = dict(scope=scope, id=alias(row["id"]))
        events.append(dict(ref, actor=alias(row["actor"]), at=row["ts"], fact=row["fact"]))
        at = row["reviewed_at"]
        if row["label"] in VERDICTS and at is not None and row["ts"] < int(at) < end:
            reviews.append(dict(ref, verdict=row["label"], reviewed_at=int(at)))
    write_batch(folder, stack, events, [], reviews)
    return dict(mode="gap_export", events=len(events), reviews=len(reviews), decisions=0,
                state="external_decisions_required", enforcement=False)
