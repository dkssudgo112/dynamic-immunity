"""Two private review slots per closed hour. Never an allow or deny decision."""

from __future__ import annotations

import hashlib
from itertools import groupby
from typing import NamedTuple

from .flow_pairs import learner
from .flow_review import SPAN
from .model import require

PER_HOUR = 3600 // SPAN
BASES = ("volume", "breadth", "mass", "combined", "timeline")
SLOTS = 2


class Item(NamedTuple):
    window: int
    source: str
    x: tuple
    edges: tuple
    volume: int
    breadth: int
    combined: int
    timeline: int


def method(name, programs):
    if name == "mass":
        return lambda row: row.volume * row.x[11]
    if name in BASES:
        return lambda row: getattr(row, name)
    score = learner(programs[name])
    return lambda row: score(row.x, row.edges)


def prioritize(items, arms):
    """The same exposure, fill, secondary volume, and final tie break for every arm."""
    last = -1
    for h, group in groupby(items, lambda row: row.window // PER_HOUR):
        require(h > last)
        last = h
        best = {key: {} for key in arms}
        for row in group:
            tie = hashlib.sha256(f"{row.window}/{row.source}".encode("ascii")).digest()
            for key, fn in arms.items():
                order = (fn(row), row.volume, tie, row.window, row.source)
                prior = best[key].get(row.source)
                if prior is None or order > prior:
                    best[key][row.source] = order
        yield (
            h,
            {
                key: [
                    (w, s)
                    for _, _, _, w, s in sorted(group.values(), reverse=True)[:SLOTS]
                ]
                for key, group in best.items()
            },
        )


PROFILE = "70faf081a3e9eec7f4aef522c5068a307b430b7143b3cf245f89d069d6ef8ab7"
LIMIT_PER_HOUR = 200000


def _checked_profile(raw):
    from .model import parse, exact
    from .flow_pairs import PAIR, INPUT

    # Git can check out this multiline JSON with uniform CRLF on Windows.
    # The embedded code uses escaped newlines and remains byte-for-byte pinned.
    require(len(raw) <= 12000)
    lf = raw.replace(b"\r\n", b"\n")
    require(raw == lf or raw == lf.replace(b"\n", b"\r\n"))
    require(hashlib.sha256(lf).hexdigest() == PROFILE)
    payload = parse(lf, 12000)
    exact(payload, ("observe", "rank", "pair_fields", "inputs"))
    require(payload["pair_fields"] == list(PAIR) and payload["inputs"] == list(INPUT))
    return payload


def challenger():
    from pathlib import Path

    with Path(__file__).with_name("flow_queue.json").open("rb") as f:
        payload = _checked_profile(f.read(12001))
    return method("challenger", {"challenger": payload})


def stream(path, now, *, start=0):
    from .flow_pairs import windows
    from .flow_journal import classifier
    from .flow_review import read_rows
    from .flow_timeline import PeerHistory

    baseline = classifier()
    require(type(start) is int and 0 <= start < int(now // 3600))
    past = PeerHistory()
    rows = read_rows(path, now, weighted=True, relationships=True)
    groups = groupby(rows, lambda r: r[0] // SPAN)
    hour, seen = -1, 0
    for w, batch in windows(groups):
        require(w // PER_HOUR < int(now // 3600))
        if hour != w // PER_HOUR:
            hour = w // PER_HOUR
            seen = 0
        seen += len(batch)
        require(seen <= LIMIT_PER_HOUR)
        x = past.extend(w, {s: row[0] for s, row in batch.items()})
        if hour < start:
            continue
        for s, (vector, edges, volume, breadth) in batch.items():
            flags = baseline(x[s])
            yield Item(
                w, s, vector, edges, volume, breadth, int(flags[4]), int(flags[-1])
            )


def review(path, now, *, labels=None, references=False, start=0):
    from .flow_review import MAX_REFERENCES, _labels

    arms = {key: method(key, {}) for key in BASES}
    arms["challenger"] = challenger()
    outcomes = _labels(labels)
    counts = {k: dict(reviewed=0, incident=0, normal=0, unknown=0) for k in arms}
    totals = dict(source_windows=0, marked=0, normal=0, observed_hours=0)
    sample = []
    added = dict(incident=0, normal=0, unknown=0)
    removed = added.copy()
    known = set()

    def items():
        for item in stream(path, now, start=start):
            totals["source_windows"] += 1
            key = (item.window, item.source)
            if key in outcomes:
                require(key not in known)
                known.add(key)
                totals["marked" if outcomes[key] == "incident" else "normal"] += 1
            yield item

    for h, decisions in prioritize(items(), arms):
        totals.setdefault("first_hour", h)
        totals["last_hour"] = h
        totals["observed_hours"] += 1
        for name, chosen in decisions.items():
            cnt = counts[name]
            cnt["reviewed"] += len(chosen)
            for key in chosen:
                cnt[outcomes.get(key, "unknown")] += 1
        new = set(decisions["challenger"])
        baseline = set(decisions["combined"])
        for diff, changes in ((new - baseline, added), (baseline - new, removed)):
            for key in diff:
                changes[outcomes.get(key, "unknown")] += 1
        if references:
            for rank, (w, s) in enumerate(decisions["challenger"], 1):
                if len(sample) < MAX_REFERENCES:
                    sample.append(
                        dict(
                            hour=h,
                            window=w,
                            source=s,
                            rank=rank,
                            also_in_combined=(w, s) in baseline,
                        )
                    )
    require(totals["source_windows"] and len(known) == len(outcomes))
    totals["empty_or_missing_hours"] = (
        totals["last_hour"] - totals["first_hour"] + 1 - totals["observed_hours"]
    )
    output = dict(
        mode="offline_hourly_queue",
        policy_changed=False,
        profile=PROFILE,
        review_slots=SLOTS,
        totals=totals,
        unlabelled=totals["source_windows"] - len(outcomes),
        results=counts,
        changes_vs_combined=dict(added=added, removed=removed),
    )
    if references:
        output.update(
            references=sample,
            references_truncated=counts["challenger"]["reviewed"] > len(sample),
        )
    return output
