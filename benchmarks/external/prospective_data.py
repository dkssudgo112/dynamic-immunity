"""Private materialization for time-forward and cross-site comparisons. No network, no credentials."""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
from datetime import datetime, timezone
from pathlib import Path

from dynamic_immunity.immune.evolution import digest
from dynamic_immunity.innate import web_profile as web
from web_study import connect, fitted_rows
from crossfit import candidate

# Organizations, not alerts, select the role. Boundaries are UTC, end exclusive.
# No test labels from this protocol are opened during fitting/calibration/development.
GUIDE = {
    "fit": ("Train", (1, 2, 6, 7), None, "2024-06-08", 30000),
    "cal": ("Train", (4,), "2024-06-08", "2024-06-10", 14000),
    "dev": ("Train", (9,), "2024-06-10", "2024-06-12", 16000),
    "future": ("Test", (3,), "2024-06-12", "2024-06-18", None),
    "transfer": ("Test", (0, 5), "2024-06-12", "2024-06-18", None),
    "reserve": ("Test", (8,), "2024-06-12", "2024-06-18", None),
}
WEB_DEV = ("wcp", "sr-bh")
WEB_AUDIT = ("csic", "ecml", "wcp", "sr-bh")


def epoch(date):
    return int(datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp())


def _guide(db, split):
    from observations import source, stream

    part, orgs, start, end, cap = GUIDE[split]
    where = f"org%10 IN ({','.join(map(str, orgs))})"
    # The reader aggregates only unambiguous alerts. Compute histories on
    # strictly earlier events in each organization, before any sampling.
    cursor = source(db, part, where)
    after, until = epoch(start) if start else 0, epoch(end)
    # Exclude future rows before assigning the deterministic sampling index.
    prior = (r for r in stream(cursor, timestamped=True) if r[0] < until)
    rows = ((i, r) for i, r in enumerate(prior) if r[0] >= after)
    if cap:
        rows = sorted(heapq.nsmallest(cap, rows, key=lambda pair: digest([split, pair[0]])))
    for _, row in rows:
        yield row


def write_rows(path, rows):
    h = hashlib.sha256()
    count = 0
    with path.with_suffix(".part").open("wb") as f:
        for row in rows:
            line = json.dumps(row, separators=(",", ":")).encode() + b"\n"
            f.write(line)
            h.update(line)
            count += 1
    if not count:
        raise ValueError("empty partition")
    path.with_suffix(".part").replace(path)
    print(path.stem, count, h.hexdigest(), flush=True)


def alerts(root, splits):
    from guide import database
    db = database(root / "data")
    try:
        for name in splits:
            write_rows(root / f"guide-{name}.rows", _guide(db, name))
    finally:
        db.close()


def web_vectors(root, site, phase):
    """Only the approved normal training rows define an HTTP representation."""
    from functools import lru_cache
    db = connect(root / "http", site)
    program = web.Program(candidate())
    profile = web.fit(program, fitted_rows(db))

    @lru_cache(maxsize=8192)
    def measure(raw):
        stats, _ = web.measure(program, profile, json.loads(raw))
        return tuple(stats[k] for k in web.LOCAL + web.SYNTAX)

    try:
        # Request identity has no influence on the scores. Retain only for overlap accounting.
        for stamp, label, stopped, raw, ref in db.execute(
            "SELECT tick,positive,blocked,sample,ref FROM cases WHERE phase=? ORDER BY tick,rowid", (phase,)
        ):
            yield stamp, label, stopped, ref, measure(raw)
    finally:
        db.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("task", choices=("guide", "web"))
    p.add_argument("phase", choices=("dev", "audit", "reserve"))
    args = p.parse_args()
    if args.task == "guide":
        alerts(args.root, {"dev": ("fit", "cal", "dev"), "audit": ("future", "transfer"),
                           "reserve": ("reserve",)}[args.phase])
    else:
        if args.phase == "reserve":
            p.error("the web study has no additional reserve")
        for site in WEB_DEV if args.phase == "dev" else WEB_AUDIT:
            for phase in (("cal", "dev") if args.phase == "dev" else
                          ("test",) if site in WEB_DEV else ("cal", "test")):
                write_rows(args.root / f"{site}-{phase}.rows", web_vectors(args.root, site, phase))
