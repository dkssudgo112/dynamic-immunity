"""Different-source stress test. CRS rule expectations are proxies, not application labels."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install
from dynamic_immunity.innate import web_profile as web
from features import crs_cases
from prospective import WEB_AUDIT, candidate, load, require, save
from web_cases import SALT
from web_study import connect


def audit(root):
    from waf import REV
    base, misses = Counter(), []
    with guard() as engine:
        for _, expected, method, target, headers, body in crs_cases(root / "data"):
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000)
            blocked = engine.evaluate(event).blocked
            base["matches" if expected else "non_matches"] += 1
            if blocked:
                base["already_matched" if expected else "already_intervened"] += 1
            else:
                misses.append((expected, web.sample(event.view, SALT)))
    require(base["matches"] and base["non_matches"])
    results = {}
    for site in WEB_AUDIT:
        db = connect(root / "http", site)
        try:
            rows = [(ref, json.loads(row)) for ref, row in db.execute(
                "SELECT ref,sample FROM cases WHERE phase IN ('fit','cal') ORDER BY rowid")]
            program, profile, _ = web_install.guarded_profile(candidate(), rows)
        finally:
            db.close()
        found = Counter(expected for expected, row in misses if web.risk(
            program, web.measure(program, profile, row)[0]) >= 1)
        results[site] = {"extra_match": found[True], "extra_non_match": found[False]}
    return {"crs": REV, "baseline": base, "profiles": results}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("result", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = audit(args.root)
    if args.verify:
        require(result == load(args.result))
    else:
        save(args.result, result)
    print(result)
