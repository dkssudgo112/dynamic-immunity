"""Additional clean open-appsec buckets excluded from the generational HTTP experiment."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install
from dynamic_immunity.innate import web_profile as web
from prospective import candidate, load, save
from web_cases import SALT
from web_release import held_clean
from web_study import connect


def run(root):
    db = connect(root / "http", "wcp")
    try:
        data = [(ref, json.loads(row)) for ref, row in db.execute(
            "SELECT ref,sample FROM cases WHERE phase IN ('fit','cal') ORDER BY rowid")]
        program, profile, peaks = web_install.guarded_profile(candidate(), data)
        seen = {row[0] for row in db.execute("SELECT ref FROM cases")}
    finally:
        db.close()
    result = {"cuts": list(map(web_install.guarded_cut, peaks)),
              "normal": 0, "baseline": 0, "new_false": 0, "distinct_new": 0, "distinct_false": 0}
    with guard() as engine:
        for _, method, target, headers, body in held_clean(root / "data"):
            ref = hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).hexdigest()
            new = ref not in seen
            seen.add(ref)
            result["normal"] += 1
            result["distinct_new"] += new
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000)
            if engine.evaluate(event).blocked:
                result["baseline"] += 1
                continue
            stats, _ = web.measure(program, profile, web.sample(event.view, SALT))
            if web.risk(program, stats) >= 1:
                result["new_false"] += 1
                result["distinct_false"] += new
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("result", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = run(args.root)
    if args.verify:
        web.require(load(args.result) == result)
    else:
        save(args.result, result)
    print(result)
