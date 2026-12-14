"""Exploratory recalibration. Use the production cross-fitter, inspector, approval and rollback path."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity.immune import web_install
from dynamic_immunity.innate import web_profile as web
from prospective import WEB_AUDIT, candidate, digest, load, save, winner
from web_cases import cases
from web_site import run
from web_study import connect, evaluate


def compare(root, site):
    db = connect(root / "http", site)
    try:
        data = [(ref, json.loads(row)) for ref, row in db.execute(
            "SELECT ref,sample FROM cases WHERE phase IN ('fit','cal') ORDER BY rowid")]
        original = candidate()
        program, profile, peaks = web_install.guarded_profile(original, data)
        cuts = list(map(web_install.guarded_cut, peaks))
        scores = {}
        for name, spec, cut in (("previous", original, cuts[0]), ("guarded", program.spec, 1)):
            scores[name] = {"peaks": peaks, "cuts": cuts, "metrics": evaluate(db, web.Program(spec), profile, "test", cut)}
        return scores
    finally:
        db.close()


def site_check(root, site):
    excluded = {"train": 0, "test": 0}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        with ExitStack() as stack:
            files = {k: stack.enter_context((folder / k).open("w", encoding="utf-8"))
                     for k in ("fit", "cal", "test")}
            for part, _, positive, method, target, headers, body in cases(root / "data", site):
                if not target.startswith("/"):
                    excluded[part] += 1
                    continue
                if part == "train":
                    h = hashlib.sha256(method.encode() + b"\0" + target.encode() + b"\0" + body).hexdigest()
                    part = "cal" if h[:2] < "40" else "fit"
                files[part].write(json.dumps({"method": method, "target": target,
                    "content_type": headers.get("content-type", ""), "body": body.decode("utf-8", "replace"),
                    "positive": positive}) + "\n")
        return {"excluded": excluded, "trial": run(folder, "guarded")}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    frozen = load(Path(__file__).parents[1] / "results/prospective/web-frozen.json")
    web.require(digest(frozen) == web_install.GUARDED["study"] and
                winner(frozen)["code"] == candidate()["score"][:-1] + ", " + web_install.GUARDED["extension"] + ")")
    result = {"exploratory": True, "sites": {}, "installation": {}}
    for site in WEB_AUDIT:
        result["sites"][site] = scores = compare(args.root, site)
        print(site, [(k, t["cuts"], t["metrics"]["gained"], t["metrics"]["new_cost"])
                     for k, t in scores.items()], flush=True)
        if site in ("csic", "ecml"):
            result["installation"][site] = site_check(args.root, site)
            print("eligible", result["installation"][site]["trial"]["eligible"], flush=True)
    if args.verify:
        web.require(result == load(args.output))
    else:
        save(args.output, result)
