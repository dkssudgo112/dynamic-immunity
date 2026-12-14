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
from prospective import PARENTS, WEB_AUDIT, candidate, digest, load, save, winner
from web_cases import cases
from web_site import run
from web_study import connect, evaluate


def compare(root, site, *, include_extension=False):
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
        if include_extension:
            extra, independent, maxima = web_install.extension_profile(original, data)
            web.require(maxima == peaks[1] and independent == profile)
            scores["extension"] = {"peaks": maxima, "cut": cuts[1],
                                   "metrics": evaluate(db, extra, independent, "test", cuts[1])}
        return scores
    finally:
        db.close()


def site_check(root, site, kind="guarded"):
    web.require(site in ("csic", "ecml", "sr-bh"))
    excluded = {"train": 0, "test": 0}
    if site == "sr-bh":
        db = connect(root / "http", site)
        try:
            boundary = db.execute("SELECT min(tick) FROM cases WHERE phase='cal'").fetchone()[0]
        finally:
            db.close()
        excluded["outside_sample"] = 0
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        with ExitStack() as stack:
            files = {k: stack.enter_context((folder / k).open("w", encoding="utf-8"))
                     for k in ("fit", "cal", "test")}
            for part, tick, positive, method, target, headers, body in cases(root / "data", site):
                if part == "dev":
                    continue
                if not target.startswith("/"):
                    excluded[part] += 1
                    continue
                triple = b"\0".join((method.encode(), target.encode("utf-8", "replace"), body))
                if site == "sr-bh":
                    if part == "train":
                        part = "fit" if tick < boundary else "cal"
                    elif hashlib.sha256(tick.to_bytes(8, "big") + triple).digest()[0] >= 32:
                        # The installation reader accepts at most 100k rows. Sampling on the
                        # triple alone captured a large repeat group. Bind the time as well.
                        # Discard the rest from this check. Offline metrics use all records.
                        excluded["outside_sample"] += 1
                        continue
                elif part == "train":
                    part = "cal" if hashlib.sha256(triple).digest()[0] < 64 else "fit"
                files[part].write(json.dumps({"method": method, "target": target,
                    "content_type": headers.get("content-type", ""), "body": body.decode("utf-8", "replace"),
                    "positive": positive}) + "\n")
        return {"excluded": excluded, "trial": run(folder, kind)}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--verify", action="store_true")
    p.add_argument("--extension", action="store_true", help="also check both controls and report the single added term")
    args = p.parse_args()
    frozen = load(PARENTS / "prospective/web-frozen.json")
    web.require(digest(frozen) == web_install.GUARDED["study"] and
                winner(frozen)["code"] == candidate()["score"][:-1] + ", " + web_install.GUARDED["extension"] + ")")
    result = {"exploratory": True, "sites": {}, "installation": {}}
    if args.extension:
        earlier = load(PARENTS / "prospective/web-guarded.json")
        result["control"] = digest(earlier)
    for site in WEB_AUDIT:
        scores = compare(args.root, site, include_extension=args.extension)
        print(site, [(k, t.get("cuts", t.get("cut")), t["metrics"]["gained"], t["metrics"]["new_cost"])
                     for k, t in scores.items()], flush=True)
        if args.extension:
            result["sites"][site] = scores.pop("extension")
            web.require(scores == earlier["sites"][site])
        else:
            result["sites"][site] = scores
        if site in ("csic", "ecml") or (args.extension and site == "sr-bh"):
            result["installation"][site] = site_check(args.root, site, "extension" if args.extension else "guarded")
            print("eligible", result["installation"][site]["trial"]["eligible"], flush=True)
    if args.verify:
        web.require(result == load(args.output))
    else:
        save(args.output, result)
