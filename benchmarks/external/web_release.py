"""Post-hoc location analysis and additional controls for value-only structural motifs."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
from zipfile import ZipFile
import hashlib

from common import guard
from dynamic_immunity import memory
from dynamic_immunity.events import http_event
from dynamic_immunity.innate import web_profile as web
from features import crs_cases
import http_panels
from web_cases import SALT
from web_study import connect
from web_motifs import freeze
from dynamic_immunity.immune import web_research as research


def derive(data, model):
    study = {k: data[k] for k in ("card", "rounds", "selected")}
    web.require(model == freeze(study, model["comparison"]))
    key = model["winner"]
    program = next(b["drafts"][key]["program"] for b in data["rounds"] if key in b["drafts"])
    fragments = sorted(x["fragment"] for x in model["comparison"][key]["selected"]
                       if x["fragment"].startswith("76"))
    return {"program": program, "fragments": fragments, "version": web.VERSION,
            "origin": key, "digest": memory.fingerprint([web.VERSION, program, fragments])}


def held_clean(root):
    # All remaining clean buckets, not a favorable subset.
    for path in http_panels.verified(root, {"legitimate.zip": http_panels.WCP["legitimate.zip"]}):
        total = 0
        with ZipFile(path) as archive:
            for item in sorted(archive.infolist(), key=lambda entry: entry.filename):
                if not item.filename.endswith(".json") or item.filename.startswith("__MACOSX"):
                    continue
                def keep(i):
                    nonlocal total
                    total += 1
                    return hashlib.sha256(f"{item.filename}/{i}".encode()).digest()[0] >= 128
                with archive.open(item) as f:
                    for row in http_panels.records(f, keep):
                        fields = {str(k).lower(): str(v) for k, v in row["headers"].items()}
                        yield False, row["method"], http_panels.origin_form(row["url"]), fields, row["data"].encode()
        web.require(total == 1040242)


def novelty(root, directory):
    """Count first occurrences among the extra controls after all prior rows of this study."""
    seen = set()
    for name in research.PANELS:
        db = connect(directory, name)
        seen.update(ref for ref, in db.execute("SELECT ref FROM cases"))
        db.close()
    count = distinct = 0
    for _, method, target, _, body in held_clean(root):
        count += 1
        ref = hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).hexdigest()
        if ref not in seen:
            distinct += 1
            seen.add(ref)
    return {"rows": count, "new_request_triples": distinct}


def controls(records, detector):
    counts = dict.fromkeys(("positive", "negative", "blocked", "cost", "gained", "new_cost"), 0)
    seen = set()
    with guard() as engine:
        for positive, method, target, headers, body in records:
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
            previous = engine.evaluate(event)
            web.require(not previous.shed and not event.view.get("unreadable"))
            counts["positive" if positive else "negative"] += 1
            if previous.blocked:
                counts["blocked" if positive else "cost"] += 1
            elif detector.hit(web.sample(event.view, SALT)):
                counts["gained" if positive else "new_cost"] += 1
                seen.add(hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).digest())
    return dict(counts, distinct_interventions=len(seen))


def location(directory, detector):
    report = {}
    for site in research.PANELS:
        db = connect(directory, site)
        counts = Counter()
        for raw, positive in db.execute("SELECT sample,positive FROM cases WHERE phase='test' AND NOT blocked"):
            if detector.hit(json.loads(raw)):
                counts["gained" if positive else "new_cost"] += 1
        report[site] = {k: counts[k] for k in ("gained", "new_cost")}
        db.close()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("panel", choices=("crs", "fresh", "location", "novelty"))
    parser.add_argument("--cache", type=Path)
    args = parser.parse_args()
    if args.panel == "novelty":
        if not args.cache:
            parser.error("novelty requires --cache")
        return novelty(args.root, args.cache)
    recipe = json.loads(args.recipe.read_bytes())
    detector = web.Motifs(recipe["program"], recipe["fragments"])
    if args.panel == "location":
        return location(args.root, detector)
    stream = (r[1:] for r in crs_cases(args.root)) if args.panel == "crs" else held_clean(args.root)
    return controls(stream, detector)


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
