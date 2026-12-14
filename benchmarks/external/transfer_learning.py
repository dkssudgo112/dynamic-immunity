"""Evaluate cold transfer and site adaptation with the same disjoint test partitions."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from functools import lru_cache

from adaptation import SOURCES, TARGETS, connect
from dynamic_immunity import memory
from dynamic_immunity.innate import web_transfer as transfer
from dynamic_immunity.innate.web_profile import require


def rows(directory, pairs, positive):
    for site, split in pairs:
        db = connect(directory, site)
        try:
            for ref, raw in db.execute("SELECT ref,fields FROM cases WHERE phase=? AND positive=? AND "
                                       "(?=0 OR blocked=0) ORDER BY rowid", (split, positive, positive)):
                yield ref, json.loads(raw)
        finally:
            db.close()


def build(directory, mode, separate=False):
    # Do not read any target data when constructing the transfer dictionary.
    if mode == "source":
        positive = clean = [(s, "source") for s in SOURCES]
    else:
        # Only previously available history of the target. Later observations never update the arm.
        require(mode == "history")
        positive = [("sr-bh", "train"), ("sr-bh", "dev")]
        clean = positive
    return transfer.fit(lambda: rows(directory, positive, True), lambda: rows(directory, clean, False),
                        separate=separate)


def prune(directory, site, patterns):
    scope = [(site, "train")] + ([(site, "dev")] if site == "sr-bh" else [])
    remaining = set(map(tuple, patterns))
    for _, sample in rows(directory, scope, False):
        remaining.difference_update(transfer.pieces(sample))
    return [p for p in patterns if tuple(p) in remaining]


def evaluate(directory, site, recipes, corroborate=False):
    db = connect(directory, site)
    phase = "audit" if site == "wcp" else "test"
    ordered = list(recipes)
    matchers = [transfer.Matcher(recipes[k]) for k in ordered]
    report = {name: dict.fromkeys(("positive", "negative", "blocked", "cost", "gain", "extra",
                                   "novel_gain", "novel_extra"), 0) for name in ordered}
    # Also report new distinct triples after removing the entire source and earlier target records.
    used = set()
    for item in set(SOURCES) | {site}:
        source = connect(directory, item)
        used.update(ref for ref, in source.execute("SELECT ref FROM cases WHERE phase IN ('source','train','dev')"))
        source.close()

    @lru_cache(maxsize=8192)
    def predict(raw):
        sample = json.loads(raw)
        return [matcher.hit(sample, corroborate=corroborate) for matcher in matchers]

    for pos, blocked, ref, raw in db.execute("SELECT positive,blocked,ref,fields FROM cases WHERE phase=? ORDER BY rowid",
                                            (phase,)):
        predictions = [False] * len(matchers) if blocked else predict(raw)
        for name, hit in zip(ordered, predictions):
            out = report[name]
            out["positive" if pos else "negative"] += 1
            if blocked:
                out["blocked" if pos else "cost"] += 1
            elif hit:
                out["gain" if pos else "extra"] += 1
                if ref not in used:
                    out["novel_gain" if pos else "novel_extra"] += 1
        used.add(ref)
    db.close()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("arm", choices=("source", "history", "wcp", *TARGETS))
    parser.add_argument("--source", type=Path)
    parser.add_argument("--history", type=Path)
    parser.add_argument("--corroborate", action="store_true")
    parser.add_argument("--separate", action="store_true")
    args = parser.parse_args()
    if args.arm in ("source", "history"):
        return build(args.directory, args.arm, args.separate)
    source = json.loads(args.source.read_bytes())["patterns"]
    recipes = {"cold": source}
    if args.arm in TARGETS:
        recipes["calibrated"] = prune(args.directory, args.arm, source)
    if args.arm == "sr-bh":
        history = json.loads(args.history.read_bytes())["patterns"]
        recipes["history"] = history
    return {"models": {k: {"digest": memory.fingerprint(p), "count": len(p)} for k, p in recipes.items()},
            "scores": evaluate(args.directory, args.arm, recipes, args.corroborate)}


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
