"""Contrastive local induction over model-designed token streams. Public data only."""
from __future__ import annotations

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path

from dynamic_immunity import memory
from dynamic_immunity.immune import web_research as research
from dynamic_immunity.innate import web_profile as web
from web_study import connect

MIN_SUPPORT = 12
MAX_MOTIFS = 48


def partitions(directory, phase, positive, sites=research.PANELS):
    for site in sites:
        db = connect(directory, site)
        try:
            for raw, ref, blocked in db.execute(
                    "SELECT sample,ref,blocked FROM cases WHERE phase=? AND positive=? ORDER BY rowid", (phase, positive)):
                yield raw, ref, blocked
        finally:
            db.close()


def fragments(program):
    sizes = [max(program.orders) + delta for delta in (3, 6, 9)]

    @lru_cache(maxsize=8192)
    def pieces(value, path):
        text = b"\xfe" + program.project(value) + b"\xff"
        prefix = b"p" if path else b"v"
        return frozenset(prefix + text[i:i+n] for n in sizes for i in range(len(text)-n+1))

    def tokens(raw):
        _, path, args = json.loads(raw)
        result = set(pieces(path, True))
        for _, text in args:
            result.update(pieces(text, False))
        return result

    return tokens


def fit(directory, item):
    prog = web.Program(item["program"])
    tokens = fragments(prog)
    unique, counts = set(), Counter()
    # Reserve 1/4 of distinct development positives to measure support.
    for raw, ref, blocked in partitions(directory, "dev", True, research.DEV):
        if blocked or ref in unique or int(ref[-2:], 16) < 64:
            continue
        unique.add(ref)
        counts.update(tokens(raw))
    pool = {k for k, n in counts.items() if n >= MIN_SUPPORT}
    offered = len(pool)
    samples = 0
    for partition in ("fit", "cal", "dev"):
        for raw, _, _ in partitions(directory, partition, False):
            samples += 1
            if pool:
                pool.difference_update(tokens(raw))
    # Greedy set cover over the reserved positives. No negative may be hit.
    examples, support = [], Counter()
    for raw, ref, blocked in partitions(directory, "dev", True, research.DEV):
        if blocked or ref in unique or int(ref[-2:], 16) >= 64:
            continue
        unique.add(ref)
        overlap = pool.intersection(tokens(raw))
        if overlap:
            examples.append(overlap)
            support.update(overlap)
    chosen = []
    while examples and len(chosen) < MAX_MOTIFS:
        best = max(support, key=lambda k: (support[k], len(k), k))
        if support[best] < 3:
            break
        chosen.append({"fragment": best.hex(), "fit": counts[best], "additional": support[best]})
        examples = [x for x in examples if best not in x]
        support = Counter(k for group in examples for k in group)
    return {"proposal": research.validate_proposal(item), "controls": samples, "offered": offered,
            "vetoed": offered-len(pool), "selected": chosen, "coverage": sum(x["additional"] for x in chosen)}


def freeze(study, models):
    programs = {k: v for batch in study["rounds"] for k, v in batch["drafts"].items()}
    web.require(set(models) == set(programs))
    for key, row in models.items():
        web.require(row["proposal"] == key and row["coverage"] == sum(x["additional"] for x in row["selected"]))
        web.require(all(x["fit"] >= MIN_SUPPORT and x["additional"] >= 3 for x in row["selected"]))
    key = min(models, key=lambda k: (-models[k]["coverage"], len(models[k]["selected"]), k))
    return {"parent": research.frozen(study), "comparison": models, "winner": key}


def supported(row):
    return row["distinct_gain"] >= 10 and row["new_cost"] * 10000 <= row["negative"]


def test(directory, site, frozen, study):
    web.require(frozen == freeze(study, frozen["comparison"]))
    key = frozen["winner"]
    item = next(b["drafts"][key] for b in study["rounds"] if key in b["drafts"])
    tokens = fragments(web.Program(item["program"]))
    target = {bytes.fromhex(x["fragment"]) for x in frozen["comparison"][key]["selected"]}
    db = connect(directory, site)
    catalog = web.schema_catalog(json.loads(raw) for raw, in db.execute(
        "SELECT sample FROM cases WHERE phase IN ('fit','cal')"))
    previous = {r[0] for r in db.execute("SELECT ref FROM cases WHERE phase!='test'")}
    seen = set(previous)
    measures = dict.fromkeys(("positive", "negative", "blocked", "cost", "gained", "new_cost",
                              "distinct_gain", "distinct_cost"), 0)
    contract = measures.copy()
    for raw, ref, pos, blocked in db.execute("SELECT sample,ref,positive,blocked FROM cases WHERE phase='test'"):
        measures["positive" if pos else "negative"] += 1
        if blocked:
            measures["blocked" if pos else "cost"] += 1
        elif target.intersection(tokens(raw)):
            measures["gained" if pos else "new_cost"] += 1
            if ref not in previous:
                previous.add(ref)
                measures["distinct_gain" if pos else "distinct_cost"] += 1
        if catalog and not blocked and web.outside(catalog, json.loads(raw)):
            contract["gained" if pos else "new_cost"] += 1
            if ref not in seen:
                seen.add(ref)
                contract["distinct_gain" if pos else "distinct_cost"] += 1
    for key in ("positive", "negative", "blocked", "cost"):
        contract[key] = measures[key]
    db.close()
    return {"patterns": measures, "schemas": len(catalog), "contract": contract if catalog else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("study", type=Path)
    parser.add_argument("--index", type=int)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--site", choices=research.PANELS)
    args = parser.parse_args()
    source = json.loads(args.study.read_bytes())["data"]
    study = {k: source[k] for k in ("card", "rounds", "selected")}
    research.frozen(study)
    drafts = [v for batch in study["rounds"] for k, v in sorted(batch["drafts"].items())]
    if args.verify:
        record = json.loads(args.verify.read_bytes())
        return {site: test(args.directory, site, record, study) for site in (
            [args.site] if args.site else research.PANELS)}
    if args.index is not None:
        return fit(args.directory, drafts[args.index])
    return freeze(study, {research.validate_proposal(item): fit(args.directory, item) for item in drafts})


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
