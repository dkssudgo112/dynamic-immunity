"""Exploratory delayed case recall. Keep decisions and future judgements separated."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import heapq
from itertools import groupby
import json
from pathlib import Path

from dynamic_immunity.control.flow_review import study
from netflow_eval import ROOT, Panel, records
from netflow_fetch import NAMES, check

SHIFT = 96
DELAY = 3
MEMORY = 7 * 3
BUDGET = 10
METHODS = ("original", "same_source", "shape", "either")


def shape(x):
    return (x[4] // 50, x[5] // 50, x[6] // 25, x[12] // 25, x[18] // 2, x[19] // 2, x[22] // 2, x[24] // 3)


def prior(decisions, shift):
    known = set()
    positive = defaultdict(set)
    veto = set()
    for t in range(shift - DELAY - MEMORY, shift - DELAY):
        for a, pattern, outcome in decisions.get(t, []):
            if outcome:
                known.add(a)
                positive[pattern].add(a)
            else:
                veto.update((a, pattern))
    return known, known - veto, {k for k, v in positive.items() if len(v) >= 2 and k not in veto}


def choose(w, a, pattern, alert, pools, outcome):
    # Hash first, with no label tie break. A known label never influences the slot it gets.
    rank = int.from_bytes(sha256(f"{w}/{a}".encode()).digest(), "big")
    item = (-rank, w, a, pattern, outcome)
    group = pools[alert]
    if len(group) < BUDGET:
        heapq.heappush(group, item)
    else:
        heapq.heappushpop(group, item)


def replay(work, name):
    oracle = json.loads((ROOT / (name + "-review.json")).read_bytes())
    classifier = study()
    votes = {}
    total = Counter()
    panels = {method: Panel() for method in METHODS}
    fresh = {m: set() for m in METHODS}
    for shift, batch in groupby(records(work / (name + ".jsonl"), oracle["input"]), lambda r: r[0] // SHIFT):
        known, same, similar = prior(votes, shift)
        votes = {t: items for t, items in votes.items() if t > shift - DELAY - MEMORY}
        pools = {True: [], False: []}
        total["observed_shifts"] += 1
        for w, a, n, all_flows, x in batch:
            original = classifier(x)[-1]
            pattern = shape(x)
            extra_one = a in same
            extra_two = pattern in similar
            proposed = (original, original or extra_one, original or extra_two, original or extra_one or extra_two)
            for method, take in zip(METHODS, proposed, strict=True):
                panel = panels[method]
                if take and n and a not in known and a not in panel.time.delays:
                    fresh[method].add(a)
                panel.record(w, a, "incident" if n else "normal", 0 < n < all_flows, take, original)
            choose(w, a, pattern, original, pools, bool(n))
        votes[shift] = []
        for flag, pool in pools.items():
            total["sampled_alerts" if flag else "sampled_others"] += len(pool)
            votes[shift].extend((a, k, y) for _, _, a, k, y in pool)
    metrics = {key: arm.report(oracle["counts"]) for key, arm in panels.items()}
    check(metrics["original"] == oracle["methods"]["combined"])
    for m, group in metrics.items():
        group["found_without_prior_case"] = len(fresh[m])
        group["extra_sources_never_found_by_original"] = len(fresh[m] - panels["original"].time.delays.keys())
    return dict(simulation_only=True, work=dict(total), methods=metrics)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("dataset", choices=(*NAMES, "all"))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    for dataset in NAMES if args.dataset == "all" else [args.dataset]:
        result = replay(args.work, dataset)
        filename = dataset + "-feedback.json"
        if args.verify:
            check(json.loads((ROOT / filename).read_bytes()) == result)
        else:
            with (args.work / filename).open("x") as f:
                json.dump(result, f, sort_keys=True, indent=2)
                f.write("\n")
        print(dataset, result["work"], [(m, r["tp"], r["fp"]) for m, r in result["methods"].items()], flush=True)
