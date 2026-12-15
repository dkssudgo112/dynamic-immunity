"""Post-freeze attribution. These calculations cannot reselect an author, policy or budget."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

import numpy as np
from array_score import Context, group_index, mix
from data import ROOT, TASKS, matrices, store
from flow_independent import check, fingerprint, load
from replay import Histogram, truth
from study import programs

CATEGORIES = (
    "selected",
    "other_link",
    "rank_11_100",
    "rank_101_1000",
    "rank_over_1000",
    "absent",
)


def positions(order, actors):
    # Full sort and first occurrence instead of partial selection with an expanding cutoff.
    users, first = np.unique(actors[order], return_index=True)
    rank = np.empty_like(first)
    rank[np.argsort(first)] = np.arange(1, len(first) + 1)
    return users, rank, order[first]


def diagnose(work, task):
    state = load(ROOT / "trajectory.json")
    name = state["authored"][-1]
    folder = work / ("audit" if task in TASKS else task)
    start, stop = 30, 90
    if task == "rba":
        info = load(folder / "input.json")["summary"]
        start, stop = info["start"], info["stop"]
    marked, routes, _ = truth(folder, task)
    check(state["leaders"][-1] == "rarity")
    base = Histogram()
    model = Context(programs(state)[name])
    stats = {k: Counter(dict.fromkeys(CATEGORIES, 0)) for k in ("rarity", name)}
    for t, matrix, features in matrices(folder, task):
        if t >= stop:
            break
        x = list(np.ascontiguousarray(features.T, dtype=np.int64))
        groups = [group_index(matrix[:, j]) for j in (1, 2, 3)]
        points = {"rarity": base.score(t, x), name: model.score(t, x, groups)}
        if t < start or not marked[t]:
            continue
        targets = [(a,) for a in marked[t]] if task == "legacy" else routes[t]
        ties = mix(len(matrix), t)
        for k, score in points.items():
            users, ranks, best = positions(np.lexsort((ties, -score)), matrix[:, 1])
            for link in targets:
                i = np.searchsorted(users, link[0])
                if i == len(users) or users[i] != link[0]:
                    stats[k]["absent"] += 1
                elif ranks[i] > 1000:
                    stats[k]["rank_over_1000"] += 1
                elif ranks[i] > 100:
                    stats[k]["rank_101_1000"] += 1
                elif ranks[i] > 10:
                    stats[k]["rank_11_100"] += 1
                elif task != "legacy" and tuple(matrix[best[i], 1:4]) != link:
                    stats[k]["other_link"] += 1
                else:
                    stats[k]["selected"] += 1
    return {"frozen": fingerprint(state), "task": task, "causes": stats}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=(*TASKS, "rba"))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    out = diagnose(args.work, args.task)
    print(args.task, out["causes"], flush=True)
    path = args.task + "-misses.json"
    if args.verify:
        check(out == load(ROOT / path))
    else:
        store(args.work / path, out)
