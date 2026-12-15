"""Exploratory contact display. Hold the number of visible rows fixed for the alternative."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path

import numpy as np
from array_score import Context, group_index, mix
from data import ROOT, matrices, store
from flow_independent import check, fingerprint, load
from replay import Histogram, truth
from study import programs


def displays(actors, order):
    # The global ordering determines both the first occurrence and the order inside each account.
    _, first = np.unique(actors[order], return_index=True)
    first = order[np.sort(first)]
    indices = []
    for i in first[:10]:
        indices.append(order[actors[order] == actors[i]][:3].tolist())
    budget = sum(map(len, indices))
    wide = first[:budget].tolist()
    if len(wide) < budget:
        known = set(wide)
        for i in order:
            if i not in known:
                wide.append(int(i))
                if len(wide) == budget:
                    break
    check(len(set(wide)) == budget)
    return indices, wide


def compare(work, task):
    state = load(ROOT / "trajectory.json")
    name = state["authored"][-1]
    folder = work / ("audit" if task == "remote" else "rba")
    start, stop = 30, 90
    if task == "rba":
        info = load(folder / "input.json")["summary"]
        start, stop = info["start"], info["stop"]
    routes = truth(folder, task)[1]
    base = Histogram()
    model = Context(programs(state)[name])
    fields = (
        "original",
        "rows",
        "original_hits",
        "second",
        "third",
        "wide_hits",
        "retained",
        "windows",
    )
    stats = {k: Counter(dict.fromkeys(fields, 0)) for k in ("rarity", name)}
    distinct = {k: {"original": set(), "expanded": set(), "wide": set()} for k in stats}
    digests = {k: sha256() for k in stats}
    for t, m, features in matrices(folder, task):
        if t >= stop:
            break
        x = list(np.ascontiguousarray(features.T, dtype=np.int64))
        groups = [group_index(m[:, j]) for j in (1, 2, 3)]
        points = {"rarity": base.score(t, x), name: model.score(t, x, groups)}
        if t < start:
            continue
        ties = mix(len(m), t)
        for k, score in points.items():
            small, wide = displays(m[:, 1], np.lexsort((ties, -score)))
            check(len(small) == len({int(m[i[0], 1]) for i in small}))
            marks = routes[t]
            found = []
            for pos in range(3):
                found.append(
                    set(
                        map(
                            tuple,
                            m[[q[pos] for q in small if pos < len(q)], 1:4].tolist(),
                        )
                    )
                    & marks
                )
            more = set(map(tuple, m[wide, 1:4].tolist())) & marks
            union = set().union(*found)
            check(found[0] <= more and len(union) == sum(map(len, found)))
            stats[k].update(
                original=len(small),
                rows=len(wide),
                original_hits=len(found[0]),
                second=len(found[1]),
                third=len(found[2]),
                wide_hits=len(more),
                retained=len(more & union),
                windows=1,
            )
            for label, hits in (
                ("original", found[0]),
                ("expanded", union),
                ("wide", more),
            ):
                distinct[k][label].update(a for a, _, _ in hits)
            digests[k].update(fingerprint([t, small, wide]).encode())
    return {
        "task": task,
        "study": fingerprint(state),
        "exploratory": True,
        "comparison": {
            k: {
                **stats[k],
                "accounts": {j: len(v) for j, v in distinct[k].items()},
                "order": digests[k].hexdigest(),
            }
            for k in stats
        },
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=("remote", "rba"))
    p.add_argument("--verify", action="store_true")
    opt = p.parse_args()
    result = compare(opt.work, opt.task)
    print(result["comparison"], flush=True)
    name = opt.task + "-display.json"
    if opt.verify:
        check(load(ROOT / name) == result)
    else:
        store(opt.work / name, result)
