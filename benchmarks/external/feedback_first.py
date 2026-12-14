"""Exploratory first-day diagnostic on exposed cohorts, never an operating profile."""

from __future__ import annotations

import argparse
from collections import Counter
from heapq import heappop, heappush
from pathlib import Path

from feedback_audit import metrics
from feedback_data import ROOT, TASKS
from feedback_replay import batches, counts
from flow_independent import check, load
from flow_prepare import write

from dynamic_immunity.control.daily_review import study
from dynamic_immunity.control.review_cycle import Memory, choose


def test(rows, task, lag):
    base, (rank, explore) = study(task + "-control")
    author, (alternative, _) = study(task + "-authored")
    ref = load(ROOT / (task + ".json"))
    previous = None
    panels = {
        k: {s: Counter() for s in ("old", "new", "first_old", "first_new", "changes")}
        for k in range(1, 5)
    }
    for org, t, k, bins, grades in rows:
        if org != previous:
            memory = Memory()
            heap = []
            previous = org
        while heap and heap[0][0] <= t:
            at, _, record, verdict = heappop(heap)
            memory.confirm(at, record, verdict)
        vectors = memory.vectors(t, bins)
        for _, key, b, _, _ in choose(vectors, base["budget"], (rank, explore)):
            y, end, _, _ = grades[key]
            if y >= 0:
                heappush(heap, (end + lag, key, b, y == 1))
        if k <= 0:
            continue
        p = panels[k]
        for b, x in vectors:
            _, _, yes, known = grades[b.key]
            no = known - yes
            orig = rank(x) >= base["threshold"]
            proposed = orig if x[14] else alternative(x) >= author["threshold"]
            for label, v in (("old", orig), ("new", proposed)):
                r = counts(yes, no, 0, 0) if v else counts(0, 0, no, yes)
                p[label].update(r)
                if not x[14]:
                    p["first_" + label].update(r)
            diff = p["changes"]
            diff["positive_gained"] += yes * int(proposed and not orig)
            diff["positive_lost"] += yes * int(orig and not proposed)
            diff["negative_added"] += no * int(proposed and not orig)
            diff["negative_removed"] += no * int(orig and not proposed)
            diff["unknown"] += b.count - known
    out = {}
    full = {}
    for panel, stats in panels.items():
        out[str(panel)] = {}
        for s, v in stats.items():
            out[str(panel)][s] = dict(v) if s == "changes" else metrics(v)
            full.setdefault(s, Counter()).update(v)
    control = (
        ref["policies"][base["name"]]["total"]
        if lag == 2
        else ref["lag_seven"][base["name"]]
    )
    check(
        {**metrics(full["old"]), "unknown": full["changes"]["unknown"]}
        == control["detect"]
    )
    if lag == 2:
        first = load(ROOT / (task + "-history.json"))[base["name"]]["new_rule"]
        check(all(first[k] == v for k, v in full["first_old"].items()))
    out["total"] = {
        s: dict(v) if s == "changes" else metrics(v) for s, v in full.items()
    }
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("work", type=Path)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--task", choices=TASKS)
    args = ap.parse_args()
    check(args.verify or not args.task)
    result = {}
    for task in [args.task] if args.task else TASKS:
        rows = batches(args.work, task, True)
        result[task] = {}
        for lag in (2, 7):
            output = test(rows, task, lag)
            result[task][str(lag)] = output
            print(
                task,
                lag,
                output["total"]["changes"],
                output["total"]["new"]["f1_ppm"],
                flush=True,
            )
    if args.verify:
        reference = load(ROOT / "first-day.json")
        check(all(v == reference[k] for k, v in result.items()))
    else:
        write(args.work / "first-day.json", result)
