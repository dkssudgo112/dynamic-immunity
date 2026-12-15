"""Grade immutable paths on later dates and on a separate synthetic release."""

from __future__ import annotations

import argparse
import random
from collections import Counter
from itertools import pairwise
from pathlib import Path

from corpus import ROOT, save
from flow_independent import check, fingerprint, load
from study import TURNS, Experiment, generated


def difference(first, last):
    a, b = set(first), set(last)
    return {"kept": len(a & b), "gained": len(b - a), "lost": len(a - b)}


def contrast(exp, before, after):
    a, x = before
    b, y = after
    weekly = Counter((t - exp.start) // 7 for t, _ in b)
    weekly.subtract((t - exp.start) // 7 for t, _ in a)
    delta = [weekly[i] for i in range((exp.stop - exp.start + 6) // 7)]
    rng = random.Random(41027)
    sims = sorted(sum(rng.choices(delta, k=len(delta))) for _ in range(2000))
    shared = x.keys() & y.keys()
    return {
        "days": difference(a, b),
        "cases": difference(x, y),
        "earlier": sum(y[k] < x[k] for k in shared),
        "later": sum(y[k] > x[k] for k in shared),
        "weeks": len(delta),
        "bounds": [sims[49], sims[1949]],
    }


def periods(exp, frame):
    hits, found = frame

    def group(t):
        return 4 * (t - exp.start) // (exp.stop - exp.start)

    out = []
    for k in range(4):
        covered = [t for t in exp.days if group(t) == k]
        out.append(
            {
                "days": len(covered),
                "slots": sum(min(10, exp.counts[t]) for t in covered),
                "marks": sum(group(t) == k for t, _ in exp.labels.targets),
                "hits": sum(group(t) == k for t, _ in hits),
                "initial_discoveries": sum(group(t) == k for t in found.values()),
            }
        )
    return out


def gates(names, rows, controls):
    start, end = rows[names[0]], rows[names[-1]]
    a, b = start["10"], end["10"]
    path = [rows[k]["10"]["hits"] for k in names]
    change = end["paired"]
    conditions = {
        "complete": len(names) == TURNS + 1,
        "two_gains": sum(j > i for i, j in pairwise(path)) >= 2,
        "no_decline": all(j >= i for i, j in pairwise(path)),
        "beats_fixed": b["hits"] > max(rows[k]["10"]["hits"] for k in controls),
        "incidents": b["incidents"]
        >= max(rows[k]["10"]["incidents"] for k in controls),
        "breadth": b["positive_actors"] >= a["positive_actors"],
        "preserves_days": 20 * change["days"]["kept"] >= 19 * a["hits"],
        "preserves_cases": 20 * change["cases"]["kept"] >= 19 * a["incidents"],
        "time": sum(
            v["hits"] > u["hits"]
            for u, v in zip(start["periods"], end["periods"], strict=True)
        )
        >= 2,
        "paired": change["bounds"][0] > 0,
    }
    return {
        "path": path,
        "requirements": conditions,
        "passed": all(conditions.values()),
    }


def evaluate(work, phase):
    state = load(ROOT / "frozen.json")
    check(0 < len(state["turns"]) <= TURNS)
    exp = Experiment(work, phase)
    exp.initialize(state["anchor"])
    controls = list(exp.scores)
    for k, program in generated(state).items():
        exp.add(k, program)
    rows = {}
    lead = state["leaders"][0]
    for k, frame in exp.frames.items():
        rows[k] = {
            **exp.scores[k],
            "periods": periods(exp, frame),
            "paired": contrast(exp, exp.frames[lead], frame),
        }
        check(sum(x["hits"] for x in rows[k]["periods"]) == rows[k]["10"]["hits"])
        check(sum(x["slots"] for x in rows[k]["periods"]) == rows[k]["10"]["slots"])
    gate = gates(state["leaders"], rows, controls)
    trace = [rows[k]["10"]["hits"] for k in state["authored"]]
    print(phase, exp.receipt(), flush=True)
    print("leader", gate, "standalone", trace, flush=True)
    return {
        "phase": phase,
        "frozen": fingerprint(state),
        "data": exp.info,
        "coverage": exp.receipt(),
        "fixed": controls,
        "programs": rows,
        "standalone": trace,
        "decision": gate,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("phase", choices=("later", "transfer"))
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    doc = evaluate(args.work, args.phase)
    filename = args.phase + ".json"
    if args.verify:
        check(load(ROOT / filename) == doc)
        print(args.phase, "verified")
    else:
        save(args.work / filename, doc)
