"""Apply frozen rankings without permitting any feedback into development."""

from __future__ import annotations

import argparse
import itertools
import random
from pathlib import Path

from data import ROOT, TASKS, matrices, store
from flow_independent import check, fingerprint, load
from replay import CONTROLS, new, recorded, run, truth
from study import TURNS, programs

from dynamic_immunity.control import access_review


def merge(frames):
    out = new()
    for f in frames:
        for k in ("n", "success", "evidence"):
            out[k].update(f[k])
        out["timeline"].extend(f["timeline"])
        for t, rows in f["timeline"]:
            out["order"].update(fingerprint([t, rows]).encode())
        for k, v in f["by_day"].items():
            out["by_day"][k].update(v)
    return out


def old_ranking(folder):
    # Restore the account-only ranking, including the original pseudonym and tie policy.
    marks, _, _ = truth(folder, "legacy")
    history = access_review.AccessHistory()
    hist = access_review.Rarity()
    base = new()
    for t, m, _ in matrices(folder, "legacy"):
        if t >= 90:
            break
        contacts = (
            (int(row[1]), int(row[2]), int(row[3]), int(row[6] - row[7]), int(row[7]))
            for row in m
        )
        points = hist.score(t, history.observe(t, contacts))
        if t < 30:
            continue
        top = sorted(points, key=lambda a: (-points[a], access_review.tie(t, a)))[:10]
        base["timeline"].append((t, [(a,) for a in top]))
        hits = set(top) & marks[t]
        base["success"].update((t, a) for a in hits)
        base["by_day"][t // 3].update(correct=len(hits))
    old = load(ROOT.parent / "access-review/independent.json")["rarity"]
    check(len(base["success"]) == old["marked_by_budget"]["10"] == 20)
    check(
        len({a for _, a in base["success"]}) == old["distinct_marked_found_at_10"] == 16
    )
    check(sum(len(g) for _, g in base["timeline"]) == old["reviewed_at_10"] == 600)
    return base


def paired(a, b, days):
    delta = [b["by_day"][day]["correct"] - a["by_day"][day]["correct"] for day in days]
    rng = random.Random(9327)
    sim = sorted(sum(rng.choices(delta, k=len(delta))) for _ in range(2000))
    x, y = a["success"], b["success"]
    check(sum(delta) == len(y) - len(x))
    return {
        "gained": len(y - x),
        "lost": len(x - y),
        "kept": len(x & y),
        "dates": len(delta),
        "better": sum(v > 0 for v in delta),
        "worse": sum(v < 0 for v in delta),
        "bounds": [sim[49], sim[1949]],
    }


def gate(task, leaders, rows, periods):
    path = [rows[k]["total"]["correct"] for k in leaders]
    initial, final = rows[leaders[0]], rows[leaders[-1]]
    compare = final["paired"]
    gained = sum(
        final["periods"][k]["correct"] > initial["periods"][k]["correct"]
        for k in periods
    )
    fixed = max(rows[name]["total"]["correct"] for name in CONTROLS)
    first, last = initial["total"], final["total"]
    votes = {
        "completed": len(leaders) == TURNS + 1,
        "has_marks": first["marks"] > 0,
        "grows": sum(b > a for a, b in itertools.pairwise(path)) >= 2,
        "monotone": all(b >= a for a, b in itertools.pairwise(path)),
        "beats_controls": path[-1] > fixed,
        "paired": compare["bounds"][0] > 0,
        "retention": 20 * compare["kept"] >= 19 * path[0],
        "breadth": last["distinct_hits"] >= first["distinct_hits"],
        "periods": gained >= (2 if task in TASKS else 3),
    }
    if task == "legacy":
        votes.update(
            historical=path[-1] > 20, historical_breadth=last["distinct_hits"] >= 16
        )
    return {
        "path": path,
        "improved_periods": gained,
        "checks": votes,
        "passed": all(votes.values()),
    }


def evaluate(work, task):
    state = load(ROOT / "trajectory.json")
    count = len(state["turns"])
    check(0 < count <= TURNS and len(state["leaders"]) == count + 1)
    check(count == TURNS or load(ROOT / "usage.json")["attempts"] == 8)
    folder = work / ("audit" if task in TASKS else task)
    info = load(folder / "input.json")
    codes = {**dict.fromkeys(CONTROLS), **programs(state)}
    if task in TASKS:
        start, stop = 30, 90
        periods = ["next", "sparse", "late"]
    else:
        start, stop = info["summary"]["start"], info["summary"]["stop"]
        periods = ["1", "2", "3", "4"]
    runs = run(folder, task, codes, "audit", start=start, stop=stop)
    baseline = state["leaders"][0]
    marks, links, dis = truth(folder, task)
    days = range(start // 3, (stop + 2) // 3)
    totals = {}
    for name, panels in runs.items():
        check(set(panels) == set(periods) | ({"load"} if task in TASKS else set()))
        totals[name] = merge(panels[k] for k in periods)
    initial = totals[baseline]
    old = old_ranking(folder) if task == "legacy" else None
    rows = {}
    expected = sum(
        len((marks if task == "legacy" else links)[t]) for t in range(start, stop)
    )
    max_hits = sum(min(10, len(marks[t])) for t in range(start, stop))
    for name, f in totals.items():
        overall = recorded(f, False)
        check(
            overall["marks"] == expected
            and overall["correct"] == len(f["success"]) <= max_hits
        )
        check(overall["accounts"] == len(f["evidence"]) <= max_hits)
        check(overall["slots"] == initial["n"]["slots"])
        check(overall["raw_markers"] == sum(dis[t]["raw"] for t in range(start, stop)))
        row = {
            "total": overall,
            "periods": {p: recorded(v, False) for p, v in runs[name].items()},
        }
        if task != "iam":
            row["paired"] = paired(initial, f, days)
            if old is not None:
                row["historical"] = paired(old, f, days)
        rows[name] = row
    report = {
        "task": task,
        "frozen": fingerprint(state),
        "data": info,
        "start": start,
        "stop": stop,
        "periods": periods,
        "policies": rows,
        "capacity": max_hits if task != "iam" else None,
    }
    if task != "iam":
        report["gate"] = gate(task, state["leaders"], rows, periods)
        report["author_only"] = [rows[k]["total"]["correct"] for k in state["authored"]]
        print(
            task, expected, max_hits, report["gate"], report["author_only"], flush=True
        )
    else:
        check(expected == 0 and not any(links.values()))
        print(task, "workload only", initial["n"]["slots"], flush=True)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=(*TASKS, "rba", "iam"))
    p.add_argument("--verify", action="store_true")
    opt = p.parse_args()
    result = evaluate(opt.work, opt.task)
    ref = ROOT / (opt.task + ".json")
    if opt.verify:
        check(load(ref) == result)
        print("verified", opt.task)
    else:
        store(opt.work / (opt.task + ".json"), result)
