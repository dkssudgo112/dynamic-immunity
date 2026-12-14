"""Retrospective notification burden. Never retroactively mark a whole source or a card positive."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from dynamic_immunity.control.flow_review import ARMS, study
from dynamic_immunity.control.model import require
from flow_prepare import TEST, ROOT, write, digest
from flow_study import inputs, load, measure, union

DAYS = (("6", "7", "8"), ("9",), ("10", "11"), ("12",))


def analyze(work):
    data, receipts = inputs(work, TEST)
    original = load(ROOT / "audit.json")
    require(receipts == original["inputs"])
    scorer = study()
    selected = {key: {s: set() for s in data} for key in ARMS}
    totals = {}
    for s, rows in data.items():
        for j, (_, _, _, x) in enumerate(rows):
            for name, flag in zip(ARMS, scorer(x), strict=True):
                if flag:
                    selected[name][s].add(j)
    require(selected["combined"] == union(selected["candidate"], selected["volume"]))
    for name, chosen in selected.items():
        metrics = measure(data, chosen, selected["anchor"])
        if name != "combined":
            check = (original["generations"][-1] if name == "candidate" else original["controls"][name])["stats"]
            require(metrics == check, "operator differs from the original evaluation")
        for s, stats in metrics.items():
            expiry, cards = {}, Counter()
            all_times, flagged_times = {}, {}
            for j, (w, a, y, _) in enumerate(data[s]):
                if y == 1:
                    all_times.setdefault(a, w)
                if j not in chosen[s]:
                    continue
                if y == 1:
                    flagged_times.setdefault(a, w)
                if expiry.get(a, -1) <= w:
                    cards[y] += 1
                    expiry[a] = w + 12
            stats.update(
                cards=sum(cards.values()),
                marked_at_open=cards[1],
                delay_windows=sorted(t - all_times[a] for a, t in flagged_times.items()),
            )
        totals[name] = metrics
    return {"audit": digest(original), "post_hoc": True, "arms": totals}


def pooled(stats, ids):
    keys = (
        "marked",
        "normal",
        "unknown",
        "tp",
        "fp",
        "unconfirmed",
        "reviewed",
        "actors",
        "actors_found",
        "cards",
        "marked_at_open",
    )
    return {k: sum(stats[i][k] for i in ids) for k in keys}


def gates(study, audit):
    last = audit["generations"][-1]["stats"]
    original = audit["controls"]["anchor"]["stats"]
    sequence = [original] + [row["stats"] for row in audit["generations"]]
    ticks = [sum(r["tp"] for r in row.values()) for row in sequence]
    above = sum(
        sum(last[i]["tp"] - audit["controls"]["relaxed"]["stats"][i]["tp"] for i in day) > 0 for day in DAYS
    )
    passed = {
        "multiple_increases": sum(b > a for a, b in zip(ticks, ticks[1:])) >= 2,
        "outperform_relaxed_on_three_dates": above >= 3,
        "no_extra_normal": all(row["new_normal"] == 0 for row in last.values()),
        "unknown_budget": all(row["unconfirmed"] * 10000 <= row["unknown"] * 75 for row in last.values()),
    }
    return {
        "tp_by_generation": ticks,
        "dates_beating_relaxed": above,
        "requirements": passed,
        "evidence_of_sustained_gains": all(passed.values()),
        "deployment": False,
        "summary": {name: pooled(stats, stats.keys()) for name, stats in study["arms"].items()},
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = analyze(args.work)
    result["assessment"] = gates(result, load(ROOT / "audit.json"))
    if args.verify:
        require(result == load(ROOT / "followup.json"))
    else:
        write(args.work / "followup.json", result)
    print(result["assessment"])
