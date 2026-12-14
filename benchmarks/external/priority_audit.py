"""Score only a frozen trajectory. The expert's top ten, not a malicious/benign label, is the target."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import random

from dynamic_immunity.control.incident_priority import CONTROLS, baseline
from flow_independent import load, check
from flow_prepare import write, digest
from priority_data import AUDIT, ROOT, labels
from priority_study import ROUNDS, VIEWS, dataset, evaluate, parse_pair, checked, totals


def lineage(proof):
    check(len(proof["turns"]) == ROUNDS)
    leaders = {v: [proof["initial"][v]] for v in VIEWS}
    specs = {}
    for n, record in enumerate(proof["turns"], 1):
        for view in VIEWS:
            k = record["winners"][view]
            if k != leaders[view][-1]:
                check(k.startswith(f"g{n}_") and k in record["results"])
                specs[k] = parse_pair(record["proposals"][int(k.split("_")[1]) - 1])[
                    "rank"
                ]
            leaders[view].append(k)
    return leaders, specs


def compare(truth, prior, posterior, view):
    diff = Counter(
        gain=0,
        lost=0,
        retained=0,
        number_one_lost=0,
        number_one_gain=0,
        orgs_ahead=0,
        orgs_behind=0,
        orgs_even=0,
    )
    deltas = Counter()
    if view == "opening":
        diff.update(live_gain=0, live_lost=0, live_shared=0)
    for org, ranks in truth.items():
        high = {k for k, r in ranks.items() if r <= 10}
        first = next(k for k, r in ranks.items() if r == 1)
        before = set(prior[org][0][:10]) & high
        after = set(posterior[org][0][:10]) & high
        d = len(after) - len(before)
        deltas[str(d)] += 1
        diff["gain"] += len(after - before)
        diff["lost"] += len(before - after)
        diff["retained"] += len(after & before)
        diff["number_one_lost"] += int(first in before - after)
        diff["number_one_gain"] += int(first in after - before)
        diff["orgs_ahead" if d > 0 else "orgs_behind" if d < 0 else "orgs_even"] += 1
        if view == "opening":
            check(prior[org][1].keys() == posterior[org][1].keys())
            old = set(prior[org][1].values()) & high
            new = set(posterior[org][1].values()) & high
            diff["live_gain"] += len(new - old)
            diff["live_lost"] += len(old - new)
            diff["live_shared"] += len(old & new)
    return dict(diff, paired_changes=dict(deltas))


def panel(work, key, proof):
    data = dataset(work, key)
    _, truth = data
    paths, specs = lineage(proof)
    summary, picks = {}, {}
    for k in (*CONTROLS, *specs):
        fn = baseline(k) if k in CONTROLS else checked(specs[k])
        report, outputs = evaluate(data, fn)
        summary[k] = report
        picks[k] = {v: outputs[v][0] for v in VIEWS}
    changes = {}
    for view, names in paths.items():
        base = picks[names[0]][view]
        changes[view] = {k: compare(truth, base, picks[k][view], view) for k in summary}
    return dict(
        input=load(work / (key + ".json")),
        trajectory=digest(proof),
        arms=summary,
        changes=changes,
    )


def paired(deltas):
    population = sorted(int(v) for v, n in deltas.items() for _ in range(n))
    check(len(population) == 400)
    rng = random.Random(40715)
    # Each of 400 organizations has exactly ten expert priority labels at this depth.
    draws = sorted(
        sum(population[rng.randrange(400)] for _ in range(400)) for _ in range(2000)
    )
    return dict(net=sum(population), low=draws[49], high=draws[1949], denominator=4000)


def assess(panels, proof):
    check(set(panels) == set(AUDIT))
    paths, specs = lineage(proof)
    names = (*CONTROLS, *specs)
    seen = {proof["input"]["split"]}
    for panel in panels.values():
        m = panel["input"]
        check(panel["trajectory"] == digest(proof) and set(panel["arms"]) == set(names))
        check(
            m["organizations"] == 100 and m["split"] not in seen and m["smallest"] >= 50
        )
        seen.add(m["split"])
        for v in VIEWS:
            start = panel["arms"][paths[v][0]][v]["counts"]
            for name in names:
                s = panel["arms"][name][v]["counts"]
                diff = panel["changes"][v][name]
                check(s["at10"] == start["at10"] + diff["gain"] - diff["lost"])
                check(diff["retained"] + diff["lost"] == start["at10"])
                check(sum(diff["paired_changes"].values()) == 100)
                check(
                    sum(int(d) * k for d, k in diff["paired_changes"].items())
                    == s["at10"] - start["at10"]
                )
                if v == "opening":
                    for k in (
                        "tickets",
                        "action_windows",
                        "high_in_competition",
                        "contested_capacity",
                    ):
                        check(s[k] == start[k])
                    check(
                        s["delivered"]
                        == start["delivered"] + diff["live_gain"] - diff["live_lost"]
                    )
                    check(
                        s["delivered"] - s["actionable"]
                        == 1000 - s["high_in_competition"]
                    )
                    check(
                        s["actionable"]
                        <= s["contested_capacity"]
                        <= s["high_in_competition"]
                    )
    metrics = {
        v: {
            k: totals([p["arms"][k][v]["counts"] for p in panels.values()])
            for k in names
        }
        for v in VIEWS
    }
    changes = {}
    for v in VIEWS:
        combined = Counter()
        differences = Counter()
        for panel in panels.values():
            item = panel["changes"][v][paths[v][-1]]
            combined.update({k: n for k, n in item.items() if k != "paired_changes"})
            differences.update(item["paired_changes"])
        changes[v] = dict(combined, paired_95=paired(differences))
    trajectory = {v: [metrics[v][k]["at10"] for k in path] for v, path in paths.items()}
    trajectory["contested"] = [
        metrics["opening"][k]["actionable"] for k in paths["opening"]
    ]
    wins = [
        name
        for name, p in panels.items()
        if p["arms"][paths["full"][-1]]["full"]["counts"]["at10"]
        > max(p["arms"][c]["full"]["counts"]["at10"] for c in CONTROLS)
    ]
    f = trajectory["full"]
    conditions = dict(
        full_monotone=all(b >= a for a, b in zip(f, f[1:])),
        full_repeated=sum(b > a for a, b in zip(f, f[1:])) >= 2,
        three_groups=len(wins) >= 3,
        full_positive_bound=changes["full"]["paired_95"]["low"] > 0,
        opening_positive_bound=changes["opening"]["paired_95"]["low"] > 0,
        opening_improves=trajectory["opening"][-1] > trajectory["opening"][0],
        contested_improves=trajectory["contested"][-1] > trajectory["contested"][0],
        retained=all(100 * changes[v]["lost"] <= 2 * trajectory[v][0] for v in VIEWS),
        preserves_first=all(changes[v]["number_one_lost"] == 0 for v in VIEWS),
    )
    return dict(
        organizations=400,
        cases=sum(q["input"]["cases"] for q in panels.values()),
        stages=trajectory,
        winners=paths,
        metrics=metrics,
        changes=changes,
        better_than_controls=wins,
        checks=conditions,
        research_gate=all(conditions.values()),
        deployment=False,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("panel", choices=(*AUDIT, "all"))
    p.add_argument("--verify", action="store_true")
    a = p.parse_args()
    frozen = load(ROOT / "trajectory.json")

    def keep(name, value):
        if a.verify:
            check(value == load(ROOT / (name + ".json")))
        else:
            write(a.work / "results" / (name + ".json"), value)

    records = {}
    occupied = set()
    for group in AUDIT if a.panel == "all" else (a.panel,):
        _, ids, _ = labels(a.work / "source", group)
        check(not occupied.intersection(ids))
        occupied.update(ids)
        result = panel(a.work, group, frozen)
        keep(group, result)
        records[group] = result
        print(
            group,
            result["input"]["cases"],
            "case order verified" if a.verify else "case order recorded",
            flush=True,
        )
    if a.panel == "all":
        result = assess(records, frozen)
        keep("assessment", result)
        print(result["stages"], result["checks"], flush=True)
