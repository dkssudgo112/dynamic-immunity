"""Post-freeze forward replay. No selection using later episodes."""

from __future__ import annotations

import argparse
import itertools
import random
from collections import Counter, defaultdict
from pathlib import Path

from feedback_data import ROOT, TASKS
from feedback_replay import batches, classify, f1, formula, inputs, ratio, replay
from feedback_study import ROLES, ROUNDS, eligible, programs_in
from flow_independent import check, load
from flow_prepare import digest, write

from dynamic_immunity.control.review_cycle import (
    CONTROLS,
    improves_review,
    review_change,
)


def winners(state, task, role, only=False):
    names = []
    incumbent = None
    for i in range(len(state["turns"]) + 1):
        if i == 0 and only:
            continue
        options = (
            CONTROLS
            if i == 0
            else [
                f"g{i}_{n + 1}" for n in range(len(state["turns"][i - 1]["proposals"]))
            ]
        )
        for name in options:
            record = state["results"][task][name]
            if (
                i
                and role == "review"
                and not only
                and state.get("protect_review")
                and not eligible(record)
            ):
                continue
            merit = record["positive"] if role == "review" else f1(record["detection"])
            if incumbent is None or merit > incumbent[0]:
                incumbent = (merit, name)
        names.append(incumbent[1])
    if not only:
        check(names == state["leaders"][task][role])
    return names


def metrics(values):
    r = dict(values)
    r.update(
        f1_ppm=int(f1(r) * 1_000_000),
        precision_ppm=ratio(r["tp"], r["tp"] + r["fp"]),
        recall_ppm=ratio(r["tp"], r["tp"] + r["fn"]),
        fpr_ppm=ratio(r["fp"], r["tn"] + r["fp"]),
    )
    return r


def summarize(result, threshold):
    overall = Counter()
    binary = Counter()
    rules = set()
    known = {"review": {}, "detect": {}}
    panels = {}
    blocks = {k: defaultdict(lambda: [0, 0]) for k in ROLES}
    for k, p in result["scores"].items():
        row = classify(result["detection"][k], threshold)
        total = row["total"]
        check(total["tp"] + total["fn"] == p["positive_population"])
        check(sum(total.values()) <= p["groups"])
        panels[str(k)] = {
            "review": p,
            "detect": dict(
                metrics(total),
                order=row["order"],
                unknown=p["groups"] - sum(total.values()),
            ),
        }
        binary.update(total)
        overall.update({n: v for n, v in p.items() if n not in ("order", "breadth")})
        rules.update(result["breadth"][k])
        known["detect"].update(row["hits"])
        known["review"].update(dict.fromkeys(result["high"][k], 1))
        for node, (n, x) in result["groups"][k].items():
            b = blocks["review"][node]
            b[0] += x
            b[1] += n
            v = row["by_block"][node]
            b = blocks["detect"][node]
            b[0] += 2 * v["tp"]
            b[1] += 2 * v["tp"] + v["fp"] + v["fn"]
    check(sorted(panels) == list("1234"))
    check(
        sum(known["detect"].values()) == binary["tp"]
        and len(known["review"]) == overall["positive"]
    )
    overall["breadth"] = len(rules)
    values = {
        "review": dict(overall),
        "detect": dict(
            metrics(binary), unknown=overall["groups"] - sum(binary.values())
        ),
    }
    return {"total": values, "panels": panels, "threshold": threshold}, known, blocks


def bootstrap(before, after):
    check(before.keys() == after.keys() and before)
    seq = [(*before[k], *after[k]) for k in sorted(before)]
    if before == after:
        return {"clusters": len(seq), "low_ppm": 0, "high_ppm": 0}
    samples = []
    rng = random.Random(6431)
    for _ in range(2000):
        a = b = x = y = 0
        for i, j, m, n in rng.choices(seq, k=len(seq)):
            a += i
            b += j
            x += m
            y += n
        samples.append(round((x / max(1, y) - a / max(1, b)) * 1_000_000))
    samples.sort()
    return {"clusters": len(seq), "low_ppm": samples[49], "high_ppm": samples[1949]}


def delta(before, after, role):
    orig = before[1][role]
    new = after[1][role]
    kept = sum(x for k, x in orig.items() if k in new)
    return {
        "kept": kept,
        "lost": sum(orig.values()) - kept,
        "gain": sum(new.values()) - kept,
        "paired": bootstrap(before[2][role], after[2][role]),
    }


def value(row, role):
    return row["positive"] if role == "review" else f1(row)


def track(role, leaders, challengers, observed, slow, diff, *, transitions=None):
    def values(names):
        return [value(observed[k]["total"][role], role) for k in names]

    def show(names):
        return [int(v * 1_000_000) if role == "detect" else v for v in values(names)]

    stages = values(leaders)
    initial, final = leaders[0], leaders[-1]
    a = observed[initial]["total"][role]
    b = observed[final]["total"][role]
    changes = [
        value(observed[final]["panels"][k][role], role)
        > value(observed[initial]["panels"][k][role], role)
        for k in "1234"
    ]
    checks = {
        "nondecreasing": all(y >= x for x, y in itertools.pairwise(stages)),
        "two_strict": sum(y > x for x, y in itertools.pairwise(stages)) >= 2,
        "three_panels": sum(changes) >= 3,
        "beats_controls": stages[-1] > max(values(CONTROLS)),
        "positive_bound": diff["paired"]["low_ppm"] > 0,
        "retains_prior": 20 * diff["lost"] <= diff["lost"] + diff["kept"],
        "seven_days": value(slow[final]["total"][role], role)
        > value(slow[initial]["total"][role], role),
    }
    if role == "review":
        checks.update(
            breadth=b["breadth"] >= a["breadth"],
            no_more_explicit_false=b["false_positive"] <= a["false_positive"],
        )
        if transitions is not None:
            checks["retains_prior"] = diff["lost"] == 0
            checks["each_replacement"] = bool(transitions) and all(
                improves_review(*step) for step in transitions
            )
    else:
        checks.update(
            no_more_false=b["fp"] <= a["fp"], no_more_misses=b["fn"] <= a["fn"]
        )
    return {
        "leaders": leaders,
        "authored": challengers,
        "stages": show(leaders),
        "authored_stages": show(challengers),
        "changes": diff,
        "checks": checks,
        "passed": all(checks.values()),
    }


def verify_retention(rows):
    """Replay all six proposals for diagnosis, never for choosing a winner."""
    frozen = load(ROOT / "retention.json")
    codes = programs_in(frozen)
    changes = {name: [] for name in codes}
    for lag in (2, 7):

        def selected(name, lag=lag):
            result = replay(
                rows, "guide", formula(name, codes, True), phase="audit", lag=lag
            )
            total, hits, _ = summarize(result, 0)
            return total["total"]["review"], hits["review"]

        before, old = selected("context")
        for name in codes:
            after, new = selected(name)
            change = review_change(before, after, old, new)
            changes[name].append(
                [
                    change["gain"],
                    change["lost"],
                    *[
                        after[k] - before[k]
                        for k in ("false_positive", "unknown", "breadth")
                    ],
                ]
            )
    check(changes == frozen["audit"])
    print("verified all paired GUIDE outcomes", flush=True)


def audit(work, task, state):
    rows = batches(work, task, True)
    if task == "nad":
        check(inputs([r for r in rows if r[2] <= 0]) == state["inputs"][task])
    else:
        development = batches(work, task, False)
        check(inputs(development) == state["inputs"][task])
        check({r[0] for r in rows}.isdisjoint({r[0] for r in development}))
    codes = programs_in(state)
    leaders = {r: winners(state, task, r) for r in ROLES}
    challengers = {r: winners(state, task, r, True) for r in ROLES}
    names = list(
        dict.fromkeys(
            [
                *CONTROLS,
                *[
                    n
                    for k in (leaders, challengers)
                    for path in k.values()
                    for n in path
                ],
            ]
        )
    )
    ends = {
        n for r in ROLES for n in (leaders[r][0], leaders[r][-1], challengers[r][-1])
    }
    guarded = state.get("protect_review")
    if guarded:
        ends.update(leaders["review"])

    def run(name, **kwargs):
        cut = state["results"][task][name]["detection"]["threshold"]
        result = replay(rows, task, formula(name, codes), phase="audit", **kwargs)
        return summarize(result, cut), result["traces"]

    saved = {}
    observed = {}
    samples = {}
    slow = {}
    for name in names:
        record, history = run(name)
        observed[name] = record[0]
        if name in ends:
            saved[name] = record
            samples[name] = history
        m = record[0]["total"]
        print(task, name, m["review"]["positive"], m["detect"]["f1_ppm"], flush=True)
    check(len({x["total"]["review"]["reviews"] for x in observed.values()}) == 1)
    delayed = {}
    for name in sorted(ends):
        delayed[name] = run(name, lag=7)[0]
        slow[name] = delayed[name][0]
    comparisons = {}
    for role in ROLES:
        origin = leaders[role][0]
        initial = saved[origin]
        final = leaders[role][-1]
        candidate = challengers[role][-1]
        transitions = None
        if guarded and role == "review":
            # Audit the frozen handoffs. Never select a replacement on audit labels.
            transitions = [
                [
                    review_change(
                        results[a][0]["total"]["review"],
                        results[b][0]["total"]["review"],
                        results[a][1]["review"],
                        results[b][1]["review"],
                    )
                    for results in (saved, delayed)
                ]
                for a, b in itertools.pairwise(leaders[role])
                if a != b
            ]
        out = track(
            role,
            leaders[role],
            challengers[role],
            observed,
            slow,
            delta(initial, saved[final], role),
            transitions=transitions,
        )
        if transitions is not None:
            out["transitions"] = transitions
        out["challenger_change"] = delta(initial, saved[candidate], role)
        for k in ("without_feedback", "shared_history"):
            out[k] = {}
            for name in dict.fromkeys((final, candidate)):
                if k == "without_feedback":
                    item = run(name, feedback=False)[0][0]
                elif name == origin:
                    item = observed[name]
                else:
                    item = run(name, shared=samples[origin])[0][0]
                out[k][name] = item["total"][role]
        comparisons[role] = out
        print(task, role, out["stages"], out["passed"], flush=True)
    return {
        "frozen": digest(state),
        "inputs": inputs(rows),
        "policies": observed,
        "comparisons": comparisons,
        "lag_seven": {k: v["total"] for k, v in slow.items()},
        "deployment": False,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=TASKS)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    if args.verify:
        state = load(ROOT / "trajectory.json")
    else:
        state = load(args.work / f"stage-{ROUNDS}.json")
        check(state.get("protect_review") is True and len(state["turns"]) == ROUNDS)
    report = audit(args.work, args.task, state)
    filename = args.task + ".json"
    if args.verify:
        check(report == load(ROOT / filename))
        if args.task == "guide":
            verify_retention(batches(args.work, "guide", True))
        print(args.task, "forward replay verified", flush=True)
    else:
        write(args.work / filename, report)
