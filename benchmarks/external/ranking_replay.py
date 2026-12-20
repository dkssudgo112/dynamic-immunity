"""Replay the signed scores with no new provider calls or post-test substitutions."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.control.refinement import Repair, candidates, confirm, covers, seed
from dynamic_immunity.immune.episode_order import OrderPolicy
from dynamic_immunity.immune.invariance import counts
from corroboration_replay import RESULTS, load
from ranking_sources import FRESH, INPUTS, month
from ranking_study import audit, run, train
from refinement_replay import gate, lookup, report
from refinement_sources import PAST, bgl, kyoto
from refinement_study import baseline, flatten, local_seed

SEAL = "017d0b6b2a4ca47f433d3b0472b4114f88499b49511ecf93362fe30183da5142"


def frozen():
    data = load(RESULTS / "ranking-study.json")
    require(data["seal"] == SEAL == digest({k: v for k, v in data.items() if k != "seal"}))
    require(data["inputs"] == digest(load(INPUTS)))
    require(data["usage"]["calls"] == data["trial"]["calls"] == len(data["answers"]) == 7)
    require(data["usage"]["cost_usd"] <= 1.5)
    return data


def replay(sets):
    data = frozen()
    replies = data["answers"].copy()
    result = run(sets, lambda tag, *_: replies.pop(tag))
    require(not replies and result == data["trial"])
    return result


def transfer(trial, sets, *, system=False):
    rows = [flatten(g) for g in sets]
    first = local_seed(rows[0]) if system else seed(trial["seed"])
    require(first is not None)
    result = train(rows[:4], answers=[s["response"] for s in trial["steps"]], candidate=first)
    decisions = gate(result, rows[4])
    decisions["history"] = [s["paths"] for s in result["steps"]]
    decisions["adaptive"] = [s["adaptive"] for s in result["steps"]]
    return decisions


def select(trial, series):
    return dict(regression=gate(trial, flatten(series["regression"][4])),
                separate=transfer(trial, series["separate"]),
                system=transfer(trial, series["system"], system=True))


def ceiling(trial, selection, records, tests, cut):
    """Post-test upper bound, never a policy. Ignore the one-branch budget.

    Removing previously covered examples can only reduce support. A surviving
    branch must also pass confirmation by itself since earlier admitted branches
    cannot cover a negative. Enumerate a superset and exclude any branch causing
    even one new false/unknown in either test partition.
    """
    parent = OrderPolicy(*baseline())
    original = seed(selection["seed"])
    history = [flatten(g) for g in records]
    review, _ = candidates(parent, history[4], original)
    groups = [candidates(parent, flatten(g), original) for g in (tests[:cut], tests[cut:])]
    union, out = set(), []
    for i, step in enumerate(trial["steps"]):
        lab = Repair(parent, original, history[:i + 1])
        union.update(b for b, _ in lab.options((), step["methods"]["revised"]))
        union = set(lab.survivors(union))
        admitted = [b for b in union if confirm((b,), review)[0]]
        clean = [b for b in admitted if not any(
            r.verdict != 1 and b.matches(r.values) for rows, _ in groups for r in rows)]
        row = dict(candidates=len(union), admissible=len(admitted), clean=len(clean))
        for name, (rows, mixed) in zip(("later", "reserved"), groups, strict=True):
            all_hits = [r for r in rows if covers(admitted, r)]
            safe_hits = [r for r in rows if covers(clean, r)]
            row[name] = dict(support=counts(rows), targets=sum(r.values in mixed for r in rows),
                             possible=counts(all_hits), possible_mixed=sum(r.values in mixed for r in all_hits),
                             clean=len(safe_hits), clean_mixed=sum(r.values in mixed for r in safe_hits))
        out.append(row)
    return out


def assess(trial, series, choices, tests):
    measured = report(choices, tests)
    measured["seal"] = SEAL
    measured["audit"] = audit([flatten(g) for g in series["regression"][:4]])
    measured["ceiling"], measured["lookup"] = {}, {}
    for key, groups in tests.items():
        cut = 6 if key == "system" else 12
        args = choices[key], series[key], groups, cut
        measured["ceiling"][key] = ceiling(trial, *args)
        measured["lookup"][key] = lookup(*args)
    return measured


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("scratch", type=Path)
    args = parser.parse_args()
    source, scratch = args.directory, args.scratch
    development = [kyoto(source, key, scratch) for key in PAST[:4]]
    trial = replay(development)
    series = dict(regression=development + [kyoto(source, PAST[4], scratch)],
                  separate=[month(source, key, scratch) for key in FRESH[:5]], system=bgl(source, False))
    choices = select(trial, series)
    expected = load(RESULTS / "ranking-transfer.json")
    require(expected["selection"] == choices)
    tests = dict(regression=kyoto(source, PAST[-1], scratch), separate=month(source, FRESH[-1], scratch),
                 system=bgl(source, True)[0])
    require(assess(trial, series, choices, tests) == expected)
    print("Verified rank choices, delayed counterfactuals, disjoint tests and coverage bounds.")


if __name__ == "__main__":
    main()
