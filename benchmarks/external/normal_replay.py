"""Frozen per-record outcomes for the normal-interval study. Never reselect on these results."""
from __future__ import annotations

import argparse
from itertools import chain
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.corroboration import Contrasts, Policy, mask
from dynamic_immunity.immune.normal_history import FIELDS, NormalPolicy, NormalWitness
import corroboration_replay as prior
from corroboration_sources import collect, development, holdout as previous, network_regression
from normal_sources import INPUTS, holdout
from normal_study import run

RESULTS = prior.RESULTS
SEAL = "5fa364cf2916f8a9edfdf554d7d543a264be3a608823566defd7ed8948bd6c89"


def frozen():
    bundle = prior.load(RESULTS / "normal-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(prior.load(INPUTS)) and bundle["trial"]["fields"] == list(FIELDS))
    require(bundle["usage"]["calls"] == len(bundle["answers"]) == 7 and bundle["usage"]["cost_usd"] <= 1.5)
    return bundle


def compile_policy(name, stages):
    return (Policy if name.startswith(("legacy_", "prior_")) else NormalPolicy)(stages)


def panel(cases, model):
    selected = []
    stats = {key: [0, 0, 0] for key in (
        "early", "late", "missing", "timed", "timed_peer", "no_interval", "masked",
        "faster", "normal_range", "slower", "sparse",
    )}
    conflicts = [Contrasts(), Contrasts()]
    for c in cases:
        v = c.values
        y = (1, 0, 2).index(c.verdict)
        if model is None or model.match(mask(v)):
            stats["masked"][y] += 1
        if model is not None and not model.match(v):
            continue
        selected.append([c.source, c.line, c.observed, c.verdict, v])
        for key, flag in (("early", not c.late), ("late", c.late), ("missing", v[4]), ("timed", v[22]),
                          ("timed_peer", v[29]), ("no_interval", not v[22]), ("faster", v[24]),
                          ("normal_range", v[25]), ("slower", v[26]), ("sparse", not v[23])):
            stats[key][y] += int(flag)
        conflicts[0].add(tuple(v[:20]), c.verdict)
        conflicts[1].add(tuple(v), c.verdict)
    return dict(groups=stats, original=conflicts[0].report(), measured=conflicts[1].report(),
                fingerprint=digest(sorted(selected)))


def score(trial, traces):
    old = prior.frozen()["trial"]
    old_paths = {f"prior_{arm}": old["policies"][key] for arm, key in old["steps"][-1]["chosen"].items()
                 if arm in ("nonai", "fixed", "revised")}
    combined = {**trial["policies"], **old_paths}
    report = prior.score(dict(trial, policies=combined), traces, compile_policy=compile_policy)
    cases = list(chain.from_iterable(t.cases for t in traces))
    for key, info in report["results"].items():
        model = None if key == "all" else compile_policy(key, combined[key])
        table = panel(cases, model)
        require(table["measured"] == info["full"])
        require([sum(pair) for pair in zip(table["groups"]["early"], table["groups"]["late"])] == info["added"])
        info["history"] = table
    return report


def train(history, transactions, scratch):
    bundle = frozen()
    records = development(history, transactions, scratch, witness=NormalWitness)
    result = run((x for t in records for x in t.cases), lambda tag, i, prompt: bundle["answers"][tag])
    require(result == bundle["trial"])
    return score(result, records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("history", "transactions", "source", "previous", "scratch"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--webids", type=Path)
    args = parser.parse_args()
    trial = frozen()["trial"]
    ref = prior.load(RESULTS / "normal-transfer.json")
    require(ref["seal"] == SEAL)
    require(train(args.history, args.transactions, args.scratch) == ref["development"])
    for key in ("cards", "kyoto"):
        require(score(trial, [holdout(args.source, key)]) == ref["transfer"][key])
    for key, rows in previous(args.previous):
        record = collect(key, rows, witness=NormalWitness)
        require(score(trial, [record]) == ref["regression"][key])
    if args.webids is not None:
        record = network_regression(args.webids, args.scratch, witness=NormalWitness)
        require(score(trial, [record]) == ref["regression"]["webids"])
    print("Verified normal timing evidence, all retained reviews, original and new alerts.")


if __name__ == "__main__":
    main()
