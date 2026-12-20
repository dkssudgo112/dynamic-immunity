"""Rebuild the paired timing study from one verified CSV without a provider or network."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from dynamic_immunity.immune import observation_trace as trace
from dynamic_immunity.innate.web_profile import require
from mixed_trace import read, replay, training_rows

RESULT = Path(__file__).resolve().parents[1] / "results" / "transfer-window.json"
CUT = 5687


def choose(fit, dev, flags, codes, rank, *, cross=True):
    """Recompute the same choices, using just the current path's earlier alerts."""
    before = [(CUT if flag else 0,) for flag in flags]
    if cross:
        _, rule = trace.select_measurement(fit, dev, before, codes, CUT, rank, {})
        return rule
    # The old procedure rejected a measurement if its highest-ranked window
    # depended on the recovering category. It did not try a second window.
    candidates = []
    score = trace.window_ranker(rank)
    for code in codes:
        details = {}
        measure = trace.Measurement(code, ages_only=True)
        rule = trace.calibrate_window(fit, dev, before, measure, CUT, rank, details)
        if rule["cells"] and trace.outside_support(fit, rule)["passed"]:
            values = tuple(details["selected"][k] for k in trace.WINDOW_FIELDS)
            candidates.append(((score(values), values[3], values[2]), rule))
    return max(candidates, key=lambda x: x[0])[1] if candidates else {"cells": []}


def verify_choices(rows, fixture, *, omit=False):
    fit, dev, base, controls, reviewed, normal, incidents = rows
    if omit:
        held, = {r[1] for r in normal + incidents}
        fit = [r for r in fit if r[1] != held]
        base = [flag for row, flag in zip(dev, base, strict=True) if row[1] != held]
        dev = [r for r in dev if r[1] != held]
        require([len(fit), len(dev)] == [7212, 157309])
    for name, keys in fixture["paths"].items():
        primary = name in ("fixed", "revised")
        if omit and not primary:
            continue
        flags, caught, errors = base.copy(), set(), set()
        counterfactual = name.startswith("same_parent_")
        if counterfactual:
            pools = fixture["pools"][:int(name.rsplit("_", 1)[1]) + 1]
        elif primary or name in ("post", "fixed_own", "revised_own"):
            pools = fixture["pools"]
        else:
            # Refit the frozen single-age controls in their recorded order.
            pools = [[key] for key in keys]
        winners = []
        for i, pool in enumerate(pools):
            adaptive = name in ("revised", "revised_own") or (counterfactual and i < len(pools) - 1)
            rank = fixture["rankers"][i if adaptive else 0]
            if name.endswith("_own") and i:
                pool = [k for k in pool if k[1] == name[0]]
            codes = [fixture["programs"][k] for k in pool]
            rule = choose(fit, dev, flags, codes, rank, cross=name != "post")
            if not rule["cells"]:
                continue
            require(trace.outside_support(fit, rule)["passed"])
            hit = trace.detector(rule)
            key = pool[codes.index(rule["code"])]
            winners.append(key)
            if not omit:
                require(rule["window"] == fixture["rules"][key]["window"])
                conflicts = [sum(hit(x) for x in group) for group in (controls, reviewed)]
                require(conflicts == fixture["normal_hits"][key])
            caught.update(r[0] for r in incidents if hit(r[-1]))
            errors.update(r[0] for r in normal if hit(r[-1]))
            updated = [flag or hit(r[-1]) for flag, r in zip(flags, dev, strict=True)]
            require(not any(not r[3] and new != old for r, old, new in zip(dev, flags, updated, strict=True)))
            flags = updated
        if omit:
            # A contrast is fully covered only if every incident sharing
            # that normal's original inputs is caught.
            missed = {r[-1][:31] for r in incidents if r[0] not in caught}
            complete = sum(r[-1][:31] not in missed for r in normal)
            require([len(caught), len(errors), complete] == fixture["excluded"][name])
        else:
            require(winners == keys)
            require([len(caught), len(errors), sum(flags) - sum(base)] == fixture["development"][name])
        print("excluded" if omit else "original", name, len(caught), len(errors), sum(flags) - sum(base))


def verify_training(records, evidence, fixture):
    rows = training_rows(records, evidence)
    verify_choices(rows, fixture)
    verify_choices(rows, fixture, omit=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory containing sr-bh.csv")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    args = parser.parse_args()
    replay(read(args.root, args.workers), json.loads(RESULT.read_text(encoding="utf-8")), verify_training)
