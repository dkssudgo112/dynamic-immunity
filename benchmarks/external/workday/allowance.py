"""Separate weekly scheduling comparison. No future balances, grades or deployment."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

import numpy as np
from audit import contrast, periods
from corpus import ROOT, save
from flow_independent import check, fingerprint, load
from study import Experiment, generated

from dynamic_immunity.control.workday import Allowance


def experiment(work, phase):
    state = load(ROOT / "frozen.json")
    report = load(ROOT / (phase + ".json"))
    exp = Experiment(work, phase)
    panel = exp.panel
    name = report["sensitivity"]["standalone"]
    points = panel.author(generated(state)[name])
    fixed = panel.order(points)
    quota = Allowance()
    ordered = {}
    account = []
    tails = {}
    credit = week = 0
    for d, sl in panel.spans:
        day = exp.info["origin"] + d
        scores = points[sl]
        ranked = np.lexsort((panel.ties[d], -scores))
        possible = len(fixed[d])
        baseline = quota.step(day, scores.tolist(), warming=d < exp.start)
        compare = [tails[day - i] for i in range(7, 29, 7) if day - i in tails]
        if len(compare) < 2:
            compare = [v for t, v in tails.items() if t >= day - 28]
        pivot = sorted(compare)[(len(compare) - 1) // 2] if compare else None
        target = 10 if pivot is None else max(5, min(15, int((scores > pivot).sum())))
        if week != (day + 3) // 7:
            credit = 0
            week = (day + 3) // 7
        count = min(len(scores), target, possible + credit)
        credit = 0 if d < exp.start else min(25, possible + credit - count)
        check(
            baseline
            == {"rows": count, "fixed": possible, "credit": credit, "requested": target}
        )
        if len(scores) >= 10:
            tails[day] = int(scores[ranked[9]])
        if d >= exp.start:
            ordered[d] = [int(sl.start + i) for i in ranked[:count]]
            account.append((d, count, possible, credit))
    counts = Counter(count for _, count, _, _ in account)
    longer = sum(count > possible for _, count, possible, _ in account)
    shorter = sum(count < possible for _, count, possible, _ in account)
    # Reuse the same marker logic, with a varying depth instead of assuming all ten.
    reference, base = exp.evidence(fixed, 10)
    check(reference == report["programs"][name]["10"])
    adaptive, frame = exp.evidence(ordered, 15, depths={d: k for d, k, _, _ in account})
    check(adaptive["slots"] <= reference["slots"])
    result = {
        "phase": phase,
        "frozen": fingerprint(state),
        "standalone": name,
        "fixed": reference,
        "adaptive": adaptive,
        "periods": periods(exp, frame, depths={d: k for d, k, _, _ in account}),
        "by_size": {str(k): v for k, v in counts.items()},
        "expanded_days": longer,
        "reduced_days": shorter,
        "paired": contrast(exp, base, frame),
        "budget": fingerprint(account),
    }
    print(
        phase,
        adaptive["slots"],
        adaptive["hits"],
        adaptive["incidents"],
        shorter,
        longer,
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("phase", choices=("later", "transfer"))
    p.add_argument("--verify", action="store_true")
    opt = p.parse_args()
    output = experiment(opt.work, opt.phase)
    path = opt.phase + "-allowance.json"
    if opt.verify:
        check(output == load(ROOT / path))
    else:
        save(opt.work / path, output)
