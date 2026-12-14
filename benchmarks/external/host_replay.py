"""Public-input replay on a second host. No provider, deployment or model export."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

from prospective import (PARENTS, alerts, develop, diagnostic, digest, eligible, evaluate, guide_fit, load, manifest,
                         read_guide, require, source_hash, web_score, web_rows)
from prospective_audit import changes, lineage, paired_interval
from prospective_web import compare, site_check

ARTIFACTS = PARENTS / "prospective"


def guide_replay(root):
    state = load(ARTIFACTS / "guide-frozen.json")
    expected = load(ARTIFACTS / "guide-audit.json")
    names = lineage(state)
    require(digest(state) == expected["frozen"] and state["inputs"] == manifest(root, "guide"))
    data = develop(root, "guide")
    require(diagnostic("guide", data) == state["diagnostic"])
    models = {}
    identical = 0
    for trial in eligible(state):
        actual = evaluate(root, "guide", trial, data)
        # Raw floating tree weights can differ across processor architectures.
        # Check the fit fingerprint separately. No tolerance on cuts, metrics or selection.
        identical += actual["fit"] == trial["fit"]
        require(dict(actual, fit=trial["fit"]) == trial, "development decisions differ")
        if trial["name"] in names or trial in state["controls"]:
            model, cut, cal = guide_fit(*data[:2], trial["code"])
            require(cut == actual["cut"] and digest(model) == actual["fit"])
            models[trial["name"]] = model, cut, max(cut, 1 + max(x[0] for x in cal if not x[1]))
    print("Identical floating-point tree hashes", identical, "of", len(eligible(state)), flush=True)
    for name in ("future", "transfer"):
        panel = expected["panels"][name]
        rows, days, groups = read_guide(root, name)
        require(source_hash(root / f"guide-{name}.rows") == panel["input"])
        require(len(rows) == panel["alerts"] and len(groups) == panel["organizations"])
        require(panel["selected_by_generation"] == names and models.keys() == panel["scores"].keys())
        old, cut0, _ = models[names[0]]
        before = [(v >= cut0, y) for v, y, *_ in alerts.classify(rows, old)]
        for key, (model, cut, top) in models.items():
            record = panel["scores"][key]
            pairs = list(alerts.classify(rows, model))
            after = [(v >= cut, y) for v, y, *_ in pairs]
            protected = [(a or p[0] >= top, y) for (a, y), p in zip(before, pairs, strict=True)]
            require(top == record["calibrated_extra_cut"] and cut == record["cut"])
            require(alerts.panels(pairs, cut) == record["metrics"])
            require(changes(before, after) == record["direct"] and changes(before, protected) == record["protected"])
            require(paired_interval(rows, before, after) == record["balanced_delta_interval"])
            for day in sorted(set(days)):
                ids = [i for i, value in enumerate(days) if value == day]
                day_key = str(date(1970, 1, 1) + timedelta(days=day))
                require(changes([before[i] for i in ids], [after[i] for i in ids]) == record["daily"][day_key])
        print("Verified", name, len(rows), "alerts from", len(groups), "organizations")


def web_replay(root, site):
    state = load(ARTIFACTS / "web-frozen.json")
    names = lineage(state)
    report = load(ARTIFACTS / "web-audit.json")
    require(digest(state) == report["frozen"])
    result = report["panels"][site]
    require(source_hash(root / f"{site}-test.rows") == result["input"])
    require(source_hash(root / f"{site}-cal.rows") == result["cal"])
    require(names == result["selected_by_generation"])
    # Independently count the complete HTTP panel with a streaming confusion matrix.
    for row in eligible(state):
        name = row["name"]
        if name not in names:
            continue
        score = web_score(row["code"])
        cut = 1 + max(score(x) for *_, x in web_rows(root, site, "cal"))
        base, predicted = Counter(), Counter()
        for _, label, old, _, x in web_rows(root, site, "test"):
            new = old or score(x) >= cut
            base[label, bool(old)] += 1
            predicted[label, bool(new)] += 1
        receipt = result["scores"][name]
        require(receipt["cut"] == cut)
        for counts, reference in ((base, result["base"]), (predicted, receipt["all"])):
            require([counts[1, True], counts[1, False], counts[0, True], counts[0, False]] ==
                    [reference[k] for k in ("tp", "fn", "fp", "tn")])
    guarded = load(ARTIFACTS / "web-guarded.json")
    require(compare(root, site) == guarded["sites"][site])
    if site in ("csic", "ecml"):
        require(site_check(root, site) == guarded["installation"][site])
    print("Verified", site, result["cases"], "requests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("panel", choices=("guide", "csic", "ecml", "sr-bh", "wcp"))
    args = parser.parse_args()
    if args.panel == "guide":
        guide_replay(args.root)
    else:
        web_replay(args.root, args.panel)
