"""Public-input replay on a second host. No provider, deployment or model export."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

from prospective import (PARENTS, alerts, develop, diagnostic, digest, eligible, guide_fit, identity, load, manifest,
                         read_guide, require, save, source_hash, web_score, web_rows)
from prospective_audit import changes, lineage, paired_interval
from prospective_web import compare, site_check

ARTIFACTS = PARENTS / "prospective"


def tree_fingerprint(model):
    # Diagnostic only. Never round the trees used for classification.
    def encode(tree):
        if isinstance(tree, list):
            i, t, left, right = tree
            return [i, t, encode(left), encode(right)]
        return round(tree * 100_000_000)
    return digest(dict(model, trees=[encode(tree) for tree in model["trees"]]))


def score_fingerprint(pairs, cut):
    # The pinned input hash binds row order. Only the whole panel digest leaves this process.
    return digest([cut, [(score, score >= cut) for score, *_ in pairs]])


def compare_fits(model, native, cut, cal, dev, data, *, finalist):
    native_cal = list(alerts.classify(data[1], native))
    native_dev = list(alerts.classify(data[2], native))
    require(alerts.choose_cut(native_cal) == cut, "native calibration cut differs")
    result = {}
    for key, fit, calibrated, development in (("numpy", model, cal, dev), ("native", native, native_cal, native_dev)):
        result[key] = {"tree_1e8": tree_fingerprint(fit), "cal": score_fingerprint(calibrated, cut),
                       "dev": score_fingerprint(development, cut),
                       "utility": round(alerts.rank(alerts.panels(development, cut)), 8)}
    # Record score drift even on non-selected proposals. No decision may change.
    for stage, reference, actual in (("cal", cal, native_cal), ("dev", dev, native_dev)):
        diffs = []
        for (a, *x), (b, *y) in zip(reference, actual, strict=True):
            require(x == y and (a >= cut) == (b >= cut), f"native {stage} decision differs")
            if a != b:
                diffs.append(abs(a - b))
        result[stage + "_drift"] = {"count": len(diffs), "max": max(diffs, default=0)}
    if finalist:
        require(result["numpy"] == result["native"], "control or winner drifted between trainers")
    return result


def guide_replay(root, record=None):
    state = load(ARTIFACTS / "guide-frozen.json")
    expected = load(ARTIFACTS / "guide-audit.json")
    names = lineage(state)
    require(digest(state) == expected["frozen"] and state["inputs"] == manifest(root, "guide"))
    data = develop(root, "guide")
    require(diagnostic("guide", data) == state["diagnostic"])
    models = {}
    proof = {"study": digest(state), "audit": digest(expected), "models": {}}
    checked = 0
    identical = 0
    for trial in eligible(state):
        key = trial["name"]
        model, cut, cal = guide_fit(*data[:2], trial["code"])
        identical += digest(model) == trial["fit"]
        dev = list(alerts.classify(data[2], model))
        metrics = alerts.panels(dev, cut)
        require(dict(name=key, code=trial["code"], signature=identity("guide", trial["code"]),
                     fit=trial["fit"], cut=cut, calibration=alerts.metrics(cal, cut), dev=metrics,
                     utility=round(alerts.rank(metrics), 8)) == trial, "development decisions differ")
        # Independently train with the dependency-free implementation shipped to operators.
        native = alerts.fit(data[0], trial["code"])
        finalist = key in names or trial in state["controls"]
        proof["models"][key] = compare_fits(model, native, cut, cal, dev, data, finalist=finalist)
        checked += len(cal) + len(dev)
        if finalist:
            models[key] = model, native, cut, max(cut, 1 + max(x[0] for x in cal if not x[1]))
    # Also require the same development winner after each turn under the product trainer.
    pool = list(state["controls"])
    for index, name in enumerate(names):
        if index:
            pool.extend(t for t in state["rounds"][index - 1]["trials"] if "utility" in t)
        best = max(pool, key=lambda t: proof["models"][t["name"]]["native"]["utility"])
        require(best["name"] == name, "trainer changes the selected program")
    print("Identical floating-point tree hashes", identical, "of", len(eligible(state)), flush=True)
    for name in ("future", "transfer"):
        panel = expected["panels"][name]
        rows, days, groups = read_guide(root, name)
        require(source_hash(root / f"guide-{name}.rows") == panel["input"])
        require(len(rows) == panel["alerts"] and len(groups) == panel["organizations"])
        require(panel["selected_by_generation"] == names and models.keys() == panel["scores"].keys())
        old, _, cut0, _ = models[names[0]]
        before = [(v >= cut0, y) for v, y, *_ in alerts.classify(rows, old)]
        for key, (model, native, cut, top) in models.items():
            result = panel["scores"][key]
            pairs = list(alerts.classify(rows, model))
            require(list(alerts.classify(rows, native)) == pairs, f"{key}: native {name} scores differ")
            checked += len(pairs)
            after = [(v >= cut, y) for v, y, *_ in pairs]
            protected = [(a or p[0] >= top, y) for (a, y), p in zip(before, pairs, strict=True)]
            proof["models"][key][name] = digest([score_fingerprint(pairs, cut), top, protected])
            require(top == result["calibrated_extra_cut"] and cut == result["cut"])
            require(alerts.panels(pairs, cut) == result["metrics"])
            require(changes(before, after) == result["direct"] and changes(before, protected) == result["protected"])
            require(paired_interval(rows, before, after) == result["balanced_delta_interval"])
            for day in sorted(set(days)):
                ids = [i for i, value in enumerate(days) if value == day]
                day_key = str(date(1970, 1, 1) + timedelta(days=day))
                require(changes([before[i] for i in ids], [after[i] for i in ids]) == result["daily"][day_key])
        print("Verified", name, len(rows), "alerts from", len(groups), "organizations")
    proof["scores"] = checked
    if record is not None:
        require(identical == len(eligible(state)), "only the original fits can establish a reference")
        save(record, proof)
    else:
        require(proof == load(ARTIFACTS / "guide-parity.json"), "ordered scores, decisions or trees differ")
    drift = sum(m[k + "_drift"]["count"] for m in proof["models"].values() for k in ("cal", "dev"))
    print("Verified", checked, "ordered scores per trainer,", drift, "cross-trainer score differences,",
          "0 decision differences", digest(proof), flush=True)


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
    extension = load(ARTIFACTS / "web-extension.json")
    require(extension["control"] == digest(guarded))
    scores = compare(root, site, include_extension=True)
    require(scores.pop("extension") == extension["sites"][site])
    require(scores == guarded["sites"][site])
    if site in ("csic", "ecml"):
        require(site_check(root, site) == guarded["installation"][site])
    if site != "wcp":
        require(site_check(root, site, "extension") == extension["installation"][site])
    print("Verified", site, result["cases"], "requests")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("panel", choices=("guide", "csic", "ecml", "sr-bh", "wcp"))
    parser.add_argument("--record-guide", type=Path, help="write a new reference only on the original platform")
    args = parser.parse_args()
    if args.panel == "guide":
        guide_replay(args.root, args.record_guide)
    else:
        if args.record_guide is not None:
            parser.error("--record-guide requires the GUIDE panel")
        web_replay(args.root, args.panel)
