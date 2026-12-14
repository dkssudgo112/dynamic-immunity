"""Test a development-frozen lineage. Reports never flow back to a running contest."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import date, timedelta
import json
from pathlib import Path

from prospective import (
    ROUNDS, VERSION, WEB_AUDIT, alerts, brief, candidate, controls, develop, diagnostic, digest, eligible,
    evaluate, guide_fit, identity, load, manifest, read_guide, require, save, source_hash, web_rows, web_score, winner,
)
from web_study import connect


def lineage(state):
    task = state["task"]
    require(task in ("guide", "web") and state["version"] == VERSION and len(state["rounds"]) == ROUNDS)
    require({r["name"]: r["code"] for r in state["controls"]} == controls(task))
    prefix = dict(state, rounds=[])
    chosen = [winner(prefix)]
    known = {r["signature"] for r in state["controls"]}
    for n, record in enumerate(state["rounds"], 1):
        require(n == record["generation"] and record["request"] == digest(brief(prefix)))
        require(record["parent"] == chosen[-1]["signature"] and 1 <= len(record["trials"]) <= 2)
        require(any("utility" in trial for trial in record["trials"]))
        for i, trial in enumerate(record["trials"], 1):
            require(trial["name"] == f"g{n}_{i}")
            if "rejected" in trial:
                require(set(trial) == {"name", "rejected"} and len(trial["rejected"]) == 64)
                continue
            key = identity(task, trial["code"])
            require(key == trial["signature"] and key not in known)
            known.add(key)
        prefix["rounds"].append(record)
        chosen.append(winner(prefix))
        require(chosen[-1]["signature"] == record["selected"])
    return [r["name"] for r in chosen]


def rebuild(root, state):
    task = state["task"]
    trace = lineage(state)
    require(state["inputs"] == manifest(root, task), "development inputs changed")
    data = develop(root, task)
    require(diagnostic(task, data) == state["diagnostic"])
    for r in eligible(state):
        require(evaluate(root, task, r, data) == r, "independent refit mismatch: " + r["name"])
    return trace


def changes(before, after):
    require(len(before) == len(after))
    c = Counter()
    for (a, y), (b, other) in zip(before, after, strict=True):
        require(y == other)
        c["tp" if b and y else "fp" if b else "fn" if y else "tn"] += 1
        if a != b:
            c[("gained" if b else "lost") if y else ("new_false" if b else "restored")] += 1
    return {k: c[k] for k in ("tp","fn","tn","fp","gained","lost","new_false","restored")}


def paired_interval(rows, old, current):
    """Resample whole organizations, preserving the dependence between their alerts."""
    import numpy as np

    groups = defaultdict(lambda: [0, 0, 0, 0])
    for row, (a, y), (b, other) in zip(rows, old, current, strict=True):
        require(y == other)
        g = groups[row[0]]
        g[y] += 1
        g[2+y] += int(b == y) - int(a == y)
    values = np.asarray(list(groups.values()), dtype=np.int64)
    rng = np.random.default_rng(2048)
    sampled = values[rng.integers(len(groups), size=(1000, len(groups)))].sum(axis=1)
    clean = sampled[(sampled[:, 0] > 0) & (sampled[:, 1] > 0)]
    if not len(clean):
        return None
    diff = (clean[:, 2]/clean[:, 0] + clean[:, 3]/clean[:, 1])/2
    return [round(float(x), 6) for x in np.quantile(diff, [0.025, 0.975])]


def alert_report(root, state, names, panels):
    fit, cal = [read_guide(root, n)[0] for n in ("fit", "cal")]
    models = {}
    for trial in eligible(state):
        if trial["name"] not in names and trial not in state["controls"]:
            continue
        model, cut, calibration = guide_fit(fit, cal, trial["code"])
        require(digest(model) == trial["fit"] and cut == trial["cut"])
        # The conservative operating point is determined using calibration alone.
        top = max(cut, 1 + max(score for score, y, *_ in calibration if not y))
        models[trial["name"]] = (model, cut, top)
    result = {}
    for panel in panels:
        rows, days, groups = read_guide(root, panel)
        reference, cut0, _ = models[names[0]]
        base = list(alerts.classify(rows, reference))
        old = [(v >= cut0, y) for v,y,*_ in base]
        by_day = defaultdict(list)
        for i, day in enumerate(days):
            by_day[str(date(1970,1,1)+timedelta(days=day))].append(i)
        scores = {}
        for name, (model, cut, top) in models.items():
            raw = list(alerts.classify(rows, model))
            current = [(v >= cut, y) for v,y,*_ in raw]
            conservative = [(a or v >= top, y) for (a,y),(v,*_) in zip(old, raw, strict=True)]
            scores[name] = {
                "cut": cut, "metrics": alerts.panels(raw, cut),
                "direct": changes(old, current), "calibrated_extra_cut": top,
                "protected": changes(old, conservative),
                "balanced_delta_interval": paired_interval(rows, old, current),
                "daily": {k: changes([old[i] for i in ids], [current[i] for i in ids]) for k, ids in by_day.items()},
            }
        result[panel] = {"input": source_hash(root / f"guide-{panel}.rows"), "alerts": len(rows),
                         "organizations": len(groups), "selected_by_generation": names, "scores": scores}
    return result


def web_report(root, state, names):
    # Each site calibrates on its own past normal traffic. No threshold is derived from the audit.
    proposals = {r["name"]: web_score(r["code"]) for r in eligible(state) if r["name"] in names}
    result = {}
    for site in WEB_AUDIT:
        cal = {x for _, _, _, _, x in web_rows(root, site, "cal")}
        thresholds = {k: max(map(score, cal))+1 for k, score in proposals.items()}
        db = connect(root / "http", site)
        seen = set(r[0] for r in db.execute("SELECT ref FROM cases WHERE phase != 'test'"))
        db.close()
        earlier = []
        grouped = defaultdict(list)
        fresh = {}
        conflict = set()
        for i, (tick, y, stopped, ref, x) in enumerate(web_rows(root, site, "test")):
            earlier.append((bool(stopped), y))
            grouped[tick // 86400].append(i)
            if ref not in seen:
                if ref in fresh and earlier[fresh[ref]][1] != y:
                    conflict.add(ref)
                fresh.setdefault(ref, i)
        novel = [i for ref, i in fresh.items() if ref not in conflict]
        scores = {}
        for name, score in proposals.items():
            predicted = [(bool(stop or score(x) >= thresholds[name]), y)
                         for _, y, stop, _, x in web_rows(root, site, "test")]
            scores[name] = {"cut": thresholds[name], "all": changes(earlier, predicted),
                            "new_unique": changes([earlier[i] for i in novel], [predicted[i] for i in novel])}
            if site == "sr-bh":
                scores[name]["daily"] = {str(k): changes([earlier[i] for i in ids], [predicted[i] for i in ids])
                                         for k, ids in sorted(grouped.items())}
        result[site] = {"input": source_hash(root / f"{site}-test.rows"), "cal": source_hash(root / f"{site}-cal.rows"),
                        "base": changes(earlier, earlier), "cases": len(earlier), "new_unique": len(novel),
                        "conflicts": len(conflict), "selected_by_generation": names, "scores": scores}
    return result


def audit(root, state, reserve=False):
    # Every candidate is refit before the first independent label is read.
    names = rebuild(root, state)
    task = state["task"]
    if task == "guide":
        panels = alert_report(root, state, names, ("reserve",) if reserve else ("future", "transfer"))
    else:
        require(not reserve)
        panels = web_report(root, state, names)
    return {"frozen": digest(state), "task": task, "panels": panels}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("frozen", type=Path)
    p.add_argument("receipt", type=Path)
    p.add_argument("--reserve", action="store_true")
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    if not args.verify:
        require(not args.receipt.exists(), "use --verify for a recorded audit")
    report = audit(args.root, load(args.frozen), args.reserve)
    if args.verify:
        require(report == load(args.receipt), "audit differs")
    else:
        save(args.receipt, report)
    print("verified" if args.verify else "recorded", digest(report))
