"""A follow-up protocol chosen after the first GUIDE audit. Reserve data stay closed until freeze."""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from prospective import (ROUNDS, alerts, brief, diagnostic, digest, eligible, guide_fit, identity,
                         load, manifest, read_guide, require, save, winner)
from prospective_audit import changes, paired_interval, source_hash


def limited(rows, cap):
    """Deterministic within-organization sampling independent of the grade."""
    groups = defaultdict(list)
    for i, row in enumerate(rows):
        groups[row[0]].append(i)
    kept = {i for group in groups.values() for i in sorted(group, key=digest)[:cap]}
    return [i for i in range(len(rows)) if i in kept]


def select(rows, ids):
    return [rows[i] for i in ids]


def splits(root):
    (fit, _, _), (cal, _, _), (dev, days, _) = [read_guide(root, name) for name in ("fit", "cal", "dev")]
    views = [list(range(len(dev))), limited(dev, 32)]
    views.extend([i for i, d in enumerate(days) if d == day] for day in sorted(set(days)))
    return select(fit, limited(fit, 128)), select(cal, limited(cal, 128)), dev, views


def measure(data, code, name):
    key = identity("guide", code)
    fit, cal, dev, views = data
    model, cut, _ = guide_fit(fit, cal, code)
    predicted = list(alerts.classify(dev, model))
    scores = [alerts.panels(select(predicted, ids), cut) for ids in views]
    ranks = [round(alerts.rank(panel), 8) for panel in scores]
    return {"name": name, "code": code, "signature": key, "fit": digest(model), "cut": cut,
            "dev": scores[0], "slices": ranks, "utility": round((min(ranks)+sum(ranks)/len(ranks))/2, 8)}


def init(root, base):
    require(base["task"] == "guide" and manifest(root, "guide") == base["inputs"])
    data = splits(root)
    selected = {r["signature"]: r for r in base["controls"] + [winner(base)]}
    return {"task": "guide", "base": digest(base), "inputs": base["inputs"], "rounds": [],
            "diagnostic": diagnostic("guide", data[:3]), "sizes": [len(x) for x in data[:3]],
            "controls": [measure(data, r["code"], r["name"]) for r in selected.values()]}


def request(state):
    return dict(brief(state), generation=ROUNDS + len(state["rounds"]) + 1)


def advance(root, state, reply):
    prior = winner(state)
    packet = request(state)
    n = packet["generation"]
    require(n <= ROUNDS + 2 and digest(packet) == reply["request"])
    require(manifest(root, "guide") == state["inputs"])
    seen = {r["signature"] for r in eligible(state)}
    data = splits(root)
    trials = []
    require(1 <= len(reply["proposals"]) <= 2)
    for i, code in enumerate(reply["proposals"], 1):
        name = f"g{n}_{i}"
        try:
            key = identity("guide", code)
            require(key not in seen)
            seen.add(key)
            trials.append(measure(data, code, name))
        except (TypeError, KeyError, ValueError, IndexError, ArithmeticError, RecursionError):
            trials.append({"name": name, "rejected": digest(code)})
    require(any("utility" in t for t in trials))
    state["rounds"].append({"generation": n, "author": reply["author"], "parent": prior["signature"],
                            "request": reply["request"], "trials": trials})
    state["rounds"][-1]["selected"] = winner(state)["signature"]
    return state


def refit(root, state, base):
    prefix = init(root, base)
    data = splits(root)
    require(len(state["rounds"]) == 2)
    names = [winner(prefix)["name"]]
    for i, record in enumerate(state["rounds"], 5):
        require(i == record["generation"] and record["request"] == digest(request(prefix)))
        require(record["parent"] == winner(prefix)["signature"])
        for j, t in enumerate(record["trials"], 1):
            require(t["name"] == f"g{i}_{j}")
            if "rejected" not in t:
                require(measure(data, t["code"], t["name"]) == t)
        prefix["rounds"].append(record)
        require(record["selected"] == winner(prefix)["signature"])
        names.append(winner(prefix)["name"])
    require(prefix == state)
    return names, data[:2]


def audit(root, state, base):
    names, capped = refit(root, state, base)
    models = {}
    raw = tuple(read_guide(root, part)[0] for part in ("fit", "cal"))
    for trial in eligible(base):
        if trial["name"] not in {"previous", "raw", winner(base)["name"]}:
            continue
        model, cut, _ = guide_fit(*raw, trial["code"])
        require(digest(model) == trial["fit"] and cut == trial["cut"])
        models["original_" + trial["name"]] = model, cut
    for trial in eligible(state):
        if trial["name"] not in {*names, "previous"}:
            continue
        model, cut, _ = guide_fit(*capped, trial["code"])
        require(digest(model) == trial["fit"] and cut == trial["cut"])
        models["capped_" + trial["name"]] = model, cut
    # All models and thresholds now fixed. Open the independent group once.
    rows, _, groups = read_guide(root, "reserve")
    anchor, threshold = models["original_previous"]
    before = [(v >= threshold, y) for v, y, *_ in alerts.classify(rows, anchor)]
    results = {}
    for name, (model, cut) in models.items():
        pairs = list(alerts.classify(rows, model))
        after = [(v >= cut, y) for v, y, *_ in pairs]
        results[name] = {"cut": cut, "metrics": alerts.panels(pairs, cut), "direct": changes(before, after),
                         "balanced_delta_interval": paired_interval(rows, before, after)}
    return {"frozen": digest(state), "lineage": names, "alerts": len(rows), "organizations": len(groups),
            "input": source_hash(root / "guide-reserve.rows"), "scores": results}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("stage", choices=("start", "author", "measure", "audit", "verify"))
    p.add_argument("number", type=int, choices=(5, 6))
    p.add_argument("--home", type=Path)
    p.add_argument("--profile")
    args = p.parse_args()
    work, n = args.root, args.number
    directory = Path(__file__).parents[1] / "results/prospective"
    original = load(directory / "guide-frozen.json")
    if args.stage in ("audit", "verify"):
        result = audit(work, load(directory / "groups-frozen.json"), original)
        if args.stage == "verify":
            require(result == load(directory / "groups-audit.json"))
        else:
            save(work / "groups-audit.json", result)
        print(digest(result))
    elif args.stage == "start":
        save(work / "groups-4.json", init(work, original))
    else:
        state = load(work / f"groups-{n-1}.json")
        require(len(state["rounds"]) == n - 5)
        out = work / f"groups-reply-{n}.json"
        if args.stage == "author":
            from prospective_author import author
            require(args.home and args.profile and not out.exists())
            reply = author(args.home, args.profile, request(state), "guide")
            save(out, reply)
            print(reply["usage"])
        else:
            advance(work, state, load(out))
            save(work / f"groups-{n}.json", state)
            print(winner(state)["name"], winner(state)["utility"], digest(state))
