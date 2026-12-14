"""Offline multigeneration contests. Only development summaries go to the author process."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path

from dynamic_immunity.control.observation import FIELDS
from dynamic_immunity.immune import observer_model as alerts
from dynamic_immunity.immune.evolution import digest
from dynamic_immunity.innate import web_profile as web
from crossfit import candidate
from prospective_data import GUIDE, WEB_DEV, WEB_AUDIT, epoch

VERSION = 1
ROUNDS = 4
PARENTS = Path(__file__).resolve().parents[1] / "results"
RAW = """def observe(counts):
    return [counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6], counts[7], counts[8], counts[9], counts[12], counts[21]]"""
NAMES = web.LOCAL + web.SYNTAX


def require(test, error="inconsistent study"):
    if not test:
        raise ValueError(error)


def save(path, data):
    text = json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n"
    with path.open("x", encoding="utf-8") as f:
        f.write(text)


def load(path):
    return json.loads(path.read_bytes())


def identity(task, code):
    if task == "guide":
        alerts.Sensor(code)
        return digest(ast.dump(ast.parse(code)))
    program = web.Program(dict(candidate(), score=code))
    require(not program.timed)
    return digest(program.code)


def controls(task):
    if task == "guide":
        earlier = load(PARENTS / "observations/proposals.json")[2]["code"]
        return {"priors": alerts.ZERO, "raw": RAW, "previous": earlier}
    return {"previous": candidate()["score"]}


def source_hash(file):
    h = hashlib.sha256()
    with file.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def manifest(root, task):
    files = (["guide-" + part for part in ("fit", "cal", "dev")] if task == "guide" else
             [f"{site}-{part}" for site in WEB_DEV for part in ("cal", "dev")])
    return {name: source_hash(root / (name + ".rows")) for name in files}


def read_guide(root, name):
    _, orgs, start, end, _ = GUIDE[name]
    rows, days, groups = [], [], set()
    lo, hi = epoch(start) if start else 0, epoch(end)
    with (root / f"guide-{name}.rows").open() as f:
        for line in f:
            t, group, cat, signal, label, first, values = json.loads(line)
            require(group % 10 in orgs and lo <= t < hi and label in (0, 1))
            rows.append((group, cat, signal, label, first, tuple(values)))
            days.append(t // 86400)
            groups.add(group)
    require(rows)
    return rows, days, groups


def guide_fit(fit, cal, code):
    from observer_fit import train
    model = alerts.fit(fit, code, trainer=train)
    calibration = list(alerts.classify(cal, model))
    return model, alerts.choose_cut(calibration), calibration


def guide_trial(root, code, dataset=None):
    fit, cal, dev = dataset if dataset is not None else [read_guide(root, n)[0] for n in ("fit", "cal", "dev")]
    model, cut, calibration = guide_fit(fit, cal, code)
    predicted = list(alerts.classify(dev, model))
    scores = alerts.panels(predicted, cut)
    return {"fit": digest(model), "cut": cut, "calibration": alerts.metrics(calibration, cut),
            "dev": scores, "utility": round(alerts.rank(scores), 8)}


def web_rows(root, name, phase):
    with (root / f"{name}-{phase}.rows").open() as f:
        for line in f:
            stamp, label, stopped, ref, x = json.loads(line)
            require(len(x) == len(NAMES) and label in (0, 1) and stopped in (0, 1))
            yield stamp, label, stopped, ref, tuple(x)


def web_score(code):
    program = web.Program(dict(candidate(), score=code))
    require(not program.timed)
    @lru_cache(maxsize=65536)
    def score(x):
        return web.risk(program, dict(zip(NAMES, x)))
    return score


def web_dev(root):
    dataset = {}
    for site in WEB_DEV:
        cal = set()
        for _, y, _, _, x in web_rows(root, site, "cal"):
            require(y == 0)
            cal.add(x)
        rows = Counter((y, x) for _, y, stopped, _, x in web_rows(root, site, "dev") if not stopped)
        require(cal and rows)
        dataset[site] = cal, rows
    return dataset


def web_trial(root, code, dataset=None):
    score = web_score(code)
    scores = {}
    for site, (cal, rows) in (dataset or web_dev(root)).items():
        cut = 1 + max(map(score, cal))
        counts = Counter()
        for (y, x), count in rows.items():
            counts["positive" if y else "normal"] += count
            if score(x) >= cut:
                counts["extra" if y else "harm"] += count
        scores[site] = {k: counts[k] for k in ("positive","normal","extra","harm")}
        scores[site]["cut"] = cut
    # Errors always rank below an abstaining challenger. Equal weight per service.
    harm = sum(r["harm"] for r in scores.values())
    recall = sum(r["extra"] / max(1, r["positive"]) for r in scores.values()) / len(scores)
    return {"dev": scores, "utility": round(recall if not harm else -harm + recall, 8)}


def develop(root, task):
    if task == "web":
        return web_dev(root)
    parts = [read_guide(root, name) for name in ("fit", "cal", "dev")]
    groups = [p[2] for p in parts]
    require(sum(map(len, groups)) == len(set.union(*groups)))
    return [p[0] for p in parts]


def diagnostic(task, data):
    if task == "guide":
        rows = data[2]
        return {field: [sum(r[3] == y and r[5][i] > 0 for r in rows) for y in (0, 1)]
                for i, field in enumerate(FIELDS)}
    return {name: {k: [sum(n for (label, x), n in rows.items() if y == label and x[i]) for y in (0, 1)]
                   for i, k in enumerate(NAMES)} for name, (_, rows) in data.items()}


def evaluate(root, task, proposal, dataset):
    result = {"name": proposal["name"], "code": proposal["code"]}
    key = identity(task, proposal["code"])
    trial = guide_trial if task == "guide" else web_trial
    result.update(trial(root, proposal["code"], dataset), signature=key)
    return result


def initial(root, task):
    data = develop(root, task)
    rows = [evaluate(root, task, {"name": name, "code": code}, data) for name, code in controls(task).items()]
    return {"version": VERSION, "task": task, "inputs": manifest(root, task),
            "diagnostic": diagnostic(task, data), "controls": rows, "rounds": []}


def eligible(state):
    return [*state["controls"], *(t for r in state["rounds"] for t in r["trials"] if "utility" in t)]


def winner(state):
    return max(eligible(state), key=lambda row: row["utility"])


def brief(state):
    # No organization names, row-level examples, operator settings or holdout data.
    def summary(row):
        obj = {"name": row["name"], "code": row["code"], "utility": row["utility"]}
        dev = row["dev"]
        if state["task"] == "guide":
            obj["metrics"] = {k: [v["balanced"], v["auc"], v["fp"], v["fn"]] for k, v in dev.items()}
        else:
            obj["metrics"] = [dev[site] for site in WEB_DEV]
        return obj
    parent = winner(state)
    recent = [t for t in eligible(state) if t != parent][-3:]
    return {"generation": len(state["rounds"]) + 1, "parent": summary(parent),
            "recent": list(map(summary, recent)), "nonzero_normal_positive": state["diagnostic"]}


def advance(state, root, reply):
    task = state["task"]
    generation = len(state["rounds"]) + 1
    require(generation <= ROUNDS and reply["request"] == digest(brief(state)))
    require(manifest(root, task) == state["inputs"], "development data changed")
    require(1 <= len(reply["proposals"]) <= 2)
    data = develop(root, task)
    prior = winner(state)
    known = {r["signature"] for r in eligible(state)}
    trials = []
    for i, code in enumerate(reply["proposals"]):
        item = {"name": f"g{generation}_{i+1}", "code": code}
        try:
            key = identity(task, code)
            if key in known:
                raise ValueError("duplicate")
            known.add(key)
            trials.append(evaluate(root, task, item, data))
        except (TypeError, KeyError, ValueError, IndexError, ArithmeticError, RecursionError):
            trials.append({"name": item["name"], "rejected": digest(code)})
    require(any("utility" in t for t in trials), "no valid new trial")
    record = {"request": reply["request"], "author": reply["author"], "parent": prior["signature"],
              "trials": trials, "generation": generation}
    state["rounds"].append(record)
    record["selected"] = winner(state)["signature"]
    return state


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("task", choices=("guide", "web"))
    p.add_argument("number", type=int, choices=range(ROUNDS + 1))
    args = p.parse_args()
    root, task, n = args.root, args.task, args.number
    if n == 0:
        state = initial(root, task)
    else:
        state = load(root / f"{task}-{n-1}.json")
        require(state["task"] == task and len(state["rounds"]) == n - 1)
        advance(state, root, load(root / f"{task}-reply-{n}.json"))
    save(root / f"{task}-{n}.json", state)
    if n < ROUNDS:
        save(root / f"{task}-brief-{n+1}.json", brief(state))
    print(task, n, [(r["name"], r.get("utility")) for r in eligible(state)], digest(state), flush=True)


if __name__ == "__main__":
    main()
