"""Time-forward, fixed-load comparison of generated analyst ranking programs."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from hashlib import sha256
from pathlib import Path

from auth_prepare import DEVELOPMENT, SOURCES, truth
from dynamic_immunity.control.access_review import CONTROLS, FIELDS, scorer, tie
from prospective import digest, load, require, save, source_hash

TURNS = 6
K = 10
BASE = {"rarity": None, **CONTROLS}
AUDIT = {"next": (11, 16), "sparse": (17, 23), "late": (24, 30), "unlabelled": (31, 58)}


def panels(root, phase):
    folder = root / "replay" / phase
    info = load(folder / "inputs.json")
    require(info["sources"] == SOURCES)
    first = 0 if phase == "dev" else DEVELOPMENT
    stop = DEVELOPMENT if phase == "dev" else load(root / "replay/receipt.json")["last"] + 1
    require(list(range(first, stop)) == sorted(map(int, info["hashes"])))
    labels, markers = truth(root, first, stop)
    data = []
    for window in range(first, stop):
        path = folder / f"{window}.json"
        require(source_hash(path) == info["hashes"][str(window)])
        records = [(a, r, tuple(values), tie(window, a)) for a, r, values in load(path)]
        require(len({a for a, *_ in records}) == len(records))
        data.append((window, records, labels[window]))
    require(sum(len(rows) for _, rows, _ in data) == info["accounts"])
    return data, {"inputs": digest(info), "markers": markers, "account_shifts": info["accounts"],
                  "marked_shifts": sum(len(t) for _, _, t in data), "windows": len(data)}


def rank(rows, score):
    return sorted(((r if score is None else score(x), key, a, x) for a, r, x, key in rows),
                  key=lambda row: (-row[0], row[1]))


def expected(ranking, targets, k):
    """Expected marked accounts in the first k with uniformly random ties."""
    if len(ranking) <= k:
        return sum(row[2] in targets for row in ranking)
    floor = ranking[k-1][0]
    left, right = k-1, k
    while left and ranking[left-1][0] == floor:
        left -= 1
    while right < len(ranking) and ranking[right][0] == floor:
        right += 1
    fixed = sum(row[2] in targets for row in ranking[:left])
    boundary = sum(row[2] in targets for row in ranking[left:right])
    return fixed + (k-left) * boundary / (right-left)


def evaluate(code, data, *, examples=False):
    score = None if code is None else scorer(code)
    observed, days = Counter(), {}
    selected, marked, found = set(), set(), set()
    sums = {k: 0. for k in (1, 5, K)}
    receipt = sha256()
    summary = {}
    def add(key, x):
        group = summary.setdefault(key, [0, [0]*len(FIELDS)])
        group[0] += 1
        for i, v in enumerate(x):
            group[1][i] += v

    for index, rows, labels in data:
        ranking = rank(rows, score)
        group = [r[2] for r in ranking[:K]]
        receipt.update(bytes.fromhex(digest([index, group])))
        marked.update(labels)
        found.update(set(group) & labels)
        selected.update(group)
        observed.update(marked=len(labels), reviews=len(group), hits=len(set(group) & labels), candidates=len(rows))
        for k in sums:
            sums[k] += expected(ranking, labels, k)
        day = days.setdefault(index//3+1, [0, 0.])
        day[0] += len(labels)
        day[1] += expected(ranking, labels, K)
        if examples:
            for i, (_, _, a, x) in enumerate(ranking):
                if a in labels:
                    add("marked_in_queue" if i < K else "marked_outside", x)
                elif i < K:
                    add("unlabelled_in_queue", x)
    n = observed["marked"]
    fractions = [b/a for a,b in days.values() if a]
    metrics = {"reviewed": observed["reviews"], "marked": n, "hits": observed["hits"],
               "distinct_marked": len(marked), "distinct_found": len(found), "distinct_reviewed": len(selected),
               "candidates": observed["candidates"], "queues": receipt.hexdigest(),
               "expected": {str(k): round(z,6) for k,z in sums.items()},
               "by_day": {str(d): [a, round(b,6)] for d,(a,b) in days.items()}}
    if n:
        metrics["utility"] = round((sums[1]/n + sums[5]/n + sums[K]/n + sum(fractions)/len(fractions))/4,8)
    if examples:
        metrics["means_x10"] = {k: [count, [round(10*v/count) for v in values]] for k,(count,values) in summary.items()}
    return metrics


def identity(code):
    if code is None:
        return "histogram"
    scorer(code)
    return digest(ast.dump(ast.parse(code)))


def all_trials(state):
    return state["controls"] + [r for turn in state["turns"] for r in turn["trials"] if "metrics" in r]


def best(state):
    return max(all_trials(state), key=lambda t:t["metrics"]["utility"])


def trial(name, code, data):
    return {"name": name, "code": code, "key": identity(code), "metrics": evaluate(code, data, examples=True)}


def start(data, info):
    return {"version": 1, "development": info, "fields": list(FIELDS), "budget": K,
            "controls": [trial(name, code, data) for name,code in BASE.items()], "turns": []}


def packet(state):
    leader = best(state)
    def sample(t):
        m = t["metrics"]
        return {"formula": t["code"], "score": m["utility"], "expected": list(m["expected"][str(k)] for k in (1,5,K))}
    others = [r for r in all_trials(state) if r != leader]
    # Preserve a strong alternate and the last failure instead of resending an unbounded notebook.
    alternate = max(others, key=lambda t:t["metrics"]["utility"])
    return {"turn": len(state["turns"])+1, "leader": sample(leader), "alternate": sample(alternate),
            "recent": sample(others[-1]), "means_x10": leader["metrics"]["means_x10"],
            "trajectory": [t["utility"] for t in state["turns"]]}


def advance(state, data, reply):
    n = len(state["turns"])+1
    require(n <= TURNS and reply["request"] == digest(packet(state)))
    require(1 <= len(reply["proposals"]) <= 2)
    seen = {t["key"] for t in all_trials(state)}
    record = dict(generation=n, parent=best(state)["name"], request=reply["request"],
                  author=reply["author"], usage=reply["usage"], trials=[])
    for i, code in enumerate(reply["proposals"],1):
        name = f"g{n}_{i}"
        try:
            key = identity(code)
            require(key not in seen)
            row = trial(name, code, data)
            seen.add(key)
        except (ValueError, TypeError, KeyError, ArithmeticError, RecursionError, IndexError):
            row = {"name": name, "rejected": digest(code)}
        record["trials"].append(row)
    state["turns"].append(record)
    new = best(state)
    record.update(selected=new["name"], utility=new["metrics"]["utility"])
    return state


def lineage(state):
    require(state["fields"] == list(FIELDS) and state["budget"] == K and state["version"] == 1)
    require({x["name"]:x["code"] for x in state["controls"]} == BASE and len(state["controls"]) == len(BASE))
    prefix = dict(state, turns=[])
    names = [best(prefix)["name"]]
    known = set()
    for t in all_trials(state):
        require(identity(t["code"]) == t["key"] and t["key"] not in known)
        known.add(t["key"])
    for n, turn in enumerate(state["turns"], 1):
        require(turn["generation"] == n and turn["parent"] == names[-1] and turn["request"] == digest(packet(prefix)))
        require(1 <= len(turn["trials"]) <= 2 and turn["usage"]["calls"] == 1)
        for i,t in enumerate(turn["trials"],1):
            require(t["name"] == f"g{n}_{i}")
            if "rejected" in t:
                require(set(t) == {"name","rejected"} and len(t["rejected"]) == 64)
        prefix["turns"].append(turn)
        leader = best(prefix)
        require(leader["name"] == turn["selected"] and leader["metrics"]["utility"] == turn["utility"])
        names.append(leader["name"])
    return names


def audit(root, state):
    names = lineage(state)
    require(len(names) == TURNS+1)
    data, info = panels(root, "dev")
    require(info == state["development"])
    for t in all_trials(state):
        require(trial(t["name"], t["code"], data) == t, "development replay differs")
    later, receipt = panels(root, "audit")
    require(receipt["markers"] + info["markers"] == 749)
    result = {"development": digest(state), "audit": receipt, "selection": names,
              "archive": load(root/"replay/receipt.json"), "periods": {}}
    for name, (lo, hi) in AUDIT.items():
        subset = [x for x in later if lo <= x[0]//3+1 <= hi]
        group = result["periods"][name] = {}
        for t in all_trials(state):
            if t["name"] in BASE or t["name"] in names:
                group[t["name"]] = evaluate(t["code"], subset)
        print(name, [(k,m["hits"],m["marked"]) for k,m in group.items()],flush=True)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("step", choices=["audit", "verify", *map(str,range(TURNS+1))])
    p.add_argument("--frozen", type=Path)
    p.add_argument("--result", type=Path)
    args = p.parse_args()
    root = args.root
    if args.step in ("audit","verify"):
        require(args.frozen and args.result)
        result = audit(root, load(args.frozen))
        if args.step == "verify":
            require(result == load(args.result))
        else:
            save(args.result, result)
    else:
        data, info = panels(root, "dev")
        n = int(args.step)
        if n == 0:
            state = start(data, info)
        else:
            state = load(root/f"study-{n-1}.json")
            require(info == state["development"] and len(lineage(state)) == n)
            advance(state, data, load(root/f"reply-{n}.json"))
        save(root/f"study-{n}.json",state)
        if n < TURNS:
            save(root/f"request-{n+1}.json",packet(state))
        print(n, best(state)["name"], best(state)["metrics"]["utility"], flush=True)
