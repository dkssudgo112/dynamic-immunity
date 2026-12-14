"""Secondary protocol fixed before evaluating later periods. No new selection on those periods."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from auth_study import AUDIT, BASE, K, TURNS, all_trials, digest, evaluate, lineage, load, panels, require, save, scorer
from dynamic_immunity.control.access_review import fused_scores


def proposals(state):
    pool = []
    winners = []
    for turn in state["turns"]:
        pool.extend(t for t in turn["trials"] if "metrics" in t)
        require(pool)
        winners.append(max(pool, key=lambda r:r["metrics"]["utility"])["name"])
    return winners


def rescored(data, code):
    predict = scorer(code)
    for window, rows, labels in data:
        old = {a:r for a,r,_,_ in rows}
        learned = {a:predict(x) for a,_,x,_ in rows}
        combined = fused_scores(old, learned)
        yield window, [(a,learned[a],x,k) for a,_,x,k in rows], [(a,combined[a],x,k) for a,_,x,k in rows], labels


def compare(data, code):
    # Resolution and budget remain identical. Scores are supplied as the first channel.
    batch = list(rescored(data,code))
    return {name:evaluate(None, [(r[0], r[i], r[3]) for r in batch]) for i,name in ((1,"learned"),(2,"fused"))}


def measure(root, state):
    require(len(lineage(state)) == TURNS+1)
    winners = proposals(state)
    programs = {t["name"]:t["code"] for t in all_trials(state) if t["name"] in winners}
    dev, info = panels(root, "dev")
    require(info == state["development"])
    profiles = {name: compare(dev, code) for name,code in programs.items()}
    for t in all_trials(state):
        if t["name"] in programs:
            require(profiles[t["name"]]["learned"] == {k:v for k,v in t["metrics"].items() if k != "means_x10"})
    later, audit = panels(root,"audit")
    periods = {}
    for name,(lo,hi) in AUDIT.items():
        subset = [x for x in later if lo <= x[0]//3+1 <= hi]
        periods[name] = {k:compare(subset,code) for k,code in programs.items()}
        print(name,[(k,v["learned"]["hits"],v["fused"]["hits"]) for k,v in periods[name].items()],flush=True)
    return {"study":digest(state), "selection":winners, "dev":profiles, "periods":periods, "audit":audit}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("frozen", type=Path)
    p.add_argument("result", type=Path)
    p.add_argument("--verify",action="store_true")
    args = p.parse_args()
    result = measure(args.root,load(args.frozen))
    if args.verify:
        require(result == load(args.result))
    else:
        save(args.result,result)
