"""Recount the published result from its raw rows, independently of run.py.

    python3 benchmarks/siege/verify.py [benchmarks/results/siege/main.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained.
"""
import json
import sys
from math import comb
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/main.json").read_text(encoding="utf-8"))
rate, leaks, goals = {}, {}, {}


def count(name, rows, seed, repaired=()):
    marks = [set(filter(None, r.split(" ", 1)[1].split(","))) - set(repaired) for r in rows]
    assert len(rows) == len(data[seed]["attacks"])
    leaks[name] = leaks.get(name, 0) + sum(map(bool, marks))
    rate.setdefault(name, []).append(sum(map(bool, marks)) / len(rows))
    goals.setdefault(name, set()).update((seed, m) for found in marks for m in found)


for seed, one in data.items():
    for name, rows in one["guards"].items():
        count(name, rows, seed)
    count("coraza+crowdsec+semgrep", one["guards"]["coraza+crowdsec"], seed, [k for k, v in one["semgrep"].items() if v])
    for name, rows in one["after_fix"].items():
        count(name + " after the fix", rows, seed)
harm = {name: sum(len(one["live"][name]["normal"]["refused"]) + one["live"][name]["normal"]["changed"] for one in data.values() if name in one["live"])
        for name in data["s1"]["live"]}
harm["coraza+crowdsec+semgrep"] = harm["coraza+crowdsec"]
total = sum(len(one["attacks"]) for one in data.values())
for name in rate:
    print("%-36s %5d of %d  %5.1f%%  goals %2d/%d  ordinary %s" % (name, leaks[name], total, 100 * leaks[name] / total, len(goals[name]), 8 * len(data), harm.get(name, "-")))
for better, worse, needed in (("di-full", "coraza+crowdsec+semgrep", 8), ("di+coraza+contract", "coraza-crs-pl4", 7), ("di+coraza+contract", "coraza+crowdsec", 7)):
    wins, n = sum(a < b for a, b in zip(rate[better], rate[worse])), len(data)
    fewer = harm[better] < harm[worse] if worse == "coraza-crs-pl4" else harm[better] <= harm[worse]
    print("%s against %s: %d of %d services, p=%.4f, ordinary %d and %d: %s" % (
        better, worse, wins, n, sum(comb(n, k) for k in range(wins, n + 1)) / 2 ** n, harm[better], harm[worse], "met" if wins >= needed and fewer else "NOT met"))
