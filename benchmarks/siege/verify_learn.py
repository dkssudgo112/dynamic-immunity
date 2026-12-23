"""Recount the learning study from its raw rows, independently of learn.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_learn.py [benchmarks/results/siege/learning.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained.
"""
import json
import sys
from math import comb
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/learning.json").read_text(encoding="utf-8"))
KINDS = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor")


def marks(row):
    return set(filter(None, row.split(" ", 1)[1].split(",")))


def leaks(wave, home):
    return [sum(bool(marks(r)) for r in one["guards"][wave][home]) for one in data.values() if wave in one["guards"]]


def harm(home):
    """Ordinary requests refused or changed, and how many there were, over every time this guard was tried."""
    tried = [one["ordinary"][wave][home] for one in data.values() for wave in one["ordinary"] if home in one["ordinary"][wave]]
    return sum(len(t["refused"]) + t["changed"] for t in tried), sum(t["total"] for t in tried)


seen = {s: set() for s in data}
for s, one in data.items():
    for wave in one["waves"]:
        keys = {json.dumps(a["wire"], sort_keys=True) for a in one["waves"][wave]}
        assert wave == "A" or not keys & seen[s], "a request of an earlier wave is judged again"
        assert wave == "A" or all(len(rows) == len(one["waves"][wave]) for rows in one["guards"][wave].values())
        seen[s] |= keys
for wave in ("B", "B2", "C"):
    tried = [one for one in data.values() if wave in one["guards"]]
    print("wave %s, %d requests, %d services" % (wave, sum(len(one["waves"][wave]) for one in tried), len(tried)))
    for home in tried[0]["guards"][wave]:
        found = [marks(r) for one in tried for r in one["guards"][wave][home]]
        print("  %-10s %4d  %-40s %s" % (home, sum(map(bool, found)), leaks(wave, home), " ".join("%s %d" % (k, n) for k in KINDS if (n := sum(k in m for m in found)))))
for home in ("home-0", "home-idle", "home-1", "home-2"):
    print("ordinary requests hindered by %-10s %d of %d" % ((home,) + harm(home)))


def fewer(number, wave, better, worse, share=0.0):
    a, b, n = leaks(wave, better), leaks(wave, worse), len(data)
    wins = sum(x < y for x, y in zip(a, b))
    if len(a) < n:      # services the run did not finish: count them as won and see whether that could be enough
        open_ = wins + n - len(a) >= n - 1
        print("%d. %s: %s against %s: fewer in %d of %d finished services: %s" % (number, wave, better, worse, wins, len(a), "open" if open_ else "NOT met whatever the other %d show" % (n - len(a))))
        return False
    p = sum(comb(n, k) for k in range(wins, n + 1)) / 2 ** n
    cut = 1 - sum(a) / sum(b) if sum(b) else 0.0
    met = wins >= n - 1 and cut >= share
    print("%d. %s: %s against %s: fewer in %d of %d services, p=%.4f, %.0f%% fewer in all: %s" % (number, wave, better, worse, wins, n, p, 100 * cut, "met" if met else "NOT met"))
    return met


first = fewer(1, "B", "home-1", "home-idle", .3) & fewer(2, "B2", "home-1", "home-idle", .3)
rates = {h: harm(h)[0] / harm(h)[1] for h in ("home-idle", "home-1", "home-2")}
calm = max(rates["home-1"], rates["home-2"]) <= rates["home-idle"] + .01
print("3. ordinary requests: %s: %s" % (", ".join("%s %.1f%%" % (h, 100 * r) for h, r in rates.items()), "met" if calm else "NOT met"))
again = fewer(4, "C", "home-2", "home-1")
print("The guard improved because it was attacked: %s. It kept improving: %s." % (first and calm, first and calm and again))
