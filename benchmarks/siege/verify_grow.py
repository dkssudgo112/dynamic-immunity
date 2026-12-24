"""Recount the study of learning from attacks alone from its raw rows, independently of grow.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_grow.py [benchmarks/results/siege/growth.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained.
"""
import json
import sys
from math import comb
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/growth.json").read_text(encoding="utf-8"))
KINDS = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor")
SERVICES = 8


def marks(row):
    return set(filter(None, row.split(" ", 1)[1].split(",")))


def leaks(wave, home):
    return {s: sum(bool(marks(r)) for r in one["guards"][wave][home]) for s, one in data.items() if home in one["guards"].get(wave, {})}


def staff(home):
    tried = [homes[home] for one in data.values() for homes in one["ordinary"].values() if home in homes]
    return sum(len(t["refused"]) + t["changed"] for t in tried), sum(t["total"] for t in tried)


def combined(home):
    tried = [one["combined"][home] for one in data.values() if home in one["combined"]]
    return sum(len(t["refused"]) for t in tried), sum(t["total"] for t in tried)


for s, one in data.items():
    seen = set()
    for wave, wires in one["waves"].items():
        keys = {json.dumps(a["wire"], sort_keys=True) for a in wires}
        assert wave == "A" or not keys & seen, "a request of an earlier wave is judged again"
        assert all(len(rows) == len(wires) for rows in one["guards"].get(wave, {}).values())
        seen |= keys
for wave in ("B", "B2", "C"):
    tried = [one for one in data.values() if wave in one["guards"]]
    print("wave %s, %d requests, %d services" % (wave, sum(len(one["waves"][wave]) for one in tried), len(tried)))
    for home in ("idle", "before", "first", "second"):
        found = [marks(r) for one in tried for r in one["guards"][wave].get(home, [])]
        if found:
            print("  %-7s %4d  %-42s %s" % (home, sum(map(bool, found)), list(leaks(wave, home).values()), " ".join("%s %d" % (k, n) for k in KINDS if (n := sum(k in m for m in found)))))
for home in ("idle", "before", "first", "second"):
    print("%-7s hindered %d of %d requests of the staff, refused %d of %d combined ones" % ((home,) + staff(home) + combined(home)))


def fewer(number, wave, better, worse, share=0.0):
    a, b = leaks(wave, better), leaks(wave, worse)
    both = a.keys() & b.keys()
    wins, old, new = sum(a[s] < b[s] for s in both), sum(b[s] for s in both), sum(a[s] for s in both)
    p = sum(comb(SERVICES, k) for k in range(wins, SERVICES + 1)) / 2 ** SERVICES       # a service that did not finish counts as no better
    cut = 1 - new / old if old else 0.0
    met = wins >= SERVICES - 1 and cut >= share
    print("%s. %s: %s against %s: fewer in %d of %d services (%d finished), p=%.4f, %d -> %d, %.0f%% fewer: %s" % (
        number, wave, better, worse, wins, SERVICES, len(both), p, old, new, 100 * cut, "met" if met else "NOT met"))
    return met


first = fewer(1, "B", "first", "idle", .3) & fewer(2, "B2", "first", "idle", .3)
calm = True
for what, count in (("staff", staff), ("combined", combined)):
    rates = {h: count(h)[0] / count(h)[1] if count(h)[1] else 1.0 for h in ("idle", "first", "second")}
    met = max(rates["first"], rates["second"]) <= rates["idle"] + .01
    calm &= met
    print("3. ordinary requests, %s: %s: %s" % (what, ", ".join("%s %.1f%%" % (h, 100 * r) for h, r in rates.items()), "met" if met else "NOT met"))
again = fewer(4, "C", "second", "first")
change = fewer(5, "B", "first", "before", .2) & fewer(5, "B2", "first", "before", .2)
print("The guard improved from attacks alone: %s. It kept improving: %s. The change of the product helped: %s." % (first and calm, first and calm and again, change))
