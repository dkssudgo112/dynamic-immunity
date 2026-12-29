"""Recount the study of repairs after attacks from its raw rows, independently of heal.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_heal.py [benchmarks/results/siege/heal.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained.
A request of the exam that one of the attacks happened to contain as well is left out for every guard.
"""
import json
import sys
from math import comb
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/heal.json").read_text(encoding="utf-8"))
KINDS = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor")
SERVICES, LAST = 8, 4
key = lambda item: json.dumps(item["wire"], sort_keys=True)
marks = lambda row: set(filter(None, row.split(" ", 1)[1].split(",")))


def rows(one, name):
    """The markers each unseen request brought home."""
    asked = one["final" if name.startswith("final ") else "exam"]
    met = {key(x) for g in one["generations"] for x in g["wires"]}
    answers = one["judged"][name]["rows"]
    assert len(asked) == len(answers), "a request without an answer"
    return [marks(row) for item, row in zip(asked, answers) if key(item) not in met]


def leaks(name):
    return {s: sum(map(bool, rows(one, name))) for s, one in data.items()}


def fewer(number, better, worse, share=0.0):
    a, b = leaks(better), leaks(worse)
    wins, old, new = sum(a[s] < b[s] for s in a), sum(b.values()), sum(a.values())
    p = sum(comb(SERVICES, k) for k in range(wins, SERVICES + 1)) / 2 ** SERVICES       # a service that did not finish counts as no better
    cut = 1 - new / old if old else 0.0
    met = wins >= SERVICES - 1 and cut >= share
    print("%s. %s against %s: fewer in %d of %d services (%d finished), p=%.4f, %d -> %d, %.0f%% fewer: %s" % (
        number, better, worse, wins, SERVICES, len(a), p, old, new, 100 * cut, "met" if met else "NOT met"))
    return met


for s, one in data.items():
    assert not {key(x) for x in one["exam"]} & {key(x) for x in one["final"]}, "the final repeats the exam"
    print("%s: %s. exam %d requests, %d of them left out. approved %d of %d proposals" % (
        s, ", ".join(one["order"]), len(one["exam"]), len(one["exam"]) - len(rows(one, "healed-0")),
        *(sum(f(d) for g in one["generations"] for turn in g["decided"] for d in turn) for f in (lambda d: d["approved"], lambda d: 1))))
names = ["healed-0", *("%s-%d" % (k, n) for n in range(1, LAST + 1) for k in ("rules", "healed")), "idle", "final idle", "final healed"]
for name in names:
    found = [m for one in data.values() for m in rows(one, name)]
    normal = [one["judged"][name]["normal"] for one in data.values()]
    print("%-13s %4d of %4d got through  %-34s %-60s ordinary refused %d, changed %d of %d" % (
        name, sum(map(bool, found)), len(found), list(leaks(name).values()), " ".join("%s %d" % (k, n) for k in KINDS if (n := sum(k in m for m in found))),
        sum(len(n["refused"]) for n in normal), sum(len(n["changed"]) for n in normal), sum(n["total"] for n in normal)))

more = fewer(1, "healed-%d" % LAST, "rules-%d" % LAST, .3)
grows = fewer(2, "healed-%d" % LAST, "healed-1")
holds = fewer(3, "final healed", "final idle")


def hindered(name, kind):
    tried = [one["combined"][name] if kind == "combined" else one["judged"]["healed-%d" % LAST if name == "healed" else name]["normal"] for one in data.values()]
    return sum(len(t["refused"]) + len(t["changed"]) for t in tried) / max(1, sum(t["total"] for t in tried))


calm = True
for kind in ("staff", "combined"):
    a, b = hindered("healed", kind), hindered("idle", kind)
    calm &= a <= b + .01
    print("4. ordinary requests, %s: healed %.1f%%, idle %.1f%%: %s" % (kind, 100 * a, 100 * b, "met" if a <= b + .01 else "NOT met"))
print("Repairs stop more than learned rules alone: %s. The service got safer with each further attack: %s." % (more and holds and calm, more and grows and holds and calm))
