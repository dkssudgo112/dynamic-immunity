"""Recount the study of repairs against learned rules from its raw rows, independently of heal.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_heal.py [benchmarks/results/siege/heal.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained. The service is the
unit. p is one-sided, from every way to flip the signs of the differences over the services.
"""
import json
import sys
from itertools import product
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/heal.json").read_text(encoding="utf-8"))
KINDS, LAST = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor"), 4
marks = lambda row: set(filter(None, row.split(" ", 1)[1].split(",")))
leaks = lambda rows: sum(bool(marks(x)) for x in rows)


def fewer(number, title, better, worse, share):
    gain = [y - x for x, y in zip(better, worse)]
    observed, ways = sum(gain), list(product((1, -1), repeat=len(gain)))
    p = sum(sum(s * g for s, g in zip(signs, gain)) >= observed - 1e-9 for signs in ways) / len(ways)
    cut = 1 - sum(better) / sum(worse) if sum(worse) else 0.0
    met = p < .05 and cut >= share
    print("%d. %s: %s -> %s, %.0f%% fewer (at least %.0f%%), fewer in %d of %d services, p=%.4f: %s" % (
        number, title, sum(worse), sum(better), 100 * cut, 100 * share, sum(g > 0 for g in gain), len(gain), p, "met" if met else "NOT met"))
    return met


for one in data.values():       # a request without an answer would count as stopped
    assert all(len(j["rows"]) == len(one["exam"]) for j in one["judged"].values())
    assert all(len(one["final " + k]["rows"]) == len(one["final " + k]["asked"]) == len(one["final " + other]["other"]) for k, other in (("mend", "learn"), ("learn", "mend")))
modes = {"enforce": "withheld", "observe": "reported to the worker and passed on", "off": "not looked for"}
print("%d services, %d requests in the exam, records of others are %s" % (
    len(data), sum(len(one["exam"]) for one in data.values()), " or ".join(sorted({modes[one["owners"]] for one in data.values()}))))
for name in ("start", *("%s-%d" % (life, n) for life in ("mend", "learn") for n in range(1, LAST + 1))):
    rows = [x for one in data.values() for x in one["judged"][name]["rows"]]
    print("  %-8s %5d got through  %s" % (name, leaks(rows), " ".join("%s %d" % (k, n) for k in KINDS if (n := sum(k in marks(x) for x in rows)))))
for s, one in data.items():
    for life in ("mend", "learn"):
        for n, step in enumerate(one["lives"][life], 1):
            asked = [d for turn in step["decided"] for d in turn]
            print("  %s %-5s %d %-8s %2d of %2d got through, %s" % (s, life, n, step["who"], leaks(step["wave"]), len(step["wave"]),
                  ", ".join("%s %s" % (d["kind"], "approved" if d["approved"] else "denied") for d in asked) or "nothing to decide"))

same = lambda life: [leaks(one["judged"]["%s-%d" % (life, LAST)]["rows"]) for one in data.values()]
total = sum(len(one["exam"]) for one in data.values())
level = sum(same("mend")) <= sum(same("learn")) + .01 * total
print("1. the same attacks after four intruders: %d of %d with repairs, %d with rules alone (at most 1%% of them more): %s" % (sum(same("mend")), total, sum(same("learn")), "met" if level else "NOT met"))
print("   intruders who adapted, each to the guard they attack: %s" % ", ".join("%s %d of %d" % (
    k, sum(leaks(one["final " + k]["rows"]) for one in data.values()), sum(len(one["final " + k]["rows"]) for one in data.values())) for k in ("mend", "learn")))
# What was written for either is sent to both. A model that declines to write for one of them would leave that one less to stop.
faced = lambda life: [leaks(one["final " + life]["rows"]) + leaks(one["final " + life]["other"]) for one in data.values()]
adapt = fewer(2, "requests by intruders who adapted to either guard", faced("mend"), faced("learn"), .5)
code = fewer(3, "the application without a guard, repaired against original", [sum(map(bool, one["bare"]["mend"])) for one in data.values()],
             [sum(map(bool, one["bare"]["start"])) for one in data.values()], .5)


def harmed(name):
    """The share of ordinary requests that are refused, or answered in another way than the original answers them."""
    bad = total = 0
    for one in data.values():
        day, many = one["judged"]["%s-%d" % (name, LAST)]["normal"], one["combined"][name]
        bad += day["refused"] + len(day["changed"]) + len(many["refused"]) + len(many["changed"])
        total += day["total"] + many["total"]
    return bad / total, bad, total


(a, x, n), (b, y, _) = harmed("mend"), harmed("learn")
calm = a <= b + .01
print("4. ordinary requests refused or answered differently: %.2f%% (%d of %d) against %.2f%% (%d) (at most one point more): %s" % (100 * a, x, n, 100 * b, y, "met" if calm else "NOT met"))
stopped = opened = 0
for one in data.values():
    pairs = [pair for a, b in ((one["judged"]["learn-%d" % LAST]["rows"], one["judged"]["mend-%d" % LAST]["rows"]),
                               (one["final learn"]["rows"], one["final mend"]["other"]), (one["final learn"]["other"], one["final mend"]["rows"])) for pair in zip(a, b)]
    stopped += sum(not marks(u) for u, _ in pairs)
    opened += sum(not marks(u) and bool(marks(v)) for u, v in pairs)
sound = opened <= .01 * stopped
print("5. attacks that rules alone stop and that a repaired application lets through: %d of %d (at most 1%%): %s" % (opened, stopped, "met" if sound else "NOT met"))
print("Repairs after attacks make the application itself safer: %s." % (code and calm and sound))
print("Repairs hold intruders who adapt back better than learned rules alone: %s." % (level and adapt and calm and sound))
