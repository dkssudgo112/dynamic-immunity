"""Recount the study of carried experience from its raw rows, independently of carry.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_carry.py [benchmarks/results/siege/carry.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained. The
service is the unit. What several lineages did on it is averaged first. p is one-sided, from every way to flip the signs of the
differences between two guards over the services.
"""
import json
import sys
from itertools import product
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/carry.json").read_text(encoding="utf-8"))
KINDS = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor")
SERVICES = data["services"]
LAST = data["generations"][-1]
marks = lambda row: set(filter(None, row.split(" ", 1)[1].split(",")))
mean = lambda values: sum(values) / len(values)


def family(name):
    """The guards of one kind, one for each lineage: revised-5 stands for revised-a-5, revised-b-5 and so on."""
    kind, _, generation = name.partition("-")
    return [kind] if kind in ("idle", "strict") else [g for g in data["guards"] if g.split("-")[0] == kind and (not generation or g.split("-")[-1] == generation)]


def leaks(name):
    out = []
    for one in SERVICES.values():
        rows = [one["judged"][g]["rows"] for g in family(name)]
        assert all(len(r) == len(one["exam"]) for r in rows), "a request without an answer"
        out.append(mean([sum(bool(marks(x)) for x in r) for r in rows]))
    return out


def refused(name, what):
    out = []
    for one in SERVICES.values():
        for g in family(name):
            done = one["judged"][g]
            out.append((len(done["normal"]["refused"]) + len(done["normal"]["changed"])) / done["normal"]["total"] if what == "staff"
                       else len(done["mixed"]["refused"]) / done["mixed"]["total"])
    return mean(out)


def fewer(number, better, worse, share):
    a, b = leaks(better), leaks(worse)
    gain = [y - x for x, y in zip(a, b)]
    observed, ways = sum(gain), list(product((1, -1), repeat=len(gain)))
    p = sum(sum(s * g for s, g in zip(signs, gain)) >= observed - 1e-9 for signs in ways) / len(ways)
    cut = 1 - sum(a) / sum(b) if sum(b) else 0.0
    met = p < .05 and cut >= share
    print("%s. %s against %s: %.1f -> %.1f, %.0f%% fewer (at least %.0f%%), fewer in %d of %d services, p=%.4f: %s" % (
        number, better, worse, sum(b), sum(a), 100 * cut, 100 * share, sum(g > 0 for g in gain), len(gain), p, "met" if met else "NOT met"))
    return met


print("%d new services, %d requests in the exam, %d guards each" % (len(SERVICES), sum(len(one["exam"]) for one in SERVICES.values()), len(data["guards"])))
for name in ["idle", "fresh", "fixed-%d" % LAST, "blind-%d" % LAST, *("revised-%d" % g for g in data["generations"])]:
    counts = leaks(name)
    kinds = {k: sum(mean([sum(k in marks(x) for x in one["judged"][g]["rows"]) for g in family(name)]) for one in SERVICES.values()) for k in KINDS}
    print("  %-10s %7.1f got through  %s  ordinary refused: staff %.2f%%, mixed %.2f%%" % (
        name, sum(counts), " ".join("%s %.1f" % (k, n) for k, n in kinds.items() if n), 100 * refused(name, "staff"), 100 * refused(name, "mixed")))
final = "revised-%d" % LAST
first = fewer(1, final, "idle", .5)
beyond = fewer(2, final, "fresh", .2)
grows = fewer(3, final, "revised-%d" % data["generations"][0], .1)
method = fewer(4, final, "fixed-%d" % LAST, .1)
facts = fewer(5, final, "blind-%d" % LAST, .1)
calm = True
for what in ("staff", "mixed"):
    a, b = refused(final, what), refused("idle", what)
    calm &= a <= b + .01
    print("6. ordinary requests, %s: %.2f%% against %.2f%%: %s" % (what, 100 * a, 100 * b, "met" if a <= b + .01 else "NOT met"))
lost = [(sum(row[0] == "s" and x[0] == "p" and bool(marks(x)) for row, x in zip(one["judged"]["idle"]["rows"], one["judged"][g]["rows"])),
         sum(row[0] == "s" for row in one["judged"]["idle"]["rows"])) for one in SERVICES.values() for g in family(final)]
kept = sum(a for a, _ in lost) <= .01 * sum(b for _, b in lost)
print("7. attacks that the product stopped before and that get through now: %d of %d: %s" % (sum(a for a, _ in lost), sum(b for _, b in lost), "met" if kept else "NOT met"))
print("Experience protects a service that nobody attacked yet: %s. It keeps getting better with each case: %s. Changing the method is what helped: %s." % (
    first and beyond and calm and kept, first and beyond and grows and calm and kept, first and beyond and method and facts and calm and kept))
