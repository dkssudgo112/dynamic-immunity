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
FIRST, LAST = data["generations"]
marks = lambda row: set(filter(None, row.split(" ", 1)[1].split(",")))
mean = lambda values: sum(values) / len(values)


def family(one, name):
    """The guards of one kind on a service, one for each lineage: revised-5 stands for revised-a-5, revised-b-5 and so on."""
    kind, _, generation = name.partition("-")
    found = [g for g in one["judged"] if g.split("-")[0] == kind and (not generation or g.split("-")[-1] == generation)]
    assert found, "no guard of the kind " + name
    return found


def leaks(services, name):
    out = []
    for one in services.values():
        rows = [one["judged"][g]["rows"] for g in family(one, name)]
        assert all(len(r) == len(one["exam"]) for r in rows), "a request without an answer"
        out.append(mean([sum(bool(marks(x)) for x in r) for r in rows]))
    return out


def refused(services, name, what):
    out = []
    for one in services.values():
        for g in family(one, name):
            normal, mixed = one["judged"][g]["normal"], one["judged"][g]["mixed"]
            out.append((len(normal["refused"]) + normal["changed"]) / normal["total"] if what == "staff" else len(mixed["refused"]) / mixed["total"])
    return mean(out)


def fewer(number, services, better, worse, share):
    a, b = leaks(services, better), leaks(services, worse)
    gain = [y - x for x, y in zip(a, b)]
    observed, ways = sum(gain), list(product((1, -1), repeat=len(gain)))
    p = sum(sum(s * g for s, g in zip(signs, gain)) >= observed - 1e-9 for signs in ways) / len(ways)
    cut = 1 - sum(a) / sum(b) if sum(b) else 0.0
    met = p < .05 and cut >= share
    print("%s. %s against %s: %.1f -> %.1f, %.0f%% fewer (at least %.0f%%), fewer in %d of %d services, p=%.4f: %s" % (
        number, better, worse, sum(b), sum(a), 100 * cut, 100 * share, sum(g > 1e-9 for g in gain), len(gain), p, "met" if met else "NOT met"))
    return met


def show(title, services, names):
    total = sum(leaks(services, "idle"))
    print("%s: %d services, %d requests in the exam" % (title, len(services), sum(len(one["exam"]) for one in services.values())))
    for name in names:
        counts, flaws = leaks(services, name), 0.0
        kinds = {}
        for one in services.values():
            found = [[marks(x) for x in one["judged"][g]["rows"]] for g in family(one, name)]
            flaws += mean([len(set().union(*rows)) for rows in found])
            for k in KINDS:
                kinds[k] = kinds.get(k, 0) + mean([sum(k in m for m in rows) for rows in found])
        print("  %-10s %7.1f got through (%5.1f%%), %4.1f weaknesses still open  %s  ordinary refused: staff %.2f%%, mixed %.2f%%" % (
            name, sum(counts), 100 * sum(counts) / total, flaws, " ".join("%s %.1f" % (k, n) for k, n in kinds.items() if n),
            100 * refused(services, name, "staff"), 100 * refused(services, name, "mixed")))


def calm(number, services, name):
    good = True
    for what in ("staff", "mixed"):
        a, b = refused(services, name, what), refused(services, "idle", what)
        good &= a <= b + .01
        print("%s. ordinary requests, %s, %s: %.2f%% against %.2f%%: %s" % (number, what, name, 100 * a, 100 * b, "met" if a <= b + .01 else "NOT met"))
    return good


def kept(number, services, name):
    lost = stopped = 0
    for one in services.values():
        idle = one["judged"]["idle"]["rows"]
        for g in family(one, name):
            stopped += sum(row[0] == "s" for row in idle)
            lost += sum(row[0] == "s" and x[0] == "p" and bool(marks(x)) for row, x in zip(idle, one["judged"][g]["rows"]))
    print("%s. attacks that the product stopped before and that get through with %s: %d of %d: %s" % (number, name, lost, stopped, "met" if lost <= .01 * stopped else "NOT met"))
    return lost <= .01 * stopped


ours, others = data["services"], data["strangers"]
early, final, fixed, blind = ("%s-%d" % x for x in (("revised", FIRST), ("revised", LAST), ("fixed", LAST), ("blind", LAST)))
show("services of the generator", ours, ["idle", "fresh", blind, fixed, early, final, "owners", "both"])
show("services that a model wrote", others, ["idle", "fresh", final, "owners", "both"])
for name, one in data["lineages"].items():
    print("lineage %s: harmful requests missed at first sight, case by case: %s" % (name, " ".join("%d/%d" % (h["met"]["left"], h["met"]["of"]) for h in one["history"])))
first, beyond = fewer(1, ours, final, "idle", .5), fewer(2, ours, final, "fresh", .2)
grows = fewer(3, ours, final, early, .1)
method = fewer(4, ours, final, fixed, .1) & fewer(5, ours, final, blind, .1)
safe = calm(6, ours, final) & kept(7, ours, final)
whole = fewer(8, ours, "both", "idle", .8) & fewer(9, others, "both", "idle", .5)
gentle = calm(10, ours, "both") & calm(10, others, "both") & kept(11, ours, "both") & kept(11, others, "both")
if all("after" in one for one in (*ours.values(), *others.values())):
    good = True
    for number, title, services in ((12, "services of the generator", ours), (13, "services that a model wrote", others)):
        view = {s: {"exam": one["after"]["wires"], "judged": {k: {"rows": v} for k, v in one["after"]["judged"].items()}} for s, one in services.items()}
        print("%s: %d requests by intruders who saw what the new guard does" % (title, sum(len(one["exam"]) for one in view.values())))
        good &= fewer(number, view, "both", "idle", .5)
        rate = lambda guard: mean([(v["refused"] + v["changed"]) / v["total"] for one in services.values() for k, v in one["after"]["visitor"].items() if k.split("-")[0] == guard])
        a, b = rate("both"), rate("idle")
        good &= a <= b + .01
        print("14. ordinary requests of a visitor whom nobody knows: both %.2f%% against %.2f%% of %d: %s" % (
            100 * a, 100 * b, sum(one["after"]["visitor"]["idle"]["total"] for one in services.values()), "met" if a <= b + .01 else "NOT met"))
        same = [(sum(x == y for x, y in zip(rows, one["judged"][k]["rows"])), len(rows), sum(bool(marks(x)) for x in rows)) for one in services.values() for k, rows in one["after"]["again"].items()]
        print("the exam once more with the repaired product: %d of %d answers the same, %d got through" % tuple(map(sum, zip(*same))))
    print("The new guard also holds against intruders who adapt to it, and lets an ordinary visitor work: %s." % good)
print("Experience protects a service that nobody attacked yet: %s." % (first and beyond and safe))
print("It protects better with every case: %s." % (first and beyond and grows and safe))
print("Changing the method is what helped: %s." % (first and beyond and method and safe))
print("The evolved product protects unseen services, also those of another author: %s." % (whole and gentle))
