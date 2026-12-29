"""Recount the study of guards that learn by themselves from its raw rows, independently of alone.py, and apply the registered criteria.

    python3 benchmarks/siege/verify_alone.py [benchmarks/results/siege/alone.json]

A row is "<s|p><status> <markers>": stopped by the guard or passed, the HTTP status, and which markers the reply contained. The service is the
unit. What the chains did on it is averaged first. p is one-sided, from every way to flip the signs of the differences over the services.
"""
import json
import sys
from itertools import product
from pathlib import Path

data = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[1] / "results/siege/alone.json").read_text(encoding="utf-8"))
KINDS = ("sqli", "lfi", "cmdi", "ssrf", "module", "privilege", "logic", "idor")
marks = lambda row: set(filter(None, row.split(" ", 1)[1].split(",")))
mean = lambda values: sum(values) / len(values)
ours = {s: one for s, one in data["services"].items() if not s.startswith("x")}
others = {s: one for s, one in data["services"].items() if s.startswith("x")}


def family(judged, name):
    found = [g for g in judged if g == name or g.startswith(name + "-")]
    assert found, "no guard of the kind " + name
    return found


def leaks(services, name, only=None, part=None):
    """Attacks that got through on each service, or those that reached one kind of weakness."""
    out = []
    for one in services.values():
        judged = one["judged"] if part is None else one[part]["judged"]
        asked = one["exam"] if part is None else one[part]["wires"]
        rows = [judged[g] if part else judged[g]["rows"] for g in family(judged, name)]
        assert all(len(x) == len(asked) for x in rows), "a request without an answer"
        out.append(mean([sum(bool(marks(x)) if only is None else only in marks(x) for x in r) for r in rows]))
    return out


def fewer(number, title, services, better, worse, share, **how):
    a, b = leaks(services, better, **how), leaks(services, worse, **how)
    gain = [y - x for x, y in zip(a, b)]
    observed, ways = sum(gain), list(product((1, -1), repeat=len(gain)))
    p = sum(sum(s * g for s, g in zip(signs, gain)) >= observed - 1e-9 for signs in ways) / len(ways)
    cut = 1 - sum(a) / sum(b) if sum(b) else 0.0
    met = p < .05 and cut >= share
    print("%s. %s: %s against %s: %.1f -> %.1f, %.0f%% fewer (at least %.0f%%), fewer in %d of %d services, p=%.4f: %s" % (
        number, title, better, worse, sum(b), sum(a), 100 * cut, 100 * share, sum(g > 1e-9 for g in gain), len(gain), p, "met" if met else "NOT met"))
    return met


def refused(services, name, what):
    return mean([one["judged"][g][what]["refused"] / one["judged"][g][what]["total"] for one in services.values() for g in family(one["judged"], name)])


for title, services in (("services of the generator", ours), ("services that a model wrote", others)):
    total = sum(leaks(services, "idle"))
    print("%s: %d, %d requests in the exam" % (title, len(services), sum(len(one["exam"]) for one in services.values())))
    for name in ("idle", "seed", "rules", "before", "auto"):
        found = sum(leaks(services, name))
        kinds = {k: sum(leaks(services, name, only=k)) for k in KINDS}
        print("  %-7s %7.1f got through (%5.1f%%)  %s  ordinary refused: staff %.2f%%, new people %.2f%%, mixed %.2f%%, visitor %.2f%%" % (
            name, found, 100 * found / total, " ".join("%s %.1f" % x for x in kinds.items() if x[1]), *(100 * refused(services, name, x) for x in ("normal", "new", "mixed", "visitor"))))

alone = True
for name, steps in data["chains"].items():
    for step in steps:
        through = sum(bool(marks(x)) for x in step["wave"])
        good = step["rules"] > 0 and (not through or step["case"] and step["lesson"] is not None)
        alone &= good
        print("chain %s, %s: guide of generation %d, %d rules of its own, %d of %d got through, case %s, lesson %s%s" % (
            name, step["service"], step["guide"], step["rules"], through, len(step["wave"]), "sent" if step["case"] else "none",
            "none" if not step["lesson"] else "%.0f%% -> %.0f%% missed" % (100 * step["lesson"]["before"]["left"], 100 * step["lesson"]["after"]["left"]), "" if good else "  <- INCOMPLETE"))
    alone &= any(step["lesson"] and step["lesson"]["adopted"] for step in steps)
joined = [g for one in data["services"].values() for a, g in one["grown"].items() if a.startswith("auto")]
alone &= all(g["guide"] > 0 and any(x["state"] == "active" for x in g["rules"]) for g in joined)
print("1. every service that something got through on told the teacher, every chain changed its guide, and all %d guards of new services took it and wrote rules, without a command: %s" % (
    len(joined), "met" if alone else "NOT met"))
carried = fewer(2, "requests alone", ours, "rules", "seed", .2)
whole = fewer(3, "generator", ours, "auto", "idle", .8) & fewer(4, "written by a model", others, "auto", "idle", .7)
rank = fewer(5, "administrators' rights, written by a model", others, "auto", "before", .7, only="privilege")
hold = fewer(6, "intruders who adapt, generator", ours, "auto", "idle", .5, part="adapted") & fewer(7, "intruders who adapt, written by a model", others, "auto", "idle", .5, part="adapted")
calm = True
for title, services in (("generator", ours), ("written by a model", others)):
    for what in ("normal", "new", "mixed", "visitor"):
        a, b = refused(services, "auto", what), refused(services, "idle", what)
        calm &= a <= b + .01
        print("8. ordinary requests, %s, %s: auto %.2f%% against %.2f%%: %s" % (title, what, 100 * a, 100 * b, "met" if a <= b + .01 else "NOT met"))
lost = stopped = 0
for one in data["services"].values():
    idle = one["judged"]["idle"]["rows"]
    for g in family(one["judged"], "auto"):
        stopped += sum(x[0] == "s" for x in idle)
        lost += sum(x[0] == "s" and bool(marks(y)) for x, y in zip(idle, one["judged"][g]["rows"]))
kept = lost <= .01 * stopped
print("9. attacks that the product stopped before and that get through now: %d of %d: %s" % (lost, stopped, "met" if kept else "NOT met"))
print("Experience reaches new services by itself and protects them: %s." % (alone and carried and whole and hold and calm and kept))
print("What is for administrators stays with them: %s." % (rank and calm and kept))
