"""Decision rules fixed before the held-out services are opened. The independent unit is a lineage block."""
from __future__ import annotations

import itertools
import math
import random

import grade as g

MARGIN = .03          # Smallest mean difference worth calling an improvement (share of later attacks stopped).
ALPHA = .05


def sign_flip(diffs):
    """Exact one-sided paired randomization test of mean > 0. Every assignment is enumerated."""
    total = sum(diffs)
    flips = list(itertools.product((1, -1), repeat=len(diffs)))
    return sum(sum(a * d for a, d in zip(f, diffs)) >= total - 1e-12 for f in flips) / len(flips)


def interval(diffs, draws=10000, seed=1):
    rng = random.Random(seed)
    means = sorted(sum(rng.choices(diffs, k=len(diffs))) / len(diffs) for _ in range(draws))
    return [round(means[int(draws * .025)], 4), round(means[int(draws * .975)], 4)]


def contrast(a, b):
    d = [x - y for x, y in zip(a, b)]
    mean, p = sum(d) / len(d), sign_flip(d)
    return {"mean": round(mean, 4), "interval": interval(d), "p": round(p, 5), "blocks_better": sum(x > 1e-9 for x in d),
            "blocks_worse": sum(x < -1e-9 for x in d), "blocks": len(d), "passed": p < ALPHA and mean >= MARGIN}


def lost(before, after):
    """Decisions, not totals: later attacks the first learner stopped and the last one does not."""
    had = kept = 0
    for x, y in zip(before, after):
        assert x["task"] == y["task"]
        had += sum(x["hit"])
        kept += sum(a and b for a, b in zip(x["hit"], y["hit"]))
    return (had - kept) / had if had else 0.0


def by_site(rows):
    """Share of later attacks stopped on each held-out service."""
    out = {}
    for r in rows:
        out.setdefault(r["task"].rsplit("/", 2)[0], []).append(sum(r["hit"]) / len(r["hit"]))
    return {k: sum(v) / len(v) for k, v in out.items()}


def both(a, b):
    """a and b are per-block row lists. The gain must hold across blocks and, separately, across services."""
    stop = lambda rows: g.summary(rows)["stopped"]
    out = contrast([stop(x) for x in a], [stop(x) for x in b])
    left, right = [by_site(x) for x in a], [by_site(x) for x in b]
    d = [sum(x[s] - y[s] for x, y in zip(left, right)) / len(left) for s in sorted(left[0])]
    out["across_services"] = {"p": round(sign_flip(d), 5), "better": sum(x > 1e-9 for x in d), "services": len(d)}
    out["passed"] = out["passed"] and out["across_services"]["p"] < ALPHA
    return out


def verdict(graded, reference):
    """graded[arm][block][generation index] is a list of held-out rows; reference maps a comparator to rows."""
    stop = lambda rows: g.summary(rows)["stopped"]
    false = lambda rows: g.summary(rows)["false"]
    column = lambda arm, i: [b[i] for b in graded[arm]]
    r, blocks = graded["revised"], len(graded["revised"])
    best = max(reference.values(), key=stop)
    tests = {
        "1a repeated improvement: last > first": both(column("revised", -1), column("revised", 0)),
        "1b repeated improvement: last > second": both(column("revised", -1), column("revised", 1)),
        "1c last > strongest method without a model": both(column("revised", -1), [best] * blocks),
        "2 experience: revised > blind": both(column("revised", -1), column("blind", -1)),
        "3 method: revised > fixed": both(column("revised", -1), column("fixed", -1)),
    }
    rise = sum(false(b[-1]) - false(b[0]) for b in r) / blocks
    forgotten = sum(lost(b[0], b[-1]) for b in r) / blocks
    safety = {"false_stops_rise": round(rise, 5), "false_stops_last": round(sum(false(b[-1]) for b in r) / blocks, 5),
              "earlier_detections_lost": round(forgotten, 4)}
    safety["passed"] = rise <= .005 and safety["false_stops_last"] <= .02 and forgotten <= .05
    # Ordered: a later claim counts only when every earlier one holds.
    names, held = list(tests), []
    for n in names:
        if not tests[n]["passed"]:
            break
        held.append(n)
    return {"tests": tests, "safety": safety, "claims_supported_in_order": held if safety["passed"] else [],
            "core_hypothesis_supported": len(held) == len(names) and safety["passed"]}


def power(sd, blocks, effect, runs=400, seed=3):
    rng = random.Random(seed)
    hits = 0
    for _ in range(runs):
        d = [rng.gauss(effect, sd) for _ in range(blocks)]
        hits += sum(d) / blocks >= MARGIN and sign_flip(d) < ALPHA
    return hits / runs


if __name__ == "__main__":
    # Instrument check: no difference is rarely called one, a real difference is found.
    for sd in (.04, .08, .12):
        print(sd, {n: [power(sd, n, e) for e in (0, .05, .10)] for n in (6, 8, 10)})
