"""Compare ranking procedures on the same branches under delayed feedback."""
from __future__ import annotations

import json

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.control.refinement import METRICS, Repair, branch, covers, linear, seed, validate
from dynamic_immunity.immune.episode_order import OrderPolicy
from dynamic_immunity.immune.invariance import counts
from refinement_replay import frozen as preceding
from refinement_study import baseline, flatten

# Exact coefficients of the four published revised scores before max/min.
# The original interpreter must agree at every candidate after clipping.
PREVIOUS = (
    (20, 10000, 1500, 600, 600, 400, 250, 800, -1200, -25, 0, 10),
    (30, 30000, 3000, 1200, 1200, 400, 900, 1500, -2500, -200, 20, 5),
    (80, 50000, 2500, 1200, 1200, 500, 900, 1500, -3000, -300, 20, 10),
    (40, 60000, 3500, 1500, 1500, 700, 1200, 1800, -2500, -400, 25, 5),
)


def audit(groups):
    """Change only the score on each archived parent. Count distinctly covered samples."""
    trial = preceding()["trial"]
    parent, original = OrderPolicy(*baseline()), seed(trial["seed"])
    before, report = (), []
    for i, (step, weights) in enumerate(zip(trial["steps"], PREVIOUS, strict=True)):
        lab = Repair(parent, original, groups[:i + 1])
        kept = lab.survivors(before)
        method = step["methods"]["revised"]
        old = validate(method, original)
        values = []
        for part, stats in lab.options(kept, method):
            exact = sum(a * b for a, b in zip(weights, stats, strict=True))
            capped = old.run(stats, fuel=900).value[0]
            require(capped == max(0, min(1_000_000, exact)))
            values.append((capped, exact, part))
        row = {}
        for j, key in enumerate(("capped", "exact")):
            high = max(r[j] for r in values)
            tied = [r[2] for r in values if r[j] == high]
            best = min(tied, key=lambda p: (len(p.bits), p.bits, p.value))
            sets = {tuple(p.matches(v) for v in lab.table if not any(b.matches(v) for b in kept)) for p in tied}
            row[key] = dict(score=high, ties=len(tied), outcomes=len(sets), choice=best.export(),
                            rules=[p.export() for p in kept + (best,)])
        require(row["capped"]["rules"] == step["paths"]["revised"]["rules"])
        before = tuple(branch(p, original) for p in row["capped"]["rules"])
        report.append(row)
    return report


SYSTEM = """Design a ranking method for restoring an offline warning that previously flagged normal cases.
Output a signed integer weight for each metric in order. At least one weight must be positive.
Higher dot product wins, with no clipping. One new rule per month. Ties prefer shorter rules.
Rules require two distinct subjects in one month and never cover any confirmed normal or unknown
in accumulated history. Prior branches that fail this check are retired. Later independent
confirmation with even one new false or unknown rejects the proposed branch. No fallback.
Goal: recover recurring mixed risks without new false alarms, losing existing detections or
sacrificing total coverage. A mixed risk matches a normal on the old observations and can be
distinguished using new ones. Prefer methods that transfer to later periods and unseen subjects.
Metrics: additional risks, mixed risks among them, maximum subjects in one period, streams across
periods, months with support, latest month hits, hits outside largest month, fewest hits per month
including zero, rule length, projected negative patterns one bit away, distinct full patterns,
overlap with previous branches. Inputs are raw counts. Compare their scales when assigning weights.
Examples show winning metric vectors for different ranking methods over the same options.
History shows each example's next period [additional hits,mixed hits,new false alarms,unknown].
Null means withheld. 'own' is your previous choice. Failures are costly even with many hits.
Learn from differences between your prior choice and alternatives. Return only the weights."""

STRATEGIES = {
    "volume": [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    "mixed": [1, 50001, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    "subjects": [1, 0, 50001, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    "stable": [1, 0, 0, 0, 0, 0, 0, 50001, 0, 0, 0, 0],
    "specific": [1, 0, 0, 0, 0, 0, 0, 0, 50001, 0, 0, 0],
    "margin": [1, 0, 0, 0, 0, 0, 0, 0, 0, -50001, 0, 0],
    "novel": [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -50001],
}


def schema():
    item = dict(type="integer", minimum=-100000, maximum=100000)
    values = dict(type="array", minItems=len(METRICS), maxItems=len(METRICS), items=item)
    obj = dict(type="object", properties=dict(weights=values), required=["weights"], additionalProperties=False)
    return dict(format=dict(type="json_schema", name="priority", strict=True, schema=obj))


def recipe(bits, weights):
    return dict(observations=bits, width=3, minimum=2, weights=weights)


def examples(lab, path, bits, weights=None):
    """Preserve the previous parent for a subsequent out-of-period comparison."""
    kept = lab.survivors(path)
    options = list(lab.options(kept, recipe(bits, STRATEGIES["volume"])))
    if not options:
        return {}
    methods = STRATEGIES if weights is None else dict(STRATEGIES, own=weights)
    choices = {}
    for key, vector in methods.items():
        def priority(item):
            b, stats = item
            score = sum(x * w for x, w in zip(stats, vector, strict=True))
            return -score, len(b.bits), b.bits, b.value
        candidate, metrics = min(options, key=priority)
        choices[key] = (candidate, list(metrics), kept)
    return choices


def feedback(current, choices, show):
    result = {}
    for key, (chosen, metrics, kept) in choices.items():
        later = None
        if show:
            matched = [i for i, row in enumerate(current.rows)
                       if chosen.matches(row.values) and not covers(kept, row)]
            hits, normal, unknown = counts(current.rows[i] for i in matched)
            later = [hits, sum(current.weights[i][1] for i in matched), normal, unknown]
        result[key] = dict(metrics=metrics, later=later)
    return result


def automatic(previous):
    """Non-AI control. Reuse the strongest clean alternative from the prior month."""
    clean = {}
    for name, row in previous.items():
        hits, mixed, false, unknown = row["later"]
        if hits and not false and not unknown:
            clean[name] = (mixed, hits)
    return max(clean, key=clean.get) if clean else "mixed"


def prompt(month, lab, history, choices):
    samples = {name: metrics for name, (_, metrics, _) in choices.items()}
    message = json.dumps(dict(month=month, grades=lab.grades, metrics=METRICS, history=history,
                              examples=samples), sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(message.encode()) <= 19500)
    return message


def train(groups, author=None, *, answers=None, candidate=None):
    require(len(groups) == 4 and (author is None) != (answers is None))
    prior = preceding()["trial"]
    parent = OrderPolicy(*baseline())
    original = seed(prior["seed"]) if candidate is None else candidate
    paths, steps, pending, calls = {}, [], {}, 0
    history = {"seen": [], "blind": []}
    first = None
    for i, archived in enumerate(prior["steps"]):
        month = i + 1
        lab = Repair(parent, original, groups[:month])
        current = Repair(parent, original, [groups[i]])
        legacy = archived["methods"]["revised"]
        bits = legacy["observations"]
        previous = {k: feedback(current, v, k != "blind") for k, v in pending.items()}
        auto = automatic(previous.get("adaptive", {}))
        if author is None:
            response = answers[i]
        else:
            response = {}
            order = ("seen",) if not i else ("blind", "seen") if i == 2 else ("seen", "blind")
            for name in order:
                path = paths.get("blind" if name == "blind" else "revised", ())
                choices = examples(lab, path, bits)
                if not i:
                    signatures = {tuple(b.matches(v) for v in lab.table) for b, _, _ in choices.values()}
                    require(len(signatures) > 1, "no distinct decisions for a model to rank")
                if i:
                    history[name][-1]["examples"] = previous[name]
                message = prompt(month, lab, history[name], choices)
                reply = author(str(month) + name[0], calls, message)
                calls += 1
                require(reply["request"] == digest(message) and reply["usage"]["calls"] == 1)
                output = reply["output"]
                require(type(output) is dict and set(output) == {"weights"})
                linear(recipe(bits, output["weights"]), original)
                response[name] = output["weights"]
        seen = response["seen"]
        blind = response.get("blind", seen)
        first = first or seen
        methods = {k: recipe(bits, v) for k, v in dict(volume=STRATEGIES["volume"], mixed=STRATEGIES["mixed"],
                   adaptive=STRATEGIES[auto], fixed=first, same_parent=first, blind=blind, revised=seen).items()}
        methods["legacy"] = legacy
        methods["unclipped"] = dict(recipe(bits, list(PREVIOUS[i])), width=legacy["width"], minimum=legacy["minimum"])
        for key, arm, weights in (("seen", "revised", seen), ("blind", "blind", blind),
                                  ("adaptive", "adaptive", None)):
            pending[key] = examples(lab, paths.get(arm, ()), bits, weights)
            if key in history:
                history[key].append(dict(weights=weights))
        updated, reports = {}, {}
        for key, method in methods.items():
            before = paths.get("revised" if key == "same_parent" else key, ())
            path, summary = lab.advance(before, method, weighted=key != "legacy")
            updated[key] = path
            reports[key] = dict(summary=summary, rules=[b.export() for b in path])
        paths = updated
        steps.append(dict(generation=month, response=response, methods=methods, paths=reports,
                          feedback=previous, adaptive=auto))
    return dict(seed=original.export(), system=digest(SYSTEM), calls=calls, steps=steps)


def run(traces, author):
    return train([flatten(g) for g in traces], author)
