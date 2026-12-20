"""One shared observation proposal, paired replay methods, no test input."""
from __future__ import annotations

import json

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from dynamic_immunity.immune.rehearsal import DETAIL, METRICS, Path, Rehearsal, validate
from order_replay import frozen

SYSTEM = """Design an offline defensive learning procedure from anonymized aggregate counts.
All real-time reviews and existing warnings are immutable. Each round spends one replay
on a distinct previously missed risk pattern with >=2 actors, its same-original-input
normal counterexamples and all vetoes. You design a common defense projection (features)
and a replay curriculum (minimum actors, signed weights). The projection retains all
32 original bits plus your sorted unique subset of 1..12 additional observation indices
32..63. An earlier normal or unknown match forces an exact 64-bit fallback. The highest
dot product of weights and metrics wins; ties favor earlier evidence. Previously attempted
or already covered patterns cannot be selected. Use exactly ten integers -16..16. Minimum
actors is 2..6. Metrics count anchor rows, actors, streams, days, late-half rows, negative
days since last, original normal rows, distinct normal variants, uncovered fit risks
covered by the projection, and a fallback flag. 'separates' counts anchors each bit
distinguishes alone from every normal variant. 'eligible' counts anchors by actor floor
from 2 through 6. Only domains with multiple anchors and later normal examples can learn.
A second chronological development period can veto but never select an alternative.
Success requires a previously missed incident and zero new normal or ungraded matches.
Fixed reuses your first replay curriculum with your current defense. Revised uses both
your current curriculum and defense. Use prior trial outcomes to improve retrieval and
generalization. Maximize additional distinct correct warnings without losing any. A
missing error report is unobserved. Do not treat an inactive domain as successful."""


def schema():
    def number(a, b):
        return dict(type="integer", minimum=a, maximum=b)

    fields = dict(features=dict(type="array", minItems=1, maxItems=12, items=number(32, 63)),
                  minimum=number(2, 6), weights=dict(type="array", minItems=10, maxItems=10, items=number(-16, 16)))
    obj = dict(type="object", properties=fields, required=list(fields), additionalProperties=False)
    return {"format": dict(type="json_schema", strict=True, name="rehearsal", schema=obj)}


def baseline():
    trial = frozen()["trial"]
    return trial["stages"], trial["policies"][trial["steps"][-1]["chosen"]["revised"]]


def flatten(group):
    return [r for trace in group for r in trace.cases]


def prepare(groups):
    fit, check = groups
    lab = Rehearsal(OrderPolicy(*baseline()), flatten(fit), flatten(check))
    anchors = lab.anchors.items()
    separated = [sum(all((other ^ v) & (1 << j) for other in lab.normal[old])
                     for (old, v), _ in anchors) for j in range(len(DETAIL))]
    summary = dict(lab.summary, active=lab.ready, separates=separated,
                   eligible=[sum(n >= k for _, n in lab.anchors.values()) for k in range(2, 7)])
    return lab, summary


def prompt(generation, summary, prior):
    data = dict(generation=generation, metrics=METRICS, history=prior, inputs=summary,
                errors="no later hits among attempted, new normal, new unknown",
                fields=dict(enumerate(FIELDS[32:], 32)))
    value = json.dumps(data, separators=(",", ":"), sort_keys=True)
    require(len(SYSTEM.encode()) + len(value.encode()) <= 19500)
    return value


def feedback(step, show):
    hits, normal, missing = step["match"]
    return dict(attempted=step["attempted"], metrics=step["metrics"], later_hits=hits,
                errors=[int(step["attempted"] and not hits), normal, missing] if show else None)


def volume(features, *, first=False):
    return dict(features=features, minimum=2, weights=[0] * 8 + [int(not first), 0])


def procedures(first, seen, blind):
    fixed = dict(first, features=seen["features"])
    return dict(simple=volume(list(DETAIL), first=True), nonai=volume(list(DETAIL)),
                broad=volume([32, 33, 37, 45, 60, 61]), shared=volume(seen["features"]),
                fixed=fixed, revised=seen, same_parent=fixed,
                blind_fixed=dict(first, features=blind["features"]), blind=blind)


def run(domains, author):
    require(len(domains) == 2)
    labs, summaries = zip(*(prepare(d) for d in domains), strict=True)
    active = any(lab.ready for lab in labs)
    histories = {"seen": [], "blind": []}
    states = [{} for _ in labs]
    calls, steps, first = 0, [], None
    for g in range(1, 5):
        order = ("seen",) if g == 1 else ("blind", "seen") if g % 2 else ("seen", "blind")
        proposals = {}
        if active:
            for label in order:
                request = prompt(g, summaries, histories[label])
                reply = author(str(g) + label[0], calls, request)
                require(reply["request"] == digest(request) and reply["usage"]["calls"] == 1)
                calls += 1
                try:
                    proposal = validate(reply["output"])
                    require(len(proposal["features"]) <= 12)
                    proposals[label] = proposal
                except (ValueError, TypeError, KeyError):
                    pass
        if len(proposals) != len(order):
            break
        seen = proposals["seen"]
        blind = proposals.get("blind", seen)
        first = first or seen
        methods = procedures(first, seen, blind)
        results = []
        for lab, paths in zip(labs, states, strict=True):
            before = paths.copy()
            current = {}
            for label, procedure in methods.items():
                parent = before.get("revised" if label == "same_parent" else label, Path())
                child, report = lab.advance(parent, procedure)
                paths[label] = child
                current[label] = dict(report, rules=child.export())
            results.append(current)
        for label, base, updated in (("seen", "fixed", "revised"), ("blind", "blind_fixed", "blind")):
            histories[label].append(dict(proposal=proposals.get(label, seen),
                                         fixed=[feedback(r[base], label == "seen") for r in results],
                                         revised=[feedback(r[updated], label == "seen") for r in results]))
        steps.append(dict(generation=g, methods=methods, results=results))
    return dict(system=digest(SYSTEM), inputs=list(summaries), steps=steps, calls=calls)
