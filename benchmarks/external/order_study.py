"""One common additive budget. Only confirmed past records enter an author request."""
from __future__ import annotations

import json

from dynamic_immunity.control.model import digest, exact, require
from dynamic_immunity.immune.episode_order import FIELDS, METRICS, OrderStudy, method, projection
from selection_replay import frozen as prior


SYSTEM = """You are designing a defensive incident review learner, offline. Return numeric JSON only.
Every arm keeps all primary and existing supplemental alerts. Only held opportunities after an
adjudicated incident and with a previous true warning or a confirmed normal interval are eligible.
A new alert must protect normals and prior decisions across unseen periods and subjects. We have
seen that risky and normal observations can share all 32 previous bits. Use ordered evidence.
B is the last distinct second before the confirmed incident R, M is the last later second through
its confirmation, P is the most recent second after confirmation before the opportunity X.
Links compare equality of peer or known action on those observations. Missing links are zero.
The gap comparison is P-X relative to B-R. The data are aggregate percentages of ones by bit for
missed risks and held normals, with small populations omitted. No target evaluation is visible.

You may offer two distinct new projections of 3..6 sorted different indices. Include at least one
old bit 0..31 and one new bit 32..63 in each. They join all old-new pairs and prior offers. A
matching cell must have no normal or unknown outcomes, at least two separate recording groups and
a contrasting normal with the same selected old bits. Nonempty changes must still cover two groups
after previous gains are removed. One cell may be added per round. Top entries summarize options
as [features, code, metrics]. Codes put the first feature in the least significant bit. Choose
an admission minimum of 2..6 remaining recording groups and both=true to require remaining early
and late evidence. Choose 12 integer weights (-32..32). Highest positive dot product wins.
Metrics in order are remaining risk rows, records, people, confirmed early, late, contrasting
normal rows on selected old bits, hits with a normal twin on all 32 old bits, nearest opposing
cell bit distance, projection width, and false, unknown and successful alerts when learning
each projection while omitting each recording and testing it on that recording. Final three are
sibling-level evidence, measured before the veto. When hidden they are zero placeholders. Pay
attention to failures on other groups even if the final cell is correct during development.
Use evidence to revise how future observations are learned. Fixed and adaptive paths receive
the same projections but fixed keeps the first admission gates and weights. Do not infer safety
from counts alone. With weak support it is valid to abstain by using strict gates. No text or code."""


def schema():
    def number(a, b):
        return dict(type="integer", minimum=a, maximum=b)

    array = dict(type="array", minItems=3, maxItems=6, items=number(0, len(FIELDS) - 1))
    props = dict(left=array, right=array, minimum=number(2, 6), both=dict(type="boolean"),
                 weights=dict(type="array", minItems=12, maxItems=12, items=number(-32, 32)))
    obj = dict(type="object", properties=props, required=list(props), additionalProperties=False)
    return {"format": dict(type="json_schema", strict=True, name="episode", schema=obj)}


def unpack(receipt):
    output = receipt["output"]
    exact(output, ("left", "right", "minimum", "both", "weights"))
    extra = [output[k] for k in ("left", "right")]
    for bits in extra:
        projection(bits)
        require(len(bits) >= 3)
    require(extra[0] != extra[1])
    selector = {k: output[k] for k in ("minimum", "both", "weights")}
    method(selector)
    return extra, selector


def message(lab, n, path, extra, history, visible):
    covered = frozenset().union(*(option.hits for option in path))

    def profile(grade):
        rows = [r for i, r in lab.pool.items() if r.verdict == grade and i not in covered]
        if len(rows) < 5:
            return None
        return [len(rows), [round(100 * sum(col) / len(rows)) for col in zip(*(r.values for r in rows))]]

    examples, seen = [], set()
    for choice, changes, stats in sorted(lab.menu(path, extra), key=lambda t: -len(t[1])):
        if changes not in seen:
            seen.add(changes)
            examples.append([choice.features, choice.cell, stats if visible else (*stats[:9], 0, 0, 0)])
    msg = dict(generation=n, fields=FIELDS, metrics=METRICS, missed=profile(1), normals=profile(0),
               examples=examples[:12], history=history, exclusion_visible=visible)
    text = json.dumps(msg, sort_keys=True, separators=(",", ":"))
    require(len(SYSTEM.encode()) + len(text.encode()) <= 19500)
    return text


def run(rows, author):
    stages = prior()["trial"]["root"]
    live = OrderStudy(rows, stages)
    legacy = OrderStudy(live.rows, stages, original=True)
    require(len(live.bank) == len(legacy.bank) == 1024)
    keys = ("fixed", "revised", "blind", "blind_fixed", "nonai", "robust", "old", "shared", "bank_only")
    paths = dict.fromkeys(keys, ())
    history = {"open": [], "blind": []}
    extra = {"open": [], "blind": []}
    fixed, calls, steps = None, 0, []
    policies = {"seed": []}
    enough = {r.verdict for r in live.pool.values()} >= {0, 1}

    def save(path):
        rules = [o.rule() for o in path]
        key = digest(rules)[:16] if rules else "seed"
        require(policies.setdefault(key, rules) == rules)
        return key

    for g in range(1, 5):
        capacity = {k: live.capacity(paths[k], extra["blind" if k.startswith("blind") else "open"])
                    for k in ("fixed", "revised", "blind_fixed", "blind")}
        ready = enough and all(info["options"] >= 2 for info in capacity.values())
        order = ("open",) if g == 1 else ("open", "blind") if g % 2 == 0 else ("blind", "open")
        answers = {}
        if ready:
            for name in order:
                path = paths["blind" if name == "blind" else "revised"]
                prompt = message(live, g, path, extra[name], history[name], g > 1 and name == "open")
                receipt = author(str(g) + name[0], calls, prompt)
                require(receipt["request"] == digest(prompt) and receipt["usage"]["calls"] == 1)
                calls += 1
                try:
                    answers[name] = unpack(receipt)
                except (KeyError, TypeError, ValueError):
                    pass
        accepted = len(answers) == len(order)
        decisions, reports = {}, {}
        if accepted:
            if fixed is None:
                fixed = answers["open"][1]
            for name in extra:
                extra[name].extend(answers[name if g > 1 else "open"][0])
        for k in (*keys, "same_parent", "locked_weights", "locked_gates"):
            parent = paths.get(k, paths["revised"])
            if not accepted:
                child, report = parent, dict(reason="invalid_pair" if ready else "insufficient_choices")
            else:
                label = "blind" if k.startswith("blind") else "open"
                learner = legacy if k == "old" else live
                selector = dict(answers[label if g > 1 else "open"][1])
                if k in ("fixed", "blind_fixed", "same_parent"):
                    selector = fixed
                elif k == "locked_weights":
                    selector.update(weights=fixed["weights"])
                elif k == "locked_gates":
                    selector.update(both=fixed["both"], minimum=fixed["minimum"])
                elif k in ("nonai", "robust", "old", "shared"):
                    selector = "records" if k == "robust" else "volume"
                bank = () if k in ("nonai", "robust", "old", "bank_only") else extra[label]
                child, report = learner.choose(parent, selector, bank, visible=g > 1 and label == "open")
            decisions[k], reports[k] = child, report
        steps.append(dict(generation=g, capacity=capacity, accepted=accepted, reports=reports,
                          parents={k: save(v) for k, v in paths.items()},
                          chosen={k: save(v) for k, v in decisions.items()}))
        if accepted:
            for k in history:
                advice, selector = answers[k if g > 1 else "open"]
                a, b = ("blind_fixed", "blind") if k == "blind" else ("fixed", "revised")
                history[k].append(dict(proposals=advice, selector=selector, fixed=reports[a], revised=reports[b]))
        paths = {k: decisions[k] for k in keys}
    return dict(stages=stages, fields=list(FIELDS), metrics=list(METRICS), system=digest(SYSTEM), calls=calls,
                bank=len(live.bank), old=legacy.capacity(), eligibility=live.capacity(), steps=steps, policies=policies)
