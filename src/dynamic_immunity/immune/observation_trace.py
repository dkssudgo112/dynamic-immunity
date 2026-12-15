"""Learn additive review evidence from bounded, strictly earlier event ages."""

from __future__ import annotations

import hashlib
import operator
from collections import Counter, defaultdict
from functools import lru_cache

from ..control.observation import FIELDS, TRACE_FIELDS, VOTE_FIELDS
from . import observer_model as model
from .program import Program, check

VISIBLE = FIELDS + VOTE_FIELDS + TRACE_FIELDS
MAX_RULES = 4
COMPARE = {"<": operator.lt, ">": operator.gt, "==": operator.eq}


def rules(spec):
    """Count both parts of an ensemble against the same observation budget."""
    return [*spec.get("anchor", {}).get("traces", []), *spec.get("traces", [])]


class Measurement:
    """Expose counts and relative ages only. Never reveal the evaluator's proof bit."""

    def __init__(self, code, *, ages_only=False):
        check(type(code) is str and 0 < len(code) <= 2000 and "#" not in code)
        program = Program(code, "observe")

        @lru_cache(maxsize=8192)
        def measure(values):
            check(len(values) == len(VISIBLE) and all(type(n) is int and 0 <= n <= 255 for n in values))
            output = program.run(values, fuel=model.FUEL).value
            check(len(output) == 1)
            return output[0]

        self.measure = measure
        self.code = code
        self.ages_only = ages_only
        for n in (0, 255):
            self((n,) * model.WITH_TRACE)

    def __call__(self, vector):
        check(len(vector) == model.WITH_TRACE)
        prefix = (0,) * model.WITH_REVIEWS if self.ages_only else vector[:model.WITH_REVIEWS]
        return self.measure((*prefix, *vector[model.WITH_FOLLOWUP:]))


def detector(rule):
    """Reconstruct a frozen decision. A calibrated program sees only the ages."""
    if "condition" not in rule:
        return Measurement(rule["code"])
    j, op, bound, above, split = rule["condition"]
    check(type(j) is int and 0 <= j < model.WITH_REVIEWS and op in COMPARE)
    check(type(above) is bool and all(type(v) is int and 0 <= v <= 255 for v in (bound, split)))
    measure = Measurement(rule["code"], ages_only=True)

    def decision(vector):
        return int(COMPARE[op](vector[j], bound) and (measure(vector) > split) == above)

    return decision


def learn(rows, measure, cut):
    """A zero output abstains. One normal example vetoes the entire matching cell."""
    check(type(cut) is int and 1 <= cut <= 10000)
    groups, categories = defaultdict(set), defaultdict(set)
    conflict = set()
    for group, category, _, label, _, vector in rows:
        cell = measure(vector)
        if not cell:
            continue
        if label:
            groups[cell].add(group)
            categories[cell].add(category)
        else:
            conflict.add(cell)
    supported = sorted(k for k in groups.keys() - conflict
                       if len(groups[k]) >= model.MIN_SUPPORT and len(categories[k]) >= 2)
    return {"code": measure.code, "cells": supported, "cut": cut}


def _anchors(fit):
    """Fit simple incident-only conditions on the original fields, without time features."""
    for j in range(model.WITH_REVIEWS):
        normal = {r[-1][j] for r in fit if not r[3]}
        check(normal)
        low, high = min(normal), max(normal)
        hits = Counter(r[-1][j] for r in fit if r[3])
        options = [("<", low), (">", high)]
        inside = [k for k in hits if low < k < high and k not in normal]
        if inside:
            options.append(("==", max(inside, key=lambda k: (hits[k], -k))))
        for op, bound in options:
            if sum(n for k, n in hits.items() if COMPARE[op](k, bound)) >= model.MIN_SUPPORT:
                yield j, op, bound


def calibrate(fit, dev, before, measure, cut):
    """Let the author invent a statistic. Fit boundaries locally and select on development."""
    check(measure.ages_only and type(cut) is int and 1 <= cut <= 10000)
    scores = [measure(r[-1]) for r in fit]
    quiet = [(r, measure(r[-1])) for r, p in zip(dev, before, strict=True) if p[0] < cut]
    best, condition = (0, 0), None
    for j, op, bound in _anchors(fit):
        accept = COMPARE[op]
        subset = [(r, t) for r, t in zip(fit, scores, strict=True) if accept(r[-1][j], bound)]
        values = sorted(v for _, v in subset)
        if values[0] == values[-1]:
            continue
        eligible = [(r, t) for r, t in quiet if accept(r[-1][j], bound)]
        for split in sorted({values[(len(values) - 1) * i // 4] for i in range(4)}):
            if split == values[-1]:
                continue
            for above in (False, True):
                support = [r for r, t in subset if (t > split) == above]
                groups = {r[0] for r in support}
                if len(groups) < model.MIN_SUPPORT or len({r[1] for r in support}) < 2:
                    continue
                matches = [r for r, t in eligible if (t > split) == above]
                if any(not r[3] for r in matches):
                    continue
                gain = len({r[0] for r in matches})
                if gain >= model.MIN_SUPPORT and (gain, len(groups)) > best:
                    best = gain, len(groups)
                    condition = [j, op, bound, above, split]
    if condition is None:
        return {"code": measure.code, "cut": cut, "cells": []}
    return {"code": measure.code, "cut": cut, "cells": [1], "condition": condition}


def contrasts(rows, measure=None, rule=None):
    """Separate distinguishing a fit pair from actually covering its incident side."""
    normal, incidents = [], defaultdict(set)
    match = detector(rule) if rule and rule["cells"] else None
    selected = set(rule["cells"]) if rule else set()
    missed = set()
    for _, _, _, y, _, x in rows:
        check(len(x) == model.WITH_TRACE)
        visible = tuple(x[:model.WITH_REVIEWS])
        value = measure(x) if measure else tuple(x[model.WITH_FOLLOWUP:])
        if y:
            incidents[visible].add(value)
            if rule and (match is None or match(x) not in selected):
                missed.add(visible)
        else:
            normal.append((visible, value))
    ambiguous = [(key, val) for key, val in normal if key in incidents]
    result = {"shared": len(ambiguous), "separated": sum(val not in incidents[key] for key, val in ambiguous)}
    if rule:
        # learn and calibrate veto every cell containing a fit normal.
        result["matched"] = sum(key not in missed for key, _ in ambiguous)
    return result


def validate(rows, before, after, rule):
    """Require new catches from distinct subjects for every independently frozen cell."""
    measure = detector(rule)
    found = defaultdict(set)
    for row, old, new in zip(rows, before, after, strict=True):
        if row[3] and old[0] < rule["cut"] <= new[0]:
            found[measure(row[-1])].add(row[0])
    return bool(rule["cells"]) and all(len(found[k]) >= model.MIN_SUPPORT for k in rule["cells"])


def trial(base, fit, dev, code, *, calibrated=False):
    """Lock the incumbent and threshold. Only the isolated fit set supplies labels to learn."""
    old, cut = base["model"], base["cut"]
    existing = rules(old)
    check(base.get("trace") and base.get("preserve_development") and len(existing) < MAX_RULES)
    check(all(entry["code"] != code for entry in existing))
    check(all(len(r[-1]) == model.WITH_TRACE for part in (fit, dev) for r in part))
    measure = Measurement(code, ages_only=calibrated)
    before = list(model.classify(dev, old))
    rule = calibrate(fit, dev, before, measure, cut) if calibrated else learn(fit, measure, cut)
    no_ages = (0,) * len(TRACE_FIELDS)
    changed = sum(measure(r[-1]) != measure((*r[-1][:model.WITH_FOLLOWUP], *no_ages)) for r in fit)
    candidate = {**old, "traces": [*old.get("traces", []), rule]}
    after = list(model.classify(dev, candidate))
    known = {r[1] for r in fit}
    delta = model.gate(before, after, cut, cut, new_context=[r[1] not in known for r in dev])
    covered = validate(dev, before, after, rule)
    delta["passed"] = delta["passed"] and covered and bool(changed)
    evidence = {**contrasts(fit, measure, rule), "supported": len(rule["cells"]), "covered": covered,
                "timing_effect": changed}
    return {"method": "trace", "model": candidate, "cut": cut, "dev": model.panels(after, cut),
            "dev_changes": delta, "trace_changes": evidence,
            "decision_digest": hashlib.sha256(bytes(r[0] >= cut for r in after)).hexdigest()}
