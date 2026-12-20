"""Learn additive review evidence from bounded, strictly earlier event ages."""

from __future__ import annotations

import hashlib
import operator
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import groupby

from ..control.observation import FIELDS, TRACE_FIELDS, VOTE_FIELDS
from . import context_window, review_gate
from . import observer_model as model
from .program import Program, check

VISIBLE = FIELDS + VOTE_FIELDS + TRACE_FIELDS
MAX_RULES = 4
COMPARE = {"<": operator.lt, ">": operator.gt, "==": operator.eq}
WINDOW_FIELDS = ("fit_subjects", "fit_categories", "conflicting_subjects", "dev_gain",
                 "dev_categories", "dev_unseen", "dev_outside_largest")
CROSS_FIELDS = WINDOW_FIELDS + ("fit_outside_largest", "conflict_categories", "repeated_conflicts",
                                "normal_clearance", "dev_normal_clearance")


def rules(spec):
    """Count both parts of an ensemble against the same observation budget."""
    return [*spec.get("anchor", {}).get("traces", []), *spec.get("traces", [])]


def units(proposal):
    """Charge separately for every timing and context program considered."""
    return (1 + len(proposal.get("alternatives", ())) + len(proposal.get("contexts", ()))
            + len(proposal.get("confirmations", ())))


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
    """Reconstruct a frozen decision. Timing and context have disjoint inputs."""
    check("context" not in rule or "window" in rule)
    check("confirm" not in rule or "context" in rule)
    check("directional" not in rule or (rule["directional"] is True and "confirm" in rule))
    check("preserve_incidents" not in rule or (rule["preserve_incidents"] is True and rule.get("directional")))
    if "window" in rule:
        check("condition" not in rule and rule["cells"] == [1])
        if "context" in rule:
            return context_window.detector(rule, Measurement(rule["code"], ages_only=True))
        window = rule["window"]
        check(type(window) is list and len(window) == 4 and all(type(n) is int and 0 <= n <= 255 for n in window))
        j, value, low, high = window
        check(j < model.WITH_REVIEWS and low <= high)
        measure = Measurement(rule["code"], ages_only=True)

        def in_window(vector):
            check(len(vector) == model.WITH_TRACE)
            return int(vector[j] == value and any(vector[model.WITH_FOLLOWUP:]) and low <= measure(vector) <= high)

        return in_window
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


def window_ranker(source, *, cross_category=False):
    """The learned ranking can choose between admissible windows, never relax a veto."""
    check(type(source) is str and 0 < len(source) <= 1600 and "#" not in source)
    program = Program(source, "rank")

    def rank(counts):
        return program.run(tuple(min(n, 255) for n in counts), fuel=model.FUEL).value[0]

    for n in (0, 255):
        rank((n,) * len(CROSS_FIELDS if cross_category else WINDOW_FIELDS))
    return rank


def _windows(fit, values):
    """Each normal value cuts the line. Never extend past the last observed incident."""
    normals = {r[-1][:model.WITH_REVIEWS] for r in fit if not r[3]}
    conflicts = {r[-1][:model.WITH_REVIEWS] for r in fit if r[3]} & normals
    # Only examine fields implicated in a full-input collision. The hidden
    # follow-up bit is neither a candidate feature nor part of the key.
    for j in range(model.WITH_REVIEWS):
        keys = {x[j] for x in conflicts}
        buckets = defaultdict(lambda: defaultdict(list))
        for row, score in zip(fit, values, strict=True):
            x = row[-1]
            if x[j] in keys and any(x[model.WITH_FOLLOWUP:]):
                buckets[x[j]][score].append(row)
        for value, bins in sorted(buckets.items()):
            for pure, run in groupby(sorted(bins), key=lambda t: all(r[3] for r in bins[t])):
                if not pure:
                    continue
                points = list(run)
                rows = [r for t in points for r in bins[t]]
                subjects = {r[0] for r in rows}
                categories = {r[1] for r in rows}
                mixed = {r[0] for r in rows if r[-1][:model.WITH_REVIEWS] in conflicts}
                if mixed and len(subjects) >= model.MIN_SUPPORT and len(categories) >= 2:
                    yield (j, value, points[0], points[-1]), (len(subjects), len(categories), len(mixed))


def window_options(fit, dev, before, measure, cut, feedback, *, cross_category=False):
    """Fit boundaries without development labels, then veto unsafe or unsupported additions."""
    check(measure.ages_only and type(cut) is int and 1 <= cut <= 10000)
    values = [measure(r[-1]) for r in fit]
    support = dict(_windows(fit, values))
    # For a given field and value, the fitted intervals are disjoint.
    index = defaultdict(dict)
    for window in support:
        j, value, low, high = window
        for t in range(low, high + 1):
            index[j][value, t] = window
    matches = defaultdict(list)
    veto = set()
    dev_normals = defaultdict(set)
    for i, (row, old) in enumerate(zip(dev, before, strict=True)):
        x = row[-1]
        if old[0] >= cut or not any(x[model.WITH_FOLLOWUP:]):
            continue
        score = measure(x)
        for j, lookup in index.items():
            if cross_category and not row[3]:
                dev_normals[j, x[j]].add(score)
            key = lookup.get((x[j], score))
            if key is not None:
                if row[3]:
                    matches[key].append(i)
                else:
                    veto.add(key)
    known = {r[1] for r in fit}
    feedback.update(fit_windows=len(support), unsafe_windows=len(veto), eligible_windows=0)
    if cross_category:
        feedback.update(dependent_windows=0, single_conflict_category=0)
        evidence = defaultdict(list)
        normals = defaultdict(set)
        opposite = defaultdict(set)
        for (who, category, _, label, _, x), score in zip(fit, values, strict=True):
            if not label:
                opposite[x[:model.WITH_REVIEWS]].add(category)
            if not any(x[model.WITH_FOLLOWUP:]):
                continue
            for j, lookup in index.items():
                if not label:
                    normals[j, x[j]].add(score)
                elif (key := lookup.get((x[j], score))) is not None:
                    evidence[key].append((who, category, score, x[:model.WITH_REVIEWS]))
    for key, stats in support.items():
        if key in veto:
            continue
        hits = matches[key]
        subjects = {dev[i][0] for i in hits}
        categories = defaultdict(set)
        fresh = set()
        for i in hits:
            who, category = dev[i][:2]
            categories[category].add(who)
            if category not in known:
                fresh.add(who)
        if len(subjects) >= model.MIN_SUPPORT and len(categories) >= 2:
            if cross_category:
                detail = _cross_support(evidence[key], opposite)
                if not detail["passed"]:
                    feedback["dependent_windows"] += 1
                    continue
                feedback["single_conflict_category"] += int(detail["categories"] == 1)
                j, value, lo, hi = key
                stats = (*stats, detail["outside"], detail["categories"], detail["repeated"],
                         _clearance(normals[j, value], lo, hi), _clearance(dev_normals[j, value], lo, hi))
            feedback["eligible_windows"] += 1
            rest = len(subjects) - max(map(len, categories.values()))
            yield key, (*stats[:3], len(subjects), len(categories), len(fresh), rest, *stats[3:])


def _clearance(normals, lo, hi):
    # Zero means no negative reference. An unobserved region is not a wide margin.
    return min((max(lo - t, t - hi, 0) for t in normals), default=0)


def _cross_support(evidence, opposite):
    """Withhold the recovering category from *both* sides of a contrast.

    A second category supplies a surviving contrast only when its matching
    normal is still present. This is a local certificate in one interval,
    not a claim about what a full refit would select.
    """
    categories = defaultdict(list)
    owners = defaultdict(set)
    mixed = defaultdict(list)
    indispensable = None
    for who, cat, value, key in evidence:
        categories[cat].append(value)
        owners[who].add(cat)
        if key in opposite:
            mixed[cat].append(value)
            # Removing the incident category or the only normal category
            # destroys this pair. Intersect to find removals that destroy all.
            required = {cat}
            if len(opposite[key]) == 1:
                required.update(opposite[key])
            indispensable = required if indispensable is None else indispensable & required
    if not mixed or len(categories) < 3:
        return {"passed": False}
    unique = Counter(next(iter(cats)) for cats in owners.values() if len(cats) == 1)
    # Only the two most extreme categories per side are needed after any one deletion.
    low = sorted(((min(ts), c) for c, ts in categories.items()), key=operator.itemgetter(0))[:2]
    high = sorted(((max(ts), c) for c, ts in categories.items()), key=operator.itemgetter(0), reverse=True)[:2]
    for category, scores in mixed.items():
        if len(owners) - unique[category] < model.MIN_SUPPORT:
            return {"passed": False}
        lo = next(t for t, c in low if c != category)
        hi = next(t for t, c in high if c != category)
        if min(scores) < lo or max(scores) > hi:
            return {"passed": False}
    repeated = sum(len(scores) for cat, scores in mixed.items() if cat not in indispensable)
    outside = len(owners) - max(unique.values(), default=0)
    return {"passed": True, "outside": outside, "categories": len(mixed), "repeated": repeated}


def calibrate_window(fit, dev, before, measure, cut, source, feedback, *, cross_category=False):
    rank = window_ranker(source, cross_category=cross_category)
    options = window_options(fit, dev, before, measure, cut, feedback, cross_category=cross_category)
    best = max(options, key=lambda item: (rank(item[1]), item[1][3], item[1][2]), default=None)
    rule = {"code": measure.code, "cut": cut, "cells": []}
    if best is not None:
        window, stats = best
        fields = CROSS_FIELDS if cross_category else WINDOW_FIELDS
        feedback["selected"] = dict(zip(fields, stats, strict=True))
        rule.update(window=list(window), cells=[1])
    return rule


def select_measurement(fit, dev, before, codes, cut, source, feedback, *, contexts=(), abstain=False, bands=False,
                       confirmations=(), confirmation_rank=None, directional=False):
    """Rank up to four predeclared measurements on the same development decisions."""
    check(1 <= len(codes) <= MAX_RULES and (not contexts or len(contexts) == len(codes)))
    check(type(abstain) is bool and (not abstain or contexts))
    check(type(bands) is bool and (not bands or contexts))
    check(bool(confirmations) == (confirmation_rank is not None) and (not confirmations or bands))
    check(type(directional) is bool and (not directional or confirmations))
    check(len(set(zip(codes, contexts, strict=True) if contexts else codes)) == len(codes))
    rank = window_ranker(source, cross_category=True)
    candidates = []
    reports = {}
    for i, code in enumerate(codes):
        evidence = {}
        measure = Measurement(code, ages_only=True)
        if contexts:
            rule = context_window.calibrate(fit, dev, before, measure, contexts[i], cut, rank, evidence,
                                            abstain=abstain, bands=bands)
            evidence["contrasts"] = context_window.contrast_losses(fit, measure, contexts[i])
        else:
            rule = calibrate_window(fit, dev, before, measure, cut, source, evidence, cross_category=True)
        selected = evidence.get("selected")
        if selected:
            metrics = tuple(selected[k] for k in (context_window.FIELDS if contexts else CROSS_FIELDS))
            order = (rank(metrics), selected["dev_gain"], selected["conflicting_subjects"])
        else:
            order = (-1, 0, 0)
        reports[str(i)] = evidence
        candidates.append((order, measure, rule, evidence))
    _, winner, rule, evidence = max(candidates, key=lambda option: option[0])
    feedback.update(evidence, comparisons=reports)
    if confirmations and rule["cells"]:
        # Learn a veto on the winner only. Never search for a more convenient
        # measurement after a confirmation failed its independent constraints.
        study = review_gate.Study([rule], fit, dev, before, directional=directional, preserve_incidents=directional)
        details = {}
        confirm = study.select(confirmations, confirmation_rank, details)
        feedback["confirmation"] = details
        if confirm is None:
            rule = {"code": winner.code, "cut": cut, "cells": []}
        else:
            rule = dict(rule, confirm=confirm)
            if directional:
                rule.update(directional=True, preserve_incidents=True)
    return winner, rule


def normal_conflict(rule, controls):
    """Repeat observations can disprove a frozen window, never increase its support."""
    match = detector(rule)
    return any(match(tuple(x)) in rule["cells"] for x in controls)


def recovery_check(fit, dev, before, proposal, rule):
    """Can the same selection procedure recover its largest mixed category without it?

    Keep the incumbent, observed histories and proposal fixed. Remove both
    labels of the category from fitting and development. This refit can only
    veto the frozen winner, never supply an alternative for deployment.
    """
    check(proposal.get("bands") is True and "maximum" in rule["window"])
    old = detector(rule)
    normal = {row[-1][:model.WITH_REVIEWS] for row in fit if not row[3]}
    cases = defaultdict(list)
    for row in fit:
        if row[3] and row[-1][:model.WITH_REVIEWS] in normal and old(row[-1]):
            cases[row[1]].append(row)
    if not cases:
        return {"required": False, "passed": True}
    # Ties follow the order of first occurrence, not category identifiers.
    category = max(cases, key=lambda k: len({r[0] for r in cases[k]}))
    training = [row for row in fit if row[1] != category]
    rows, prior = [], []
    for row, score in zip(dev, before, strict=True):
        if row[1] != category:
            rows.append(row)
            prior.append(score)
    codes = (proposal["code"], *proposal.get("alternatives", ()))
    _, selected = select_measurement(training, rows, prior, codes, rule["cut"], proposal["window_rank"], {},
                                    contexts=proposal["contexts"], abstain=proposal.get("abstain", False),
                                    bands=True, confirmations=proposal.get("confirmations", ()),
                                    confirmation_rank=proposal.get("confirmation_rank"),
                                    directional=proposal.get("directional", False))
    op = detector(selected) if selected["cells"] else None
    lost = {r[0] for r in cases[category] if op is None or not op(r[-1])}
    errors = {r[0] for r in fit if r[1] == category and not r[3] and op and op(r[-1])}
    return {"required": True, "subjects": len({r[0] for r in cases[category]}),
            "lost": len(lost), "normal_hits": len(errors), "passed": not (lost or errors)}


def conflicting_alerts(rows, before, after, rule):
    """Local attribution only. Examine the extra alerts from this one frozen window."""
    check("window" in rule)
    measure = Measurement(rule["code"], ages_only=True)
    context = context_window.sensor(rule["context"]) if "context" in rule else None
    normal_scores, normal_inputs, incidents = set(), set(), []
    for row, old, new in zip(rows, before, after, strict=True):
        if old[0] < rule["cut"] <= new[0]:
            x = row[-1]
            visible = (*x[:model.WITH_REVIEWS], *x[model.WITH_FOLLOWUP:])
            score = (measure(x), context(x)[0]) if context else measure(x)
            if row[3]:
                incidents.append((score, visible))
            else:
                normal_scores.add(score)
                normal_inputs.add(visible)
    return {
        "shared_score": sum(score in normal_scores for score, _ in incidents),
        "shared_input": sum(visible in normal_inputs for _, visible in incidents),
    }


def outside_support(fit, rule):
    """Do other categories still bracket each recovered conflict in the frozen interval?

    This is a necessary support check, not retraining or a new evaluation split.
    A single additional category must not corroborate its own evidence.
    """
    measure = Measurement(rule["code"], ages_only=True)
    if "context" in rule:
        return context_window.outside_support(fit, rule, measure)
    j, value, low, high = rule["window"]
    normal = {r[-1][:model.WITH_REVIEWS] for r in fit if not r[3]}
    evidence, mixed = [], defaultdict(list)
    for subject, category, _, label, _, x in fit:
        if not label or x[j] != value or not any(x[model.WITH_FOLLOWUP:]):
            continue
        score = measure(x)
        if low <= score <= high:
            evidence.append((subject, category, score))
            if x[:model.WITH_REVIEWS] in normal:
                mixed[category].append(score)
    supported = total = 0
    for category, scores in mixed.items():
        total += len(scores)
        other = [(who, cat, t) for who, cat, t in evidence if cat != category]
        if len({r[0] for r in other}) < model.MIN_SUPPORT or len({r[1] for r in other}) < 2:
            continue
        lower, upper = min(r[2] for r in other), max(r[2] for r in other)
        supported += sum(lower <= t <= upper for t in scores)
    return {"supported": supported, "unsupported": total - supported, "passed": bool(total and supported == total)}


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
    categories = set()
    for row, old, new in zip(rows, before, after, strict=True):
        if row[3] and old[0] < rule["cut"] <= new[0]:
            cell = measure(row[-1])
            found[cell].add(row[0])
            if cell in rule["cells"]:
                categories.add(row[1])
    if "window" in rule and len(categories) < 2:
        return False
    return bool(rule["cells"]) and all(len(found[k]) >= model.MIN_SUPPORT for k in rule["cells"])


def trial(base, fit, dev, code, *, calibrated=False, window_rank=None, cross_category=False,
          alternatives=(), contexts=(), abstain=False, bands=False, confirmations=(), confirmation_rank=None,
          directional=False):
    """Lock the incumbent and threshold. Only the isolated fit set supplies labels to learn."""
    old, cut = base["model"], base["cut"]
    existing = rules(old)
    check(base.get("trace") and base.get("preserve_development") and len(existing) < MAX_RULES)
    codes = (code, *alternatives)
    if contexts:
        check(len(codes) == len(contexts))
        seen = {(entry["code"], entry.get("context")) for entry in existing}
        check(not seen.intersection(zip(codes, contexts, strict=True)))
    else:
        check(all(entry["code"] not in codes for entry in existing))
    check(all(len(r[-1]) == model.WITH_TRACE for part in (fit, dev) for r in part))
    before = list(model.classify(dev, old))
    feedback = {}
    check(not cross_category or (calibrated and window_rank is not None))
    check(not (alternatives or contexts) or cross_category)
    check(not (abstain or bands) or contexts)
    check(not (confirmations or confirmation_rank is not None or directional) or bands)
    if alternatives or contexts:
        measure, rule = select_measurement(fit, dev, before, codes, cut, window_rank, feedback,
                                          contexts=contexts, abstain=abstain, bands=bands,
                                          confirmations=confirmations, confirmation_rank=confirmation_rank,
                                          directional=directional)
    else:
        measure = Measurement(code, ages_only=calibrated)
        if window_rank is not None:
            rule = calibrate_window(fit, dev, before, measure, cut, window_rank, feedback, cross_category=cross_category)
        else:
            rule = calibrate(fit, dev, before, measure, cut) if calibrated else learn(fit, measure, cut)
    no_ages = (0,) * len(TRACE_FIELDS)
    changed = sum(measure(r[-1]) != measure((*r[-1][:model.WITH_FOLLOWUP], *no_ages)) for r in fit)
    candidate = {**old, "traces": [*old.get("traces", []), rule]}
    after = list(model.classify(dev, candidate))
    known = {r[1] for r in fit}
    delta = model.gate(before, after, cut, cut, new_context=[r[1] not in known for r in dev])
    covered = validate(dev, before, after, rule)
    delta["passed"] = delta["passed"] and covered and bool(changed)
    if "window" in rule:
        feedback["outside_category"] = outside_support(fit, rule)
        delta["passed"] = delta["passed"] and feedback["outside_category"]["passed"]
    evidence = {**contrasts(fit, measure, rule), **feedback, "supported": len(rule["cells"]), "covered": covered,
                "timing_effect": changed}
    return {"method": "trace", "model": candidate, "cut": cut, "dev": model.panels(after, cut),
            "dev_changes": delta, "trace_changes": evidence,
            "decision_digest": hashlib.sha256(bytes(r[0] >= cut for r in after)).hexdigest()}
