"""Separate timing ties with a second, disjoint measurement of prior context."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from itertools import groupby

from . import observer_model as model
from .program import check
from .review_gate import Confirmation

FIELDS = ("fit_subjects", "fit_categories", "conflicting_subjects", "dev_gain",
          "dev_categories", "dev_unseen", "dev_outside_largest", "fit_outside_largest",
          "fit_without_time", "dev_without_time", "normal_clearance", "dev_normal_clearance")


def sensor(source):
    """The second program cannot see the timing stream or the evaluator's bit."""
    observe = model.Sensor(source, reviews=True)
    check(observe.width == 1)
    return observe


def detector(rule, measure):
    check(measure.ages_only)
    window = rule["window"]
    check(type(window) is dict and set(window) in ({"time", "minimum"}, {"time", "minimum", "maximum"}))
    time, minimum = window["time"], window["minimum"]
    maximum = window.get("maximum", 255)
    floor = 0 if "maximum" in window else 1
    check(type(time) is int and 0 <= time <= 255)
    check(type(minimum) is int and type(maximum) is int and floor <= minimum <= maximum <= 255)
    context = sensor(rule["context"])
    confirm = None
    if "confirm" in rule:
        check("maximum" in window)
        confirm = Confirmation(rule["confirm"], directional=rule.get("directional", False),
                               preserve_incidents=rule.get("preserve_incidents", False))

    def match(vector):
        check(len(vector) == model.WITH_TRACE)
        return int(any(vector[model.WITH_FOLLOWUP:]) and measure(vector) == time
                   and minimum <= context(vector)[0] <= maximum and (confirm is None or confirm(vector)))

    return match


def _supported(rows):
    return len({r[0] for r in rows}) >= model.MIN_SUPPORT and len({r[1] for r in rows}) >= 2


def _outside(rows):
    """Remove a whole category. A subject observed elsewhere still counts once."""
    owners = defaultdict(set)
    for row in rows:
        owners[row[0]].add(row[1])
    exclusive = Counter(next(iter(cs)) for cs in owners.values() if len(cs) == 1)
    return len(owners) - max(exclusive.values(), default=0)


def _partition(rows, measure, context):
    by_time = defaultdict(list)
    for row in rows:
        x = row[-1]
        if any(x[model.WITH_FOLLOWUP:]):
            by_time[measure(x)].append((row, context(x)[0]))
    return by_time


def _without_time(bins):
    """How many normal rows could enter the same interval if their timing changed?"""
    scores = sorted(v for group in bins.values() for r, v in group if not r[3])
    return lambda lo, hi: bisect_right(scores, hi) - bisect_left(scores, lo)


def contrast_losses(fit, measure, source):
    """Explain why a distinguishable incident may still be outside every usable tail."""
    original = {r[-1][:model.WITH_REVIEWS] for r in fit if not r[3]}
    losses = dict(same_original=0, same_scores=0, below_normal=0, sparse_normals=0, above_normals=0)
    for group in _partition(fit, measure, sensor(source)).values():
        normal = [r for r, _ in group if not r[3]]
        identical = {r[-1][:model.WITH_REVIEWS] for r in normal}
        values = {v for r, v in group if not r[3]}
        supported = _supported(normal)
        floor = max(values, default=-1)
        for row, value in group:
            key = row[-1][:model.WITH_REVIEWS]
            if not row[3] or key not in original:
                continue
            if key in identical:
                losses["same_original"] += 1
            elif value in values:
                losses["same_scores"] += 1
            elif value < floor:
                losses["below_normal"] += 1
            elif not supported:
                losses["sparse_normals"] += 1
            else:
                losses["above_normals"] += 1
    return losses


def _intervals(group, normal, bands):
    """Fit boundaries from training only. An empty integer cell breaks a band."""
    values = sorted(v for r, v in group if r[3])
    if bands:
        eligible = sorted(set(values) - normal)
        for _, run in groupby(enumerate(eligible), key=lambda pair: pair[1] - pair[0]):
            points = [value for _, value in run]
            yield points[0], points[-1]
    else:
        # Preserve the original upper-tail learner, including repeated values.
        tail = values[bisect_right(values, max(normal)):]
        if len(tail) >= model.MIN_SUPPORT:
            for lo in sorted({tail[(len(tail) - 1) * i // 4] for i in range(5)}):
                yield lo, 255


def _distance(normal, lo, hi):
    return min(max(lo - v, v - hi, 0) for v in normal)


def _candidates(fit, measure, context, feedback, *, bands=False):
    from .observation_trace import _cross_support

    opposite = defaultdict(set)
    for row in fit:
        if not row[3]:
            opposite[row[-1][:model.WITH_REVIEWS]].add(row[1])
    bins = _partition(fit, measure, context)
    exposed = _without_time(bins)
    times = defaultdict(set)
    for t, group in bins.items():
        for _, value in group:
            times[value].add(t)
    for t, group in sorted(bins.items()):
        negatives = [r for r, _ in group if not r[3]]
        if not _supported(negatives):
            continue
        normal = {v for r, v in group if not r[3]}
        for lo, hi in _intervals(group, normal, bands):
            # Time must exclude at least one fit observation in this interval.
            if not any(times[v] and times[v] != {t} for v in range(lo, hi + 1)):
                continue
            feedback["fit_windows"] += 1
            hits = [(r, v) for r, v in group if lo <= v <= hi]
            outside = _outside([r for r, _ in hits])
            cats = {r[1] for r, _ in hits}
            evidence = [(r[0], r[1], v, r[-1][:model.WITH_REVIEWS]) for r, v in hits]
            mixed = {who for who, _, _, x in evidence if x in opposite}
            # Timing ties have both labels by construction. If any recovered
            # example ALSO collides on every old input, its context score
            # must be bracketed without its own category.
            if (len(cats) < 3 or outside < model.MIN_SUPPORT
                    or (mixed and not _cross_support(evidence, opposite)["passed"])):
                feedback["dependent_windows"] += 1
                continue
            key = (t, lo, hi) if bands else (t, lo)
            yield key, (len({r[0] for r, _ in hits}), len(cats), len(mixed), outside,
                        exposed(lo, hi), _distance(normal, lo, hi))


def options(fit, dev, before, measure, context, cut, feedback, *, bands=False):
    """Veto on development. Never recalculate a threshold around a false alert."""
    check(measure.ages_only and type(cut) is int and 1 <= cut <= 10000)
    feedback.update(fit_windows=0, dependent_windows=0, unsafe_windows=0, untested_windows=0, eligible_windows=0)
    candidates = dict(_candidates(fit, measure, context, feedback, bands=bands))
    if not candidates:
        return
    known = {r[1] for r in fit}
    quiet = (r for r, old in zip(dev, before, strict=True) if old[0] < cut)
    bins = _partition(quiet, measure, context)
    exposed = _without_time(bins)
    for key, stats in candidates.items():
        time, lo, hi = key if bands else (*key, 255)
        group = bins[time]
        normal = [(r, v) for r, v in group if not r[3]]
        if any(lo <= v <= hi for _, v in normal):
            feedback["unsafe_windows"] += 1
            continue
        if not _supported([r for r, _ in normal]):
            feedback["untested_windows"] += 1
            continue
        hits = [r for r, v in group if lo <= v <= hi]
        if not _supported(hits):
            continue
        categories = defaultdict(set)
        for r in hits:
            categories[r[1]].add(r[0])
        gain = len({r[0] for r in hits})
        extra = (gain, len(categories), len({r[0] for r in hits if r[1] not in known}),
                 gain - max(map(len, categories.values())))
        feedback["eligible_windows"] += 1
        yield key, (*stats[:3], *extra, *stats[3:5], exposed(lo, hi),
                    stats[5], _distance((v for _, v in normal), lo, hi))


def calibrate(fit, dev, before, measure, source, cut, rank, feedback, *, abstain=False, bands=False):
    choices = options(fit, dev, before, measure, sensor(source), cut, feedback, bands=bands)
    best = max(choices, key=lambda item: (rank(item[1]), item[1][3], item[1][2]), default=None)
    rule = {"code": measure.code, "cut": cut, "cells": []}
    if best and abstain and rank(best[1]) == 0:
        # A tie on zero otherwise goes to the largest gain, even when
        # the author deliberately gave every available option a veto.
        feedback["abstained"] = True
    elif best:
        key, stats = best
        feedback["selected"] = dict(zip(FIELDS, stats, strict=True))
        window = {"time": key[0], "minimum": key[1]}
        if bands:
            window["maximum"] = key[2]
        rule.update(cells=[1], context=source, window=window)
    return rule


def outside_support(fit, rule, measure):
    """Recheck the frozen threshold independently of the ranking function."""
    match = detector(rule, measure)
    hits = [r for r in fit if match(r[-1])]
    context = sensor(rule["context"])
    normal = {r[-1][:model.WITH_REVIEWS] for r in fit if not r[3]}
    passed = bool(hits) and all(r[3] for r in hits) and len({r[1] for r in hits}) >= 3
    remaining = _outside(hits)
    passed = passed and remaining >= model.MIN_SUPPORT
    if not passed:
        return {"outside": remaining, "passed": False}
    by_category = defaultdict(list)
    for r in hits:
        by_category[r[1]].append(context(r[-1])[0])
    lowest = sorted(by_category, key=lambda c: min(by_category[c]))[:2]
    highest = sorted(by_category, key=lambda c: max(by_category[c]), reverse=True)[:2]
    low = [(c, min(by_category[c])) for c in lowest]
    high = [(c, max(by_category[c])) for c in highest]
    for r in hits:
        if r[-1][:model.WITH_REVIEWS] not in normal:
            continue
        value = context(r[-1])[0]
        if not (any(c != r[1] and v <= value for c, v in low) and any(c != r[1] and v >= value for c, v in high)):
            return {"outside": remaining, "passed": False}
    return {"outside": remaining, "passed": passed}
