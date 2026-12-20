"""Boundaries, independent witnesses and fail-closed context/timing selection."""

import json
import unittest

from dynamic_immunity.immune import context_window, observation_trace as trace, observer, research_lab
from dynamic_immunity.immune import observer_model as model
from dynamic_immunity.immune.program import Invalid

TIME = "def observe(counts):\n    return [counts[31]]"
CONTEXT = "def observe(counts):\n    return [counts[0]]"
GAIN = "def rank(counts):\n    return [counts[3]]"
STABLE = "def rank(counts):\n    return [(counts[8]+counts[9]==0)*counts[3]]"


def row(i, label, value, age=4, proof=0):
    x = (value,) + (0,) * 30 + (proof, age) + (0,) * 23
    return i, str(i % 3), "s", label, 0, x


def sample():
    return [row(i, 1, 7) for i in range(9)] + [row(i, 0, 3) for i in range(10, 18)]


def run(fit, dev, *, rank=GAIN, abstain=True):
    base = {"model": {"code": model.ZERO, "priors": {}, "trees": [-1.0]},
            "cut": 6000, "preserve_development": True, "trace": True}
    return trace.trial(base, fit, dev, TIME, calibrated=True, window_rank=rank,
                       cross_category=True, contexts=[CONTEXT], abstain=abstain)


class ContextWindows(unittest.TestCase):
    def test_same_time_opposite_labels_and_same_input_other_time_both_matter(self):
        fit = sample() + [row(19, 0, 7, age=6)]
        dev = sample() + [row(20, 0, 8, age=5)]
        result = run(fit, dev)
        self.assertTrue(result["dev_changes"]["passed"])
        self.assertEqual(result["trace_changes"]["matched"], 1)
        metrics = result["trace_changes"]["selected"]
        self.assertEqual((metrics["fit_without_time"], metrics["dev_without_time"]), (1, 1))
        self.assertEqual(metrics["conflicting_subjects"], 9)
        self.assertEqual(metrics["fit_outside_largest"], 6)
        rule, = result["model"]["traces"]
        self.assertEqual(rule["window"], {"time": 4, "minimum": 7})
        op = trace.detector(json.loads(json.dumps(rule)))
        for age, value, expected in [(4, 7, 1), (4, 6, 0), (6, 7, 0), (0, 9, 0), (4, 255, 1)]:
            for bit in (0, 1):
                self.assertEqual(op(row(0, 1, value, age, bit)[-1]), expected)
        self.assertTrue(trace.normal_conflict(rule, [row(21, 0, 8)[-1]]))
        self.assertFalse(trace.normal_conflict(rule, [row(21, 0, 8, age=6)[-1]]))

    def test_timing_must_exclude_something_and_negatives_must_cover_both_periods(self):
        fit = sample() + [row(19, 1, 8, age=6)]
        self.assertTrue(run(fit, sample())["dev_changes"]["passed"])
        for train, dev in ((sample(), sample()), (fit[:12] + fit[-1:], sample()), (fit, sample()[:13]),
                           (fit, sample()[:9] + [row(i * 3, 0, 3) for i in range(10, 17)]),
                           (fit, sample()[:9] + [row(80, 0, 2)] * 8),
                           (fit, sample() + [row(20, 0, 7)]), (fit + [row(20, 0, 7)], sample())):
            self.assertFalse(run(train, dev)["dev_changes"]["passed"])

    def test_identifying_a_conflict_does_not_imply_a_supported_threshold(self):
        fit = sample() + [row(19, 0, 7, age=6)]
        metrics = run(fit, sample())["trace_changes"]["contrasts"]
        self.assertEqual(metrics["above_normals"], 9)
        cases = [row(30, 1, 7, age=6), row(31, 1, 3, age=8), row(32, 1, 3, age=6)]
        # The last incident differs in an original field hidden by the context score.
        x = (7, 1) + (0,) * 30
        for i, label in enumerate((1, 0)):
            cases.append((33 + i, "c", "s", label, 0, (*x, 6 + i, *(0,) * 23)))
        result = context_window.contrast_losses(fit + cases, trace.Measurement(TIME, ages_only=True), CONTEXT)
        self.assertEqual(result, {"same_original": 1, "same_scores": 1, "below_normal": 1,
                                  "sparse_normals": 1, "above_normals": 9})

    def test_zero_rank_can_abstain_instead_of_selecting_the_largest_loss(self):
        fit = sample() + [row(19, 0, 7, age=6)]
        self.assertTrue(run(fit, sample(), rank=STABLE, abstain=False)["dev_changes"]["passed"])
        result = run(fit, sample(), rank=STABLE)
        self.assertFalse(result["dev_changes"]["passed"])
        self.assertTrue(result["trace_changes"]["abstained"])
        self.assertEqual(result["model"]["traces"][0]["cells"], [])
        clean = sample() + [row(19, 1, 7, age=6)]
        self.assertTrue(run(clean, sample(), rank=STABLE)["dev_changes"]["passed"])
        self.assertFalse(run(clean, sample() + [row(21, 0, 7, age=6)], rank=STABLE)["dev_changes"]["passed"])

    def test_outside_support_rechecks_the_actual_gate_and_brackets_old_conflicts(self):
        fit = sample() + [row(19, 0, 7, age=6)]
        rule, = run(fit, sample())["model"]["traces"]
        for extra in ([row(20, 0, 7)], [row(21, 1, 8), row(22, 0, 8, age=5)]):
            self.assertFalse(trace.outside_support(fit + extra, rule)["passed"])
            self.assertFalse(run(fit + extra, sample())["dev_changes"]["passed"])
        self.assertFalse(run(fit[3:], sample())["dev_changes"]["passed"])
        duplicate = [(1, *r[1:]) if r[3] else r for r in fit]
        self.assertFalse(run(duplicate, sample())["dev_changes"]["passed"])
        self.assertEqual(context_window._outside([row(i, 1, 7) for i in range(9)] + [(0, *row(1, 1, 7)[1:])]), 6)

    def test_context_cannot_access_age_proof_or_extra_output(self):
        for code in (TIME, "def observe(counts):\n    return [counts[32]]", "def observe(counts):\n    return [0, 1]"):
            self.assertRaises(Invalid, context_window.sensor, code)
        rule = {"context": CONTEXT, "code": TIME, "cells": [1], "cut": 6000}
        self.assertRaises(Invalid, trace.detector, rule)
        for window in (None, [], [0, 1, 2, 3], {"time": 0, "minimum": 0}, {"time": True, "minimum": 1},
                       {"time": 256, "minimum": 2}, {"time": 6, "minimum": 1, "extra": 4}):
            self.assertRaises(Invalid, trace.detector, dict(rule, window=window))

    def test_candidates_are_bound_to_both_programs_and_the_abstention_choice(self):
        base = dict(name="joint", topic="sequence", hypothesis="separate time ties", concepts=["device"],
                    code=TIME, trace=True, calibrate=True, cross_category=True, window_rank=GAIN)
        one = dict(base, contexts=[CONTEXT])
        pair = dict(base, alternatives=[TIME], contexts=[model.ZERO, CONTEXT])
        labs = (base, one, pair, dict(one, abstain=True), dict(pair, contexts=[CONTEXT, model.ZERO]))
        for plan in labs:
            observer.validate(plan)
        self.assertEqual(len({research_lab._identity(dict(proposal=p, pipeline=[], sample=None)) for p in labs}), 5)
        self.assertEqual(trace.units(pair), 4)
        for bad in (dict(one, abstain=1), dict(base, abstain=True), dict(one, contexts=[]),
                    dict(pair, contexts=[CONTEXT]), dict(pair, contexts=[CONTEXT] * 2),
                    dict(one, contexts=[TIME]), {k: v for k, v in one.items() if k != "cross_category"}):
            self.assertRaises(Invalid, observer.validate, bad)
