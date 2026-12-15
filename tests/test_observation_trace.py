"""Temporal observation evidence, disjoint histories and additive-only predictions."""

import json
import unittest

from dynamic_immunity.control import observation as events
from dynamic_immunity.immune import observation_trace as trace, observer, observer_model as model
from dynamic_immunity.immune.program import Invalid


AGE = "def observe(counts):\n    return [counts[31]]"
FIRST = "def observe(counts):\n    return [counts[31] == 1]"


def vector(age, value=1, proof=0):
    return (value,) + (0,) * 24 + (2, 0, 2, 0, 5, 3, proof, age) + (0,) * 23


def row(i, y, age, value=1):
    return i, "a" if i % 2 else "b", "s", y, 0, vector(age, value)


def base():
    return {"model": {"code": model.ZERO, "priors": {}, "trees": [-1.0]},
            "cut": 6000, "preserve_development": True, "trace": True}


class Traces(unittest.TestCase):
    def test_clipping_expiry_simultaneous_exclusion_and_padding(self):
        now = events.HORIZON + 3000
        a = [(now - offset, "private") for offset in (-5, 0, 2, 2, 600, events.HORIZON, events.HORIZON + 1)]
        b = [(now - offset, "other") for offset in range(1, 30)]
        x = events.trace_ages(now, a, b)
        self.assertEqual(x, (2, 2, 255, 255) + (0,) * 8 + tuple(range(1, 13)))
        self.assertEqual(events.trace_ages(now, [], []), (0,) * 24)

    def test_existing_programs_never_receive_ages_or_evaluator_bit(self):
        x = vector(9, proof=1)
        last = "def observe(counts):\n    return [len(counts), counts[len(counts)-1]]"
        self.assertEqual(model.Sensor(last)(x), (25, 0))
        self.assertEqual(model.Sensor(last, reviews=True)(x), (31, 3))
        self.assertEqual(trace.Measurement(AGE)(x), 9)
        self.assertEqual(trace.Measurement(AGE)(vector(9, proof=0)), 9)
        self.assertEqual(trace.Measurement("def observe(counts):\n    return [counts[0]]", ages_only=True)(x), 0)
        self.assertTrue(model._corroborated(x, followup=True))
        self.assertFalse(model._corroborated(vector(9), followup=True))
        self.assertRaises(Invalid, trace.Measurement(AGE), x[:32])
        self.assertNotIn("fact_followup", trace.VISIBLE)

    def test_measurement_is_bounded_and_cannot_read_labels(self):
        for expr in ("[open(1)]", "[counts[55]]", "[256]", "[1, 2]", "[-1]"):
            self.assertRaises(Invalid, trace.Measurement, "def observe(counts):\n    return " + expr)
        self.assertRaises(Invalid, trace.Measurement,
                          "def observe(counts):\n    while 1:\n        x=1\n    return [0]")

    def test_one_conflicting_group_or_repeated_group_cannot_support_a_cell(self):
        obs = trace.Measurement(AGE)
        fit = [row(i, 1, 7) for i in range(6)]
        for bad in (fit + [row(12, 0, 7)], fit[:2] * 3, [row(i * 2, 1, 7) for i in range(8)]):
            self.assertEqual(trace.learn(bad, obs, 6000)["cells"], [])
        self.assertEqual(trace.learn(fit, obs, 6000)["cells"], [7])
        self.assertEqual(trace.contrasts(fit + [row(9, 0, 3), row(10, 0, 7)], obs),
                         {"shared": 2, "separated": 1})

    def test_distinct_ages_are_not_a_detection_when_support_is_missing(self):
        obs = trace.Measurement(AGE)
        fit = [row(i, 1, 7) for i in range(6)] + [row(9, 0, 3)]
        self.assertEqual(trace.contrasts(fit, obs, trace.learn(fit, obs, 6000)),
                         {"shared": 1, "separated": 1, "matched": 1})
        fit.append(row(10, 1, 8))
        self.assertEqual(trace.contrasts(fit, obs, trace.learn(fit, obs, 6000)),
                         {"shared": 1, "separated": 1, "matched": 0})

    def test_only_new_hits_count_with_enough_support_for_every_output(self):
        fit = [row(i, 1, 1 + (i // 6)) for i in range(12)] + [row(50, 0, 0)]
        dev = [row(i, 1, 1 + (i // 6)) for i in range(10)] + [row(i, 0, 0) for i in range(12, 19)]
        first = trace.trial(base(), fit, dev, AGE)
        self.assertEqual(first["dev_changes"]["gained"], 10)
        self.assertFalse(first["dev_changes"]["passed"])
        self.assertFalse(first["trace_changes"]["covered"])
        dev.append(row(30, 1, 2))
        result = trace.trial(base(), fit, dev, AGE)
        self.assertTrue(result["dev_changes"]["passed"])
        self.assertTrue(result["trace_changes"]["covered"])
        op = model.Predictor(json.loads(json.dumps(result["model"])))
        self.assertEqual(op("a", "s", vector(2)), 6000)
        self.assertEqual(op("a", "s", vector(2)[:32]), model.Predictor(base()["model"])("a", "s", vector(2)))
        self.assertEqual(op("a", "s", vector(0)), model.Predictor(base()["model"])("a", "s", vector(0)))
        self.assertFalse(trace.trial(base(), fit, dev + [row(100, 0, 1)], AGE)["dev_changes"]["passed"])
        self.assertRaises(Invalid, trace.trial, dict(base(), model=result["model"]), fit, dev, AGE)

    def test_calibration_preserves_prior_alerts_and_uses_no_proof_bit(self):
        fit = [row(i, 1, 1 if i < 8 else 5, 3) for i in range(12)] + [row(22, 0, 4, 1)]
        dev = [row(i, 1, 1, 3) for i in range(7)] + [row(10, 0, 5, 3), row(11, 0, 1, 1)]
        result = trace.trial(base(), fit, dev, AGE, calibrated=True)
        self.assertTrue(result["dev_changes"]["passed"])
        rule = result["model"]["traces"][0]
        self.assertEqual(rule["condition"], [0, ">", 1, False, 1])
        check = trace.detector(rule)
        self.assertEqual(check(vector(1, 3, 1)), 1)
        self.assertEqual(check(vector(1, 3, 0)), 1)
        self.assertEqual(check(vector(1, 1)), 0)
        self.assertRaises(Invalid, trace.detector, dict(rule, condition=[31, ">", 1, False, 1]))
        high = dict(result["model"], trees=[2.0])
        self.assertGreater(model.Predictor(high)("c", "s", vector(1, 3)), 6000)
        self.assertFalse(trace.trial(base(), fit, dev + [row(21, 0, 1, 3)], AGE, calibrated=True)["dev_changes"]["passed"])

    def test_runtime_error_preserves_earlier_scores_and_research_rejects(self):
        partial = "def observe(counts):\n    return [1//abs(counts[31]-3)]"
        rule = {"code": partial, "cut": 6500, "cells": [1]}
        old = {"code": FIRST, "cut": 6000, "cells": [1]}
        bad = model.Predictor(dict(base()["model"], traces=[old, rule]))
        self.assertRaises(Invalid, bad, "a", "s", vector(3))
        events_seen = []
        self.assertEqual(bad("a", "s", vector(3), trace_error=lambda: events_seen.append(1)),
                         model.Predictor(base()["model"])("a", "s", vector(3)))
        self.assertEqual(events_seen, [1])
        self.assertRaises(Invalid, model.Predictor, dict(base()["model"], traces=[old] * 5))

    def test_temporal_alert_survives_becoming_the_anchor_of_a_later_learner(self):
        rule = {"code": FIRST, "cut": 6000, "cells": [1]}
        anchor = dict(base()["model"], traces=[rule])
        newer = dict(base()["model"], anchor=anchor, trees=[-2.0])
        old = model.Predictor(anchor)
        combined = model.Predictor(newer)
        self.assertEqual(combined("new", "s", vector(1)), 6000)
        self.assertEqual(combined("new", "s", vector(4)), old("new", "s", vector(4)))
        self.assertRaises(Invalid, model.Predictor, dict(newer, traces=[rule] * 4))
        self.assertRaises(Invalid, trace.trial, dict(base(), model=newer), [], [], FIRST)

    def test_static_rewrites_cannot_gain_credit_as_timing_inventions(self):
        fit = [row(i, 1, 1, 2) for i in range(8)] + [row(10, 0, 1)]
        dev = [row(i, 1, 1, 2) for i in range(6)] + [row(21, 0, 1)]
        result = trace.trial(base(), fit, dev, "def observe(counts):\n    return [counts[0] == 2]")
        self.assertEqual(result["dev_changes"]["gained"], 6)
        self.assertEqual(result["trace_changes"]["timing_effect"], 0)
        self.assertFalse(result["dev_changes"]["passed"])
        self.assertRaises(Invalid, trace.trial, base(), fit, [(*dev[0][:-1], dev[0][-1][:32])], AGE)

    def test_mode_cannot_mix_program_layouts(self):
        proposal = {"name": "history", "topic": "sequence", "hypothesis": "Try earlier ages",
                    "concepts": ["device"], "trace": True, "code": FIRST}
        observer.validate(proposal)
        self.assertRaises(Invalid, observer.validate, proposal, [AGE])
        self.assertRaises(Invalid, observer.validate, dict(proposal, review_code=model.ZERO))
        self.assertRaises(Invalid, observer.validate, dict(proposal, trace=1))
        del proposal["trace"]
        self.assertRaises(Invalid, observer.validate, dict(proposal, calibrate=True))
