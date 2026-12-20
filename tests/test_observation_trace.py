"""Temporal observation evidence, disjoint histories and additive-only predictions."""

import json
import unittest

from dynamic_immunity.control import observation as events
from dynamic_immunity.immune import observation_trace as trace, observer, observer_model as model
from dynamic_immunity.immune.program import Invalid


AGE = "def observe(counts):\n    return [counts[31]]"
FIRST = "def observe(counts):\n    return [counts[31] == 1]"
GAIN = "def rank(counts):\n    return [counts[3]]"
CONFLICT = "def rank(counts):\n    return [counts[2]]"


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

    def test_conflicting_old_inputs_can_support_a_bounded_new_alert(self):
        fit = [(i, str(i % 3), "s", 1, 0, vector(4 + 2 * (i % 2))) for i in range(9)]
        fit += [row(10, 0, 1), row(11, 0, 9)]
        dev = [row(i, 1, 5) for i in range(10)] + [row(30, 0, 3), row(31, 0, 7)]
        old = trace.trial(base(), fit, dev, AGE, calibrated=True)
        self.assertEqual(old["dev_changes"]["gained"], 0)
        new = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=GAIN)
        self.assertTrue(new["dev_changes"]["passed"])
        self.assertEqual(new["trace_changes"]["matched"], 2)
        self.assertEqual(new["trace_changes"]["selected"]["conflicting_subjects"], 9)
        self.assertTrue(new["trace_changes"]["outside_category"]["passed"])
        rule, = new["model"]["traces"]
        self.assertEqual(rule["window"], [0, 1, 4, 6])
        predict = model.Predictor(json.loads(json.dumps(new["model"])))
        self.assertEqual([predict("new", "s", vector(t)) >= 6000 for t in range(3, 8)],
                         [False, True, True, True, False])
        self.assertLess(predict("new", "s", vector(5, 2)), 6000)
        self.assertEqual(predict("new", "s", vector(5, proof=1)), 6000)
        self.assertLess(predict("new", "s", vector(5)[:32]), 6000)
        self.assertNotIn("window_rank", json.dumps(new["model"]))
        self.assertFalse(trace.trial(base(), fit + [row(99, 0, 5)], dev, AGE,
                                     calibrated=True, window_rank=GAIN)["dev_changes"]["passed"])

    def test_a_second_category_alone_cannot_validate_a_dominant_collision(self):
        fit = [row(i * 2, 1, 7) for i in range(42)] + [row(85, 1, 7), row(86, 0, 9)]
        dev = [row(i, 1, 7) for i in range(10)] + [row(40, 0, 9)]
        candidate = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=GAIN)
        self.assertEqual(candidate["dev_changes"]["gained"], 10)
        self.assertFalse(candidate["dev_changes"]["passed"])
        self.assertEqual(candidate["trace_changes"]["outside_category"]["unsupported"], 43)
        rule = candidate["model"]["traces"][0]
        # Other categories cover the central value, but only one category
        # provides the endpoint. Repeated subjects cannot make up a quorum.
        training = [(i, str(i % 3), "s", 1, 0, vector(7)) for i in range(9)] + [row(99, 0, 9)]
        self.assertTrue(trace.outside_support(training, rule)["passed"])
        training.append((100, "0", "s", 1, 0, vector(8)))
        result = trace.outside_support(training, dict(rule, window=[0, 1, 7, 8]))
        self.assertEqual(result, {"supported": 9, "unsupported": 1, "passed": False})
        duplicates = [(0, *r[1:]) for r in training]
        self.assertFalse(trace.outside_support(duplicates, rule)["passed"])

    def test_ties_normal_gaps_and_missing_history_cannot_create_evidence(self):
        fit = [row(i, 1, 4) for i in range(6)] + [row(12, 0, 9)]
        dev = [row(i, 1, 4) for i in range(8)] + [row(50, 0, 9)]
        def attempt(training, development):
            return trace.trial(base(), training, development, AGE, calibrated=True, window_rank=GAIN)

        for bad in (fit + [row(18, 0, 4)], fit[:2] * 4 + fit[-1:],
                    [row(i * 2, 1, 4) for i in range(10)] + fit[-1:],
                    [row(i, 1, 0) for i in range(10)] + fit[-1:]):
            self.assertFalse(attempt(bad, dev)["dev_changes"]["passed"])
        for bad in (dev + [row(80, 0, 4)], dev[:2] * 4 + dev[-1:],
                    [row(2 * i, 1, 4) for i in range(8)] + dev[-1:]):
            self.assertFalse(attempt(fit, bad)["dev_changes"]["passed"])
        veto = attempt(fit, dev + [row(99, 0, 4)])["trace_changes"]
        self.assertGreater(veto["unsafe_windows"], 0)
        self.assertEqual(veto["eligible_windows"], 0)
        rule = {"code": AGE, "window": [0, 1, 0, 3], "cells": [1], "cut": 6000}
        self.assertEqual(trace.detector(rule)(vector(0)), 0)
        for window in ([31, 1, 0, 3], [0, True, 0, 3], [1, 1, 5, 3], [1, 1, 0, 256], [0, 0, 0]):
            self.assertRaises(Invalid, trace.detector, dict(rule, window=window))
        self.assertRaises(Invalid, trace.detector, dict(rule, condition=[0, ">", 1, True, 0]))

    def test_remove_unsupported_winner_before_ranking_without_using_the_test_set(self):
        fit = [row(i * 2, 1, 3) for i in range(42)] + [row(85, 1, 3), row(86, 0, 5)]
        fit += [(100 + i, str(i % 3), "s", 1, 0, vector(7)) for i in range(9)]
        dev = [row(i, 1, 3) for i in range(10)] + [row(i, 1, 7) for i in range(10, 16)] + [row(18, 0, 8)]
        old = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=GAIN)
        self.assertEqual(old["dev_changes"]["gained"], 10)
        self.assertFalse(old["dev_changes"]["passed"])
        result = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=GAIN, cross_category=True)
        self.assertEqual(result["dev_changes"]["gained"], 6)
        self.assertTrue(result["dev_changes"]["passed"])
        self.assertGreater(result["trace_changes"]["dependent_windows"], 0)
        self.assertEqual(result["model"]["traces"][0]["window"], [0, 1, 7, 7])
        stats = result["trace_changes"]["selected"]
        self.assertEqual((stats["fit_outside_largest"], stats["conflict_categories"]), (6, 3))
        self.assertEqual((stats["normal_clearance"], stats["dev_normal_clearance"]), (2, 1))

    def test_one_normal_category_must_not_witness_its_own_removal(self):
        evidence = [(i, i % 3, 7, (0,)) for i in range(9)]
        check = trace._cross_support
        self.assertEqual(check(evidence, {(0,): {0}})["repeated"], 6)
        self.assertEqual(check(evidence, {(0,): {0, 1}})["repeated"], 9)
        self.assertEqual(check(evidence, {(0,): {3}})["repeated"], 9)
        self.assertFalse(check(evidence, {})["passed"])
        self.assertFalse(check([(0, *r[1:]) for r in evidence], {(0,): {0, 1}})["passed"])
        self.assertFalse(check(evidence + [(10, 2, 6, (0,))], {(0,): {0, 1}})["passed"])

    def test_category_holdout_agrees_with_removing_every_category_on_tied_scores(self):
        import random

        rng = random.Random(81)
        for _ in range(150):
            evidence = [(rng.randrange(18), rng.randrange(4), rng.randrange(3), (rng.randrange(4),))
                        for _ in range(rng.randrange(4, 36))]
            normals = [(rng.randrange(4), (rng.randrange(3),)) for _ in range(4)]
            opposite = {x: {c for c, y in normals if x == y} for _, x in normals}
            expected = trace._cross_support(evidence, opposite)
            mixed = [(c, t) for _, c, t, x in evidence if x in opposite]
            fits, repeated = bool(mixed), 0
            for cat, score in mixed:
                others = [r for r in evidence if r[1] != cat]
                remaining = {x for c, x in normals if c != cat}
                repeated += any(r[3] in remaining for r in others)
                fits = fits and len({r[1] for r in others}) >= 2 and len({r[0] for r in others}) >= 5
                fits = fits and min(r[2] for r in others) <= score <= max(r[2] for r in others)
            self.assertEqual(expected["passed"], fits)
            if fits:
                self.assertEqual(expected["repeated"], repeated)
                self.assertEqual(expected["outside"], min(len({r[0] for r in evidence if r[1] != cat})
                                                         for cat in {r[1] for r in evidence}))

    def test_transfer_ranking_program_cannot_override_a_normal_veto(self):
        fit = [(i, str(i % 3), "s", 1, 0, vector(3 if i < 9 else 8)) for i in range(18)]
        fit.append(row(25, 0, 5))
        dev = [row(i, 1, 3) for i in range(10)] + [row(i, 1, 8) for i in range(10, 17)] + [row(20, 0, 4)]
        program = "def rank(counts):\n    return [counts[11]]"
        old = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=GAIN, cross_category=True)
        new = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=program, cross_category=True)
        self.assertEqual([v["dev_changes"]["gained"] for v in (old, new)], [10, 7])
        veto = trace.trial(base(), fit, dev + [row(40, 0, 8)], AGE,
                           calibrated=True, window_rank=program, cross_category=True)
        self.assertEqual(veto["dev_changes"]["gained"], 10)
        self.assertEqual(veto["dev_changes"]["new_false"], 0)
        self.assertRaises(Invalid, trace.window_ranker, program)
        self.assertRaises(Invalid, trace.trial, base(), fit, dev, AGE, calibrated=True, cross_category=True)

    def test_shared_score_audit_ignores_prior_hits_and_never_uses_the_proof_bit(self):
        rule = {"code": AGE, "window": [0, 1, 2, 5], "cells": [1], "cut": 6000}
        rows = [row(0, 0, 2), row(1, 1, 2), row(2, 1, 2), row(3, 1, 3), row(4, 0, 3)]
        rows[1] = (*rows[1][:-1], vector(2, proof=1))
        rows[2] = (*rows[2][:-1], (*vector(2)[:-1], 8))
        prior = [(0,), (0,), (0,), (0,), (6000,)]
        out = trace.conflicting_alerts(rows, prior, [(6000,)] * len(rows), rule)
        self.assertEqual(out, {"shared_score": 2, "shared_input": 1})

    def test_learned_ranking_changes_selection_only_between_supported_intervals(self):
        fit = [(i, str(i % 3), "s", 1, 0, vector(3 if i < 10 else 7)) for i in range(19)]
        fit.append(row(20, 0, 5))
        dev = [row(i, 1, 3) for i in range(6)] + [row(i, 1, 7) for i in range(10, 19)] + [row(20, 0, 5)]
        for rank, age, count in [(GAIN, 7, 9), (CONFLICT, 3, 6)]:
            result = trace.trial(base(), fit, dev, AGE, calibrated=True, window_rank=rank)
            self.assertTrue(result["dev_changes"]["passed"])
            self.assertEqual(result["model"]["traces"][0]["window"][2:], [age, age])
            self.assertEqual(result["dev_changes"]["gained"], count)
        rejected = dev + [row(55, 0, 7)]
        result = trace.trial(base(), fit, rejected, AGE, calibrated=True, window_rank=GAIN)
        self.assertEqual(result["dev_changes"]["gained"], 6)
        self.assertEqual(result["dev_changes"]["new_false"], 0)
        proposal = {"name": "history", "topic": "sequence", "hypothesis": "Observe", "concepts": ["device"],
                    "trace": True, "calibrate": True, "window_rank": GAIN, "code": AGE}
        observer.validate(proposal)
        for rank in (None, AGE, "def rank(counts):\n    return [counts[7]]", "def rank(counts):\n    return [-1]"):
            self.assertRaises(Invalid, observer.validate, dict(proposal, window_rank=rank))
        del proposal["calibrate"]
        self.assertRaises(Invalid, observer.validate, proposal)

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
