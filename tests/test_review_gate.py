"""Confirm additions with earlier reviews and event history, and audit the cost."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.immune import observation_trace as trace, observer, observer_model as model
from dynamic_immunity.immune import research_lab, review_gate as gate
from dynamic_immunity.immune.program import Invalid
from test_context_bands import AGE, SCORE, RANK, plan, row, sample

KEEP = "def observe(counts):\n    return [counts[2]>=2 and counts[6]>0]"
PRIORITY = "def rank(counts):\n    return [counts[2]]"
BAND = dict(code=AGE, context=SCORE, window=dict(time=4, minimum=3, maximum=3), cells=[1], cut=6000)


def reviewed(r, votes=2, repeat=0):
    x = list(r[-1])
    x[25] = x[27] = votes
    x[44] = repeat
    return (*r[:-1], tuple(x))


def examples():
    return [reviewed(r) for r in sample() + [row(27, 0, 3, 7)]]


def learn(history=(), dev=None, fit=None):
    if dev is None:
        dev = examples()
    return gate.Study([BAND], fit or examples(), dev, [(0,)] * len(dev), history=history)


class ConfirmationTests(unittest.TestCase):
    def test_projection_hides_structure_and_proof_and_accepts_exactly_one_bit(self):
        x = reviewed(row(1, 1, 3))[-1]
        use = gate.Confirmation(KEEP)
        self.assertEqual(use(x), 1)
        self.assertEqual(use(x, reviews=False), 0)
        self.assertEqual(use(x, ages=False), 0)
        self.assertEqual(use((0,) * 25 + x[25:31] + (1,) + x[32:]), 1)
        last = gate.Confirmation("def observe(counts):\n    return [counts[29]>0]")
        self.assertEqual(last((*x[:-1], 255)), 1)
        self.assertEqual(last(x), 0)
        self.assertRaises(Invalid, use, x[:-1])
        self.assertRaises(Invalid, use, (*x[:-1], 256))
        for invalid in ("counts[30]", "2", "1,0", "0] #"):
            self.assertRaises(Invalid, gate.Confirmation, "def observe(counts):\n    return [" + invalid + "]")
        self.assertRaises(Invalid, gate.ranker, PRIORITY.replace("[2]", "[12]"))

    def test_earlier_review_only_labels_completed_evidence(self):
        x = reviewed(row(1, 1, 3))[-1]
        repeat = reviewed(row(2, 1, 3), repeat=255)[-1]
        other = reviewed(row(3, 1, 3), votes=1)[-1]
        result = learn([(None, repeat), (None, x), (1, x), (0, other)]).assess(KEEP)
        self.assertTrue(result["eligible"])
        values = result["values"]
        self.assertEqual((values["unreviewed_repeat"], values["unreviewed_first"]), (1, 1))
        self.assertEqual((values["mixed_kept"], values["past_false"]), (12, 0))
        for y, vector in [(0, x), (1, other)]:
            session = learn([(y, vector)])
            self.assertFalse(session.assess(KEEP)["eligible"])
            self.assertIsNone(session.select([KEEP], "def rank(counts):\n    return [1000000]", {}))
        self.assertRaises(Invalid, learn, [(2, x)])

    def test_noncausal_trivial_and_undersupported_confirmations_abstain(self):
        session = learn()
        for decision in ("1", "counts[2]>0", "counts[6]>0"):
            self.assertFalse(session.assess("def observe(counts):\n    return [" + decision + "]")["eligible"])
        self.assertIsNone(session.select([KEEP], "def rank(counts):\n    return [0]", {}))
        self.assertRaises(Invalid, session.select, [KEEP, KEEP], PRIORITY, {})
        dev = [reviewed(r, 2 if i < 4 else 0) for i, r in enumerate(examples())]
        self.assertFalse(learn(dev=dev).assess(KEEP)["supported"])
        self.assertFalse(learn(dev=examples() + [reviewed(row(99, 0, 3))]).assess(KEEP)["eligible"])
        fit = examples() + [reviewed(row(60, 1, 3), 1), reviewed(row(61, 0, 3, 7), 1)]
        report = learn(fit=fit).assess(KEEP)
        self.assertTrue(report["supported"])
        self.assertEqual(report["mixed_lost"], 1)
        self.assertFalse(report["eligible"])

    def test_schema_budget_identity_and_rejected_confirmation_do_not_expose_unfiltered_band(self):
        cfg = dict(plan(), confirmations=[KEEP], confirmation_rank=PRIORITY)
        observer.validate(cfg)
        self.assertEqual(trace.units(cfg), 3)
        jobs = [dict(proposal=p, pipeline=[], sample=None) for p in (cfg, plan())]
        self.assertNotEqual(*map(research_lab._identity, jobs))
        for name in ("bands", "confirmation_rank", "confirmations"):
            self.assertRaises(Invalid, observer.validate, {k: v for k, v in cfg.items() if k != name})
        for codes in ([KEEP, KEEP], [KEEP] * 5, [], [None], KEEP):
            self.assertRaises(Invalid, observer.validate, dict(cfg, confirmations=codes))
        rule = dict(BAND, confirm=KEEP)
        self.assertRaises(Invalid, trace.detector, dict(rule, window=dict(time=4, minimum=3)))
        self.assertRaises(Invalid, trace.detector, {k: v for k, v in rule.items() if k != "context"})
        base = dict(model=dict(code=model.ZERO, priors={}, trees=[-1.0]), cut=6000,
                    preserve_development=True, trace=True)
        result = trace.trial(base, examples(), examples(), AGE, calibrated=True, window_rank=RANK,
                             cross_category=True, contexts=[SCORE], bands=True,
                             confirmations=[model.ZERO], confirmation_rank=PRIORITY)
        self.assertFalse(result["dev_changes"]["passed"])
        self.assertEqual(result["model"]["traces"][-1]["cells"], [])

    def test_independent_audit_separates_withheld_from_incumbent_and_checks_actual_decisions(self):
        rule = dict(BAND, confirm="def observe(counts):\n    return [counts[0]==0 and counts[6]>0]")
        rows = [reviewed(row(i, y, 3)) for i, y in enumerate([1, 0, 1])]
        old = [(0,), (0,), (7000,)]
        result = gate.audit(rule, rows, old, old)
        self.assertFalse(result["passed"])
        self.assertEqual(result["withheld"], dict(normal=1, incident=1))
        self.assertEqual(result["only_without_reviews"], result["withheld"])
        self.assertEqual(result["only_with_reviews"], dict(normal=0, incident=0))
        self.assertRaises(Invalid, gate.audit, rule, rows, old, [(6000,), *old[1:]])
        self.assertRaises(Invalid, gate.audit, rule, rows, old, [(0,)] * 3)

    def test_undefined_output_preserves_live_score_and_disqualifies_research(self):
        condition = "def observe(counts):\n    return [2*(counts[2]==2)]"
        rule = dict(BAND, confirm=condition)
        predictor = model.Predictor(dict(code=model.ZERO, priors={}, trees=[0.0], traces=[rule]))
        x = reviewed(row(1, 1, 3))[-1]
        self.assertRaises(Invalid, predictor.apply_traces, 500, x, None)
        errors = []
        self.assertEqual(predictor.apply_traces(500, x, lambda: errors.append(1)), 500)
        self.assertEqual(predictor.apply_traces(8000, x, lambda: errors.append(1)), 8000)
        self.assertEqual(errors, [1])

    def test_source_line_labels_are_one_based_before_sorting(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        with patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules):
            from ait_history import labels

            entries = [json.dumps(dict(line=i, labels=["marked"])) for i in (3, 1, 3)]
            self.assertEqual(labels(entries, 3), bytes([1, 0, 1]))
            for line in (0, 4, True):
                self.assertRaises(ValueError, labels, [json.dumps(dict(line=line, labels=["marked"]))], 3)
            self.assertRaises(ValueError, labels, [json.dumps(dict(line=1, labels=[]))], 3)
