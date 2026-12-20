"""Attribution and replay checks for history-dependent advisory decisions."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.immune import observation_trace as trace, observer, research_lab, review_gate as gate
from dynamic_immunity.immune.program import Invalid
from test_context_bands import plan, row
from test_review_gate import BAND, KEEP, PRIORITY, examples, reviewed


def sample(votes=(0, 0, 0, 0), *, value=3, proof=0):
    x = list(row(1, 1, value)[-1])
    x[25:29] = votes
    x[31] = proof
    return tuple(x)


def learn(dev=None, history=(), *, directional=True):
    if dev is None:
        dev = examples()
    return gate.Study([BAND], examples(), dev, [(0,)] * len(dev), history=history,
                      directional=directional, preserve_incidents=directional)


def condition(text, *, guarded=True):
    return gate.Confirmation("def observe(counts):\n    return [" + text + "]",
                             directional=True, preserve_incidents=guarded)


class DirectionalConfirmation(unittest.TestCase):
    def test_other_shape_cannot_remove_hit_or_create_hit_from_vetoed_ages(self):
        code = "counts[0]==0 and counts[6]>0"
        earlier = gate.Confirmation("def observe(counts):\n    return [" + code + "]")
        current = condition(code)
        other = sample((5, 0, 0, 0))
        self.assertEqual(earlier(other), 0)
        self.assertEqual(current(other), 1)
        self.assertEqual(current(other, protect=False), 0)
        self.assertEqual(current(other, ages=False), 0)
        self.assertEqual(current(sample((5, 0, 1, 0))), 0)
        self.assertEqual(current(sample((5, 0, 0, 0), proof=1)), 1)

    def test_matching_prior_threat_preserves_only_original_scope_and_never_overrides_conflict(self):
        confirmed = sample((3, 1, 0, 1))
        op = condition("0")
        self.assertEqual(op(confirmed), 1)
        self.assertEqual(op(confirmed, reviews=False), 0)
        self.assertEqual(op(sample((0, 1, 0, 0))), 0)
        self.assertEqual(op(sample((3, 1, 1, 1))), 0)
        self.assertEqual(condition("0", guarded=False)(confirmed), 0)
        frozen = dict(BAND, confirm=op.code, directional=True, preserve_incidents=True)
        use = trace.detector(frozen)
        self.assertEqual(use(confirmed), 1)
        self.assertEqual(use(sample((3, 1, 0, 1), value=9)), 0)
        self.assertEqual(use((*confirmed[:32], 5, *confirmed[33:])), 0)
        self.assertTrue(trace.normal_conflict(frozen, [confirmed]))
        self.assertRaises(Invalid, trace.detector, dict(BAND, directional=True))
        self.assertRaises(Invalid, trace.detector, dict(BAND, confirm=op.code, preserve_incidents=True))
        self.assertRaises(Invalid, trace.detector, dict(frozen, preserve_incidents=1))

    def test_attribution_distinguishes_both_kinds_of_harm_and_never_rewards_a_guard_or_missing_label(self):
        exact = sample((1, 0, 1, 0))
        op = condition("counts[2]>0 and counts[6]>0")
        facts = [("fit", 1, exact), ("dev", 0, exact), ("past", None, exact),
                 ("dev", 1, sample((0, 1, 0, 1))), ("dev", 1, sample())]
        flags = bytearray()
        result = gate.effects(op, facts, decisions=flags)
        self.assertEqual(flags, bytes([1, 1, 1, 1, 0]))
        self.assertEqual(result, dict(dev_withheld=1, review_saved=1, review_avoided=0,
                                      review_lost=0, review_false=1, review_unknown=1,
                                      scope_restored=0, fit_withheld=0, incident_restored=1))
        inverse = gate.effects(condition("counts[2]==0"), facts[:3])
        self.assertEqual((inverse["review_lost"], inverse["review_avoided"], inverse["review_unknown"]), (1, 1, 1))
        self.assertEqual(inverse["fit_withheld"], 1)
        self.assertRaises(Invalid, gate.effects, op, [("dev", None, exact)])

    def test_independent_cost_of_time_alone_is_separate_from_review_cost(self):
        op = condition("counts[2]==0 and counts[6]<5")
        frozen = dict(BAND, confirm=op.code, directional=True, preserve_incidents=True)
        rows = [reviewed(row(1, 1, 3), 1), reviewed(row(2, 0, 3), 1)]
        report = gate.audit(frozen, rows, [(0,), (0,)], [(0,), (0,)])
        self.assertEqual(report["only_without_reviews"], {"incident": 1, "normal": 1})
        self.assertEqual(report["withheld_without_reviews"], {"incident": 0, "normal": 0})
        report = gate.audit(dict(frozen, confirm=condition("0").code), rows, [(0,), (0,)], [(0,), (0,)])
        self.assertEqual(report["withheld_without_reviews"], {"incident": 1, "normal": 1})
        self.assertFalse(report["passed"])

    def test_known_development_loss_cannot_be_outvoted_and_exact_history_keeps_normal_veto(self):
        dev = examples()
        dev[1] = reviewed(dev[1], votes=1)
        self.assertTrue(learn(dev, directional=False).assess(KEEP)["eligible"])
        study = learn(dev)
        self.assertFalse(study.assess(KEEP)["eligible"])
        self.assertIsNone(study.select([KEEP], "def rank(counts):\n    return [1000000]", {}))
        self.assertEqual(study.assess(KEEP)["values"]["dev_withheld"], 1)
        matched = sample((0, 1, 0, 1))
        self.assertFalse(learn(history=[(0, matched)]).assess(KEEP)["eligible"])
        self.assertTrue(learn(history=[(1, matched)]).assess(KEEP)["eligible"])

    def test_no_credit_for_changes_only_on_unjudged_examples(self):
        code = "def observe(counts):\n    return [counts[2]!=1 and counts[6]>0]"
        past = sample((1, 0, 1, 0))
        result = learn(history=[(None, past)]).assess(code)
        self.assertEqual(result["values"]["review_unknown"], 1)
        self.assertFalse(result["eligible"])
        self.assertTrue(learn(history=[(0, past)]).assess(code)["eligible"])

    def test_ranker_schema_repetition_and_identity(self):
        rank = "def rank(counts):\n    return [counts[13]+counts[19]]"
        cfg = dict(plan(), confirmations=[KEEP], confirmation_rank=rank, directional=True)
        observer.validate(cfg)
        old = {k: v for k, v in cfg.items() if k != "directional"}
        self.assertRaises(Invalid, observer.validate, old)
        self.assertRaises(Invalid, observer.validate, dict(cfg, directional=1))
        self.assertRaises(Invalid, observer.validate, dict(plan(), directional=True))
        self.assertRaises(Invalid, observer.validate, dict(cfg, confirmation_rank=rank.replace("19", "20")))
        jobs = [dict(proposal=dict(c, confirmation_rank=PRIORITY), pipeline=[], sample=None) for c in (cfg, old)]
        self.assertNotEqual(*map(research_lab._identity, jobs))
        feedback = {}
        codes = [KEEP, KEEP.replace(">=2", ">1")]
        self.assertEqual(learn().select(codes, rank, feedback), KEEP)
        self.assertEqual(feedback["comparisons"]["1"]["same_decisions_as"], "0")
        self.assertNotIn("same_decisions_as", feedback["comparisons"]["0"])

    def test_network_clock_skips_simultaneous_connections_and_waits_for_completed_judgement(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        with patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules):
            import review_flow as reader

            def make(t, y):
                return t, b"a", (t, b"b", 0, 6, 2, 80, 40, 0), True, y

            burst = [make(10, 0)] * 12
            _, _, _, selected, trigger = next(reader.observations(burst))
            self.assertFalse(selected)
            self.assertIsNone(trigger)
            first = next(reader.observations(burst + [make(11, 0), make(12, 1)]))
            self.assertEqual(first[2:4], (1, True))
            self.assertEqual(first[-1], (0, bytes(6), bytes([1]) * 24))
            history = [(3900, 11, "a", 1)]
            self.assertEqual(reader.snapshot(history, 3900, "a"), bytes(6))
            self.assertEqual(reader.snapshot(history, 3901, "a")[:4], bytes((0, 1, 0, 1)))
            self.assertEqual(reader.snapshot(history, 3901, "b")[:4], bytes((0, 1, 0, 0)))
            self.assertEqual(reader.snapshot(history, 14 * 86400 + 12, "a"), bytes(6))
            self.assertEqual(reader.micros(b"12.0034"), 12003400)
            self.assertRaises(ValueError, reader.micros, b"12.1234567")
