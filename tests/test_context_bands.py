"""Closed context support, exposure and category removal before review."""
import json
import random
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.immune import context_window as window, observation_trace as trace, observer, research_lab
from dynamic_immunity.immune.observer_model import ZERO
from dynamic_immunity.immune.program import Invalid


AGE = "def observe(counts):\n    return [counts[31]]"
SCORE = "def observe(counts):\n    return [counts[0]]"
RANK = "def rank(counts):\n    return [1000*counts[2]+counts[3]]"


def row(i, y, value, age=4, category=None):
    return (i, category or str(i % 5), "s", y, 0, (value,) + (0,) * 31 + (age,) + (0,) * 23)


def sample(value=3):
    return [row(i, 1, value) for i in range(12)] + [row(i, 0, 9) for i in range(15, 25)]


def attempt(fit, dev, bands=True):
    base = {"model": {"code": ZERO, "priors": {}, "trees": [-1.0]},
            "cut": 6000, "preserve_development": True, "trace": True}
    return trace.trial(base, fit, dev, AGE, calibrated=True, window_rank=RANK, cross_category=True,
                       contexts=[SCORE], abstain=True, bands=bands)


def plan():
    return dict(name="band", topic="sequence", hypothesis="Recover a lower interval", concepts=["device"],
                code=AGE, trace=True, calibrate=True, cross_category=True, contexts=[SCORE],
                abstain=True, window_rank=RANK, bands=True)


class ClosedBands(unittest.TestCase):
    def test_recover_lower_or_zero_score_without_extending_the_endpoints(self):
        for v in (0, 3):
            fit = sample(v) + [row(26, 0, v, 7)]
            dev = sample(v) + [row(27, 0, v, 8)]
            self.assertFalse(attempt(fit, dev, bands=False)["dev_changes"]["passed"])
            got = attempt(fit, dev)
            self.assertTrue(got["dev_changes"]["passed"])
            rule, = got["model"]["traces"]
            self.assertEqual(rule["window"], {"time": 4, "minimum": v, "maximum": v})
            use = trace.detector(json.loads(json.dumps(rule)))
            self.assertEqual([use(row(0, 1, i)[-1]) for i in range(10)], [int(i == v) for i in range(10)])
            self.assertFalse(use(row(0, 1, v, 0)[-1]))
            self.assertFalse(use(row(0, 1, v, 7)[-1]))
            metrics = got["trace_changes"]["selected"]
            self.assertEqual((metrics["fit_without_time"], metrics["dev_without_time"]), (1, 1))
            self.assertEqual(metrics["normal_clearance"], 9 - v)
            self.assertFalse(attempt(fit, dev + [row(28, 0, v)])["dev_changes"]["passed"])
            self.assertFalse(attempt(fit + [row(29, 0, v)], dev)["dev_changes"]["passed"])

    def test_holes_ties_and_unseen_values_never_supply_a_bridge(self):
        rng = random.Random(83)
        for _ in range(100):
            normal = {rng.randrange(30) for _ in range(10)}
            pos = [rng.randrange(30) for _ in range(40)]
            group = [(row(i, 1, v), v) for i, v in enumerate(pos)]
            group += [(row(i, 0, v), v) for i, v in enumerate(normal)]
            intervals = list(window._intervals(group, normal, True))
            covered = [v for a, b in intervals for v in range(a, b + 1)]
            self.assertEqual(covered, sorted(set(pos) - normal))
            self.assertTrue(all(b + 1 < c for (_, b), (c, _) in zip(intervals, intervals[1:])))

    def test_dev_cannot_trim_a_failed_interval(self):
        fit = [row(i, 1, 2 + i % 3) for i in range(24)] + sample(2)[12:] + [row(27, 0, 2, 8)]
        result = attempt(fit, sample())
        self.assertEqual(result["model"]["traces"][0]["window"], {"time": 4, "minimum": 2, "maximum": 4})
        veto = attempt(fit, sample() + [row(88, 0, 4)])
        self.assertEqual(veto["trace_changes"]["unsafe_windows"], 1)
        self.assertFalse(veto["dev_changes"]["passed"])

    def test_more_hits_elsewhere_cannot_hide_losing_the_original_mixed_group(self):
        # Only the held category conflicts on all old inputs. Other categories
        # have the same scores but a distinct second field.
        fit = sample() + [row(27, 0, 3, 7, "held")]
        for i in range(12):
            x = fit[i][-1]
            fit[i] = (*fit[i][:-1], (x[0], 1, *x[2:]))
        fit.append(row(50, 1, 3, 4, "held"))
        fit += [row(i, 1, 6) for i in range(60, 82)] + [row(82, 1, 6, 7), row(83, 1, 3, 7)]
        dev = sample() + [row(i, 1, 6) for i in range(100, 130)]
        rule, = attempt(fit, dev)["model"]["traces"]
        self.assertEqual(rule["window"]["minimum"], 3)
        result = trace.recovery_check(fit, dev, [(0,)] * len(dev), plan(), rule)
        self.assertEqual(result, {"required": True, "subjects": 1, "lost": 1, "normal_hits": 0, "passed": False})
        self.assertTrue(trace.recovery_check(fit, sample(), [(0,)] * len(sample()), plan(), rule)["passed"])

    def test_no_hidden_proof_bit_or_legacy_schema_changes(self):
        cfg = plan()
        old = {k: v for k, v in cfg.items() if k != "bands"}
        observer.validate(cfg)
        observer.validate(old)
        jobs = [dict(proposal=p, pipeline=[], sample=None) for p in (cfg, old)]
        self.assertNotEqual(*map(research_lab._identity, jobs))
        self.assertRaises(Invalid, observer.validate, dict(cfg, bands=1))
        self.assertRaises(Invalid, observer.validate, {k: v for k, v in cfg.items() if k != "contexts"})
        rule = dict(code=AGE, context=SCORE, cut=6000, cells=[1])
        for v in (-1, 1, False, 256, None, "6"):
            self.assertRaises(Invalid, trace.detector, dict(rule, window={"time": 4, "minimum": 2, "maximum": v}))
        use = trace.detector(dict(rule, window={"time": 4, "minimum": 2, "maximum": 4}))
        x = row(0, 1, 3)[-1]
        self.assertEqual(use(x), use((*x[:31], 1, *x[32:])))

    def test_disputed_labels_do_not_give_votes_or_free_up_a_review_slot(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        with patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules):
            from ait_review import verdict
            from mixed_trace import timeline

            self.assertEqual(verdict(b"0,0\r\n"), 0)
            self.assertEqual(verdict(b"x,x"), 1)
            self.assertIsNone(verdict(b"x,0"))
            self.assertIsNone(verdict(b"x,y"))
            signals = [(1, None), (1, 1), (61, 0), (3720, 1), (3721, 0)]
            evidence = list(timeline((t, "cat", bytes(25), label, 0) for t, label in signals))
        self.assertEqual([r[6] for r in evidence], [True, False, True, True, False])
        self.assertEqual(evidence[1][3], bytes(24))
        self.assertEqual(evidence[3][2][25:29], bytes(4))
        self.assertEqual(evidence[4][2][25:29], bytes((1, 0, 1, 0)))
