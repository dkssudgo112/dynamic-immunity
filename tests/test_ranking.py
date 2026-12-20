"""Weighted priorities change only unapproved branches. The last period is a veto."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity.control.correction import RepairHistory, learn
from dynamic_immunity.control.refinement import (
    FORMAT, METRICS, WEIGHTED, Branch, Repair, contrast, plan, seed, select,
)
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
import test_correction
from test_flow_review import lines
from test_refinement import EXT, PLAN, REJECTED, ROOT, STEP, cases


def weighted(weights):
    return dict(observations=STEP["observations"], width=2, minimum=2, weights=weights)


VOLUME = weighted([1] + [0] * 11)
RECIPE = dict(PLAN, format=WEIGHTED, rounds=[VOLUME])


class RankingTests(unittest.TestCase):
    def setUp(self):
        self.parent = OrderPolicy(ROOT, EXT)
        self.fit = cases("fit")
        self.lab = Repair(self.parent, seed(REJECTED), [self.fit])

    def test_exact_scores_keep_negative_and_large_values(self):
        for sign in (1, -1):
            weights = [sign * 100000] * len(METRICS)
            weights[-1] = 1
            path, report = self.lab.advance((), weighted(weights), weighted=True)
            self.assertEqual(report["score"], sum(w * x for w, x in zip(weights, report["metrics"])))
            self.assertGreater(report["score"] * sign, 1000000)
            self.assertEqual(report["ranking"]["maximum"], report["score"])
            self.assertEqual(len(path), 1)

    def test_repeated_forms_do_not_imply_different_decisions(self):
        best, out = self.lab.advance((), VOLUME, weighted=True)
        self.assertEqual(best, (Branch((37,), 1),))
        self.assertEqual(out["ranking"]["outcomes"], 2)
        self.assertGreater(out["ranking"]["top_ties"], 2)
        self.assertEqual(contrast(best, (Branch((38,), 1),), self.fit),
                         dict(gained=[2, 0, 0], lost=[2, 0, 0]))
        lab = Repair(self.parent, seed(REJECTED), [self.fit[:-1]])
        self.assertEqual(lab.advance((), VOLUME, weighted=True)[1]["ranking"],
                         dict(maximum=None, top_ties=0, outcomes=0))

    def test_validation_separates_source_programs_and_weight_vectors(self):
        self.assertEqual(plan(RECIPE), RECIPE)
        self.assertEqual(plan(PLAN)["format"], FORMAT)
        for weights in (True, "rank", [1] * 11, [1] * 13, [0] * 12, [-1] * 12, [True] * 12,
                        [1.0] * 12, [100001] * 12, [1] * 11 + [-100001]):
            with self.assertRaises(ValueError):
                plan(dict(RECIPE, rounds=[weighted(weights)]))
        for bad in (dict(RECIPE, format=FORMAT), dict(PLAN, format=WEIGHTED),
                    dict(RECIPE, rounds=[dict(VOLUME, rank=STEP["rank"])])):
            with self.assertRaises(ValueError):
                plan(bad)

    def test_removed_branch_and_veto_cannot_rewrite_history(self):
        history = RepairHistory()
        history.policy = self.parent
        history.rows = self.fit + cases("next") + cases("check")
        history.periods = [(0, 10, 5), (11, 20, 10), (21, 30, 15)]
        specific = weighted([1] + [0] * 7 + [50] + [0] * 3)
        recipe = dict(RECIPE, rounds=[VOLUME, specific], records=[1, 1, 1])
        out = select(history, recipe)
        self.assertEqual(out["state"], "independent_validation_required")
        self.assertTrue(out["rounds"][1]["different"])
        self.assertEqual(out["rounds"][1]["training_change"]["gained"], [0, 0, 0])
        history.rows[-2] = replace(history.rows[-2], verdict=2)
        veto = select(history, recipe)
        self.assertEqual(out["rounds"], veto["rounds"])
        self.assertFalse(veto["confirmation"][-1]["accepted"])
        self.assertEqual(len(veto["policy"]["repairs"]), 1)
        self.assertEqual(veto["policy"]["extensions"], EXT)
        self.assertEqual(veto["same_parent"][-1]["confirmed"]["lost"], [0, 0, 0])

    def test_confirmation_union_is_a_ceiling_and_never_extends_the_proposal(self):
        history = RepairHistory()
        history.policy = self.parent
        history.rows = self.fit + cases("check")
        history.periods = [(0, 10, 5), (20, 30, 10)]
        report = select(history, RECIPE)
        bound = report["confirmation_reach"]
        self.assertEqual(bound["upper_bound"]["hits"], 4)
        self.assertEqual(bound["selected"]["hits"], 2)
        self.assertEqual(len(report["policy"]["repairs"]), 1)
        history.rows[-2] = replace(history.rows[-2], verdict=2)
        narrow = select(history, RECIPE)
        self.assertEqual(narrow["confirmation_reach"]["upper_bound"]["hits"], 2)
        self.assertEqual(report["policy"], narrow["policy"])
        history.rows[-1] = replace(history.rows[-1], verdict=2)
        absent = select(history, RECIPE)
        self.assertEqual(absent["state"], "missing_normal_controls")
        self.assertEqual(absent["confirmation_reach"]["admissible"], 0)
        self.assertIsNone(absent["policy"])
        self.assertNotIn("confirmation_reach", select(history, PLAN))

    def test_closed_loop_tickets_and_nonoverlapping_periods(self):
        with TemporaryDirectory() as tmp:
            self.home = Path(tmp)
            parent = dict(format="di.corroboration.v4", stages=ROOT, fields=FIELDS, missing_action=None, extensions=EXT)
            self.seed = lines(self.home / "parent", parent)
            records = [test_correction.CorrectionControllerTests.recording(self, i * 30000, 24000, bool(i)) for i in range(2)]
            procedure = lines(self.home / "recipe", RECIPE)
            result = learn(records, self.seed, procedure, 180000)
            self.assertIsNone(result["policy"])
            self.assertIn("same_parent", result)
            for invalid in (records[::-1], records[:1], records * 2):
                with self.assertRaises(ValueError):
                    learn(invalid, self.seed, procedure, 180000)
