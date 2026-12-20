"""A failed proposal is a boundary for learning, never an approval or replacement."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity.control.corroboration import Audit
from dynamic_immunity.control.correction import RepairHistory, learn
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.control.refinement import (
    FORMAT, VOLUME, Branch, RefinedPolicy, Repair, branch, confirm, plan, seed, select, validate,
)
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from test_correction import example
from test_flow_review import lines
from test_rehearsal import ROOT, EXT
import test_correction

REJECTED = dict(drop=255, detail=[61], context=16, value=0)
STEP = dict(observations=[1, 5, 6, 37, 38, 39], width=2, minimum=2, rank=VOLUME)
PLAN = dict(format=FORMAT, records=[1, 1], rejected=REJECTED, rounds=[STEP])


def cases(group):
    def row(i, y, feature=None):
        r = example(i, 22, y=y)
        return replace(r, values=r.values + tuple(int(j == feature) for j in range(32, 64)), source=group)

    return [row(1, 1, 37), row(2, 1, 37), row(3, 1, 38), row(4, 1, 38), row(5, 0)]


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.original = seed(REJECTED)
        self.parent = OrderPolicy(ROOT, EXT)
        self.fit = cases("a")
        self.later = cases("b")
        self.lab = Repair(self.parent, self.original, [self.fit])

    def test_retire_a_wrong_branch_without_erasing_other_hits_or_promoting_the_parent(self):
        first, stats = self.lab.advance((), STEP)
        self.assertEqual(first, (Branch((37,), 1),))
        self.assertEqual(stats["retained"], 2)
        self.assertGreater(self.lab.score_report((), STEP)["top_ties"], 1)
        later = self.later
        for y in (0, 2):
            lab = Repair(self.parent, self.original, [self.fit, later + [replace(later[0], verdict=y)]])
            other, stats = lab.advance(first, STEP)
            self.assertEqual(stats["removed"], 1)
            self.assertEqual(stats["indistinguishable"], 4)
            self.assertEqual(other, (Branch((38,), 1),))
            self.assertEqual(confirm(other, later)[0], other)
            self.assertFalse(confirm(first, later + [replace(later[0], verdict=y)])[0])
        self.assertEqual(confirm(first, later[:-1])[0], ())

    def test_no_false_alarms_no_repair_and_one_actor_never_suffices(self):
        for rows in (self.fit[:-1], [replace(r, actor="one") for r in self.fit],
                     [replace(r, verdict=2 if r.verdict == 0 else 1) for r in self.fit]):
            x = Repair(self.parent, self.original, [rows])
            self.assertEqual(x.advance((), STEP)[0], ())
            self.assertIsNone(x.score_report((), STEP)["maximum"])

    def test_only_inside_proposal_and_after_every_v4_condition(self):
        policy = RefinedPolicy(ROOT, EXT, REJECTED, [dict(bits=[37], value=1)])
        self.assertEqual([policy.match(r.values) for r in self.fit], [3, 3, 0, 0, 0])
        bits = list(self.fit[0].values)
        bits[61] = 1
        self.assertEqual(policy.match(bits), 0)
        bits[0] = 1
        self.assertEqual(policy.match(bits), 1)
        bits[0], bits[3], bits[35] = 0, 1, 1
        self.assertEqual(policy.match(bits), 2)
        self.assertEqual(len(self.parent.rules), 2)

    def test_ledger_limits_program_bounds_and_canonical_shapes(self):
        for code in ("def rank(counts):\n return [1000001]", "def rank(counts):\n return [counts[19]]",
                     "def rank(counts):\n while True: pass", "import sys", "def rank(counts):\n return [open(0)]"):
            with self.assertRaises(ValueError):
                validate(dict(STEP, rank=code), self.original)
        for invalid in (dict(records=[0, 1]), dict(records=[1, 17]), dict(rounds=[]), dict(records=[1, True]),
                        dict(rounds=[dict(STEP, width=True)]), dict(rejected=dict(REJECTED, drop=0))):
            with self.assertRaises(ValueError):
                plan(dict(PLAN, **invalid))
        for bits, v in (([61], 1), ([22], 0), ([1], True), ([37, 37], 0), ([1, 6], 4)):
            with self.assertRaises(ValueError):
                branch(dict(bits=bits, value=v), self.original)

    def test_last_confirmation_is_only_a_veto(self):
        history = RepairHistory()
        history.rows = self.fit + self.later
        history.periods = [(0, 50, 5), (60, 110, 10)]
        history.policy = self.parent
        good = select(history, PLAN)
        self.assertEqual(good["state"], "independent_validation_required")
        self.assertEqual(good["policy"]["format"], "di.corroboration.v7")
        self.assertEqual(good["policy"]["extensions"], EXT)
        history.rows[-4] = replace(history.rows[-4], verdict=0)
        bad = select(history, PLAN)
        self.assertEqual(good["rounds"], bad["rounds"])
        self.assertIsNone(bad["policy"])
        history.periods[-1] = (50, 110, 10)
        with self.assertRaises(ValueError):
            select(history, PLAN)

    def test_real_review_versions_and_input_times(self):
        with TemporaryDirectory() as tmp:
            self.home = Path(tmp)
            config = dict(format="di.corroboration.v4", stages=ROOT, fields=FIELDS, missing_action=None, extensions=EXT)
            self.seed = lines(self.home / "v4", config)
            data = [test_correction.CorrectionControllerTests.recording(self, i * 30000, 24000, bool(i))
                    for i in range(2)]
            proposal = lines(self.home / "v7", dict(config, format="di.corroboration.v7", rejected=REJECTED,
                                                    repairs=[dict(bits=[37], value=1)]))
            recipe = lines(self.home / "plan", PLAN)
            self.assertEqual(learn(data, self.seed, recipe, 180000)["state"], "no_confirmed_error")
            for bad in (data[::-1], data[:1], data * 2):
                with self.assertRaises(ValueError):
                    learn(bad, self.seed, recipe, 180000)
            with self.assertRaises(ValueError):
                RepairHistory().attach(Audit(proposal, None, 180000, "clock"))
            d, k, w, g = data[0]
            checked = review(d, 180000, feedback=k, warning_feedback=w, corroborate=proposal, references=True,
                             baseline_corroborate=self.seed, baseline_candidate_feedback=g)
            card, = [r for r in checked["references"] if "candidate_ticket" in r]
            self.assertEqual((card["stage"], card["baseline_stage"], card["repair"]), (1, 1, 0))
            self.assertIn("conflicts", checked["corroboration"])
            with self.assertRaises(ValueError):
                review(d, 180000, feedback=k, corroborate=proposal, candidate_feedback=g)
