"""A new alert cannot replace the first one, confirm itself or equate missing actions."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from dynamic_immunity import cli
from dynamic_immunity.control.corroboration import learn
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.immune.corroboration import FIELDS, Witness, Policy, mask
from test_flow_review import lines
from test_review_schedule import event


def grade(ticket, t, label="incident"):
    return dict(ticket=ticket, reviewed_at=t, verdict=label)


class IndependentEvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.events = self.root / "input"
        self.actions = self.root / "decisions"
        self.warnings = self.root / "warnings"
        self.audit = self.root / "judgements"

    def policy(self, cells=None):
        stages = [] if cells is None else [dict(features=[0, 4], cells=cells)]
        p = self.root / ("capture" if cells is None else "extra")
        return lines(p, dict(format="di.corroboration.v1", fields=FIELDS, missing_action="3" * 64, stages=stages))

    def test_missing_is_not_an_action_or_an_independent_observation(self):
        w = Witness(missing=0)
        w.submit(1, 1, 0, 1, "risk", 100, True)
        self.assertIsNone(w.observe(100, 1, 1, 0, existing=False))
        self.assertIsNone(w.observe(101, 1, 2, 0, existing=True))
        self.assertIsNone(w.observe(101, 1, 4, 0, existing=False))
        self.assertIsNone(w.observe(5000, 1, 3, 0, existing=False))
        x = w.observe(9000, 1, 1, 0, existing=False)
        self.assertEqual(x.values[:5], (1, 0, 0, 0, 1))
        self.assertEqual(x.values, mask(x.values))
        self.assertIsNone(w.observe(9001, 1, 1, 0, existing=False))

    def test_evidence_at_the_same_second_or_after_expiry_is_not_used(self):
        for when, expected in [(200, (0, 0)), (201, (0, 1))]:
            w = Witness()
            w.submit(1, 7, 9, 1, "incident", 0, True)
            w.submit(1, 7, 9, 2, "judgement", 200, False, warning=True)
            self.assertIsNone(w.observe(100, 1, 7, 9, existing=True))
            x = w.observe(when, 1, 7, 9, existing=False)
            self.assertEqual(x.values[16:18], expected)
        w = Witness()
        w.submit(1, 7, 9, 1, "incident", 0, True)
        w.observe(5, 1, 7, 9, existing=False)
        self.assertIsNone(w.observe(86401, 1, 7, 9, existing=False))
        with self.assertRaises(ValueError):
            w.observe(86399, 1, 7, 9, existing=True)

    def test_latest_confirmation_restarts_each_episode_and_checks_prior_normal(self):
        w = Witness()
        w.submit(1, 7, 9, 1, "old", 0, True)
        w.submit(1, 3, 9, 2, "new", 5, True)
        w.submit(1, 7, 9, 3, "ordinary", 6, False)
        w.observe(4, 1, 7, 9, existing=True)
        self.assertIsNone(w.observe(6, 1, 3, 9, existing=False))
        hit = w.observe(8, 1, 3, 9, existing=False)
        self.assertEqual((hit.ticket, hit.values[15], hit.values[18]), ("new", 1, 1))
        self.assertEqual(hit.values[16:18], (0, 0))

    def test_reject_arbitrary_programs(self):
        for features, cells in (([0], [True]), ([0, 1], [4]), ([3, 1], [1]),
                                ([0, 0], [1]), ([20], [1]), ([False], [1]), ([1], [])):
            with self.assertRaises(ValueError):
                Policy([dict(features=features, cells=cells)])
        with self.assertRaises(ValueError):
            Policy([dict(features=[0], cells=[1], action="change")])

    def run_once(self, policy):
        lines(self.events, event(1), event(3900), event(3901), event(3902), event(3903), event(9001))
        plain = review(self.events, 14400, references=True)
        lines(self.actions, grade(plain["references"][0]["ticket"], 300))
        original = review(self.events, 14400, feedback=self.actions, references=True)
        alarm, = [r for r in original["references"] if "warning_ticket" in r]
        self.assertEqual(alarm["line"], 3)
        lines(self.warnings, grade(alarm["warning_ticket"], 3901))
        params = dict(feedback=self.actions, warning_feedback=self.warnings, references=True, corroborate=policy)
        proposed = review(self.events, 14400, **params)
        candidate, = [r for r in proposed["references"] if "candidate_ticket" in r]
        self.assertEqual((candidate["line"], candidate["risk_ready"]), (4, 3900))
        self.assertTrue(candidate["missing_action"])
        self.assertIsNone(candidate["prior_warning_ready"])
        self.assertEqual(original["counts"]["reviews"], proposed["counts"]["reviews"])
        self.assertIn(alarm["warning_ticket"], [v.get("warning_ticket") for v in proposed["references"]])
        return params, candidate

    def test_existing_and_supplemental_tickets_are_separate(self):
        params, card = self.run_once(self.policy([3]))
        with self.assertRaises(ValueError):
            review(self.events, 14400, **params, candidate_feedback=self.warnings)
        with self.assertRaises(ValueError):
            review(self.events, 14400, **params, candidate_feedback=lines(self.audit, grade(card["candidate_ticket"], 3901)))
        lines(self.audit, grade(card["candidate_ticket"], 9000))
        data = review(self.events, 14400, **params, candidate_feedback=self.audit)
        self.assertEqual(data["counts"]["warning_incident"], 2)
        self.assertEqual(data["corroboration"]["state"], "no_normal_examples")
        self.assertEqual(data["corroboration"]["counts"]["added_missing"], 1)
        lines(self.audit, grade(card["candidate_ticket"], 9000, "normal"))
        changed = review(self.events, 14400, **params, candidate_feedback=self.audit)
        self.assertEqual(changed["corroboration"]["state"], "normal_warning")
        self.assertEqual(changed["counts"]["warning_incident"], 1)
        self.assertEqual([r.get("ticket") for r in changed["references"]],
                         [r.get("ticket") for r in data["references"]])
        with self.assertRaises(ValueError):
            review(self.events, 14400, **dict(params, corroborate=self.policy()), candidate_feedback=self.audit)

    def test_audited_held_back_row_never_becomes_a_warning(self):
        params, card = self.run_once(self.policy())
        lines(self.audit, grade(card["candidate_ticket"], 5000))
        result = review(self.events, 14400, **params, candidate_feedback=self.audit)
        self.assertEqual(result["corroboration"]["counts"]["withheld_incident"], 1)
        self.assertEqual(result["counts"]["warnings"], 1)
        with self.assertRaises(ValueError):
            review(self.events, 14400, candidate_feedback=self.audit)
        with redirect_stderr(StringIO()) as err:
            self.assertEqual(cli.main(["review-schedule", str(self.events), "--corroborate", str(self.policy())]), 2)
        self.assertNotIn(str(self.events), err.getvalue())

    def training(self, label, offset, end, *, late=False):
        p = self.root / label
        p.mkdir()
        data = lines(p / "input", event(offset + 1), event(offset + 3901), event(offset + 3902), event(offset + end))
        cards = review(data, 100000, references=True)["references"]
        evidence = lines(p / "known", grade(cards[0]["ticket"], offset + 300))
        capture = review(data, 100000, references=True, feedback=evidence, corroborate=self.policy())
        extra, = [r for r in capture["references"] if "candidate_ticket" in r]
        dt = end if late else 4000
        responses = lines(p / "extra", grade(extra["candidate_ticket"], offset + dt))
        return data, evidence, lines(p / "basis"), responses

    def test_local_refit_checks_record_identity_and_outcome_cutoff(self):
        opts = dict(features=[[0, 4]], order=None, support="all")
        plan = lines(self.root / "plan", dict(format="di.corroboration-study.v1", rounds=[opts]))
        a = self.training("early", 0, 9000)
        b = self.training("late", 14400, 7600)
        unknown = self.training("later", 28800, 7600, late=True)
        with self.assertRaises(ValueError):
            learn([a, a], self.policy(), plan, 100000)
        self.assertEqual(learn([a, unknown], self.policy(), plan, 100000)["unknown"], 1)
        self.assertEqual(learn([a, b, unknown], self.policy(), plan, 100000)["policy"]["stages"], [])
        result = learn([a, b], self.policy(), plan, 100000)
        self.assertEqual(result["policy"]["stages"], [dict(features=[0, 4], cells=[3])])
        self.assertNotIn("3" * 64, json.dumps(result["rounds"]))
        with redirect_stdout(StringIO()) as out:
            args = ["learn-corroboration", "--capture", str(self.policy()), "--plan", str(plan)]
            for history in (a, b):
                args.extend(["--history", *map(str, history)])
            self.assertEqual(cli.main(args), 0)
        self.assertEqual(json.loads(out.getvalue()), result)
