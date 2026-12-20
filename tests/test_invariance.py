"""Context learning is additive and subject to three separate evidence gates."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity.control.corroboration import Audit
from dynamic_immunity.control.correction import learn
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.control.invariance import FORMAT, select, validate
from dynamic_immunity.control.rehearsal import ReplayHistory
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from dynamic_immunity.immune.invariance import InvariantPolicy, Path as Track, Study, confirm, retained, separated
from test_rehearsal import ROOT, EXT
from test_flow_review import lines
from test_correction import example
import test_correction


STEP = dict(drop=[16, 32, 48], detail=[37], minimum=2, rank="contrasts")
PLAN = dict(format=FORMAT, fit_records=1, feedback_records=1, rounds=[STEP])


def batch(source):
    def case(i, age, verdict, observed):
        x = example(i, 22, age, y=verdict)
        return replace(x, source=source, values=x.values + tuple(int(j == observed) for j in range(32, 64)))

    return [case(1, 13, 1, 37), case(2, 14, 1, 37), case(3, 13, 0, 38)]


class InvarianceTests(unittest.TestCase):
    def setUp(self):
        self.parent = OrderPolicy(ROOT, EXT)
        self.fit, self.later, self.final = (batch(k) for k in "abc")

    def test_learned_group_differs_from_a_frozen_context(self):
        lab = Study(self.parent, self.fit, self.later)
        self.assertEqual(len(separated(self.fit)), 1)
        self.assertEqual(len(list(lab.options(Track(), STEP))), 2)
        path, record = lab.advance(Track(), STEP)
        self.assertEqual(record["matched"], [2, 0, 0])
        self.assertEqual(record["candidate"]["drop"], 16)
        locked = dict(STEP, drop=[0])
        self.assertEqual(lab.advance(Track(), locked, locked=True)[0], Track())
        policy = InvariantPolicy(ROOT, EXT, path.export())
        self.assertEqual([policy.match(r.values) for r in self.final], [3, 3, 0])
        original = list(self.fit[0].values)
        original[0] = 1
        self.assertEqual(policy.match(original), 1)
        original[0], original[3], original[35] = 0, 1, 1
        self.assertEqual(policy.match(original), 2)
        self.assertEqual(len(self.parent.rules), 2)

    def test_retained_evidence_cannot_be_dropped_or_used_as_an_alert_alone(self):
        for mask in range(256):
            self.assertTrue({4, 16, 17, 18, 22}.issubset(retained(mask)))
        fit = self.fit
        for rows in (fit[:-1], [fit[0], replace(fit[0], actor=2), fit[-1]],
                     [replace(r, actor="same") for r in fit], fit + [replace(fit[1], verdict=2)]):
            self.assertEqual(Study(self.parent, rows, self.later).advance(Track(), STEP)[0], Track())

    def test_bad_feedback_cannot_buy_another_attempt_or_a_different_candidate(self):
        good, record = Study(self.parent, self.fit, self.later).advance(Track(), STEP)
        for y in (0, 2):
            later = [replace(self.later[0], verdict=y)] + self.later[1:]
            failed, rejected = Study(self.parent, self.fit, later).advance(Track(), STEP)
            self.assertEqual(record["candidate"], rejected["candidate"])
            self.assertEqual((failed.attempted, failed.rules), (good.attempted, ()))
            self.assertEqual(confirm(good, later)[0], Track())
        self.assertEqual(confirm(good, self.final[:2])[0], Track())
        self.assertEqual(confirm(good, self.final)[0].export(), good.export())

    def test_only_later_confirmation_can_veto_and_never_reselect(self):
        history = ReplayHistory()
        history.policy = self.parent
        history.rows = self.fit + self.later + self.final
        history.periods = [(0, 45, 3), (46, 85, 6), (86, 125, 9)]
        result = select(history, PLAN)
        self.assertEqual(result["state"], "independent_validation_required")
        self.assertEqual(result["policy"]["format"], "di.corroboration.v6")
        self.assertEqual(result["policy"]["extensions"], EXT)
        history.rows[-2] = replace(history.rows[-2], verdict=0)
        bad = select(history, PLAN)
        self.assertEqual(bad["rounds"], result["rounds"])
        self.assertIsNone(bad["policy"])
        history.periods[1] = (45, 85, 6)
        with self.assertRaises(ValueError):
            select(history, PLAN)

    def test_reject_invalid_steps_and_overbroad_policy(self):
        for edit in (dict(drop=[0, 1, 2]), dict(drop=[1, 1, 2]), dict(drop=[4, 2, True]),
                     dict(detail=[31]), dict(detail=[33, 33]), dict(minimum=1), dict(rank="custom"),
                     dict(detail=list(range(32, 45))), dict(script="invalid")):
            with self.assertRaises(ValueError):
                validate(dict(PLAN, rounds=[dict(STEP, **edit)]))
        for k in (0, True, 17):
            with self.assertRaises(ValueError):
                validate(dict(PLAN, fit_records=k))
        condition = dict(drop=255, context=16, detail=[37], value=0)
        for edit in (dict(context=0), dict(context=32), dict(value=True), dict(drop=0), dict(detail=[])):
            with self.assertRaises(ValueError):
                InvariantPolicy(ROOT, EXT, [dict(condition, **edit)])
        with self.assertRaises(ValueError):
            InvariantPolicy(ROOT, EXT, [condition] * 2)

    def test_recordings_are_bound_to_their_own_parent_and_clock(self):
        with TemporaryDirectory() as tmp:
            self.home = Path(tmp)
            seed = dict(format="di.corroboration.v4", fields=FIELDS, stages=ROOT, missing_action=None, extensions=EXT)
            self.seed = lines(self.home / "parent", seed)
            inputs = [test_correction.CorrectionControllerTests.recording(self, i * 30000, 24000, bool(i))
                      for i in range(3)]
            plan = lines(self.home / "plan", PLAN)
            result = learn(inputs, self.seed, plan, 180000)
            self.assertEqual(result["state"], "insufficient_contrasts")
            self.assertIsNone(result["policy"])
            child = dict(seed, format="di.corroboration.v6",
                         conditions=[dict(drop=255, context=16, detail=[37], value=1)])
            path = lines(self.home / "child", child)
            for wrong in (inputs[:2], inputs[::-1], inputs * 2):
                with self.assertRaises(ValueError):
                    learn(wrong, self.seed, plan, 180000)
            with self.assertRaises(ValueError):
                ReplayHistory().attach(Audit(path, None, 180000, "clock"))
            d, k, w, g = inputs[0]
            compared = review(d, 180000, feedback=k, warning_feedback=w, references=True, corroborate=path,
                              baseline_corroborate=self.seed, baseline_candidate_feedback=g)
            card, = [r for r in compared["references"] if "candidate_ticket" in r]
            self.assertEqual((card["stage"], card["baseline_stage"], card["invariant"]), (1, 1, 0))
            with self.assertRaises(ValueError):
                review(d, 180000, feedback=k, corroborate=path, candidate_feedback=g)


class PostVerdictTests(unittest.TestCase):
    def audit(self):
        from dynamic_immunity.control.invariance import ConflictAudit
        return ConflictAudit(InvariantPolicy(ROOT, EXT, [
            dict(drop=255, context=16, detail=[37], value=1),
            dict(drop=255, context=16, detail=[38], value=1)]))

    def test_subsequent_match_protects_a_detection_and_prevents_a_local_fix(self):
        audit = self.audit()
        vector = lambda *bits: tuple(int(i in bits) for i in range(64))
        for values, y in ((vector(22, 37, 38), 1), (vector(22, 37, 40), 1), (vector(22, 37), 0)):
            audit.observe(audit.policy.match(values), values, y)
        first = audit.report()[0]
        self.assertEqual((first["incident"], first["normal"], first["shared_incident"]), (2, 1, 1))
        costs = {r["field"]: r["lost"] for r in first["alternatives"]}
        self.assertEqual(costs[FIELDS[40]], 0)
        self.assertEqual(costs[FIELDS[41]], 1)
        self.assertNotIn(FIELDS[37], costs)
        audit.observe(3, vector(22, 37, 38), 0)
        self.assertEqual(audit.report()[0]["state"], "overlapping_normal")
        self.assertFalse(audit.report()[0]["alternatives"])

    def test_ungraded_results_suppress_diagnosis(self):
        audit = self.audit()
        bits = tuple(int(i in (22, 37)) for i in range(64))
        audit.observe(3, bits, 0)
        audit.observe(3, bits, 2)
        self.assertEqual(audit.report()[0]["state"], "incomplete")
        self.assertFalse(audit.report()[0]["alternatives"])
