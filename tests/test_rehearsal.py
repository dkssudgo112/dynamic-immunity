"""A replay may add a warning. It cannot cancel an old decision or review."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity.control.corroboration import Audit
from dynamic_immunity.control.correction import learn
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.control.rehearsal import FORMAT, ReplayHistory, select, validate
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy
from dynamic_immunity.immune.rehearsal import Path as ReplayPath, Rehearsal, ReplayPolicy, signature
from test_correction import ROOT, example
from test_flow_review import lines
import test_correction


STEP = dict(minimum=2, features=[37, 38], weights=[1] * 10)
PLAN = dict(format=FORMAT, fit_records=1, rounds=[STEP])
EXT = [dict(features=[3, 35], cells=[3])]


def rows(offset=0):
    result = []
    for i, bit in enumerate((37, 37, 38, 38, None), 1):
        row = example(i, 22, actor=i, y=int(bit is not None))
        result.append(replace(row, values=row.values + tuple(int(j == bit) for j in range(32, 64)),
                              observed=row.observed + offset))
    return result


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.parent = OrderPolicy(ROOT, EXT)

    def test_only_reviewed_contrasts_with_distinct_actors_and_later_normals_qualify(self):
        for data in (rows()[:-1], [replace(r, actor=1) for r in rows()],
                     [replace(r, source=str(i), actor="same") for i, r in enumerate(rows())],
                     rows() + [replace(rows()[0], verdict=2)]):
            lab = Rehearsal(self.parent, data, rows(100))
            self.assertFalse(lab.ready)
            self.assertEqual(lab.advance(ReplayPath(), STEP)[0], ReplayPath())
        self.assertFalse(Rehearsal(self.parent, rows(), rows(100)[:-1]).ready)

    def test_second_period_can_only_veto_and_spends_the_choice(self):
        start, later = rows(), rows(100)
        positive = Rehearsal(self.parent, start, later)
        path, good = positive.advance(ReplayPath(), STEP)
        self.assertEqual(good["match"], [2, 0, 0])
        self.assertEqual(len(path.rules), 1)
        for verdict in (0, 2):
            veto = Rehearsal(self.parent, start, [replace(later[0], verdict=verdict)] + later[1:])
            failed, bad = veto.advance(ReplayPath(), STEP)
            self.assertEqual(bad["candidate"], good["candidate"])
            self.assertEqual((failed.tried, failed.rules), (path.tried, ()))
            next_path, retried = veto.advance(failed, STEP)
            self.assertNotEqual(retried["candidate"], bad["candidate"])
            self.assertTrue(next_path.covers(later[2]))
            self.assertFalse(next_path.covers(later[0]))

    def test_fallback_unknown_and_completed_rules_preserve_parent(self):
        a = rows()
        lab = Rehearsal(self.parent, a, rows(100))
        path, status = lab.advance(ReplayPath(), dict(STEP, features=[32]))
        self.assertEqual(status["metrics"][-1], 1)
        child = ReplayPolicy(ROOT, EXT, path.export())
        self.assertEqual(child.match(a[0].values), 3)
        self.assertEqual(child.match(a[-1].values), 0)
        bits = list(a[0].values)
        bits[0] = 1
        self.assertEqual(child.match(bits), 1)
        bits[0], bits[3], bits[35] = 0, 1, 1
        self.assertEqual(child.match(bits), 2)
        self.assertEqual(signature(a[0].values), (1 << 22, 1 << 5))
        self.assertEqual(len(self.parent.rules), 2)

    def test_format_limits(self):
        for value in (dict(minimum=True), dict(minimum=1), dict(weights=[0] * 9), dict(features=[31]),
                      dict(features=[33, 33]), dict(features=[64]), dict(code="ignore")):
            with self.assertRaises(ValueError):
                validate(dict(PLAN, rounds=[dict(STEP, **value)]))
        rule = dict(old=1 << 16, features=[37], value=0)
        for data in ([], [rule] * 2, [dict(rule, old=1)], [dict(rule, value=True)],
                     [dict(rule, value=2)], [dict(rule, features=[32, 31])], [dict(rule, extra=0)]):
            with self.assertRaises(ValueError):
                ReplayPolicy(ROOT, EXT, data)

    def test_preview_temporal_boundary_and_candidate(self):
        history = ReplayHistory()
        history.policy = self.parent
        history.rows = rows() + rows(100)
        history.periods = [(0, 90, 5), (90, 190, 10)]
        with self.assertRaises(ValueError):
            select(history, PLAN)
        history.periods[1] = (100, 190, 10)
        self.assertIsNone(select(history, dict(PLAN, rounds=[]))["policy"])
        result = select(history, PLAN)
        self.assertEqual(result["state"], "independent_validation_required")
        self.assertEqual(result["policy"]["extensions"], EXT)
        self.assertEqual(result["policy"]["format"], "di.corroboration.v5")

    def test_real_tickets_cannot_cross_versions_or_be_reused(self):
        with TemporaryDirectory() as tmp:
            self.home = Path(tmp)
            config = dict(format="di.corroboration.v4", fields=FIELDS, stages=ROOT, missing_action=None, extensions=EXT)
            self.seed = lines(self.home / "parent", config)
            inputs = [test_correction.CorrectionControllerTests.recording(self, i * 30000, 24000, bool(i))
                      for i in range(2)]
            plan = lines(self.home / "plan", PLAN)
            report = learn(inputs, self.seed, plan, 180000)
            self.assertEqual(report["state"], "insufficient_contrasts")
            self.assertIsNone(report["policy"])
            v5 = dict(config, format="di.corroboration.v5", replays=[dict(old=1 << 16, features=[37], value=1)])
            path = lines(self.home / "child", v5)
            data, known, warnings, grades = inputs[0]
            result = review(data, 180000, feedback=known, warning_feedback=warnings, references=True, corroborate=path,
                            baseline_corroborate=self.seed, baseline_candidate_feedback=grades)
            card, = [r for r in result["references"] if "candidate_ticket" in r]
            self.assertEqual((card["stage"], card["baseline_stage"], card["replay"]), (1, 1, 0))
            self.assertNotEqual(card["candidate_ticket"], card["baseline_candidate_ticket"])
            self.assertEqual(result["replacement"]["state"], "incomplete")
            with self.assertRaises(ValueError):
                review(data, 180000, feedback=known, corroborate=path, candidate_feedback=grades)
            with self.assertRaises(ValueError):
                learn(inputs[::-1], self.seed, plan, 180000)
            with self.assertRaises(ValueError):
                learn(inputs * 2, self.seed, plan, 180000)
            with self.assertRaises(ValueError):
                ReplayHistory().attach(Audit(path, None, 180000, "clock"))

    def test_unlabeled_coverage_has_no_policy_and_cannot_share_recordings(self):
        from dynamic_immunity.control.rehearsal import FutureCoverage
        history = ReplayHistory()
        history.policy = self.parent
        history.rows = rows() + rows(100)
        history.periods = [(0, 90, 5), (100, 190, 10)]
        history.inputs.add(b"old")
        preview = dict(PLAN, rounds=[])
        coverage = FutureCoverage(history)
        with self.assertRaises(ValueError):
            coverage.finish(b"old", 200, 290)
        with self.assertRaises(ValueError):
            coverage.finish(b"separate", 189, 290)
        coverage.finish(b"future", 200, 290)
        coverage.values = [tuple(int(j in (3, 22)) for j in range(64))]
        result = select(history, preview, coverage)
        self.assertEqual(result["state"], "no_reachable_cases")
        self.assertEqual(result["reach"]["future"]["upper_bound"], 0)
        coverage.values.extend(r.values for r in rows())
        result = select(history, preview, coverage)
        self.assertEqual(result["reach"]["future"]["upper_bound"], 5)
        self.assertIsNone(result["policy"])
        with self.assertRaises(ValueError):
            select(history, PLAN, coverage)
