"""Corrections must retain individual evidence and cannot leak across baseline conditions."""
import json
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity import cli
from dynamic_immunity.control.correction import learn, plan
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.immune.correction import FIELDS, FIXED, Policy, Study, limits
from dynamic_immunity.immune.corroboration import Example
from test_flow_review import lines
from test_review_schedule import event

ROOT = [dict(features=[0, 16, 22], cells=[5, 7])]
POOL = {"branch": [1, 2]}


def example(i, *bits, y=0, late=False, ready=True, actor=None):
    vector = tuple(int(j in bits) for j in range(32))
    return Example("one", i, i if actor is None else actor, i * 10, 0, vector, y, late, ready)


def panel():
    return [example(1, 0, 22), example(2, 0, 22), example(3, 0, 22, late=True),
            example(4, 0, 1, 22, y=1), example(5, 0, 1, 22, y=1, late=True),
            example(6, 2, 22, y=1), example(7, 2, 22, y=1), example(8, 2, 22, y=1, late=True)]


class CorrectionTests(unittest.TestCase):
    def test_repairs_are_local_and_can_preserve_every_confirmed_alert(self):
        lab = Study(panel(), ROOT)
        path, report = lab.choose("seed", POOL, FIXED)
        self.assertTrue(report[0]["eligible"])
        self.assertEqual(report[0]["metrics"][:2], [3, 3])
        self.assertEqual(lab.decisions[path], {3, 4, 5, 6, 7})
        rule = Policy(ROOT, lab.paths[path])
        self.assertEqual(rule.decision(example(11, 0, 22).values), (0, 1))
        self.assertEqual(rule.decision(example(12, 0, 16, 22).values), (1, 0))
        self.assertEqual(rule.decision(example(13, 2, 22).values), (2, 1))
        self.assertEqual(rule.decision(example(14, 2).values), (0, 0))
        next_path, _ = lab.choose(path, {"next": [1, 2]}, FIXED)
        self.assertEqual(next_path, path)
        add_path, _ = lab.choose("seed", POOL, FIXED, additions=True)
        self.assertEqual(lab.decisions[add_path], set(range(8)))

    def test_opposite_late_and_ambiguous_grades_only_veto_their_own_branch(self):
        for y in (1, 2):
            lab = Study(panel() + [example(9, 0, 22, y=y, late=True)], ROOT)
            path, audit = lab.choose("seed", POOL, FIXED)
            self.assertEqual(audit[0]["metrics"][:2], [0, 3])
            self.assertEqual(audit[0]["rejected"], 1)
            self.assertIn(8, lab.decisions[path])
            self.assertEqual(limits(lab.rows, lab.active)["inseparable"], 3)

    def test_identity_delay_and_independent_reproduction(self):
        for one in [example(2, 0, 22, actor=1), example(2, 0, 22, ready=False),
                    example(2, 0, 22, late=True)]:
            rows = panel()
            rows[1] = one
            lab = Study(rows, ROOT)
            _, stats = lab.choose("seed", POOL, FIXED)
            self.assertEqual(stats[0]["metrics"][0], 0)
        for subset in (panel()[:3], panel()[:2] + panel()[3:5]):
            lab = Study(subset, ROOT)
            self.assertEqual(lab.choose("seed", POOL, FIXED)[0], "seed")
        for support in ("three", "separate", "reproduced"):
            lab = Study(panel(), ROOT)
            self.assertEqual(lab.choose("seed", POOL, dict(FIXED, support=support))[0], "seed")

    def test_margin_and_veto_when_the_only_distinction_is_one_bit(self):
        rows = panel()[:5]
        lab = Study(rows, ROOT)
        self.assertEqual(lab.choose("seed", POOL, dict(FIXED, support="margin"))[0], "seed")
        self.assertNotEqual(lab.choose("seed", POOL, FIXED)[0], "seed")
        with self.assertRaises(ValueError):
            Study(rows + [rows[0]], ROOT)

    def test_invalid_tables_and_unknown_evidence_are_not_admitted(self):
        for cells in ([[1, 5, 1, True]], [[2, 5, 0, 0]], [[1, 4, 0, 1]], [[1, 5, 4, 1]],
                      [[0, 1, 0, 0]], [[1, 5, 0, 1], [1, 5, 0, 0]], []):
            with self.assertRaises(ValueError):
                Policy(ROOT, [dict(features=[1, 2], cells=cells)])
        for bits in ([0, 0], [1, 0], [0, False], [1, 32]):
            with self.assertRaises(ValueError):
                Policy(ROOT, [dict(features=bits, cells=[[0, 0, 1, 1]])])
        with self.assertRaises(ValueError):
            Policy(ROOT, [dict(features=[0, 1], cells=[[0, 0, 1, 1]])] * 5)
        stats = limits([example(1, 1, y=1), example(2, 22, y=1), example(3, 22, y=2)], set())
        self.assertEqual((stats["missed"], stats["recoverable"], stats["no_reference"]), (2, 0, 1))


class CorrectionControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.seed = lines(self.home / "parent", dict(format="di.corroboration.v2", fields=FIELDS,
                                                       missing_action=None, stages=ROOT))
        self.steps = dict(format="di.correction-study.v1", rounds=[dict(FIXED, features=[[1, 2]])])
        self.plan = lines(self.home / "plan", self.steps)

    def recording(self, offset, end, incident=False):
        folder = self.home / str(offset)
        folder.mkdir()
        events = [event(offset + t) for t in (0, 101, 201, 3601, 7600, 7601, 7602, end)]
        if not incident:
            events[4]["peer"] = "4" * 64
        data = lines(folder / "rows", *events)
        ids = {r["line"]: r["ticket"] for r in review(data, 180000, references=True)["references"]}
        known = lines(folder / "reviews", dict(ticket=ids[3], reviewed_at=3600 + offset, verdict="normal"),
                      dict(ticket=ids[4], reviewed_at=3900 + offset, verdict="incident"))
        result = review(data, 180000, feedback=known, references=True, corroborate=self.seed)
        candidate, = [r for r in result["references"] if "candidate_ticket" in r]
        self.assertEqual(candidate["stage"], 1)
        grades = lines(folder / "labels", dict(ticket=candidate["candidate_ticket"], reviewed_at=8000 + offset,
                                              verdict="incident" if incident else "normal"))
        return data, known, lines(folder / "warnings"), grades

    def test_learning_uses_dated_tickets_and_can_withhold_a_false_alarm_without_touching_primary(self):
        sources = [self.recording(i * 30000, 24000 if i < 3 else 12000, i in (2, 4)) for i in range(5)]
        before = self.seed.read_bytes()
        result = learn(sources, self.seed, self.plan, 180000)
        self.assertEqual((result["before"]["normal"], result["after"]["normal"]), (3, 0))
        self.assertEqual(result["after"]["incident"], 2)
        self.assertEqual(result["state"], "independent_validation_required")
        corrected = lines(self.home / "corrected", result["policy"])
        data, known, warning, grades = sources[0]
        run = review(data, 180000, feedback=known, references=True, corroborate=corrected,
                     baseline_corroborate=self.seed, baseline_candidate_feedback=grades)
        item, = [x for x in run["references"] if "candidate_ticket" in x]
        self.assertEqual((item["stage"], item["baseline_stage"], item["correction"]), (0, 1, 1))
        self.assertEqual(run["replacement"]["state"], "incomplete")
        self.assertEqual(run["counts"]["warnings"], 1)
        self.assertEqual(self.seed.read_bytes(), before)
        with self.assertRaises(ValueError):
            learn([sources[0]] * 2, self.seed, self.plan, 180000)
        with self.assertRaises(ValueError):
            learn(sources, corrected, self.plan, 180000)
        with self.assertRaises(ValueError):
            review(data, 180000, feedback=known, corroborate=corrected, candidate_feedback=grades)
        flags = ["learn-corroboration", "--parent", str(self.seed), "--plan", str(self.plan)]
        for group in sources:
            flags.extend(["--history", *map(str, group)])
        with redirect_stdout(StringIO()) as response:
            self.assertEqual(cli.main(flags), 0)
        self.assertEqual(json.loads(response.getvalue()), result)

    def test_only_numeric_predeclared_corrections_are_accepted(self):
        for change in [dict(support="anything"), dict(features=[[0, 32]]), dict(order="custom"),
                       dict(features=[[True, 4]]), dict(script="external")]:
            x = dict(self.steps, rounds=[dict(self.steps["rounds"][0], **change)])
            with self.assertRaises(ValueError):
                plan(lines(self.plan, x))
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(["learn-corroboration", "--parent", str(self.seed), "--plan",
                                       str(self.plan), "--history", "1", "2", "3", "4"]), 2)
