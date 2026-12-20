"""Use the same observations for every selector and keep candidate labels out of coverage."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity import cli
from dynamic_immunity.control.correction import CorrectionHistory, learn
from dynamic_immunity.control.selection import FORMAT, Coverage, coverage, select, validate
from dynamic_immunity.immune.selection import METRICS, Selection
from test_correction import ROOT, example, panel
from test_flow_review import lines
import test_correction

BANK = [[1, 2], [1, 2], [1, 2, 3]]
PREVIEW = dict(format=FORMAT, rounds=[], bank=BANK, catalog=None)


def examples():
    return [replace(row, source=s) for s in ("a", "b", "c") for row in panel()]


def method(index=0):
    return dict(minimum=2, distance=0, weights=[int(i == index) for i in range(len(METRICS))])


def training():
    h = CorrectionHistory()
    h.rows = examples()
    h.inputs = {b"a", b"b", b"c"}
    h.template = "a" * 64
    h.stages = ROOT
    return h


class SelectionTests(unittest.TestCase):
    def test_identical_decision_changes_are_one_option_even_after_a_vote(self):
        lab = Selection(examples(), ROOT, BANK)
        self.assertEqual(lab.info, dict(submitted=3, projections=2, conditions=4, distinct=2,
                                        records=3, rows=24, options=2, recoverable=9, removable=9))
        self.assertEqual(lab.feature(0, ())[:8], [9, 0, 9, 3, 3, 3, 9, 9])
        a, _ = lab.select((), method())
        b, _ = lab.select((), method(1))
        self.assertEqual(len(lab.decisions(a) - lab.lab.active), 9)
        self.assertEqual(len(lab.lab.active - lab.decisions(b)), 9)
        self.assertEqual(lab.select(a, method(1))[1]["reason"], "insufficient_choices")
        self.assertEqual(lab.select((), dict(method(), minimum=4))[1]["reason"], "abstained")
        self.assertEqual(lab.select((), method(10), votes=[3])[0], (3,))
        self.assertEqual(lab.select((), method(10))[0], ())
        self.assertEqual(lab.select((), method(1), additions=True)[0], ())

    def test_time_and_exclusion_errors_survive_only_as_sibling_statistics(self):
        for grade, position in [(1, 12), (2, 14)]:
            mixed = examples() + [replace(example(9, 0, 22, y=grade, late=True), source="c")]
            lab = Selection(mixed, ROOT, BANK)
            self.assertEqual(lab.info["removable"], 0)
            self.assertEqual(lab.feature(0, (), reveal=0)[11:], [0] * 5)
            self.assertEqual(lab.feature(0, (), reveal=1)[11:], [1, 0, 0, 0, 0])
            self.assertEqual(lab.feature(0, (), reveal=2)[position], 1)
            self.assertEqual(lab.feature(0, (), reveal=2)[15], 0)
            self.assertGreater(lab.feature(0, (), reveal=3)[15], 0)
        with self.assertRaises(ValueError):
            Selection(panel(), ROOT, BANK)
        solitary = panel() + [replace(example(1, 22), source="two")]
        self.assertEqual(Selection(solitary, ROOT, BANK).info["options"], 0)

    def test_preview_has_no_policy_and_binds_replies_to_one_catalog(self):
        h = training()
        preview = select(h, validate(PREVIEW))
        self.assertNotIn("policy", preview)
        self.assertEqual(preview["state"], "preflight_only")
        step = dict(method=method(), votes=[0], reveal=2)
        plan = validate(dict(PREVIEW, catalog=preview["catalog"], rounds=[step]))
        result = select(h, plan)
        self.assertEqual(result["after"]["incident"] - result["before"]["incident"], 9)
        self.assertEqual(result["state"], "normal_warning")
        self.assertEqual(result["policy"]["format"], "di.corroboration.v3")
        with self.assertRaises(ValueError):
            select(h, dict(plan, rounds=[dict(step, votes=[99])]))
        with self.assertRaises(ValueError):
            select(h, dict(plan, bank=BANK[:1]))
        for change in (dict(verdict=2), dict(observed=1), dict(before_split=False)):
            other = training()
            other.rows[0] = replace(other.rows[0], **change)
            with self.assertRaises(ValueError):
                select(other, plan)
        for changes in (dict(votes=[True]), dict(votes=[0, 0]), dict(reveal=4), dict(method="unknown"),
                        dict(method=dict(method(), weights=[1])), dict(extra=1),
                        dict(method=dict(method(), minimum=True))):
            with self.assertRaises(ValueError):
                validate(dict(plan, rounds=[dict(step, **changes)]))

    def test_coverage_never_ranks_or_consumes_the_target_grade(self):
        h = training()
        check = Coverage(h)
        lab = Selection(h.rows, ROOT, BANK)
        self.assertEqual(coverage(lab, []), dict(rows=0, with_reference=0, active_conditions=0, options=0, reachable=0))
        check.values = [example(10, 2).values, example(11, 2, 22).values] * 3
        report = select(h, PREVIEW, check)
        self.assertEqual(report["coverage"], dict(rows=6, with_reference=3, active_conditions=2, options=1, reachable=3))
        self.assertEqual(report["state"], "insufficient_choices")
        self.assertEqual(report["catalog"], select(h, PREVIEW)["catalog"])
        self.assertNotIn("policy", report)
        with self.assertRaises(ValueError):
            check.observe(1, "a", 20, None, "normal", 21)
        with self.assertRaises(ValueError):
            check.finish(b"a", 0, 100)

    def test_real_cli_replays_only_ungraded_candidates_on_a_disjoint_record(self):
        with TemporaryDirectory() as folder:
            self.home = Path(folder)
            self.seed = lines(self.home / "seed", dict(format="di.corroboration.v2",
                              fields=test_correction.FIELDS, missing_action=None, stages=ROOT))
            inputs = [test_correction.CorrectionControllerTests.recording(self, i * 30000,
                      24000 if i < 3 else 12000, i in (2, 4)) for i in range(6)]
            path = lines(self.home / "plan", PREVIEW)
            flags = ["learn-corroboration", "--parent", str(self.seed), "--plan", str(path)]
            for source in inputs[:5]:
                flags.extend(["--history", *map(str, source)])
            with redirect_stdout(StringIO()) as response:
                self.assertEqual(cli.main([*flags, "--check-coverage", *map(str, inputs[-1][:3])]), 0)
            result = json.loads(response.getvalue())
            self.assertEqual((result["records"], result["coverage"]["rows"]), (5, 1))
            self.assertNotIn("policy", result)
            with redirect_stderr(StringIO()):
                self.assertEqual(cli.main([*flags, "--check-coverage", *map(str, inputs[0][:3])]), 2)
            step = dict(method="volume", votes=[], reveal=3)
            lines(path, dict(PREVIEW, catalog=result["catalog"], rounds=[step]))
            with self.assertRaises(ValueError):
                learn(inputs[:5], self.seed, path, 200000, check_coverage=[inputs[-1][:3]])
