"""Check the arrival boundary, duplicate evidence and the exact history attached to a ticket."""
from pathlib import Path
import tempfile
import unittest

from dynamic_immunity.control.corroboration import Audit, History, proposals
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.immune.corroboration import Example, Opportunity, Witness
from dynamic_immunity.immune.normal_history import (
    FIELDS, NormalPolicy, NormalStudy, NormalWitness, WINDOW, compare,
)
from test_flow_review import lines
from test_review_schedule import event


class NormalHistoryTests(unittest.TestCase):
    def test_wait_for_both_event_and_verdict_and_separate_actors(self):
        for release, expected in ((129, 1), (130, 0), (150, 0)):
            w = NormalWitness()
            w.submit(1, 4, 0, 2, "normal", release, False)
            w.submit(1, 4, 0, 2, "warning", release + 1, False, warning=True)
            w.submit(1, 4, 0, 3, "risk", 110, True)
            w.submit(2, 4, 0, 4, "other", 111, False)
            for t, actor in [(2, 1), (100, 1), (102, 1), (103, 2), (120, 1)]:
                self.assertIsNone(w.observe(t, actor, 4, 0, existing=False))
            proof = w.observe(130, 1, 4, 0, existing=False)
            self.assertEqual(proof.values[20:25], (expected, expected, expected, 0, expected))
            self.assertEqual(proof.values[29:], (expected, expected, 0))
            self.assertEqual(len(w.samples.get(1, {})), expected)
            self.assertIsNone(w.observe(131, 1, 4, 0, existing=False))

    def test_same_second_and_duplicate_grades_have_no_extra_weight(self):
        w = NormalWitness()
        for line, t in enumerate([1, 60, 60, 100, 120, 130], 1):
            if line in (2, 3):
                w.submit(1, line, 0, line, "normal", 70, False)
                w.submit(1, line, 0, line, "warning", 80, False, warning=True)
            if line == 4:
                w.submit(1, line, 0, line, "risk", 110, True)
            case = w.observe(t, 1, line, 0, existing=False)
        self.assertEqual(w.samples[1], {60: (3, 3, 59)})
        self.assertEqual(case.values[21:24], (0, 1, 0))
        self.assertEqual(case.values[29:], (0, 0, 0))
        with self.assertRaises(ValueError):
            w.submit(1, 1, 0, 2, "history", 300, False)

    def test_limit_expiry_and_median_with_unmeasured_first_event(self):
        history = {k: (k, 1, d) for k, d in enumerate([None, 8, 16, 24, 90])}
        self.assertEqual(compare(history, 100, 4, 1)[2:8], (1, 1, 1, 0, 0, 1))
        self.assertEqual(compare(history, 100, 32, 1)[5:7], (1, 0))
        self.assertEqual(compare(history, 100, 33, 1)[5:7], (0, 1))
        self.assertEqual(compare(history, 4 + WINDOW, 10, 1)[0], 1)
        self.assertEqual(compare(history, 5 + WINDOW, 10, 1), (0,) * 12)
        self.assertEqual(compare({5: (1, 1, None)}, 6, 1, 1)[:3], (1, 1, 0))
        w = NormalWitness()
        for line in range(1, 16):
            w.submit(1, 2, 0, line, "normal", 17 if line == 1 else line, False)
            w.observe(line, 1, 2, 0, existing=False)
        w.submit(1, 2, 0, 16, "risk", 16, True)
        for t in (16, 17, 18):
            w.observe(t, 1, 2, 0, existing=False)
        self.assertEqual(sorted(w.samples[1]), list(range(4, 16)))

    def test_legacy_bits_and_qualification_never_change(self):
        a, b = Witness(0), NormalWitness(0)
        for i, t in enumerate([0, 10, 20, 22, 23, 40, 110, 120, 130, 150], 1):
            if i in (1, 3, 6):
                for w in (a, b):
                    w.submit(1, 1, 0, i, str(i), t + 5, i != 1)
            x, y = [w.observe(t, 1, 1, 0, existing=i in (4, 7)) for w in (a, b)]
            self.assertEqual(bool(x), bool(y))
            if x:
                self.assertEqual(x.values, y.values[:20])

    def test_no_inference_from_missing_history_and_no_future_grades(self):
        for features, cells in [([0, 16, 22], [1]), ([4, 16, 22], [2]), ([0, 16], [3]), ([0, 16, 22, 32], [6])]:
            with self.assertRaises(ValueError):
                NormalPolicy([dict(features=features, cells=cells)])
        values = tuple(int(j in (0, 22)) for j in range(32))
        rows = [Example(str(i), i, i, 200, 0, values, 1, i >= 3, i == 1) for i in range(1, 4)]
        lab = NormalStudy(rows)
        key, result = lab.select("base", {"x": [0, 16, 22]}, dict(support="all", order=None))
        self.assertEqual(result[0]["cells"], [5])
        self.assertFalse(lab.paths[key][1])
        history = History(timed=True)
        for i, arrived in enumerate([4900, 5000, 5100]):
            history.observe(i, 1, 100, Opportunity(str(i), 0, values, None), "incident", arrived)
        history.finish("id", 0, 10000)
        self.assertEqual([r.before_split for r in history.rows], [True, False, False])


class ControlTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.file = self.root / "events"
        self.capture = lines(self.root / "capture", dict(format="di.corroboration.v2", fields=FIELDS,
                                                        stages=[], missing_action=None))
        self.policy = lines(self.root / "policy", dict(format="di.corroboration.v2", fields=FIELDS,
                            stages=[dict(features=[0, 16, 22], cells=[5])], missing_action=None))

    def test_normal_in_another_context_cannot_validate_the_alert(self):
        audit = Audit(self.policy, None, 20000, "v")
        audit.stats.update(opportunities=2, added=1, added_incident=1, withheld_normal=1)
        audit.strata[True, True, True, "incident"] += 1
        audit.strata[False, True, False, "normal"] += 1
        self.assertEqual(audit.report()["state"], "missing_normal_controls")
        audit.strata[True, False, False, "normal"] += 1
        self.assertEqual(audit.report()["state"], "missing_normal_controls")
        audit.strata[True, True, False, "normal"] += 1
        self.assertEqual(audit.report()["state"], "independent_validation_required")
        audit.stats["added_normal"] = 1
        self.assertEqual(audit.report()["state"], "normal_warning")

    def test_review_evidence_and_exact_ticket_require_the_right_normal_reference(self):
        lines(self.file, *(event(t) for t in (0, 101, 201, 3601, 7600, 7601, 7602, 12000)))
        plain = review(self.file, 18000, references=True)
        lookup = {x["line"]: x["ticket"] for x in plain["references"]}
        def run(normal, delay, extra=None):
            verdicts = lines(self.root / "reviews", dict(ticket=lookup[normal], reviewed_at=delay, verdict="normal"),
                             dict(ticket=lookup[4], reviewed_at=3900, verdict="incident"))
            return review(self.file, 18000, references=True, corroborate=self.policy,
                          feedback=verdicts, candidate_feedback=extra)
        out = run(3, 3600)
        case, = (x for x in out["references"] if "candidate_ticket" in x)
        self.assertEqual(case["stage"], 1)
        self.assertEqual(out["counts"]["reviews"], plain["counts"]["reviews"])
        self.assertEqual(out["corroboration"]["normal_history"]["added_timed"], 1)
        self.assertEqual(run(3, 7601)["corroboration"]["counts"]["added"], 0)
        grades = lines(self.root / "grades", dict(ticket=case["candidate_ticket"], reviewed_at=8900, verdict="normal"))
        self.assertEqual(run(3, 3600, grades)["corroboration"]["state"], "normal_warning")
        with self.assertRaises(ValueError):
            run(3, 9000, grades)

    def test_v2_must_match_capture_and_constrain_features(self):
        def plan(features, support):
            step = dict(features=[features], order=None, support=support)
            return lines(self.root / "plan", dict(format="di.corroboration-study.v2", rounds=[step]))
        for f, m in [([16, 22], "all"), ([1, 16, 22], "unknown"), ([1, 16, True, 22], "all")]:
            with self.assertRaises(ValueError):
                proposals(plan(f, m))
        self.assertTrue(proposals(plan([0, 16, 22], "departure"))[0])
        with self.assertRaises(ValueError):
            History(timed=False).attach(Audit(self.capture, None, 1000, "fixed"))

    def test_learn_from_two_dated_v2_histories_and_keep_legacy_separate(self):
        from dynamic_immunity.control.corroboration import learn

        def history(offset, end):
            folder = self.root / str(offset)
            folder.mkdir()
            events = lines(folder / "events", *(event(t + offset) for t in
                           (0, 101, 201, 3601, 7600, 7601, 7602, end)))
            reviewed = review(events, 60000, references=True)
            ids = {card["line"]: card["ticket"] for card in reviewed["references"]}
            known = lines(folder / "reviews",
                          dict(ticket=ids[3], reviewed_at=3600 + offset, verdict="normal"),
                          dict(ticket=ids[4], reviewed_at=3900 + offset, verdict="incident"))
            capture = review(events, 60000, feedback=known, references=True, corroborate=self.capture)
            case, = [x for x in capture["references"] if "candidate_ticket" in x]
            feedback = lines(folder / "grades", dict(ticket=case["candidate_ticket"],
                                                     reviewed_at=8000 + offset, verdict="incident"))
            return events, known, lines(folder / "warnings"), feedback

        first, second = history(0, 24000), history(28800, 12000)
        step = dict(order=None, support="timed", features=[[0, 16, 22]])
        path = lines(self.root / "plan", dict(format="di.corroboration-study.v2", rounds=[step]))
        result = learn([first, second], self.capture, path, 60000)
        self.assertEqual(result["policy"]["format"], "di.corroboration.v2")
        self.assertEqual(result["policy"]["stages"], [dict(features=[0, 16, 22], cells=[5])])
        self.assertEqual(result["state"], "no_normal_examples")

    def test_compare_supplemental_versions_without_replacing_primary_schedule(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        import json
        from dynamic_immunity import cli
        from dynamic_immunity.immune.corroboration import FIELDS as ORIGINAL

        lines(self.file, *(event(t) for t in (0, 101, 201, 3601, 7600, 7601, 7602)))
        baseline = lines(self.root / "old", dict(format="di.corroboration.v1", fields=ORIGINAL,
                         missing_action=None, stages=[dict(features=[0], cells=[1])]))
        plain = review(self.file, 18000, references=True)
        known = lines(self.root / "reviews", *(dict(ticket=c["ticket"], reviewed_at=c["issued"],
                      verdict="incident" if c["line"] in (4, 6) else "normal") for c in plain["references"]))
        args = dict(feedback=known, references=True, corroborate=self.capture, baseline_corroborate=baseline)
        run = review(self.file, 18000, **args)
        self.assertEqual(run["replacement"]["state"], "incomplete")
        self.assertEqual(plain["counts"]["reviews"], run["counts"]["reviews"])
        primary, = [c for c in run["references"] if "warning_ticket" in c]
        case, = [c for c in run["references"] if "candidate_ticket" in c]
        self.assertNotEqual(case["candidate_ticket"], case["baseline_candidate_ticket"])
        self.assertEqual((case["stage"], case["baseline_stage"]), (0, 1))
        def grade(name, ticket, verdict):
            return lines(self.root / name, dict(ticket=ticket, reviewed_at=11000, verdict=verdict))
        warning = grade("warning", primary["warning_ticket"], "normal")
        previous = grade("before", case["baseline_candidate_ticket"], "incident")
        now = grade("after", case["candidate_ticket"], "incident")
        args.update(warning_feedback=warning, candidate_feedback=now, baseline_candidate_feedback=previous)
        report = review(self.file, 18000, **args)["replacement"]
        self.assertEqual(report["state"], "confirmed_regression")
        self.assertEqual(report["changes"]["lost"], 1)
        self.assertEqual(report["first_warning"]["lost"], 1)
        flags = ["review-schedule", str(self.file), "--hourly"]
        for k, v in args.items():
            if k != "references":
                flags.extend(["--" + k.replace("_", "-"), str(v)])
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(cli.main(flags), 0)
        self.assertEqual(json.loads(output.getvalue())["replacement"], report)
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(flags + ["--compare", "multiscale"]), 2)
            self.assertEqual(cli.main(flags[:2] + flags[3:]), 2)
        with self.assertRaises(ValueError):
            review(self.file, 18000, **dict(args, baseline_candidate_feedback=now))
        with self.assertRaises(ValueError):
            review(self.file, 18000, **dict(args, baseline_corroborate=None))
        wrong = grade("wrong", case["baseline_candidate_ticket"], "normal")
        with self.assertRaises(ValueError):
            review(self.file, 18000, **dict(args, baseline_candidate_feedback=wrong))
