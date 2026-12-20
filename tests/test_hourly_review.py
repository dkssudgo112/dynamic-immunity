"""Boundaries for hourly timing, stable anchors and strictly subsequent warning tickets."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control.hourly_review import Evidence, FollowUp, review
from dynamic_immunity.immune import hourly
from test_flow_review import lines, record
from test_review_schedule import event


def rule(until, threshold=128, weights=None, gate=None):
    return dict(until=until, threshold=threshold, weights=weights or [0] * 20, gate=gate or [-1] * 6)


def response(ticket, when, verdict="incident"):
    return dict(ticket=ticket, reviewed_at=when, verdict=verdict)


class HourlyTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.source = self.home / "activity"
        self.feedback = self.home / "feedback"
        self.grades = self.home / "grades"

    def policy(self, *rules):
        return lines(self.home / "policy", dict(format="di.hourly.v1", fields=hourly.FIELDS,
                                                context=hourly.CONTEXT, rules=rules))

    def test_idle_deadline_and_late_availability(self):
        for rows, until, expected in [
            ([0], 1, None), ([0, 1], 4, (2, 1200)), ([0, 2300], 2, (2, 2400)),
            ([0, 300, 2300], 4, (2, 1200)), ([0, 299], 1, (2, 300)),
            ([3598, 3599], 1, (2, 3600)),
        ]:
            hour, = hourly.hours([(i, 1, 1, 1) for i in rows])
            self.assertEqual(hourly.choose(hour, [hourly.compile_patch(rule(until))]), expected)

    def test_unseen_suffix_does_not_change_past_dispatch_or_ticket(self):
        options = dict(policy=self.policy(rule(12, 0)), references=True)
        prefix = [event(0), event(5)]
        before = review(lines(self.source, *prefix), 3600, **options)
        after = review(lines(self.source, *prefix, event(500, actor="b" * 64), event(2700)), 3600, **options)
        self.assertEqual(before["references"], after["references"])
        self.assertEqual([x["issued"] for x in after["references"]], [300, 300])
        changed = review(lines(self.source, event(0), event(6)), 3600, **options)
        self.assertNotEqual(changed["references"], before["references"])

    def test_anchor_survives_precise_overrides_and_delayed_verdicts(self):
        lines(self.source, event(0), event(1), event(2, actor="b" * 64))
        weights = [0] * 20
        weights[16] = 20
        path = self.policy(rule(12, 8, weights), rule(12, 0, gate=[1] + [-1] * 5))
        report = review(self.source, 3600, policy=path, compare="multiscale", references=True)
        first, second = report["references"]
        self.assertEqual(first, report["baseline"]["references"][0])
        self.assertTrue(first["protected"])
        self.assertEqual((second["line"], second["issued"]), (3, 300))
        self.assertEqual(report["comparison"]["state"], "incomplete")
        lines(self.feedback, response(second["ticket"], 299))
        with self.assertRaises(ValueError):
            review(self.source, 3600, policy=path, feedback=self.feedback)
        with self.assertRaises(ValueError):
            review(self.source, 3600, feedback=lines(self.feedback, response(second["ticket"], 300)))

    def test_warning_strictly_after_ready_once_and_expires(self):
        f = FollowUp()
        f.submit("a", "one", 300, 301)
        f.submit("a", "two", 300, 3800)
        self.assertIsNone(f.match("a", 3900))
        self.assertIsNone(f.match("b", 3901))
        self.assertEqual(f.match("a", 3901), (3900, "two"))
        self.assertIsNone(f.match("a", 3901))
        f.submit("a", "three", 4000, 8100)
        self.assertIsNone(f.match("a", 8100))
        self.assertEqual(f.match("a", 8100 + hourly.LIFE), (8100, "three"))
        f.submit("a", "four", 100000, 100000)
        self.assertIsNone(f.match("a", 103601 + hourly.LIFE))

    def test_audit_is_separate_and_does_not_change_the_next_review(self):
        lines(self.source, event(0), event(3900), event(3901, action="a" * 64), event(3902), event(3903))
        cards = review(self.source, 7200, references=True)["references"]
        lines(self.feedback, response(cards[0]["ticket"], 300))
        options = dict(feedback=self.feedback, references=True)
        result = review(self.source, 7200, **options)
        warning, = [t for t in result["references"] if "warning_ticket" in t]
        self.assertEqual((warning["line"], warning["ready"]), (4, 3900))
        self.assertEqual(warning["based_on"], cards[0]["ticket"])
        self.assertEqual(result["counts"]["warning_unreviewed"], 1)
        lines(self.grades, response(warning["warning_ticket"], 4000, "normal"))
        checked = review(self.source, 7200, warning_feedback=self.grades, **options)
        self.assertEqual(checked["state"], "normal_warning")
        self.assertEqual(checked["counts"]["warning_normal"], 1)
        self.assertEqual([r["ticket"] for r in checked["references"] if "ticket" in r],
                         [r["ticket"] for r in cards])
        with self.assertRaises(ValueError):
            review(self.source, 7200, feedback=self.grades)
        with self.assertRaises(ValueError):
            review(self.source, 7200, warning_feedback=self.grades)
        with self.assertRaises(ValueError):
            review(self.source, 7200, warning_feedback=lines(self.grades, response(warning["warning_ticket"], 3901)),
                   **options)

    def test_losses_are_individual_even_at_equal_count(self):
        new, old = Evidence(), Evidence()
        new.add(2, "a", "incident", 600)
        old.add(1, "a", "incident", 300)
        new.add(4, "a", "incident")
        old.add(3, "a", "incident")
        self.assertEqual(new.changes(old), dict(gain=0, lost=0, earlier=0, later=1, lost_lines=1,
                                                new_lines=1, warning_gain=1, warning_loss=1))
        new.add(3, "a", "normal")
        with self.assertRaises(ValueError):
            new.changes(old)
        old.fingerprint = "different"
        with self.assertRaises(ValueError):
            old.changes(Evidence())

    def test_closed_hours_and_limits(self):
        lines(self.source, event(1), event(3600))
        with self.assertRaises(ValueError):
            review(self.source, 7199)
        options = dict(references=True, compare="multiscale")
        with patch("dynamic_immunity.control.flow_review.MAX_REFERENCES", 1):
            first = review(self.source, 7200, **options)
            self.assertTrue(first["more"] and first["baseline"]["more"])
            self.assertEqual(review(self.source, 7200, after=1, **options)["references"][0]["line"], 2)
        with self.assertRaises(ValueError):
            review(self.source, 7200, compare="original")
        for obj in (rule(0), rule(True), rule(3, 129), rule(3, weights=[2] * 19), rule(3, gate=[True] * 6)):
            with self.assertRaises(ValueError):
                review(self.source, 7200, policy=self.policy(obj))
        with patch.object(hourly, "LIMIT", 1), self.assertRaises(ValueError):
            review(lines(self.source, event(1), event(2)), 3600)

    def test_cli_and_unconfirmed_feedback(self):
        lines(self.source, record(0), record(1))
        args = ["review-schedule", str(self.source), "--flows", "--hourly", "--compare", "multiscale"]
        with redirect_stdout(StringIO()) as stream:
            self.assertEqual(cli.main(args), 0)
        data = json.loads(stream.getvalue())
        self.assertEqual(data["counts"]["unreviewed"], 2)
        self.assertNotIn("references", data)
        self.assertNotIn("1" * 64, stream.getvalue())
        for bad in (args + ["--burst-budget"], args[:3] + ["--warning-feedback", str(self.grades)]):
            with redirect_stderr(StringIO()) as err:
                self.assertEqual(cli.main(bad), 2)
            self.assertNotIn(str(self.source), err.getvalue())

    def test_no_support_is_distinct_from_intercepted_or_redundant_rules(self):
        lines(self.source, event(0), event(1))
        other = rule(1, gate=[1, -1, -1, -1, -1, -1])
        policy = self.policy(other, rule(5), rule(2))
        rows = review(self.source, 3600, policy=policy)["rules"]
        self.assertEqual([r["status"] for r in rows], ["no_examples", "superseded", "changed"])
        self.assertEqual(rows[-1]["changed_event"], 0)
        self.assertEqual(rows[-1]["changed_time"], 1)
        self.assertEqual(review(self.source, 3600, policy=self.policy(rule(12)))["rules"][0]["status"], "no_change")
