"""Check that scheduling never depends on verdicts, open windows or another review."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control.review_schedule import review
from dynamic_immunity.immune import schedule
from test_flow_review import lines, record


def event(t, **changes):
    return dict({"closed": t, "actor": "1" * 64, "peer": "2" * 64, "action": "3" * 64}, **changes)


class ReviewScheduleTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.source = self.home / "activity"
        self.policy = self.home / "policy"
        self.feedback = self.home / "feedback"

    def test_burst_boundary_and_strict_history(self):
        for t, expected in ((0, None), (120, 13), (121, None)):
            slot, = schedule.slots([(0, 1, 2, 3)] * 12 + [(t, 1, 2, 3)])
            self.assertEqual(slot.burst, expected)
            self.assertEqual(len(slot.options), 1 if not t else 2)
            self.assertEqual(slot.choose("burst", False), expected or slot.sample)

    def test_bidirectional_isolation_and_cold_start(self):
        series = [(0, 1, 2, 3)] * 12 + [(1, 2, 2, 3), (1, 1, 2, 3)]
        item, = schedule.slots(series)
        self.assertEqual(item.burst, 14)
        self.assertEqual(item.choose(schedule.scorer([0] * 16), False), 1)
        self.assertEqual(item.choose(schedule.scorer([0, 2] + [0] * 14), False), 14)
        self.assertIsNone(next(schedule.slots(series[-1:])).burst)
        self.assertEqual(item.choose(schedule.scorer([0] * 16), True), item.sample)

    def test_time_and_action_scales(self):
        items = list(schedule.slots([(t, 1, 2, 3) for t in (1, 301, 601, 4200, 4501)]))
        flags = [dict(zip(schedule.FIELDS, ((next(iter(x.options)) >> i) & 1 for i in range(16)))) for x in items]
        self.assertEqual([f["returning"] for f in flags], [0, 0, 1, 0, 0])
        self.assertTrue(flags[2]["regular"] and flags[3]["long_history"] and flags[3]["familiar_pair"])
        self.assertFalse(flags[1]["new_pair"])

    def test_reservation_budgets_and_paging(self):
        lines(self.source, *(event(i * 300) for i in range(12)))
        small = review(self.source, 3600, burst_budget=True)
        self.assertEqual(small["counts"]["selected"], 0)
        default = review(self.source, 3600)
        self.assertNotIn("references", default)
        self.assertNotIn("1" * 64, json.dumps(default))
        self.assertEqual(default["counts"]["unreviewed"], 12)
        self.assertEqual(default["counts"]["reserved"], 2)
        with patch("dynamic_immunity.control.flow_review.MAX_REFERENCES", 5):
            a = review(self.source, 3600, references=True)
            b = review(self.source, 3600, references=True, after=5)
            c = review(self.source, 3600, references=True, after=10)
        self.assertTrue(a["more"] and b["more"] and not c["more"])
        refs = a["references"] + b["references"] + c["references"]
        self.assertEqual([x["line"] for x in refs if x["reserved"]], [5, 10])
        self.assertEqual([x["line"] for x in refs], list(range(1, 13)))

    def test_feedback_cannot_reassign_or_change_schedule(self):
        lines(self.source, event(1), event(2), event(301))
        before = review(self.source, 600, references=True)
        key = before["references"][0]["ticket"]
        data = dict(ticket=key, reviewed_at=300, verdict="incident")
        lines(self.feedback, data)
        after = review(self.source, 600, feedback=self.feedback, references=True)
        self.assertEqual(after["counts"]["incident"], 1)
        self.assertEqual(after["counts"]["unreviewed"], 1)
        self.assertEqual([x["ticket"] for x in before["references"]], [x["ticket"] for x in after["references"]])
        lines(self.policy, dict(fields=schedule.FIELDS, weights=[0] * 16))
        with self.assertRaises(ValueError):
            review(self.source, 600, policy=self.policy, feedback=self.feedback)
        for bad in (dict(data, reviewed_at=299), dict(data, reviewed_at=601), dict(data, verdict="safe")):
            with self.assertRaises(ValueError):
                review(self.source, 600, feedback=lines(self.feedback, bad))
        with self.assertRaises(ValueError):
            review(self.source, 600, feedback=lines(self.feedback, data, data))
        lines(self.source, event(1), event(3), event(301))
        with self.assertRaises(ValueError):
            review(self.source, 600, feedback=lines(self.feedback, data))
        lines(self.source, event(1), event(2), event(501))
        self.assertEqual(review(self.source, 600, feedback=self.feedback)["counts"]["incident"], 1)

    def test_refuse_aliases_labels_limits_and_nonmonotone(self):
        for bad in ([], [event(1, actor="raw")], [event(1, label=1)], [event(300)], [event(True)],
                    [event(-1)], [event(2), event(1)], [event(1, peer=[])]):
            with self.assertRaises(ValueError):
                review(lines(self.source, *bad), 300)
        lines(self.source, event(0), event(0))
        for bound in ("MAX_ROWS", "MAX_PER_WINDOW"):
            with patch.object(schedule, bound, 1), self.assertRaises(ValueError):
                review(self.source, 300)
        for bad in ([0] * 15, [True] * 16, [65] * 16, [-65] * 16):
            with self.assertRaises(ValueError):
                review(self.source, 300, policy=lines(self.policy, dict(fields=schedule.FIELDS, weights=bad)))
        with self.assertRaises(ValueError):
            review(self.source, 300, after=1)

    def test_flow_format_and_cli_is_offline(self):
        lines(self.source, *([record(0)] * 12 + [record(5)]))
        args = ["review-schedule", str(self.source), "--flows", "--show-references", "--burst-budget"]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(cli.main(args), 0)
        reply = json.loads(out.getvalue())
        self.assertEqual(reply["mode"], "offline_review_only")
        self.assertEqual(reply["counts"]["burst_windows"], 1)
        self.assertEqual(len(reply["references"]), 1)
        with redirect_stderr(StringIO()) as err:
            self.assertEqual(cli.main(args[:2]), 2)
        self.assertNotIn(str(self.source), err.getvalue())
        self.assertEqual(list(self.home.iterdir()), [self.source])

    def test_previous_flow_tickets_and_losses(self):
        from dynamic_immunity.control.flow_evidence import Timeline
        from dynamic_immunity.control.flow_review import read_rows

        lines(self.source, *([record(0)] * 12 + [record(5), record(301)]))
        lines(self.policy, dict(fields=schedule.FIELDS, weights=[0] * 16))
        _, _, events = next(Timeline().windows(read_rows(self.source, 600)))
        ticket = next(iter(events.values())).ticket
        options = dict(flows=True, references=True, compare="original", policy=self.policy)
        pair = review(self.source, 600, **options)
        first, second = pair["references"]
        self.assertEqual(first["baseline_ticket"], ticket)
        self.assertEqual((first["line"], first["baseline_line"]), (1, 13))
        self.assertNotIn("baseline_ticket", second)
        self.assertEqual(pair["comparison"]["counts"]["extra"], 1)
        self.assertEqual(pair["comparison"]["state"], "incomplete_feedback")
        prior = lines(self.home / "prior", dict(ticket=ticket, reviewed_at=300, verdict="incident"))
        lines(self.feedback, dict(ticket=first["ticket"], reviewed_at=310, verdict="normal"),
              dict(ticket=second["ticket"], reviewed_at=600, verdict="incident"))
        result = review(self.source, 600, feedback=self.feedback, baseline_feedback=prior, **options)
        both = result["comparison"]
        self.assertEqual(both["state"], "confirmed_regression")
        self.assertEqual((both["counts"]["lost_lines"], both["counts"]["later"]), (1, 1))
        self.assertEqual(both["counts"]["lost"], 0)
        with self.assertRaises(ValueError):
            review(self.source, 600, feedback=prior, **options)

    def test_no_success_for_unreviewed_or_conflicting_verdicts(self):
        lines(self.source, event(0))
        pair = review(self.source, 300, compare="multiscale", references=True)["references"][0]
        prior = lines(self.home / "prior", dict(ticket=pair["baseline_ticket"], reviewed_at=300, verdict="incident"))
        def check():
            return review(self.source, 300, compare="multiscale", baseline_feedback=prior,
                          feedback=self.feedback if self.feedback.exists() else None)["comparison"]
        self.assertEqual(check()["state"], "incomplete_feedback")
        lines(self.feedback, dict(ticket=pair["ticket"], reviewed_at=300, verdict="normal"))
        with self.assertRaises(ValueError):
            check()
        lines(self.feedback, dict(ticket=pair["ticket"], reviewed_at=300, verdict="incident"))
        self.assertEqual(check()["state"], "no_confirmed_improvement")
        with self.assertRaises(ValueError):
            review(self.source, 300, baseline_feedback=prior)
