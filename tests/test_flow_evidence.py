"""An offline verdict belongs to the connection a reviewer actually selected."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import flow_evidence as ev, flow_review as flow
from test_flow_review import label, lines, record


def burst(t, who="1" * 64):
    return [record(t - 1, source=who) for _ in range(12)] + [record(t, source=who)]


def values(row):
    return tuple(row[k] for k in flow.KEYS)


class EventEvidence(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "flows.jsonl"
        self.feedback = self.root / "events.jsonl"
        self.windows = self.root / "labels.jsonl"
        self.proposal = self.root / "signals.json"

    def run_cli(self, *args, status=0):
        out = StringIO()
        err = StringIO()
        home = self.root / "not-created"
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(home), "flow-review", str(self.path), *map(str, args)])
        self.assertEqual(code, status, err.getvalue())
        self.assertFalse(home.exists())
        self.assertNotIn("private-key", out.getvalue() + err.getvalue())
        return json.loads(out.getvalue()) if not status else None

    def test_first_eligible_event_only_and_equal_times_are_isolated(self):
        rows = [record(100)] * 12 + [record(100, source="3" * 64)] * 12
        rows += [record(101, source="3" * 64), record(101), record(101), record(102)]
        events = []
        _, _, hits = next(ev.Timeline().windows(map(values, rows), events.append))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].line, 25)
        self.assertEqual(hits["1" * 64].line, 26)
        self.assertFalse(hits["1" * 64].picked)
        self.assertEqual(hits["1" * 64].counts[6:30], (1,) * 24)
        self.assertEqual(hits["1" * 64].counts[34:], (1, 1, 12, 0))

    def test_window_labels_never_vote_and_feedback_cannot_backdate(self):
        lines(self.path, *burst(110), *burst(611), *burst(1210))
        lines(self.windows, label(w=0, v="incident"), label(w=2, v="incident"))
        report = ev.review(self.path, 2000, labels=self.windows, references=True)
        self.assertEqual(report["additions"]["confirmed"]["alerts"], 0)
        first, second, third = report["references"]
        feedback = dict(ticket=first["ticket"], reviewed_at=611, verdict="incident")
        lines(self.feedback, feedback)
        judged = ev.review(self.path, 2000, feedback=self.feedback, references=True)
        self.assertEqual(judged["references"], report["references"])
        self.assertEqual(judged["additions"]["confirmed"]["alerts"], 1)
        self.assertEqual(judged["additions"]["confirmed"]["unknown"], 1)
        self.assertEqual(judged["additions"]["confirmed"]["incident"], 0)
        lines(self.feedback, dict(feedback, reviewed_at=610, verdict="normal"))
        mixed = ev.review(self.path, 2000, labels=self.windows, feedback=self.feedback)
        self.assertEqual(mixed["counts"]["mixed"], 1)
        self.assertEqual(mixed["additions"]["confirmed"]["alerts"], 0)
        # Reusing a verdict on a different service at the same time and line must fail.
        lines(self.path, *burst(110)[:-1], record(110, service="4" * 64), *burst(611), *burst(1210))
        self.assertRaises(ValueError, ev.review, self.path, 2000, feedback=self.feedback)

    def test_only_completed_exact_verdict_and_recent_64_per_category(self):
        clock = ev.Evidence()
        def submit(i, ready, value, shape="x"):
            event = ev.Trigger(i, i, ("a", "tcp"), (shape,), (), "x", True)
            clock.submit(event, ready, value)
        submit(1, 500, "incident")
        submit(2, 311, "normal", "other")
        self.assertEqual(clock.votes(311, ("a", "tcp"), ("x",)), (0,) * 6)
        self.assertEqual(clock.votes(312, ("a", "tcp"), ("x",))[:4], (1, 0, 0, 0))
        self.assertEqual(clock.votes(501, ("b", "tcp"), ("x",))[:4], (0, 0, 0, 0))
        self.assertEqual(clock.votes(501, ("a", "udp"), ("x",))[:4], (0, 0, 0, 0))
        self.assertEqual(clock.votes(501, ("a", "tcp"), ("x",))[:4], (1, 1, 0, 1))
        for i in range(3, 67):
            submit(i, 502, "normal")
        self.assertEqual(clock.votes(503, ("a", "tcp"), ("x",))[:4], (64, 0, 64, 0))
        self.assertEqual(clock.votes(67 + ev.HORIZON, ("a", "tcp"), ("x",)), (0,) * 6)

    def test_cli_rejects_wrong_scope_or_invalid_slot_and_has_no_enforcement_effect(self):
        lines(self.path, *burst(110), *burst(411))
        report = self.run_cli("--event-review")
        self.assertFalse(report["policy_changed"])
        self.assertNotIn("references", report)
        self.assertNotIn("1" * 64, json.dumps(report))
        refs = self.run_cli("--event-review", "--show-references")["references"]
        first = dict(ticket=refs[0]["ticket"], reviewed_at=300, verdict="incident")
        for invalid in ([label(0)], [dict(first, reviewed_at=299)], [dict(first, reviewed_at=10**12)],
                        [dict(first, reviewed_at=True)], [dict(first, verdict="private-key")], [first, first],
                        [dict(first, ticket="a" * 64)], [dict(first, window=0)]):
            lines(self.feedback, *invalid)
            self.run_cli("--event-review", "--event-feedback", self.feedback, status=2)
        for extra in ("--queue", "--timeline", "--event-after=10"):
            self.run_cli("--event-review", extra, status=2)
        self.run_cli("--event-feedback", self.feedback, status=2)
        lines(self.feedback, first)
        self.assertEqual(self.run_cli("--event-review", "--event-feedback", self.feedback)["counts"]["reviewed_events"], 1)
        self.proposal.write_text('[{"code":"private-key","cells":[1]}]')
        self.run_cli("--event-review", "--event-policy", self.proposal, status=2)

    def test_incumbent_alert_still_uses_the_same_review_slot(self):
        lines(self.path, *burst(110))
        with patch.object(flow, "study", return_value=lambda _: (True,) * 5):
            report = ev.review(self.path, 1000, references=True)
        self.assertEqual(report["counts"]["incumbent"], 1)
        self.assertEqual(len(report["references"]), 1)
        self.assertEqual(report["counts"]["opportunities"], 0)
        self.assertEqual(report["additions"]["candidate"]["alerts"], 0)

    def test_references_paginate_without_changing_decisions(self):
        lines(self.path, *[r for t in (110, 410, 710) for r in burst(t)])
        with patch.object(flow, "MAX_REFERENCES", 2):
            left = ev.review(self.path, 1000, references=True)
            right = ev.review(self.path, 1000, references=True, after=left["references"][-1]["line"])
        self.assertTrue(left["references_truncated"])
        self.assertFalse(right["references_truncated"])
        self.assertEqual([r["line"] for r in left["references"] + right["references"]], [13, 26, 39])
        self.assertEqual(left["additions"], right["additions"])

    def test_names_and_packet_ratios_match_the_existing_reader(self):
        rows = [record(30, transport="udp")] + burst(56) + [record(400)]
        wire = list(map(values, rows))
        expected = list(flow.observations([(0, wire[:-1]), (1, wire[-1:])]))
        got = [(w, f) for w, f, _ in ev.Timeline().windows(wire)]
        self.assertEqual(got, expected)
        self.assertEqual(got[0][1]["1" * 64][4:6], (92, 7))
        self.assertRaises(ValueError, flow.describe, 0, [(1, "dest", "service", 6, 1, 1, 1, 1)], [], {"dest": 1})
        lines(self.path, record(30), record(29))
        self.assertRaises(ValueError, ev.review, self.path, 1000)
