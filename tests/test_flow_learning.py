"""Offline guardrails for dated learning and the separate audit queue."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import flow_evidence as ev
from dynamic_immunity.control.flow_learning import _increment, learn
from dynamic_immunity.immune.event_review import DEFAULT_RANK
from test_flow_review import lines, record

SIGNAL = "def observe(counts):\n    return [counts[33]]"
ALL = "def observe(counts):\n    return [1]"


def burst(t, subject, response=True):
    return [record(t - (i < 12), source=subject * 64, sent=200 if response else 500) for i in range(13)]


def response(ref, verdict="normal", stamp=None):
    return dict(ticket=ref["ticket"], verdict=verdict,
                reviewed_at=stamp if stamp is not None else 300 * (ref["window"] + 1))


class FlowLearning(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.file = self.root / "events"
        self.answer = self.root / "verdicts"
        self.programs = lines(self.root / "programs", [dict(signals=[SIGNAL], rank=DEFAULT_RANK)])
        self.policy = lines(self.root / "policy", [dict(code=ALL, cells=[1])])

    def command(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        home = self.root / "unused"
        with redirect_stdout(out), redirect_stderr(err):
            result = cli.main(["--home", str(home), *map(str, args)])
        self.assertEqual(expected, result, err.getvalue())
        self.assertFalse(home.exists())
        self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
        return json.loads(out.getvalue()) if not expected else None

    def histories(self):
        pairs = []
        for i, key in enumerate("1234"):
            path = lines(self.root / key, *burst(101 + i, key, i < 3), record(601))
            ref, = ev.review(path, 900, references=True)["references"]
            feedback = lines(self.root / (key + "f"), response(ref, "incident" if i < 3 else "normal"))
            pairs.append((path, feedback))
        return pairs

    def test_learn_and_replay_do_not_modify_policy(self):
        pairs = self.histories()
        args = [item for p, q in pairs for item in ("--history", p, q)]
        report = self.command("flow-learn", *args, "--programs", self.programs)
        self.assertFalse(report["policy_changed"])
        self.assertEqual(report["counts"]["training"], 4)
        self.assertEqual(report["counts"]["normal"], 1)
        self.assertEqual(report["proposal"], [dict(code=SIGNAL, cells=[1])])
        self.assertEqual(report["rounds"][0]["increment"],
                         dict(gain=3, supported_without_prior=3, cells_needing_prior=0))
        self.assertEqual(report["rounds"][0]["reports"][0]["values"]["short_sources"], 3)
        self.assertNotIn("1" * 64, json.dumps(report))
        lines(self.policy, report["proposal"])
        result = self.command("flow-review", pairs[0][0], "--event-review", "--event-policy", self.policy)
        self.assertEqual(result["proposal"], report["proposal_digest"])
        self.assertEqual(result["additions"]["candidate"]["alerts"], 1)

    def test_previously_covered_sources_are_not_independent_new_evidence(self):
        rows = [(i, i, 1, (0,) * 3 + (int(i == 0),) + (0,) * 34) for i in range(3)]
        addition = dict(code=ALL, cells=[1])
        self.assertEqual(_increment(rows, [], addition),
                         dict(gain=2, supported_without_prior=0, cells_needing_prior=1))
        self.assertEqual(_increment(rows, [addition], addition),
                         dict(gain=0, supported_without_prior=0, cells_needing_prior=1))

    def test_independent_gains_reject_borrowed_incidents_in_cli(self):
        pairs = self.histories()
        # In recording 3, the reviewed event in the previous window gives
        # this event a matching history. Duration is not part of the shape.
        file, decisions = pairs[2]
        early = burst(102, "3")
        early[-1]["duration_ms"] = 0
        lines(file, *early, *burst(402, "3"), record(611))
        expression = "def observe(counts):\n    return [counts[33] * (counts[32] > 0)]"
        lines(self.programs, [dict(signals=[expression], rank=DEFAULT_RANK)])
        refs = ev.review(file, 900, references=True)["references"]
        lines(decisions, *(response(r, "incident") for r in refs))
        legacy = learn(pairs, self.programs, 900)
        self.assertEqual(legacy["counts"]["confirmed"], 1)
        self.assertEqual(legacy["rounds"][0]["chosen"], 0)
        chosen = self.command("flow-learn", "--programs", self.programs, "--independent-gains",
                              *(item for p, q in pairs for item in ("--history", p, q)))
        self.assertTrue(chosen["independent_gains"])
        self.assertIsNone(chosen["rounds"][0]["chosen"])
        self.assertEqual(chosen["rounds"][0]["reports"][0]["values"]["prior_dependent_gain"], 2)
        self.assertEqual(chosen["proposal"], [])

    def test_later_file_cannot_teach_and_an_incident_window_is_not_an_event_label(self):
        pairs = self.histories()
        path = lines(self.file, *burst(901, "5"), record(1245, source="6" * 64))
        ref, = ev.review(path, 1500, references=True)["references"]
        feedback = lines(self.answer, response(ref))
        labels = lines(self.root / "labels", dict(window=3, source="5" * 64, verdict="incident"),
                       dict(window=4, source="6" * 64, verdict="incident"))
        args = ["flow-learn", "--programs", self.programs, "--independent-gains",
                *(x for p, q in pairs for x in ("--history", p, q))]
        first = self.command(*args)
        result = self.command(*args, "--check-later", path, feedback, labels)
        audit = result.pop("later")
        self.assertEqual(first, result)
        self.assertEqual(audit["state"], "normal_alert")
        self.assertEqual(audit["totals"]["proposal"]["normal"], 1)
        counts = audit["totals"]["counts"]
        self.assertEqual((counts["missed_incident_windows"], counts["missed_with_trigger"],
                          counts["missed_outside_trigger"]), (2, 1, 1))
        lines(feedback)
        other = self.command(*args, "--check-later", path, feedback, labels)
        self.assertEqual(other["later"]["state"], "unreviewed")
        lines(feedback, response(ref, "incident"))
        good = self.command(*args, "--check-later", path, feedback, labels)
        self.assertEqual(good["later"]["state"], "independent_validation_required")
        self.assertFalse(good["policy_changed"])
        self.assertEqual(good["proposal_digest"], first["proposal_digest"])

    def test_later_check_rejects_overlap_and_does_not_credit_no_opportunity(self):
        pairs = self.histories()
        labels = lines(self.root / "labels", dict(window=3, source="1" * 64, verdict="incident"))
        path = lines(self.file, record(910))
        later = [(path, lines(self.answer), labels)]
        report = learn(pairs, self.programs, 1500, check_later=later)
        self.assertEqual(report["later"]["state"], "no_incident_opportunity")
        self.assertRaises(ValueError, learn, pairs, self.programs, 1500, check_later=later + later)
        lines(path, record(899), record(910))
        self.assertRaises(ValueError, learn, pairs, self.programs, 1500, check_later=later)

    def test_repeated_evidence_and_incomplete_reviews_do_not_create_support(self):
        pairs = self.histories()
        self.assertRaises(ValueError, learn, pairs + [pairs[0]], self.programs, 900)
        path, feedback = pairs[0]
        ref, = ev.review(path, 900, references=True)["references"]
        lines(feedback, response(ref, "incident", 601))
        report = learn(pairs, self.programs, 900)
        self.assertEqual(report["counts"]["pending"], 1)
        self.assertEqual(report["counts"]["training"], 3)
        self.assertEqual(report["proposal"], [])
        lines(feedback, response(ref, "incident", 600))
        self.assertTrue(learn(pairs, self.programs, 900)["proposal"])
        lines(path, record(9), *burst(101, "1"), record(601))
        self.assertRaises(ValueError, learn, pairs, self.programs, 900)

    def test_bad_inputs_are_refused_without_writing_to_home(self):
        pairs = self.histories()
        args = [item for p, q in pairs for item in ("--history", p, q)]
        self.command("flow-learn", *args[:3], "--programs", self.programs, expected=2)
        for item in ([], [dict(signals=[SIGNAL], rank=DEFAULT_RANK)] * 5,
                     [dict(signals=[SIGNAL], rank=DEFAULT_RANK, enable=True)],
                     [dict(signals=["import os"], rank=DEFAULT_RANK)]):
            lines(self.programs, item)
            self.command("flow-learn", *args, "--programs", self.programs, expected=2)

    def test_audit_answer_cannot_teach_or_change_a_later_alert(self):
        lines(self.file, *burst(105, "1"), *burst(108, "2"), *burst(406, "2"))
        opts = ["flow-review", self.file, "--event-review", "--event-policy", self.policy, "--audit-additions"]
        initial = self.command(*opts, "--show-references")
        ref, = initial["references"]
        self.assertEqual((ref["line"], initial["audit"]["outside"]), (26, 1))
        self.assertEqual(initial["audit"]["state"], "unreviewed")
        lines(self.answer, response(ref, "incident"))
        result = self.command(*opts, "--audit-feedback", self.answer)
        self.assertEqual(initial["additions"], result["additions"])
        self.assertEqual(result["additions"]["confirmed"]["alerts"], 0)
        self.assertEqual(result["audit"]["incident"], 1)
        self.assertEqual(result["audit"]["unknown"], 2)
        self.command(*opts, "--event-feedback", self.answer, expected=2)
        lines(self.answer, response(ref))
        self.assertEqual(self.command(*opts, "--audit-feedback", self.answer)["audit"]["state"], "normal_alert")
        lines(self.answer, response(ref, stamp=299))
        self.command(*opts, "--audit-feedback", self.answer, expected=2)
        lines(self.answer, response(ref))
        lines(self.policy, [dict(code=SIGNAL, cells=[1])])
        self.command(*opts, "--audit-feedback", self.answer, expected=2)
        self.command(*opts[:-1], "--audit-feedback", self.answer, expected=2)
        self.command("flow-review", self.file, "--audit-additions", expected=2)

    def test_page_cursor_uses_trigger_line_not_source_arrival_order(self):
        rows = [record(100, source=k * 64) for k in "123" for _ in range(12)]
        lines(self.file, *rows, *(record(101, source=k * 64) for k in "132"))
        with patch.object(ev.flow, "MAX_REFERENCES", 1):
            first = ev.review(self.file, 900, policy=self.policy, audit=True, references=True)
            self.assertEqual(first["references"][0]["line"], 38)
            self.assertTrue(first["references_truncated"])
            second = ev.review(self.file, 900, policy=self.policy, audit=True, references=True, after=38)
            self.assertEqual(second["references"][0]["line"], 39)
            self.assertFalse(second["references_truncated"])
        lines(self.policy, [])
        self.assertEqual(ev.review(self.file, 900, policy=self.policy, audit=True)["audit"]["state"], "no_new_alerts")

    def test_earlier_risk_vote_and_new_signal_have_separate_audits(self):
        lines(self.file, *burst(105, "1"), *burst(407, "2"), *burst(411, "1"), *burst(415, "3"))
        ref = ev.review(self.file, 900, references=True)["references"][0]
        ordinary = lines(self.root / "ordinary", response(ref, "incident"))
        opts = dict(policy=self.policy, audit=True, feedback=ordinary)
        original = ev.review(self.file, 900, references=True, **opts)
        a, b = original["references"]
        self.assertEqual([a["basis"], b["basis"]], ["history", "proposal"])
        lines(self.answer, response(a), response(b, "incident"))
        result = ev.review(self.file, 900, audit_feedback=self.answer, **opts)
        self.assertEqual(result["history_audit"]["state"], "normal_alert")
        self.assertEqual(result["audit"]["normal"], 0)
        self.assertEqual(result["audit"]["incident"], 2)
        self.assertEqual(result["audit"]["unknown"], 1)
        self.assertEqual(result["additions"], original["additions"])
