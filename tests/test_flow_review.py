"""Defensive offline comparison. No raw log samples, external services or policy updates."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import flow_review as review


def record(t=300, **changes):
    return dict(
        {
            "closed": t,
            "source": "1" * 64,
            "destination": "2" * 64,
            "service": "3" * 64,
            "transport": "tcp",
            "packets": 3,
            "bytes": 500,
            "sent": 200,
            "duration_ms": 500,
        },
        **changes,
    )


def label(w=1, v="normal", **changes):
    return dict({"window": w, "source": "1" * 64, "verdict": v}, **changes)


def lines(path, *objects):
    path.write_text("".join(json.dumps(v) + "\n" for v in objects), encoding="utf-8")
    return path


class FlowTests(unittest.TestCase):
    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.folder = Path(td.name)
        self.file = self.folder / "closed.jsonl"
        self.labels = self.folder / "outcomes.jsonl"

    def test_history_and_peer_context(self):
        def row(t, who=1, dst=2):
            return t * 300, who, dst, 0, "udp", 1, 100, 100, 0

        v = dict(
            review.observations(
                [(1, [row(1), row(1, 3)]), (2, [row(2), row(2, 1, 5)]), (8, [row(8, 1, 5)]), (15, [row(15)])]
            )
        )

        def fields(w):
            return dict(zip(review.FIELDS, v[w][1], strict=True))

        self.assertEqual(fields(1)["mean_peer_sources"], 2)
        self.assertEqual(fields(1)["exclusive_peer_pct"], 0)
        self.assertEqual(fields(1)["prior_active_windows"], 0)
        self.assertEqual(fields(1)["one_way_pct"], 100)
        self.assertEqual(fields(2)["new_peer_pct"], 50)
        self.assertEqual(fields(2)["previous_flows"], 1)
        self.assertEqual(fields(8)["previous_flows"], 0)
        self.assertEqual(fields(8)["prior_active_windows"], 1)
        self.assertEqual(fields(8)["prior_max_peers"], 2)
        self.assertEqual(fields(15)["prior_active_windows"], 0)
        self.assertEqual(fields(15)["new_peer_pct"], 100)
        self.assertEqual(v[1], dict(review.observations([(1, [row(1, 3), row(1)])]))[1])

    def test_pinned_bundle_and_bounded_programs(self):
        method = review.study()
        self.assertEqual(len(method((0,) * len(review.FIELDS))), 5)
        with patch.object(review, "TRIAL_SHA256", "0" * 64), self.assertRaises(ValueError):
            review.study()
        for body in (
            "return [1000001]",
            "return [0,1]",
            "return [counts[255]]",
            "return [str(3)]",
            "while 1:\n        pass\n    return [0]",
        ):
            with self.assertRaises(ValueError):
                review.program_score("def rank(counts):\n    " + body)
        with self.assertRaises(ValueError):
            review.forest_score([[[0, 0, 0, 0]]], (1,))

    def test_labels_only_affect_measurement(self):
        lines(self.file, record(), record(600), record(900))
        with patch.object(review, "study", return_value=lambda x: (False, False, True, False, True)):
            raw = review.review_file(self.file, 1200, references=True)
            judged = review.review_file(
                self.file, 1200, references=True, labels=lines(self.labels, label(), label(2, "incident"))
            )
        self.assertEqual(raw["references"], judged["references"])
        self.assertEqual(raw["results"]["candidate"]["unconfirmed"], 3)
        self.assertEqual(judged["adjudicated"], 2)
        self.assertEqual(judged["unlabelled"], 1)
        self.assertEqual(judged["results"]["anchor"]["fn"], 1)
        m = judged["results"]["candidate"]
        self.assertEqual((m["tp"], m["fp"], m["new_hits"], m["new_normal"], m["unconfirmed"]), (1, 1, 1, 1, 1))
        self.assertFalse(judged["policy_changed"])

    def test_references_are_opt_in_and_bounded(self):
        lines(self.file, *[record(source=f"{i:064x}") for i in range(201)])
        with patch.object(review, "study", return_value=lambda x: (True,) * 5):
            report = review.review_file(self.file, 600)
            self.assertNotIn("references", report)
            self.assertNotIn("1" * 64, json.dumps(report))
            shown = review.review_file(self.file, 600, references=True)
            self.assertEqual(len(shown["references"]), 200)
            self.assertTrue(shown["references_truncated"])
            self.assertEqual(shown["results"]["anchor"]["reviewed"], 201)
        with patch.object(review, "MAX_PER_WINDOW", 200), self.assertRaises(ValueError):
            review.review_file(self.file, 600)

    def test_card_does_not_relabel_or_slide_at_midnight(self):
        lines(self.file, *[record(i * 300) for i in (287, 288, 298, 299)])
        lines(self.labels, label(288, "incident"), label(299))
        with patch.object(review, "study", return_value=lambda x: (False, False, True, False, True)):
            r = review.review_file(self.file, 300 * 300, labels=self.labels, references=True)
        s = r["results"]["candidate"]
        self.assertEqual((s["cards"], s["reviewed"], s["tp"], s["fp"], s["marked_at_open"]), (2, 4, 1, 1, 0))
        self.assertEqual([v["window"] for v in r["references"] if v["opens"]], [287, 299])
        self.assertEqual(r["days_utc_since_epoch"]["1"]["candidate"]["cards"], 1)

    def test_refuse_ambiguous_input_and_unmatched_labels(self):
        for data in [
            [],
            [record(600)],
            [record(300), record(299)],
            [record(sent=501)],
            [record(transport="ftp")],
            [record(domain="internal")],
            [record(closed=False)],
            [record(source="cleartext")],
            [record(packets=True)],
            [record(verdict="normal")],
        ]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                review.review_file(lines(self.file, *data), 600)
        lines(self.file, record())
        for items in [
            [],
            [label(9)],
            [label(), label()],
            [label(v="unconfirmed")],
            [label(v=True)],
            [label(source="plain")],
            [label(action="allow")],
        ]:
            with self.assertRaises(ValueError):
                review.review_file(self.file, 600, labels=lines(self.labels, *items))
        for invalid in [b'{"bytes": 1, "bytes": 2}', b"X" * 3000]:
            self.file.write_bytes(invalid)
            with self.assertRaises(ValueError):
                list(review.read_rows(self.file, 600))

    def test_cli_is_local_does_not_create_a_home_or_echo_errors(self):
        args = ["--home", str(self.folder / "unused"), "flow-review", str(self.file)]
        lines(self.file, record())
        report = StringIO()
        with redirect_stdout(report):
            self.assertEqual(cli.main(args), 0)
        self.assertEqual(json.loads(report.getvalue())["source_windows"], 1)
        lines(self.file, record(destination="secret.invalid"))
        errs = StringIO()
        with redirect_stderr(errs):
            self.assertEqual(cli.main(args), 2)
        self.assertNotIn("secret", errs.getvalue())
        self.assertFalse((self.folder / "unused").exists())
