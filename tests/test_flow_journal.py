"""Privacy, recovery, batch boundaries, and delayed outcomes for the offline flow journal."""

from __future__ import annotations

import json
from io import StringIO
from contextlib import closing, redirect_stdout, redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import flow_journal as review
from dynamic_immunity.control.flow_timeline import CONTEXT


def flow(w, a=1, b=2):
    return dict(
        source=f"{a:064x}",
        destination=f"{b:064x}",
        service=f"{9:064x}",
        closed=w * 300,
        packets=7,
        duration_ms=600,
        transport="tcp",
        bytes=175,
        sent=130,
    )


def mark(w, truth, a=1):
    return dict(window=w, source=f"{a:064x}", verdict=truth)


def write(path, rows):
    path.write_text("".join(json.dumps(v) + "\n" for v in rows))
    return path


class JournalTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.store = self.home / "journal"
        self.input = self.home / "rows"
        self.labels = self.home / "truth"
        self.now = 500000 * 300

    def apply(self, rows=None, **kwargs):
        name = write(self.input, rows) if rows is not None else None
        return review.review(name, self.now, folder=self.store, **kwargs)

    def test_all_intermediate_observations_are_identical_after_restart(self):
        rows = [flow(w, a, w % 4 + 3) for w in (1, 2, 5, 8, 9, 11, 12, 14, 26, 32) for a in (1, 2)]
        history = []

        def factory():
            def score(x):
                history.append(x)
                return (x[27] > 0,) * len(review.ARMS)

            return score

        labels = write(
            self.labels, [mark(1, "normal"), mark(2, "incident"), mark(5, "incident"), mark(14, "incident")]
        )
        with patch.object(review, "classifier", side_effect=factory):
            full = review.review(write(self.input, rows), self.now, labels=labels, references=True)
            observed = history[:]
            history.clear()
            for i in range(0, len(rows), 4):
                self.apply(rows[i : i + 4])
            partial = self.apply(labels=labels, references=True)
        self.assertEqual(history, observed)
        self.assertEqual(len(history), len(rows))
        self.assertEqual(full["arms"], partial["arms"])
        self.assertEqual(full["references"], partial["references"])
        self.assertEqual(partial["arms"]["timeline"]["episodes"], 2)
        self.assertEqual(partial["arms"]["timeline"]["episodes_at_start"], 2)
        self.assertEqual(self.apply(labels=labels)["new_verdicts"], 0)

    def test_transactions_survive_bad_row_labels_and_overlap(self):
        old = self.apply([flow(1)], labels=write(self.labels, [mark(1, "normal")]))
        for entries in ([flow(1)], [flow(2), flow(3), flow(2)], [], [flow(2), dict(flow(3), source="text")]):
            with self.assertRaises(ValueError):
                self.apply(entries)
        for outcomes in (
            [mark(2, "incident"), mark(1, "incident")],
            [mark(77, "normal")],
            [mark(2, "incident"), mark(2, "normal")],
        ):
            with self.assertRaises(ValueError):
                self.apply([flow(2)], labels=write(self.labels, outcomes))
            self.assertEqual(self.apply()["arms"], old["arms"])
        self.assertEqual(self.apply([flow(2)])["source_windows"], 2)
        with patch.object(review, "LIMIT", 2), self.assertRaises(ValueError):
            self.apply([flow(3)])
        self.assertEqual(self.apply()["last_window"], 2)

    def test_expiry_and_blind_review(self):
        initial = [flow(w) for w in (1, 2, 3, 4, 5, 6, 7, 8, 9)]
        with patch.object(review, "classifier", return_value=lambda x: (False,) * len(review.ARMS)):
            first = self.apply(initial, sample=3)
        self.assertEqual(len(first["sample"]), 3)
        self.assertEqual(first["sample"], self.apply(sample=3)["sample"])
        for key in first["sample"]:
            self.assertEqual(set(key), {"window", "source"})
        self.assertNotIn('source":', json.dumps(self.apply()))
        self.assertEqual(
            self.apply(labels=write(self.labels, [mark(w, "normal") for w in range(1, 10)]), sample=20)["sample"],
            [],
        )
        with closing(sqlite3.connect(self.store / "flow-reviews.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT min(w),max(w) FROM recent").fetchone(), (4, 9))
        current = self.apply([flow(1 + review.RETENTION)])
        self.assertEqual(current["first_window"], 2)
        self.assertEqual(current["expired"], 1)
        self.assertGreater(current["empty_or_missing"], 0)
        with self.assertRaises(ValueError):
            self.apply(labels=write(self.labels, [mark(1, "normal")]))
        with self.assertRaises(ValueError):
            self.apply(sample=201)

    def test_no_foreign_database_or_policy_reuse(self):
        self.store.mkdir(mode=0o700)
        other = self.store / "other"
        other.write_text("not our directory")
        with self.assertRaises(ValueError):
            self.apply([flow(1)])
        self.assertEqual(other.read_text(), "not our directory")
        other.unlink()
        with patch.object(review, "PROFILE", "0" * 64), self.assertRaises(ValueError):
            self.apply([flow(1)])
        self.assertEqual(len(review.classifier()((0,) * len(CONTEXT))), len(review.ARMS))
        self.apply([flow(1)])
        with patch.object(review, "VERSION", "wrong"), self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.apply()["added"], 0)

    def test_multiplicities_match_expanded_records_and_respect_memory_caps(self):
        plain = [flow(1)] * 14 + [flow(1, b=3)] * 24 + [flow(2)]
        compact = [dict(flow(1), copies=14), dict(flow(1, b=3), copies=24), flow(2)]
        self.assertEqual(
            review.review(write(self.input, plain), self.now),
            review.review(write(self.input, compact), self.now),
        )
        with patch.object(review.flow_aggregate, "MAX_BINS", 4), self.assertRaises(ValueError):
            self.apply(compact)
        for bad in (True, 0, -1, 10_000_001):
            with self.assertRaises(ValueError):
                self.apply([dict(flow(1), copies=bad)])
        self.apply([dict(flow(1), copies=1_711_938)])
        self.assertEqual(self.apply([flow(2)])["source_windows"], 2)
        with self.assertRaises(ValueError):
            self.apply([flow(3), flow(3 + review.RETENTION)])
        self.assertEqual(self.apply()["source_windows"], 2)

    def test_operator_revisit_via_cli(self):
        args = ["--home", str(self.home / "unused"), "flow-review", "--journal", str(self.store)]
        dst = StringIO()
        with redirect_stdout(dst):
            self.assertEqual(cli.main(args + [str(write(self.input, [flow(1)]))]), 0)
        self.assertEqual(json.loads(dst.getvalue())["added"], 1)
        dst = StringIO()
        with redirect_stdout(dst):
            self.assertEqual(cli.main(args + ["--labels", str(write(self.labels, [mark(1, "incident")]))]), 0)
        result = json.loads(dst.getvalue())
        self.assertEqual((result["positive"], result["new_verdicts"]), (1, 1))
        self.assertFalse(result["policy_changed"])
        self.assertEqual(result["timeline_evidence"], "failed_external_transfer")
        self.assertFalse((self.home / "unused").exists())
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main(["flow-review"]), 2)
