"""Boundaries around incident grouping, clocks, generated scoring and late local feedback."""

from __future__ import annotations

from contextlib import closing, redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import incident_priority as p
from dynamic_immunity.control import incident_review as service
from dynamic_immunity.control.incident_memory import Confirmations, preferred


def ident(i):
    return f"{i:064x}"


def alert(case, second, detector, alarm=1, tags=()):
    return dict(
        case=ident(case),
        at=second,
        scope=ident(9999),
        detector=ident(detector),
        alert=ident(alarm),
        techniques=[ident(n) for n in tags],
    )


def write(file, rows):
    file.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return file


def event(second, case, signal, *tags):
    return (
        second,
        0,
        ident(case),
        (0, ident(signal)),
        tuple((1, ident(i)) for i in tags),
    )


class Priorities(unittest.TestCase):
    def test_one_case_per_interval_and_no_future_component_leak(self):
        ref = [event(1, 40, 1), event(2, 40, 1), event(910, 41, 2)]
        current = [
            event(900, 1, 2, 1, 2, 3, 4),
            event(911, 2, 2),
            event(950, 1, 2),
            event(1800, 3, 2),
            event(1800, 1, 4),
        ]
        rows = list(p.snapshots(ref, current))
        first = [r for r in rows if r[0] == "opening"]
        self.assertEqual(len(first), 3)
        self.assertEqual(first[:2], list(p.snapshots(ref[:2], current[:3]))[:2])
        cols = [dict(zip(p.FIELDS, x)) for _, x in first[0][-1]]
        self.assertEqual(sum(t["frequency_with_cap"] for t in cols), 5)
        self.assertEqual(cols[0]["alert_count"], 2)
        self.assertTrue(all(t["known"] == 0 and not t["local_cases"] for t in cols))
        third = dict(zip(p.FIELDS, first[2][-1][0][1]))
        self.assertEqual(
            (third["known"], third["local_df"], third["local_cases"]), (1, 2, 2)
        )
        full = next(r for r in rows if r[:3] == ("full", 0, ident(1)))
        self.assertEqual(full[-1][0][1][p.FIELDS.index("alert_count")], 3)

    def test_repeated_votes_remain_one_and_sparse_history_abstains(self):
        v = Confirmations()
        for _ in range(11):
            v.record([1, 1, 1], True)
        self.assertEqual(v.estimate([1]), (500, 0))
        v.record([1], True)
        self.assertEqual(v.estimate([1]), (928, 12))
        self.assertFalse(preferred((100, 11), (900, 12)))
        self.assertFalse(preferred((100, 12), (299, 12)))
        self.assertTrue(preferred((100, 12), (300, 12)))

    def test_narrow_interpreter_and_cache_accept_no_external_actions(self):
        for text in [
            "return [open(1)]",
            "return [counts[-1]]",
            "return [counts[500]]",
            "return [1]",
            "while 1:\n        pass",
            "return [counts[3] // 0]",
            "return [counts[2]*1000001]",
            "return [counts[counts[0]]]",
        ]:
            with self.assertRaises(ValueError):
                p.compile_score("def rank(counts):\n    " + text)
        f = p.compile_score("def rank(counts):\n    return [counts[1]]")
        self.assertEqual(f((0,) * len(p.FIELDS)), 0)
        with self.assertRaises(ValueError):
            f(tuple([False] + [0] * (len(p.FIELDS) - 1)))
        with self.assertRaises(ValueError):
            p.compile_score("def observe(counts):\n    return [counts[0]]", "observe")

    def test_profile_newlines_only(self):
        data = (
            Path(service.__file__)
            .with_name("incident_priority.json")
            .read_bytes()
            .replace(b"\r\n", b"\n")
        )
        for contents in (data, data.replace(b"\n", b"\r\n")):
            with patch.object(Path, "open", return_value=io.BytesIO(contents)):
                self.assertEqual(len(service.compiled()), 2)
        for bad in (
            data + b" ",
            data.replace(b"\n", b"\r\n", 1),
            data.replace(b"counts[", b"counts[0", 1),
        ):
            with (
                patch.object(Path, "open", return_value=io.BytesIO(bad)),
                self.assertRaises(ValueError),
            ):
                service.compiled()


class PrivateReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.journal = self.root / "data"
        self.now = 86400
        self.input = self.root / "in"
        self.history = self.root / "history"
        self.labels = self.root / "labels"
        self.feedback = self.root / "feedback"

    def run_batch(self, rows=None, **kwargs):
        path = write(self.input, rows) if rows is not None else None
        return service.review(path, self.now, folder=self.journal, **kwargs)

    def test_restart_preserves_decisions_and_expert_labels_are_evaluation_only(self):
        before = [alert(i, 910, i % 3, tags=(i % 4,)) for i in range(15)]
        after = [alert(i, 1801, 7, alarm=2) for i in range(5, 21)]
        history = [alert(101, 4, 1), alert(102, 1805, 6)]
        a = self.run_batch(
            before, reference=write(self.history, history[:1]), references=True
        )
        b = self.run_batch(
            after, reference=write(self.history, history[1:]), references=True
        )
        self.assertEqual(b["recent"][0], dict(a["recent"][0], new=False))
        self.assertEqual(b["new_slots"], 1)
        complete = service.review(
            write(self.input, after + before),
            self.now,
            reference=write(self.history, history),
            references=True,
        )
        self.assertEqual(complete["opening"], b["opening"])
        self.assertEqual(complete["full"], b["full"])
        self.assertEqual(complete["coverage"], b["coverage"])
        self.assertTrue(b["has_reference"])
        self.assertGreater(b["coverage"]["opening"]["matched_cases"], 0)
        self.assertEqual(
            complete["recent"], [dict(row, new=True) for row in b["recent"]]
        )
        c = self.run_batch(
            references=True,
            labels=write(
                self.labels, [dict(case=ident(i), rank=i + 1) for i in range(10)]
            ),
        )
        self.assertEqual(c["new_slots"], 0)
        partial = self.run_batch(
            references=True, labels=write(self.labels, [dict(case=ident(0), rank=1)])
        )
        for view in ("full", "opening"):
            self.assertEqual(partial[view]["priorities"], b[view]["priorities"])
            self.assertEqual(partial[view]["k"], 10)
            self.assertNotIn(
                partial[view]["extra_review"]["candidate"]["case"],
                partial[view]["control_priorities"],
            )
            self.assertNotIn(
                partial[view]["extra_review"]["control"],
                partial[view]["control_priorities"],
            )
        self.assertEqual(c["full"]["priorities"], b["full"]["priorities"])
        self.assertEqual(c["opening"]["priorities"], b["opening"]["priorities"])
        for section in ("opening", "full"):
            r = c[section]
            self.assertEqual(r["candidate"], r["control"] + r["gained"] - r["lost"])
            for entry in r["priorities"]:
                self.assertEqual(
                    sum(x["points"] for x in entry["terms"]) + entry["other_points"],
                    entry["score"],
                )
        self.assertNotIn(ident(1), json.dumps(self.run_batch()))
        self.assertFalse(c["policy_changed"])

    def test_postdated_feedback_can_only_change_later_memory(self):
        reference = [alert(i, 100, i % 2) for i in range(100, 124)]
        votes = [
            dict(
                scope=e["scope"],
                case=e["case"],
                at=950,
                verdict="incident" if i % 2 else "benign",
            )
            for i, e in enumerate(reference)
        ]
        self.run_batch(
            [alert(1, 901, 0), alert(2, 902, 1)],
            reference=write(self.history, reference),
            feedback=write(self.feedback, votes),
        )
        after = self.run_batch([alert(3, 1801, 0), alert(4, 1801, 1)], references=True)
        self.assertEqual(after["recent"][0]["past_case_counts"], [0, 0])
        self.assertEqual(after["recent"][1]["past_case_counts"], [12, 12])
        self.assertEqual(after["recent"][1]["history_ai"], ident(4))
        self.assertEqual(after["feedback_cases"], 24)
        self.assertEqual(self.run_batch(feedback=self.feedback)["new_feedback"], 0)
        for changed in (
            [dict(votes[0], verdict="incident")],
            [dict(votes[0], case=ident(3), at=1801)],
            [dict(votes[0], scope=ident(8))],
            [dict(votes[0], case=ident(7777))],
        ):
            with self.assertRaises(ValueError):
                self.run_batch(feedback=write(self.feedback, changed))
        with self.assertRaises(ValueError):
            self.run_batch(
                reference=write(self.history, [alert(102, 2701, 0, alarm=9)])
            )
        self.assertEqual(self.run_batch()["feedback_cases"], 24)

    def test_invalid_input_rolls_back_whole_file_and_never_rewrites_a_slice(self):
        a = self.run_batch([alert(1, 1, 1)])
        for rows in (
            [],
            [alert(1, 100, 1, 2)],
            [alert(2, 1800, 1), alert(1, 1801, 1)],
            [alert(2, 1800, 1), dict(alert(3, 1800, 2), scope=ident(98))],
            [alert(3, 86400, 1)],
            [alert(2, 1800, 1, tags=(1, 1))],
            [dict(alert(2, 1800, 1), IncidentGrade="TruePositive")],
            [dict(alert(2, 1800, 1), case="plain")],
        ):
            with self.assertRaises((ValueError, sqlite3.IntegrityError)):
                self.run_batch(rows)
        with self.assertRaises(ValueError):
            self.run_batch(
                [alert(2, 1800, 2)],
                reference=write(self.history, [alert(2, 901, 4, 2)]),
            )
        for row in (dict(case=ident(999), rank=1), dict(case=ident(1), rank=2)):
            with self.assertRaises(ValueError):
                self.run_batch([alert(2, 1800, 2)], labels=write(self.labels, [row]))
        self.assertEqual(self.run_batch()["events"], a["events"])
        with closing(sqlite3.connect(self.journal / service.DB)) as db:
            db.execute("UPDATE decisions SET proof='altered'")
            db.commit()
        with self.assertRaises(ValueError):
            self.run_batch([alert(2, 1800, 2)])

    def test_empty_unrelated_or_wrong_profile_journal_is_refused(self):
        with self.assertRaises(ValueError):
            self.run_batch()
        self.assertFalse(self.journal.exists())
        self.journal.mkdir(mode=0o700)
        other = self.journal / "flow-reviews.sqlite3"
        other.touch()
        with self.assertRaises(ValueError):
            self.run_batch([alert(1, 1, 1)])
        other.unlink()
        self.run_batch([alert(1, 1, 1)])
        with patch.object(service, "DB", "unknown.db"), self.assertRaises(ValueError):
            self.run_batch([alert(2, 1800, 1)])

    def test_cli_has_no_policy_or_external_effects(self):
        output = io.StringIO()
        src = write(self.input, [alert(1, 1, 1)])
        with (
            redirect_stdout(output),
            redirect_stderr(io.StringIO()),
            patch("socket.socket", side_effect=AssertionError),
        ):
            self.assertEqual(cli.main(["incident-review", str(src)]), 0)
            self.assertEqual(cli.main(["incident-review"]), 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report["slots"], 1)
        self.assertFalse(report["has_reference"])
        self.assertTrue(report["comparison_only"])
        self.assertEqual(report["coverage"]["full"]["matched_terms"], 0)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"in"})
