"""Closed-day ingestion, restart parity and isolation of optional workday research."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.control import workday as wd
from dynamic_immunity.control import workday_events as source
from dynamic_immunity.control import workday_review as review
from dynamic_immunity.control.review_store import private_journal

PROGRAM = """def observe(counts):
    return [counts[4]]
def rank(counts):
    return [min(1000000,counts[52]+counts[54]+counts[56])]"""


def alias(x):
    return f"{x:064x}"


def event(d, i, kind="login", u=1, h=2, s=0):
    item = {
        "scope": alias(55),
        "at": d * 86400 + s,
        "id": alias(i),
        "actor": alias(u),
        "host": alias(h),
        "kind": kind,
    }
    if kind == "site":
        item["site"] = alias(999)
    if kind == "external":
        item.update(attachment=True, bytes=13)
    return item


def demo(day):
    return [
        event(day, day * 100 + i, k, s=t)
        for i, (t, k) in enumerate(
            [
                (0, "login"),
                (1, "site"),
                (3600, "connect"),
                (3601, "write"),
                (3602, "external"),
                (3603, "site"),
            ]
        )
    ]


class Profile(unittest.TestCase):
    def test_cli_reads_frozen_program_without_exposing_private_aliases(self):
        from dynamic_immunity.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log"
            path.write_text(
                "".join(json.dumps(r) + "\n" for r in demo(100)), encoding="utf-8"
            )
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                args = [
                    "workday-review",
                    str(path),
                    "--journal",
                    str(Path(tmp) / "trial"),
                ]
                self.assertEqual(main(args), 0)
                self.assertEqual(main(args), 2)
            result = json.loads(out.getvalue())
            self.assertEqual(result["events"], 6)
            self.assertEqual(result["trial"], review.trial()[0]["name"])
            self.assertFalse(result["deployed"])
            self.assertNotIn(alias(1), out.getvalue() + err.getvalue())

    def test_no_external_program(self):
        with (
            patch.object(Path, "read_bytes", return_value=b"{}"),
            self.assertRaises(ValueError),
        ):
            review.trial()
        for bad in (
            "open('x')",
            "counts[-1]",
            "counts[52]",
            "1 if counts[3] else 0",
            "__import__('sys')",
        ):
            with self.assertRaises(ValueError):
                wd.evaluators(PROGRAM.replace("counts[4]", bad))


class Workdays(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.journal = self.root / "journal"
        self.file = self.root / "input.jsonl"
        self.now = 600 * 86400
        fake = patch.object(
            review,
            "trial",
            return_value=(
                {"anchor": "auth", "control": "plus_personal", "name": "fixture"},
                wd.evaluators(PROGRAM),
            ),
        )
        fake.start()
        self.addCleanup(fake.stop)

    def run_file(self, items, persist=False, refs=True):
        self.file.write_text(
            "".join(json.dumps(row) + "\n" for row in items), encoding="utf-8"
        )
        return review.review(
            self.file,
            self.now,
            folder=self.journal if persist else None,
            references=refs,
        )

    def test_join_only_same_device_strictly_earlier_and_within_hour(self):
        with closing(private_journal(None, "workday.sqlite3")) as db:
            review.start(db)
            scope, rows, n = source.summarize(2, demo(2)[::-1], db, None)
            self.assertEqual((rows[alias(1)], n), ((1,) * 16, 6))
            _, rows, _ = source.summarize(3, demo(3), db, scope)
            self.assertEqual((rows[alias(1)][3], rows[alias(1)][11]), (0, 0))
            items = [
                event(70, 1),
                event(70, 2, "connect"),
                event(70, 3, "write", h=9, s=3),
                event(70, 4, "connect", s=3601),
            ]
            _, rows, _ = source.summarize(70, items, db, scope)
            self.assertEqual(rows[alias(1)][3], 1)
            self.assertEqual(rows[alias(1)][12:], (0, 0, 0, 0))

    def test_age_gaps_and_history_expiration(self):
        p = wd.evaluators(PROGRAM)
        h = wd.History()
        for t in range(40):
            _, x, _ = h.score(t, {"user": (5,) * 16}, p)
        self.assertEqual(x[0][49:52], (30, 1, 7))
        _, x, _ = h.score(129, {"user": (10,) * 16}, p)
        self.assertEqual(x[0][49:52], (1, 90, 0))
        self.assertEqual(x[0][54:57], (5, 5, 0))
        _, x, _ = h.score(220, {"user": (10,) * 16}, p)
        self.assertEqual(x[0][49:52], (0, 91, 0))
        self.assertEqual(x[0][54:], (0,) * 5)

    def test_restart_carries_evidence_and_rejects_replay_or_cross_scope(self):
        first = demo(2)
        second = demo(3) + [event(3, i, "presence", u=i) for i in range(17, 55)]
        expected = self.run_file(first + second)
        self.run_file(first, True)
        for bad in (
            first,
            [dict(event(3, 7), scope=alias(77))],
            second + [second[-1]],
            first[::-1],
        ):
            with self.assertRaises(ValueError):
                self.run_file(bad, True)
        actual = self.run_file(second, True)
        self.assertEqual(actual["recent"][0], expected["recent"][-1])
        self.assertTrue(actual["persisted"])
        record = actual["recent"][0]
        self.assertEqual(record["accounts_with_history"], 1)
        self.assertEqual(record["reviews_per_method"], 10)
        for q in record["cases"].values():
            self.assertEqual(len({r["actor"] for r in q}), 10)

    def test_bad_later_day_rolls_back_whole_batch(self):
        self.run_file(demo(3), True)
        with self.assertRaises(ValueError):
            self.run_file(demo(4) + [event(5, 1), event(5, 1)], True)
        self.assertEqual(self.run_file(demo(4), True)["days"], 1)
        with closing(sqlite3.connect(self.journal / "workday.sqlite3")) as db:
            db.execute("DELETE FROM domains")
            db.commit()
        with self.assertRaises(ValueError):
            self.run_file(demo(5), True)

    def test_default_has_no_references_and_no_labels_or_raw_strings_accepted(self):
        sample = self.run_file(demo(7), refs=False)
        self.assertNotIn(alias(1), json.dumps(sample))
        self.assertFalse(sample["policy_changed"] or self.journal.exists())
        for update in (
            {"actor": "email"},
            {"id": 123},
            {"at": self.now},
            {"at": False},
            {"grade": 1},
            {"url": "x"},
            {"kind": "site", "site": "domain"},
            {"kind": "external", "attachment": 1, "bytes": 10},
        ):
            with self.assertRaises(ValueError):
                self.run_file([{**event(1, 5), **update}])
        with patch.object(source, "MAX_BATCH", 1), self.assertRaises(ValueError):
            self.run_file(demo(5))
        with patch.object(source, "MAX_SITES", 0), self.assertRaises(ValueError):
            self.run_file(demo(6))

    def test_supplement_keeps_eight_and_uses_no_extra_budget(self):
        self.assertEqual(
            wd.supplement(list(range(10)), [1, 2, 30, 40, 31]), [*range(8), 30, 40]
        )
        self.assertEqual(wd.supplement([4, 3], [3, 4]), [4, 3])

    def test_allowance_is_bounded_and_weekly(self):
        bank = wd.Allowance()
        self.assertEqual(bank.step(4, [5] * 30)["rows"], 10)
        self.assertEqual(bank.step(5, [5] * 30)["rows"], 5)
        self.assertEqual(bank.credit, 5)
        self.assertEqual(bank.step(6, [8] * 30)["rows"], 15)
        self.assertEqual(bank.credit, 0)
        bank.step(7, [2] * 30)
        self.assertEqual(bank.step(11, [10] * 20)["rows"], 10)
        self.assertEqual(bank.step(12, [10, 10])["rows"], 2)
        with self.assertRaises(ValueError):
            bank.step(12, [42])

    def test_budget_replay_split_at_every_day_matches_the_whole_stream(self):
        days = [[event(t, 100 * t + i, u=i) for i in range(18)] for t in range(41, 80)]

        def view(rows, folder):
            self.file.write_text(
                "".join(json.dumps(r) + "\n" for r in rows), encoding="ascii"
            )
            return review.review(
                self.file, self.now, folder=folder, references=True, compare_load=True
            )["recent"]

        together = view([r for d in days for r in d], None)
        separate = [view(d, self.journal)[0] for d in days]
        self.assertEqual(together, separate)
        spent = allowed = 0
        for record in separate:
            n = record["allowance"]["rows"]
            spent += n
            allowed += 10
            self.assertLessEqual(spent, allowed)
            self.assertEqual(len(record["cases"]["adaptive"]), n)
            self.assertEqual(len(record["cases"]["standalone"]), 10)
