"""Closed-day dispatch, feedback integrity, and label-blind scoring."""

from __future__ import annotations

import functools
import io
import json
import operator
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import daily_review as daily
from dynamic_immunity.control.review_cycle import (
    Bin,
    Memory,
    choose,
    control,
    improves_review,
    programs,
    review_change,
)


def token(i):
    return f"{i:064x}"


def row(d, i, n=1):
    return {
        "scope": token(0),
        "case": token(d * 1000 + i),
        "detector": token(i),
        "context": token(i % 3),
        "size": n,
        "at": daily.DAY * d + 50,
        "outlier": i % 2 == 1,
    }


def verdict(r, d, grade="positive"):
    return {
        "scope": r["scope"],
        "case": r["case"],
        "at": daily.DAY * d + 4,
        "verdict": grade,
    }


class Review(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.store = self.root / "journal"

    def data(self, rows, name="input"):
        f = self.root / name
        f.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return f

    def run_days(
        self, rows=None, feedback=None, *, name="guide-control", show=True, store=True
    ):
        return daily.review(
            self.data(rows) if rows is not None else None,
            500 * daily.DAY,
            name=name,
            folder=self.store if store else None,
            feedback=self.data(feedback, "feedback") if feedback is not None else None,
            references=show,
        )

    def test_clock_lag_replay_restart_and_scope(self):
        batches = [[row(d, i) for i in range(1, 7)] for d in (1, 2, 3)]
        one = self.run_days(batches[0])
        selected = next(r for r in batches[0] if r["case"] == one["choices"][0]["case"])
        label = verdict(selected, 2)
        self.assertEqual(self.run_days(feedback=[label])["new_feedback"], 1)
        self.assertEqual(self.run_days(feedback=[label])["new_feedback"], 0)
        two = self.run_days(batches[1])
        self.assertEqual(two["votes_used"], 0)
        three = self.run_days(batches[2])
        self.assertEqual(three["votes_used"], 1)
        all_days = self.run_days(
            functools.reduce(operator.iadd, batches, []), [label], store=False
        )
        self.assertEqual(three["choices"], all_days["choices"])
        self.assertEqual(three["recent_days"][-1], all_days["recent_days"][-1])
        for bad in [
            {**label, "verdict": "negative"},
            {**label, "scope": token(80)},
            {**label, "at": 0},
        ]:
            with self.assertRaises(ValueError):
                self.run_days(feedback=[bad])
        with self.assertRaises(ValueError):
            self.run_days(name="guide-authored")
        with self.assertRaises(ValueError):
            self.run_days([{**row(4, 2), "scope": token(7)}])
        self.assertEqual(self.run_days()["choices"], three["choices"])

    def test_unselected_cannot_vote_and_no_retroactive_changes(self):
        rows = [row(1, i) for i in range(12)]
        day = self.run_days(rows)
        picked = {x["case"] for x in day["choices"]}
        extra = next(r for r in rows if r["case"] not in picked)
        actual = next(r for r in rows if r["case"] in picked)
        for bad in (
            verdict(extra, 2),
            verdict(actual, 1),
            verdict(actual, 92),
            verdict(actual, 500),
        ):
            with self.assertRaises(ValueError):
                self.run_days(feedback=[bad])
        self.run_days([row(3, 1)])
        with self.assertRaises(ValueError):
            self.run_days(feedback=[verdict(actual, 2)])
        self.assertEqual(self.run_days()["votes_used"], 0)

    def test_exploration_cannot_displace_rank_or_repeat_detector(self):
        bank = Memory()
        bins = [Bin(i % 4, 0, i, 0, 1, token(i)) for i in range(7)]
        vectors = bank.vectors(1, bins)
        f = programs(
            "def rank(counts):\n    return [counts[19]]\ndef explore(counts):\n    return [12-counts[19]+max(0,counts[19]-12)]"
        )
        results = choose(vectors, 3, f)
        self.assertEqual([r[2].size for r in results], [6, 5, 0])
        self.assertEqual([r[4] for r in results], ["rank", "rank", "explore"])
        self.assertEqual(len({r[2].rule for r in results}), 3)
        self.assertEqual(choose(vectors, 1, f)[0][4], "rank")
        self.assertEqual(len(choose(vectors, 50, control("history"))), 4)

    def test_bin_credits_one_representative_only(self):
        source = row(1, 2)
        items = [source, {**source, "case": token(9000)}]
        first = self.run_days(items, store=False)
        self.assertEqual(first, self.run_days(items[::-1], store=False))
        self.assertEqual(first["recent_days"][0]["groups"], 2)
        self.assertEqual(first["retained_choices"], 1)
        self.assertEqual(first["choices"][0]["case"], token(9000))
        with self.assertRaises(ValueError):
            self.run_days(items, [verdict(source, 2)])

    def test_no_future_input_or_extras_or_partial_writes(self):
        base = row(1, 1)
        for invalid in (
            {"at": daily.DAY * 500},
            {"scope": "operator"},
            {"size": True},
            {"outlier": 1},
            {"size": 0},
            {"verdict": "positive"},
            {"detector": "a"},
            {"at": -1},
            {"case": False},
        ):
            with self.assertRaises(ValueError):
                self.run_days([{**base, **invalid}])
        with self.assertRaises(ValueError):
            self.run_days([base, base])
        self.run_days([base])
        second = row(2, 5)
        for batch in (
            [base],
            [{**second, "case": base["case"]}],
            [second, row(1, 5)],
            [second, row(3, 4), row(3, 4)],
        ):
            with self.assertRaises(ValueError):
                self.run_days(batch)
        self.assertEqual(self.run_days()["last_day"], 1)
        self.assertEqual(self.run_days([second])["last_day"], 2)

    def test_outcomes_expire_from_recent_counts_but_not_long_history(self):
        bank = Memory()
        b = Bin(1, 2, 3, 0, 1, token(1))
        bank.confirm(3, b, True)
        self.assertEqual(bank.vectors(16, [b])[0][1][:4], (1, 1, 1, 1))
        self.assertEqual(bank.vectors(17, [b])[0][1][:4], (1, 1, 0, 0))
        original = row(1, 3)
        self.run_days([original], [verdict(original, 2)])
        later = self.run_days([row(100, 3)])
        self.assertEqual(later["votes_used"], 1)
        self.assertEqual(later["retained_choices"], 1)
        self.assertNotIn(original["case"], json.dumps(later))

    def test_no_raw_output_and_profiles_work(self):
        for name in daily.PROFILES:
            results = self.run_days(
                [row(1, i) for i in range(41)], name=name, show=False, store=False
            )
            self.assertTrue(results["comparison_only"])
            self.assertFalse(results["policy_changed"])
            self.assertEqual(
                results["retained_choices"], 33 if name.startswith("nad") else 3
            )
            self.assertNotIn(token(1002), str(results))
            self.assertNotIn("choices", results)

    def test_closed_counts_and_immutable_profile(self):
        self.run_days([row(3, 3)])
        db = self.store / "review-cycle.sqlite3"
        with closing(sqlite3.connect(db)) as con:
            con.execute("UPDATE settings SET proof='bad'")
            con.commit()
        with self.assertRaises(ValueError):
            self.run_days()
        with patch.object(daily, "REVISION", "0" * 64), self.assertRaises(ValueError):
            self.run_days(store=False)
        with self.assertRaises(ValueError):
            programs("def rank(counts):\n    return [counts[26]]")
        with self.assertRaises(ValueError):
            programs("def rank(counts):\n    return [len(counts)]")

    def test_evaluation_is_local_matched_and_expires(self):
        a = row(1, 1)
        p = self.run_days([a])
        self.assertEqual(p["history_state"], "no_feedback")
        self.assertEqual(p["recent_days"][0]["first_day_for_detector"], 1)
        self.assertEqual(p["choices"][0]["earlier_detector_verdicts"], 0)
        waiting = self.run_days([row(2, 1)], [verdict(a, 2)])
        self.assertEqual(waiting["votes_used"], 0)
        x = self.run_days([row(3, 1)])
        self.assertEqual(x["history_state"], "past_verdicts")
        self.assertEqual(x["choices"][0]["earlier_detector_verdicts"], 1)
        self.assertEqual(x["recent_days"][0]["groups_with_detector_votes"], 1)
        self.assertTrue(x["selected_sample_only"])
        self.assertEqual(x["paired_profile"], "guide-authored")
        for q in x["matched_by_review_day"]["7"].values():
            self.assertEqual(sum(q.values()), 1)
            self.assertEqual(q["tp"] + q["fn"], 1)
        y = self.run_days([row(8, 2)])
        for window, total in zip(("7", "30", "90"), (0, 1, 1), strict=True):
            for c in y["matched_by_review_day"][window].values():
                self.assertEqual(sum(c.values()), total)

    def test_review_replacement_protects_individuals_at_both_delays(self):
        old = {
            "reviews": 10,
            "positive": 2,
            "false_positive": 1,
            "unknown": 1,
            "breadth": 2,
        }
        new = dict(old, positive=3)
        hits = {"a", "b"}
        better = review_change(old, new, hits, hits | {"c"})
        swap = review_change(old, new, hits, {"b", "c", "d"})
        self.assertTrue(improves_review(better, better))
        self.assertEqual([swap[k] for k in ("kept", "lost", "gain")], [1, 1, 2])
        for bad in (
            swap,
            review_change(old, old, hits, hits),
            *(
                review_change(old, {**new, key: value}, hits, hits | {"c"})
                for key, value in (
                    ("false_positive", 2),
                    ("unknown", 2),
                    ("breadth", 1),
                )
            ),
        ):
            self.assertFalse(improves_review(bad, better))
            self.assertFalse(improves_review(better, bad))
        for bad in (dict(new, reviews=11), dict(new, positive=4)):
            with self.assertRaises(ValueError):
                review_change(old, bad, hits, hits | {"c"})

    def test_paired_choice_is_frozen_before_feedback_and_can_only_veto(self):
        # The last exploration seat picks the outlier. The authored rank
        # takes the third largest tie key. Both threshold flags are off.
        rows = [row(1, i) for i in (1, 2, 4, 6)]
        first = self.run_days(rows)
        self.assertEqual(first["choices"][-1]["case"], rows[0]["case"])
        feedback = [verdict(rows[0], 2), verdict(rows[3], 2)]
        pending = self.run_days(feedback=feedback)
        self.assertEqual(pending["paired_selection_by_review_day"]["7"]["lost"], 0)
        with self.assertRaises(ValueError):
            self.run_days(feedback=[verdict(rows[1], 2)])
        later = self.run_days([row(3, 1)])
        window = later["paired_selection_by_review_day"]["7"]
        self.assertEqual(
            window, {"kept": 1, "lost": 1, "unmeasured": 0, "decision": "reject"}
        )
        self.assertEqual(later["votes_used"], 2)
        self.assertFalse(later["policy_changed"])
        self.assertEqual(later["matched_by_review_day"]["7"]["paired_profile"]["fn"], 2)
        expired = self.run_days([row(8, 1)])["paired_selection_by_review_day"]
        self.assertEqual(expired["7"]["decision"], "insufficient_evidence")
        self.assertEqual(expired["30"], window)

    def test_old_journal_does_not_infer_paired_membership_from_flags(self):
        first = row(1, 2)
        self.run_days([first])
        with closing(sqlite3.connect(self.store / "review-cycle.sqlite3")) as db:
            db.execute("ALTER TABLE tickets DROP COLUMN paired_selected")
            db.commit()
        report = self.run_days([row(3, 2)], [verdict(first, 2)])
        self.assertEqual(report["votes_used"], 1)
        self.assertEqual(
            report["paired_selection_by_review_day"]["90"],
            {
                "kept": 0,
                "lost": 0,
                "unmeasured": 1,
                "decision": "insufficient_evidence",
            },
        )

    def test_late_feedback_is_bound_to_original_selection(self):
        a = row(1, 1)
        b = row(2, 2)
        labels = [verdict(b, 3, "negative"), verdict(a, 4)]
        first = self.run_days([a, b, row(3, 3), row(5, 4)], labels, store=False)
        self.run_days([a, b, row(3, 3)])
        self.run_days(feedback=labels)
        second = self.run_days([row(5, 4)])
        self.assertEqual(first["choices"], second["choices"])
        self.assertEqual(second["votes_used"], 2)
        self.assertEqual(second["recent_days"][-1], first["recent_days"][-1])
        self.assertEqual(
            first["matched_by_review_day"], second["matched_by_review_day"]
        )

    def test_cmd_uses_only_observation_file(self):
        output = io.StringIO()
        errors = io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            args = ["review-cycle", "--profile", "guide-authored"]
            self.assertEqual(cli.main([*args, str(self.data([row(3, 3)]))]), 0)
            self.assertEqual(cli.main(args), 2)
        self.assertTrue(json.loads(output.getvalue())["comparison_only"])
        self.assertNotIn(token(3003), output.getvalue() + errors.getvalue())
