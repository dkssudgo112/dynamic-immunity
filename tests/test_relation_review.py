"""Proof obligations for optional local access comparisons."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dynamic_immunity.control import relation_review as view
from dynamic_immunity.control import relations as rel


def link(a, b, c, t=10):
    return rel.Link(a, b, c, t, t, 1, 0)


def row(window, actor=1, source=5, target=7):
    return {
        "window": window,
        "actor": f"{actor:064x}",
        "origin": f"{source:064x}",
        "destination": f"{target:064x}",
        "successes": 1,
        "failures": 0,
        "first": 5,
        "last": 5,
    }


class Observations(unittest.TestCase):
    def test_preceding_hour_excludes_same_second_and_expired(self):
        rows = [
            link(1, 2, 3, 0),
            link(1, 3, 4, 3600),
            link(2, 3, 5, 3600),
            link(1, 3, 6, 3601),
            link(1, 9, 3, 3600),
        ]
        x = rel.History().vectors(0, rows)
        self.assertEqual(x[1][30:35], (1, 0, 0, 1, 0))
        self.assertEqual(x[2][30:35], (0, 0, 0, 0, 0))
        self.assertEqual(x[3][30:35], (2, 2, 2, 1, 1))
        self.assertEqual(x, rel.History().vectors(0, rows[::-1])[::-1])

    def test_expiration_keeps_repeated_keys_and_drops_gaps(self):
        h = rel.History()
        x, y = link(1, 3, 4), link(2, 3, 4)
        h.vectors(5, [x, y])
        self.assertEqual(h.vectors(6, [x])[0][19:22], (2, 2, 1))
        self.assertEqual(h.vectors(26, [x])[0][19:22], (2, 2, 2))
        self.assertEqual(h.vectors(27, [x])[0][19:22], (1, 1, 2))
        self.assertEqual(h.vectors(49, [x]), rel.History().vectors(49, [x]))
        self.assertEqual(h.size, 1)

    def test_reject_before_mutation(self):
        h = rel.History()
        x = link(1, 2, 3)
        h.vectors(1, [x])
        for rows in (
            [x, x],
            [x._replace(failed=2)],
            [x._replace(last=12)],
            [x._replace(first=True)],
        ):
            with self.assertRaises(ValueError):
                h.vectors(40, rows)
        with patch.object(rel, "LIMIT", 1), self.assertRaises(ValueError):
            h.vectors(2, [x])
        self.assertEqual(h.vectors(2, [x])[0][25], 1)

    def test_observation_context_does_not_survive_empty_intervals(self):
        obs = rel.Observer((lambda x: x[0], lambda x: x[46]))
        rows = [link(1, 2, 3), link(1, 4, 3), link(2, 4, 3)]
        values = [(n,) + (0,) * 35 for n in (1, 4, 9)]
        first = obs.scores(1, rows, values)
        self.assertEqual(first[1], (0, (4, 4, 2, 2, 9, 6, 2, 9, 4, 3, 0, 0, 0)))
        self.assertEqual(obs.scores(2, rows, values)[1][0], 4)
        self.assertEqual(obs.scores(4, rows, values)[1][0], 0)

    def test_no_python_or_external_profile(self):
        for code in (
            "open('x')",
            "counts[36]",
            "counts[-1]",
            "__import__('sys')",
            "counts[0] if True else 0",
        ):
            with self.assertRaises(ValueError):
                rel.compile_pair(
                    f"def observe(counts):\n    return [{code}]\ndef rank(counts):\n    return [counts[36]]"
                )
        with (
            patch.object(Path, "read_bytes", return_value=b"{}"),
            self.assertRaises(ValueError),
        ):
            view.profile()

    def test_single_account_limit_and_stable_ties(self):
        rows = [link(1, 2, 10 + i) for i in range(45)] + [
            link(i, 2, 3) for i in range(2, 40)
        ]
        idx = view.select(100, rows, [100] * 45 + [0] * 38)
        self.assertEqual(len(idx), 10)
        self.assertEqual(len({rows[i].actor for i in idx}), 10)
        self.assertEqual(rows[idx[0]].actor, 1)
        expanded = view.display(100, rows, [100] * 45 + [0] * 38, 3)
        self.assertEqual(idx, [g[0] for g in expanded])
        self.assertEqual([len(g) for g in expanded], [3] + [1] * 9)
        with self.assertRaises(ValueError):
            view.display(100, rows, [0] * len(rows), 500)


class Review(unittest.TestCase):
    def test_expansion_never_changes_which_accounts_win(self):
        rows = [row(11, i, target=j) for i in range(15) for j in range(8, 13)]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "data"
            path.write_text(
                "".join(json.dumps(x) + "\n" for x in rows), encoding="ascii"
            )
            small, large = (
                view.compare(path, 12 * 28800, references=True, depth=d)["windows"][0]
                for d in (1, 3)
            )
            for method in ("rarity", "trial"):
                self.assertEqual(large["rows_shown"][method], 30)
                self.assertEqual(
                    small[method], [x for x in large[method] if x["position"] == 1]
                )

    def test_cli_keeps_labels_and_raw_inputs_out_of_the_comparison(self):
        from dynamic_immunity.cli import main

        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "input"
            p.write_text(json.dumps(row(123)), encoding="ascii")
            args = ["access-review", "--compare-relations", str(p)]
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(args), 0)
                self.assertEqual(main([*args, "--markers", str(p)]), 2)
                p.write_text(
                    json.dumps({**row(123), "actor": "sensitive"}), encoding="ascii"
                )
                self.assertEqual(main(args), 2)
            self.assertEqual(json.loads(out.getvalue())["mode"], "offline_comparison")
            self.assertNotIn("sensitive", err.getvalue())

    def compare(self, items, refs=False):
        with TemporaryDirectory() as tmp:
            file = Path(tmp) / "batch"
            file.write_text(
                "".join(json.dumps(e) + "\n" for e in items), encoding="ascii"
            )
            return view.compare(file, 5000 * 28800, references=refs)

    def test_aggregate_default_and_order_stability(self):
        first = [row(3, i) for i in range(1, 19)]
        last = [row(4, i) for i in range(5, 23)]
        d = self.compare(first + last)
        self.assertFalse(d["policy_changed"] or d["deployment_approved"])
        self.assertNotIn(first[0]["origin"], str(d))
        self.assertEqual(d["windows"][1]["per_method"], 10)
        self.assertEqual(
            self.compare(first[::-1] + last, True)["windows"][0],
            self.compare(first, True)["windows"][0],
        )
        self.assertFalse(
            self.compare(first + [row(4000)])["windows"][-1]["has_prior_actor"]
        )

    def test_invalid_or_contaminated_summary(self):
        x = row(1)
        for bad in (
            {"actor": "email"},
            {"window": 5000},
            {"successes": True},
            {"failures": -1},
            {"label": 1},
            {"last": 28800},
            {"first": 6},
            {"destination": x["origin"]},
        ):
            with self.assertRaises(ValueError):
                self.compare([{**x, **bad}])
        for items in ([], [x, x], [row(2), x]):
            with self.assertRaises(ValueError):
                self.compare(items)
        with patch.object(view, "MAX_BATCH", 1), self.assertRaises(ValueError):
            self.compare([row(1), row(1, 2)])

    def test_limit_releases_input_before_exception_traceback_is_discarded(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "batch"
            path.write_text((json.dumps(row(1)) + "\n") * 2, encoding="ascii")
            # Keep the actual reader alive as an exception traceback can do.
            reader = view.read(path, 2 * 28800)
            try:
                with (
                    patch.object(view, "read", return_value=reader),
                    patch.object(view, "MAX_BATCH", 1),
                    self.assertRaises(ValueError),
                ):
                    view.compare(path, 2 * 28800)
                self.assertIsNone(reader.gi_frame)
            finally:
                reader.close()

    def test_frequency_score_forgets_expired_bins(self):
        control = view.Frequencies()
        values = [(0,) * 36, (1,) * 36]
        self.assertEqual(control.score(0, values[:1]), [0])
        self.assertEqual(control.score(21, values), [-360000, 0])
        self.assertEqual(control.score(43, values), [0, 0])
