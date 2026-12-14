"""Local invariants for the private accounting calculation."""

import io
import json
import random
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import access_allocation
from dynamic_immunity.control.access_allocation import (
    Allocation,
    algorithms,
    compare,
    policy,
)
from dynamic_immunity.control.access_review import review_file


def window(flat=False):
    return [(0 if flat else 120 - i, str(i), i, (0,) * 32) for i in range(120)]


class Invariants(unittest.TestCase):
    def test_minimum_reserve_and_maximum(self):
        for x, expected in ((0, [5, 5, 20]), (1000000, [20, 5, 5]), (10, [10, 10, 10])):
            a = Allocation(lambda _, x=x: x)
            seq = [a.plan(t, window())[0] for t in range(12)]
            self.assertEqual(seq[:6], [10] * 6)
            self.assertEqual(seq[6:9], expected)
            self.assertEqual(seq[9:], expected)

    def test_sparse_windows(self):
        for name, m in algorithms().items():
            daily = {}
            rng = random.Random(501)
            for t in range(2000, 3000):
                if rng.random() < 0.2:
                    continue
                n, _ = m.plan(t, window(flat=bool(t % 2))[: rng.randrange(1, 110)])
                self.assertTrue(5 <= n <= 20, name)
                daily.setdefault(t // 3, []).append(n)
            for a in daily.values():
                self.assertLessEqual(sum(a), 30)
                if len(a) == 3:
                    self.assertEqual(sum(a), 30)

    def test_late_or_duplicate_shift_is_rejected(self):
        a = Allocation(lambda v: 11)
        a.plan(6, window())
        for t in (6, 5, -1):
            with self.assertRaises(ValueError):
                a.plan(t, window())

    def test_untrusted_arithmetic(self):
        for source in (
            "def rank(counts):\n    return [counts[27]]",
            "def rank(counts):\n    return [open('x')]",
            "def rank(counts):\n    return [1//0]",
        ):
            with self.assertRaises((ValueError, ArithmeticError)):
                policy(source)

    def test_marker_timing_and_missing_actors(self):
        with TemporaryDirectory() as folder:
            f = Path(folder) / "data"
            g = Path(folder) / "marks"
            rows = [
                {
                    "window": t,
                    "actor": f"{i:064x}",
                    "origin": f"{i + 100:064x}",
                    "destination": f"{i + 200:064x}",
                    "successes": 1,
                    "failures": 0,
                }
                for t in range(10)
                for i in range(22)
            ]
            f.write_text("".join(json.dumps(r) + "\n" for r in rows))
            baseline = compare(f, 20 * 28800, True)
            marked = baseline["shifts"][6]["references"]["fixed"][0]
            labels = [
                {"window": 6, "actor": marked},
                {"window": 6, "actor": "a" * 64},
                {"window": 9, "actor": "b" * 64},
            ]
            g.write_text("".join(json.dumps(r) + "\n" for r in labels))
            report = compare(f, 20 * 28800, True, markers=g)
            self.assertEqual(report["comparable_days"], 2)
            self.assertEqual(report["evaluation"]["total_marked"], 3)
            self.assertEqual(report["evaluation"]["marked_on_comparable_days"], 2)
            self.assertEqual(
                report["evaluation"]["comparable_days_only"]["fixed"]["matched"], 1
            )
            for a, b in zip(baseline["shifts"], report["shifts"], strict=True):
                self.assertEqual(a["references"], b["references"])
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                args = ["access-review", str(f), "--markers", str(g)]
                self.assertEqual(cli.main(args), 2)
                self.assertEqual(cli.main([*args, "--compare-budget"]), 0)
            self.assertNotIn(marked, out.getvalue())
            self.assertTrue(json.loads(out.getvalue())["comparison_only"])
            for bad in [
                [labels[0]] * 2,
                [{**labels[0], "window": 22}],
                [{**labels[0], "actor": "raw"}],
                [{**labels[0], "grade": 1}],
                [],
            ]:
                g.write_text("".join(json.dumps(r) + "\n" for r in bad))
                with self.assertRaises(ValueError):
                    compare(f, 20 * 28800, markers=g)

    def test_profile_integrity(self):
        with (
            patch.object(access_allocation, "PIN", "0" * 64),
            self.assertRaises(ValueError),
        ):
            algorithms()

    def test_prefix_only_and_no_raw_output(self):
        def rows(n):
            for t in range(n):
                for k in range(1, 61):
                    yield {
                        "window": t,
                        "actor": f"{k:064x}",
                        "origin": f"{k + 400:064x}",
                        "destination": f"{600 + t * (k % 7):064x}",
                        "successes": k % 8 + 1,
                        "failures": 0,
                    }

        with TemporaryDirectory() as work:
            file = Path(work) / "counts"

            def save(data):
                file.write_text("".join(json.dumps(r) + "\n" for r in data))

            save(rows(12))
            src = compare(file, 30 * 28800)
            self.assertNotIn("references", str(src))
            self.assertFalse(src["policy_changed"])
            self.assertEqual(src["shifts"][0]["selected"]["ai_1"], 0)
            save(rows(24))
            full = compare(file, 30 * 28800)
            self.assertEqual(src["shifts"], full["shifts"][:12])
            other = compare(file, 30 * 28800, True)
            base = review_file(file, 30 * 28800, references=True)
            for x, y in zip(other["shifts"], base["shifts"], strict=True):
                self.assertEqual(x["references"]["fixed"], y["references"])
            item = next(rows(1))
            for change in (
                {"actor": "plain"},
                {"mark": 1},
                {"window": 30},
                {"failures": -2},
            ):
                save([{**item, **change}])
                with self.assertRaises(ValueError):
                    compare(file, 30 * 28800)


if __name__ == "__main__":
    unittest.main()
