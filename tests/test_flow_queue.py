"""Rank only a closed, local, alias-only batch. No credentials or policy system."""

from __future__ import annotations

import json
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.control import flow_pairs as pairs
from dynamic_immunity.control import flow_queue as queue
from dynamic_immunity.control.flow_review import read_rows, observations


def flow(w, a=1, b=2, **updates):
    row = dict(
        closed=w * 300,
        source=f"{a:064x}",
        destination=f"{b:064x}",
        service=f"{3:064x}",
        origin_service=f"{4:064x}",
        packets=2,
        duration_ms=600,
        transport="tcp",
        bytes=280,
        sent=125,
    )
    row.update(updates)
    return row


def dump(f, content):
    f.write_text("".join(json.dumps(v) + "\n" for v in content))
    return f


class RelationshipTests(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.folder = Path(t.name)
        self.file = self.folder / "closed.jsonl"
        self.now = 7200

    def events(self, items):
        return list(
            read_rows(
                dump(self.file, items), self.now, weighted=True, relationships=True
            )
        )

    def batch(self, items):
        events = self.events(items)
        return dict(pairs.windows(groupby(events, key=lambda r: r[0] // 300)))

    def test_weighted_and_raw_are_identical_with_all_original_observations(self):
        sample = [
            flow(0),
            flow(0, 1, 3),
            flow(0, 2, 1),
            flow(0, 5, 2),
            flow(2),
            flow(3),
            flow(9),
        ]
        weighted = [dict(r, copies=i + 1) for i, r in enumerate(sample)]
        expanded = [r for i, r in enumerate(sample) for _ in range(i + 1)]
        batches = self.batch(weighted)
        self.assertEqual(batches, self.batch(expanded))
        rows = [r[:9] for r in self.events(expanded)]
        original = dict(observations(groupby(rows, key=lambda r: r[0] // 300)))
        for w in original:
            self.assertEqual(
                original[w], {s: detail[0] for s, detail in batches[w].items()}
            )

    def test_history_reverse_sharing_and_an_empty_gap(self):
        a = flow(1)
        first = [
            a,
            flow(1, 1, 2, origin_service=f"{7:064x}"),
            flow(1, 2, 1),
            flow(1, 3, 2, copies=3),
        ]

        def link(b, w):
            ((edge, n),) = b[w][a["source"]][1]
            self.assertEqual(n, 1)
            return dict(zip(pairs.PAIR, edge))

        result = self.batch(first + [flow(7), flow(14)])
        self.assertEqual(self.batch(first), {1: result[1]})
        x = link(result, 1)
        self.assertEqual(
            (x["origin_services"], x["target_services"], x["other_origins"]), (2, 1, 1)
        )
        self.assertEqual(
            (
                x["target_share_pct"],
                x["reverse_count_bits"],
                x["prior_reverse_windows"],
            ),
            (40, 1, 0),
        )
        x = link(result, 7)
        self.assertEqual(
            (
                x["prior_contact_windows"],
                x["prior_contact_peak_bits"],
                x["prior_reverse_windows"],
            ),
            (1, 2, 1),
        )
        self.assertEqual(link(result, 14)["prior_contact_windows"], 0)
        self.assertEqual(link(self.batch([flow(1, 1, 1)]), 1)["reverse_count_bits"], 0)

    def test_edge_mean_uses_unique_neighbors(self):
        links = (((0,), 2), ((4,), 3), ((5,), 1))
        self.assertEqual(pairs.summarize(links, lambda v: v[0]), (5, 2, 66, 5, 1))
        self.assertEqual(pairs.summarize(links, lambda _: 0), (0, 0, 0, 0, 6))
        with self.assertRaises(ValueError):
            pairs.summarize((), lambda _: 0)

    def test_no_network_access_and_bound_generated_output(self):
        for line in (
            "return [999]",
            "return [counts[55]]",
            "return [1, 2]",
            "return [open(1)]",
            "while 1:\n        pass",
            "import socket\n    return [1]",
        ):
            with self.assertRaises(ValueError):
                pairs.score_function("def observe(counts):\n    " + line, "observe")
        fn = pairs.score_function(
            "def observe(counts):\n    return [counts[3]]", "observe"
        )
        zeros = (0,) * len(pairs.PAIR)
        self.assertEqual(fn(zeros), 0)
        self.assertEqual(fn((0, 0, 0, 12) + zeros[4:]), 12)
        for bad in ((False, *zeros[1:]), (256, *zeros[1:]), zeros[1:]):
            with self.assertRaises(ValueError):
                fn(bad)

    def test_sparse_cache_falls_back_on_nonliteral_or_alias(self):
        for line, multiplier in (
            ("i = min(2,counts[0])\n    return [counts[i]]", 1),
            ("a = counts\n    return [a[1]]", 1),
            ("return [min(255,counts[1]+counts[1])]", 2),
        ):
            code = "def observe(counts):\n    " + line
            fn = pairs.score_function(code, "observe")
            for value in (12, 4, 71, 4):
                sample = (1, value) + (0,) * (len(pairs.PAIR) - 2)
                self.assertEqual(fn(sample), multiplier * value)

    def test_private_inputs_and_memory_limits(self):
        for workload in (
            [],
            [flow(12)],
            [flow(2), flow(1)],
            [flow(3, origin_service="22")],
            [flow(2, copies=False)],
            [flow(1, copies=10000001)],
            [flow(1, extra=True)],
        ):
            with self.assertRaises(ValueError):
                queue.review(dump(self.file, workload), 3600)
        for attr in ("MAX_LINKS", "MAX_HISTORY_LINKS", "MAX_BINS"):
            with patch.object(pairs, attr, 1), self.assertRaises(ValueError):
                self.batch([flow(0), flow(0, 2, 3)])
        with patch.object(queue, "LIMIT_PER_HOUR", 1), self.assertRaises(ValueError):
            list(queue.stream(dump(self.file, [flow(1), flow(2)]), self.now))
        with self.assertRaises(ValueError):
            list(read_rows(dump(self.file, [flow(1)]), self.now, weighted=True))
        row = flow(1)
        del row["origin_service"]
        with self.assertRaises(ValueError):
            self.events([row])

    def test_one_source_cannot_take_both_slots(self):
        rows = [
            queue.Item(w, s, (), (), n, 1, 0, 0)
            for w, s, n in [
                (1, "a", 10),
                (2, "a", 20),
                (3, "b", 8),
                (4, "c", 4),
                (13, "b", 4),
            ]
        ]
        arms = {"v": queue.method("volume", {})}
        self.assertEqual(
            list(queue.prioritize(rows, arms)),
            [(0, {"v": [(2, "a"), (3, "b")]}), (1, {"v": [(13, "b")]})],
        )
        same = [v._replace(volume=1) for v in rows[:4]]
        self.assertEqual(
            list(queue.prioritize(same, arms)),
            list(queue.prioritize(reversed(same), arms)),
        )

    def test_labels_do_not_change_rank_or_silently_assign_negatives(self):
        rows = [flow(w, s) for w in (1, 2, 13, 14) for s in (1, 2, 3)]
        f = dump(self.file, rows)
        before = queue.review(f, self.now, references=True)
        self.assertFalse(before["policy_changed"])
        self.assertEqual(before["results"]["challenger"]["unknown"], 4)
        first = before["references"][0]
        mark = dict(window=first["window"], source=first["source"], verdict="incident")
        file = self.folder / "labels"
        after = queue.review(f, self.now, labels=dump(file, [mark]), references=True)
        self.assertEqual(after["references"], before["references"])
        self.assertEqual(
            after["results"]["challenger"],
            dict(reviewed=4, normal=0, incident=1, unknown=3),
        )
        self.assertEqual(after["unlabelled"], 11)
        self.assertNotIn(first["source"], json.dumps(queue.review(f, self.now)))
        for wrong in ([mark, mark], [dict(mark, window=0)]):
            with self.assertRaises(ValueError):
                queue.review(f, self.now, labels=dump(file, wrong))
        with patch.object(queue, "PROFILE", "0" * 64), self.assertRaises(ValueError):
            queue.review(f, self.now)

    def test_replay_with_one_hour_of_context_preserves_positions_after_restart(self):
        rows = [
            flow(i, src, 11 + (src + i) % 5, packets=i + 1)
            for i in range(36)
            for src in range(1, 7)
        ]
        all_in = queue.review(dump(self.file, rows), 10800, references=True)
        latest = [r for r in rows if r["closed"] >= 3600]
        part = queue.review(dump(self.file, latest), 10800, start=2, references=True)
        self.assertEqual(
            part["references"], [v for v in all_in["references"] if v["hour"] == 2]
        )
        self.assertEqual(part["totals"]["source_windows"], 72)
        self.assertEqual(part["totals"]["observed_hours"], 1)
        self.assertTrue(all(arm["reviewed"] == 2 for arm in part["results"].values()))
        warm = dict(window=13, source=rows[0]["source"], verdict="normal")
        with self.assertRaises(ValueError):
            queue.review(
                self.file, 10800, start=2, labels=dump(self.folder / "warm", [warm])
            )
        for boundary in (-1, True, 3):
            with self.assertRaises(ValueError):
                queue.review(self.file, 10800, start=boundary)

    def test_profile_accepts_windows_checkout_and_rejects_edits(self):
        lf = (
            Path(queue.__file__)
            .with_suffix(".json")
            .read_bytes()
            .replace(b"\r\n", b"\n")
        )
        windows = lf.replace(b"\n", b"\r\n")
        self.assertEqual(queue._checked_profile(lf), queue._checked_profile(windows))
        for bad in (
            lf.replace(b"\n", b"\r\n", 1),
            windows.replace(b"counts[", b"counts[1", 1),
            windows + b" ",
            lf.replace(b"\n", b"\r"),
        ):
            with self.assertRaises(ValueError):
                queue._checked_profile(bad)

    def test_cli_rejects_mixed_modes(self):
        f = dump(self.file, [flow(1)])
        args = ["flow-review", str(f), "--queue"]
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(StringIO()):
            self.assertEqual(cli.main(args), 0)
            for bad in (
                ["--timeline"],
                ["--journal", str(self.folder / "absent")],
                ["--review-sample", "2"],
            ):
                self.assertEqual(cli.main(args + bad), 2)
        self.assertEqual(json.loads(output.getvalue())["mode"], "offline_hourly_queue")
        self.assertFalse((self.folder / "absent").exists())
