"""Real trial independent refits and synthetic source-reader contracts."""
from io import BytesIO
import json
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity.immune.incremental_support import IncrementalStudy


class IncrementalReplay(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import incremental_sources as source
        import incremental_study as verify
        import incremental_replay as replay

        self.source, self.verify, self.replay = source, verify, replay

    @staticmethod
    def events():
        item = {"ts": 1.75, "uid": "a", "duration": .25, "id.orig_h": "s", "id.resp_h": "r",
                "id.resp_p": 1, "proto": "tcp", "orig_pkts": 2, "resp_pkts": 1,
                "orig_ip_bytes": 100, "resp_ip_bytes": 80}
        return [item, {**item, "uid": "b"}]

    def join(self, labels):
        raw = BytesIO(b"".join(json.dumps(r).encode() + b"\n" for r in self.events()))
        annotations = BytesIO(b"".join(json.dumps({"uid": k, "label": v}).encode() + b"\n" for k, v in labels))
        return list(self.source.labelled(raw, annotations))

    def test_label_order_cannot_reorder_tied_events(self):
        rows = self.join([("b", "benign_external"), ("a", "malicious_c2")])
        self.assertEqual(rows, [(2, "s", "r", 1, "tcp", 3, 180, 100, 250, i) for i in (1, 0)])
        self.assertEqual(self.join([("b", "malicious_recon"), ("a", "unknown")])[0][-1], 2)

    def test_incomplete_duplicate_and_unmatched_labels_are_rejected(self):
        for labels in [[("a", "benign")], [("b", "benign")] * 2, [("c", "unknown")],
                       [("a", "unsupported"), ("b", "benign")]]:
            self.assertRaises(ValueError, self.join, labels)

    def test_partition_consumes_every_window_once(self):
        freq = {2: 1, 1: 3, 3: 1, 288: 2, 287: 2}
        self.assertEqual(self.source.partition(freq, 4), {1: 1, 2: 1, 3: 2, 287: 2, 288: 3})
        self.assertRaises(ValueError, self.source.partition, {1: 5}, 4)
        with TemporaryDirectory() as folder:
            rows = [(86400, 1), (5, 2), (0, 3), (86400, 4)]
            chunks = [(i, list(chunk)) for i, chunk in self.source.sessions(rows, folder)]
            self.assertEqual(chunks, [(1, [(0, 3), (5, 2)]), (2, [(86400, 1), (86400, 4)])])

    def test_randomized_refits_stable_under_earlier_detections_and_repeated_rows(self):
        rng = random.Random(193)
        code = ["def observe(counts):\n    return [counts[30]]",
                "def observe(counts):\n    return [counts[31]]"]
        rank = "def rank(counts):\n    return [counts[0]+counts[19]]"
        prior = [dict(code="def observe(counts):\n    return [counts[32]]", cells=[1])]
        for _ in range(40):
            data = []
            for i in range(120):
                x = [0] * 38
                x[2:4] = [rng.randrange(2), rng.randrange(2)]
                x[30:33] = [rng.randrange(12), rng.randrange(7), rng.randrange(3)]
                data.append((rng.randrange(9), rng.randrange(4), int(rng.random() < .83), tuple(x)))
            actual = IncrementalStudy(data).select(code, prior, rank)
            expected = self.verify.ResidualRefits(data).select(code, prior, rank)
            self.assertEqual(actual, expected)

    def test_skipped_step_preserves_all_parent_digests(self):
        study = self.verify.load(self.verify.STUDY)
        trial = study["trial"]
        self.assertEqual(self.verify.digest(trial), study["seal"]["study"])
        self.assertEqual([step["accepted"] for step in trial["steps"]], [True, True, False, True])
        skipped = trial["steps"][2]
        self.assertEqual(skipped["old"], skipped["selected"])
        self.assertEqual(trial["steps"][3]["old"], skipped["old"])
        self.assertNotIn("decisions", skipped)
        self.assertEqual([m["name"] for m in trial["authors"] if "failure" in m], ["3f"])

    def test_compressing_zero_differences_requires_identical_decisions(self):
        record = dict(arms={"old": {"matched": "1"}, "new": {"matched": "2"}}, contrasts={})
        self.assertRaises(ValueError, self.replay.unpack, record, ["old-new"])
        record["arms"]["new"] = "old"
        self.assertEqual(self.replay.unpack(record, ["old-new"])["contrasts"]["old-new"], [[0, 0, 0], [0, 0, 0]])
