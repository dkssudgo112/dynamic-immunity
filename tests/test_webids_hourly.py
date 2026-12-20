"""Time ordering is independent of class files. Reassembly must preserve exact picks and alerts."""
from collections import Counter
from hashlib import sha256
from io import StringIO
from pathlib import Path
import random
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HEADER = "uid,ts,id.orig_h,id.resp_h,service,flow_duration,attack,attack_type\n"


class WebIdsTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import webids_hourly
        import webids_sources
        import hourly_study
        self.replay, self.source, self.study = webids_hourly, webids_sources, hourly_study

    def test_exact_fraction_before_flooring(self):
        finish = self.source.completion
        self.assertEqual(finish("1970-01-01 00:00:01.999999999", "1e-9"), 2_000_000_000)
        self.assertEqual(finish("1970-01-01 00:00:00", "0.1234567899"), 123456789)
        for elapsed in ("-1", "NaN", "Inf"):
            with self.assertRaises(ValueError):
                finish("1970-01-01 00:00:02", elapsed)

    def test_labels_never_break_ties_and_invalid_grades_are_rejected(self):
        def parse(label):
            row = f"flow,2023-01-01 00:00:00,a,p,,1,{label},something\n"
            item, = self.source.extract(StringIO(HEADER + row), {}, {}, {})
            return self.source.ENTRY.unpack(item)
        self.assertEqual(parse("benign")[:-1], parse("attack")[:-1])
        self.assertNotEqual(parse("benign")[-1], parse("attack")[-1])
        with self.assertRaises(ValueError):
            parse("unknown")

    def test_merge_and_untrusted_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            def source(name, uid, at, kind):
                path = root / name
                raw = (HEADER + f"{uid},2023-01-01 00:00:00,a,p,s,{at},{kind},ignored\n").encode()
                path.write_bytes(raw)
                return dict(bytes=len(raw), sha256=sha256(raw).hexdigest())

            a, b = "web-ids23_a.csv", "web-ids23_b.csv"
            files = {a: source(a, "1", 2, "attack"), b: source(b, "2", 1, "benign")}
            meta = self.source.prepare(root, root / "one", root, files, batch=1)
            self.assertEqual((meta["rows"], meta["grades"]), (2, [1, 1]))
            self.assertEqual([r[-1] for r in self.source.entries(root / "one", self.source.ROW)], [0, 1])
            files[b] = source(b, "1", 2, "benign")
            with self.assertRaises(ValueError):
                self.source.prepare(root, root / "clash", root, files, batch=1)
            (root / b).write_bytes(b"changed")
            with self.assertRaises(ValueError):
                self.source.prepare(root, root / "damaged", root, files)
            with self.assertRaises(ValueError):
                self.source.prepare(root, root / "other", root, {"../" + b: files[b]})

    def compare(self, rows, target):
        full = self.study.Recording("webids", rows)
        split = self.replay.Series(iter(rows), Counter(r[0] for r in rows), target)
        self.assertEqual(split.blocks, full.blocks)
        # The ordinary reader assigns dense actor numbers in order of first appearance.
        identifiers = {actor: i for i, actor in enumerate(dict.fromkeys(row[1] for row in rows))}
        self.assertEqual({identifiers[a]: t for a, t in split.onset.items()}, full.onset)
        self.assertEqual(sum(x[0] for x in split.splits), len(rows))
        self.assertGreater(len(split.splits), 1)
        data = self.replay.frozen()
        self.assertEqual(self.replay.score(data["trial"], [full]), self.replay.score(data["trial"], [split]))

    def test_chunk_inside_first_frame_is_not_an_extra_decision(self):
        rows = [(0, 1, 2, 3, 1)] * 12 + [(1, 1, 3, 4, 0)] * 35
        rows += [(100, 2, 3, 4, 0), (301, 1, 4, 1, 0), (3900, 1, 2, 3, 1), (3901, 1, 2, 3, 0)]
        self.compare(rows, 3)
        self.assertEqual(list(self.replay.partitions(Counter(x[0] for x in rows), 3)), [12, 35, 3, 1])

    def test_prior_active_windows_survive_dense_same_actor_tail(self):
        rows = [(t, 1, 0, 1, 1) for t in (0, 300, 600, 900)]
        rows.extend((t, 1, 0, 1, 0) for t in range(1000, 1100))
        rows.extend([(1300, 1, 1, 1, 1), (8000, 1, 1, 1, 1)])
        self.compare(rows, 11)

    def test_reconstruction_on_sparse_dense_and_same_second_inputs(self):
        gen = random.Random(912)
        for width in (400, 8000, 60000):
            rows = [(gen.randrange(width), gen.randrange(5), gen.randrange(8), gen.randrange(4), gen.randrange(2))
                    for _ in range(1500)]
            self.compare(sorted(rows, key=lambda x: x[0]), 43)

    def test_published_inventory_and_nonimprovement(self):
        r = self.replay
        doc = r.load(r.RESULTS / "hourly-webids.json")
        inputs = r.load(self.source.INPUTS)
        self.assertEqual(doc["seal"], r.frozen()["seal"])
        self.assertEqual(set(doc["inputs"]["files"]), set(inputs))
        self.assertEqual(len(inputs), 22)
        self.assertEqual(sum(row[0] for row in doc["batches"]), doc["inputs"]["rows"])
        self.assertEqual(doc["above_cli_limit"]["hours"], 5)
        report = doc["report"]
        self.assertEqual(report["events"], 12_059_749)
        self.assertEqual(sum(doc["inputs"]["grades"]), report["events"])
        for name, entry in report["results"].items():
            c = entry["counts"]
            self.assertEqual(c["reviews"], 597 if name == "anchor" else 1194)
            self.assertEqual(c["subjects"], c["possible"])
            self.assertEqual(c["reviews"], c["incidents"] + c["normal"] + c["unknown"])
        rev = report["results"][report["mapping"]["revised4"]]
        fixed = report["results"][report["mapping"]["fixed4"]]
        self.assertEqual(fixed["vs_first"]["warning_gain"], 3)
        self.assertEqual(rev["changes"]["warning_loss"], 10)

    def test_missing_services_accounted_without_rewriting_labels(self):
        doc = self.replay.load(self.replay.RESULTS / "hourly-webids.json")
        self.assertEqual(doc["inputs"]["missing"], 8_637_989)
        self.assertEqual(doc["inputs"]["missing_positive"], 8_586_607)
        added = doc["missing_support"]["fixed4"]["vs_first"]
        self.assertEqual(added, dict(added=3, missing=3, actors=2))
        for name, audit in doc["missing_support"].items():
            section = doc["report"]
            actual = section["results"][section["mapping"][name]]
            self.assertEqual(audit["vs_multi"]["added"], actual["changes"]["warning_gain"])
            self.assertLessEqual(audit["missing_warning_fp"], actual["counts"]["warning_fp"])
