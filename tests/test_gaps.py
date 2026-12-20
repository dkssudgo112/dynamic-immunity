"""One reviewed event cannot be credited to more than one layer."""
import json
from pathlib import Path
import tempfile
import unittest

from dynamic_immunity.control import gaps
from dynamic_immunity.control.model import digest
from dynamic_immunity.demo.gaps import create
from dynamic_immunity.store import Store

NOW = 1800000000


class LedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "demo"
        create(self.root)
        self.source = self.root / "train"

    def rows(self, name):
        return [json.loads(x) for x in (self.source / (name + ".jsonl")).read_text().splitlines()]

    def save(self, name, rows):
        (self.source / (name + ".jsonl")).write_text("".join(json.dumps(x) + "\n" for x in rows))

    def load(self):
        return gaps.load(self.source, NOW)

    def test_intersection_and_union_by_event(self):
        report = gaps.audit(self.load())
        self.assertEqual(report["baseline"]["detected"]["incident"], 2)
        self.assertEqual(report["baseline"]["clear"]["incident"], 3)
        self.assertEqual(report["baseline"]["unresolved"]["incident"], 1)
        self.assertEqual(report["tools"]["edr"]["incidents_cleared"], 5)
        self.assertEqual(report["tools"]["edr"]["rescued_by_other"], 1)
        self.assertEqual(report["tools"]["waf"]["rescued_by_other"], 1)
        self.assertNotIn("misses", report)
        self.assertEqual(len(gaps.audit(self.load(), references=True)["misses"]), 3)
        rows = self.rows("decisions")
        covered = next(x["id"] for x in rows if x["decision"] == "alert")
        for x in rows:
            if x["id"] == covered:
                x["decision"] = "block"
        self.save("decisions", rows)
        self.assertEqual(gaps.audit(self.load())["baseline"]["detected"]["incident"], 2)

    def test_unknown_is_never_clear_and_unreviewed_is_never_normal(self):
        missed = gaps.audit(self.load(), references=True)["misses"][0]["id"]
        records = self.rows("decisions")
        self.save("decisions", [x for x in records if x["id"] != missed or x["tool"] != "waf"])
        self.assertEqual(gaps.audit(self.load())["confirmed_misses"], 2)
        self.assertEqual(gaps.audit(self.load())["baseline"]["unresolved"]["incident"], 2)
        for row in records:
            if row["id"] == missed:
                row["decision"] = "na"
        self.save("decisions", records)
        self.assertEqual(gaps.audit(self.load())["confirmed_misses"], 2)
        self.save("reviews", [])
        report = gaps.audit(self.load())
        self.assertFalse(report["confirmed_misses"])
        self.assertEqual(report["baseline"]["clear"]["normal"], 0)
        self.assertEqual(report["baseline"]["detected"]["unknown"], 2)

    def test_row_order_does_not_modify_consumed_evidence(self):
        expected = self.load()
        for name in ("events", "decisions", "reviews"):
            self.save(name, reversed(self.rows(name)))
        self.assertEqual(expected, self.load())

    def test_ambiguous_inputs_are_rejected(self):
        for name in ("events", "decisions", "reviews"):
            original = self.rows(name)
            for mutation in (original + original[:1], [dict(original[0], extra=True), *original[1:]],
                             [dict(original[0], scope=digest("other")), *original[1:]]):
                self.save(name, mutation)
                with self.assertRaises(ValueError):
                    self.load()
            self.save(name, original)
        for name, changes in {"events": [dict(at=NOW), dict(at=True), dict(actor="person"),
                                        dict(fact="unknown.value")],
                              "reviews": [dict(id=digest("absent")), dict(reviewed_at=1),
                                          dict(reviewed_at=NOW), dict(verdict="clear")],
                              "decisions": [dict(id=digest("absent")), dict(tool="unregistered"),
                                            dict(decision=False)]}.items():
            original = self.rows(name)
            for fields in changes:
                self.save(name, [dict(original[0], **fields), *original[1:]])
                with self.assertRaises(ValueError):
                    self.load()
            self.save(name, original)

    def test_sensor_export_uses_verdict_time_and_never_infers_a_clearance(self):
        path = self.root / "source.db"
        store = Store(path)
        try:
            store.put("control_owner", ["sample", "central"])
            for i in range(4):
                store._run("INSERT INTO sensor_cases(id,tenant,actor,ts,fact,counts,label,reviewed_at) "
                           "VALUES(?,?,?,?,?,?,?,?)",
                           (digest(i), "sample" if i != 3 else "foreign", digest(["a", i]), 10 + i,
                            "host.process", "[]", "incident", (20, 35, None, 26)[i]))
        finally:
            store.close()
        target = self.root / "exported"
        store = Store(path, read_only=True)
        try:
            report = gaps.export_cases(store, target, ["edr"], 10, 30, NOW)
        finally:
            store.close()
        self.assertEqual((report["events"], report["reviews"], report["decisions"]), (3, 1, 0))
        audit = gaps.audit(gaps.load(target, NOW))
        self.assertEqual(audit["baseline"]["unresolved"], {"incident": 1, "normal": 0, "unknown": 2})
        self.assertEqual(audit["confirmed_misses"], 0)
        self.assertNotIn("sample", (target / "events.jsonl").read_text())

    def test_duplicate_json_keys_and_oversize_are_refused(self):
        for text in ('{"scope":1,"scope":2}', " " * 2049, "null", "[]"):
            (self.source / "reviews.jsonl").write_text(text)
            with self.assertRaises(ValueError):
                self.load()
