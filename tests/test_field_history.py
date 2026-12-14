"""Immutable operator review times and delayed, advisory-only local comparisons."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from dynamic_immunity import outcomes
from dynamic_immunity.control import history_review as history, observation
from dynamic_immunity.store import Store


class History(unittest.TestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.store.put("control_owner", ["company", "central"])

    def add(self, n, stamp, *, label="normal", reviewed=None, score=None, cut=5000, actor=None, tenant="company"):
        decision = None if score is None else json.dumps({"model": "a"*64, "score": score,
                                                          "cut": cut, "review": score >= cut})
        self.store._run("INSERT INTO sensor_cases(id,tenant,actor,ts,fact,counts,label,reviewed_at,decision) "
                        "VALUES(?,?,?,?,?,?,?,?,?)", (str(n), tenant, actor or f"private-{n}", stamp, "iam.risk",
                                                     "[]", label, reviewed, decision))

    def test_earlier_distinct_labels_in_same_tenant_only(self):
        for n in range(12):
            self.add(n, n, reviewed=100)
        now = history.LAG + 100
        self.add(19, now - 2, reviewed=now, score=6000)
        self.add(20, now + 1, reviewed=now + 5, score=6000)
        self.add(21, now + 2, reviewed=now + 5, score=6000, actor="private-20")
        self.add(22, now + 3, reviewed=None, score=7000)
        self.add(23, now + 4, reviewed=now + 5, score=6000, tenant="elsewhere")
        self.add(24, now + 5, reviewed=now + 7, score=6000, label="incident")
        before = self.store.conn.total_changes
        report = history.report(self.store, now + 9)
        self.assertEqual(self.store.conn.total_changes, before)
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("iam.risk", json.dumps(report))
        self.assertEqual(report["coverage"]["undated"], 1)
        self.assertEqual(report["coverage"]["repeats"], 1)
        totals = report["models"]["a"*64]["total"]
        self.assertEqual(totals["supported"], 2)
        self.assertEqual(totals["compared"], 3)
        self.assertEqual(totals["restored"], 1)
        self.assertEqual(totals["lost"], 1)
        self.assertEqual(totals["prior_hits"], 1)

    def test_no_inferred_or_undated_decisions(self):
        self.add(1, 1, reviewed=2, score=1000)
        self.store._run("UPDATE sensor_cases SET decision=?", (json.dumps({"score": 1000}),))
        self.add(2, 3, label="")
        self.add(3, 5, reviewed=6, tenant="elsewhere")
        report = history.report(self.store, 10)
        self.assertEqual(report["status"], "insufficient_evidence")
        self.assertEqual(report["coverage"], {"captured": 2, "unusable_prediction": 1, "unreviewed": 1})
        observation.label(self.store, 30, "2", "incident")
        self.assertRaises(ValueError, observation.label, self.store, 31, "2", "normal")
        recorded = self.store._all("SELECT reviewed_at FROM sensor_cases WHERE id='2'")[0]
        self.assertEqual(recorded["reviewed_at"], 30)

    def test_migration_never_invents_a_review_timestamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.sqlite"
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE sensor_cases(id TEXT PRIMARY KEY,tenant TEXT,actor TEXT,ts INTEGER,fact TEXT,"
                       "counts TEXT,decision TEXT,label TEXT)")
            db.execute("INSERT INTO sensor_cases VALUES('a','b','c',42,'d','[]',NULL,'normal')")
            db.commit()
            db.close()
            store = Store(path)
            try:
                self.assertIsNone(store._all("SELECT reviewed_at FROM sensor_cases")[0]["reviewed_at"])
            finally:
                store.close()

    def test_continuity_keeps_unknowns_and_sources_separate(self):
        for i, (source, verdict, ts) in enumerate([("loopback","ok",11), ("loopback","failed",20),
                                                  ("loopback","unknown",32), ("operator","ok",35),
                                                  ("loopback","ok",40)]):
            self.store._run("INSERT INTO defense_outcomes(identity,ts,source,kind,verdict,family) "
                            "VALUES(?,?,?,'restricted',?,'unknown')", (str(i), ts, source, verdict))
        result = outcomes.continuity(self.store, 10, 40, "loopback")
        self.assertEqual(set(result["sources"]), {"loopback"})
        data = result["sources"]["loopback"]["restricted"]
        self.assertEqual(data["failure_rate_bounds"], [1/3, 2/3])
        self.assertEqual(data["largest_internal_gap_seconds"], 12)
        self.assertEqual(data["last_age_seconds"], 8)
        self.assertFalse(outcomes.continuity(self.store, 50, 80)["sources"])
        self.assertRaises(ValueError, outcomes.continuity, self.store, 20, 15)
