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

    def test_new_signal_uses_only_completed_votes_within_its_scope(self):
        t = observation.HORIZON + 200
        self.add(0, t - 40, reviewed=t - 20, actor="same", label="incident")
        self.add(1, t - 39, reviewed=t - 10, actor="same")
        self.add(2, t - 38, reviewed=t - 1)
        self.add(3, t - 37, reviewed=t - 2)
        self.store._run("UPDATE sensor_cases SET fact='iam.privilege' WHERE id='3'")
        self.add(4, t - 36, reviewed=t - 4, tenant="other")
        self.add(5, t - 35, reviewed=t - 3, actor="self")
        self.add(6, t - 34, reviewed=t)
        self.add(7, t - 33, reviewed=t + 1)
        self.add(8, t - 32, reviewed=t - 5)
        self.store._run("UPDATE sensor_cases SET fact='pam.risk' WHERE id='8'")
        self.add(9, t - 31)
        self.add(10, t - 30, reviewed=t - 31)
        self.add(11, t - observation.HORIZON - 1, reviewed=t - 2)
        counts = observation.prior_reviews(self.store, "company", "self", t, "iam.risk")
        self.assertEqual(counts, (2, 1, 1, 1, 1, 5))
        self.assertEqual(observation.prior_reviews(self.store, "company", "self", t, "web.sensitive"), (0,) * 6)
        self.assertEqual(observation.prior_reviews(self.store, "company", "self", t, "iam.risk", now=t-20),
                         (0,) * 6)

    def test_review_cannot_be_recorded_before_the_signal(self):
        self.add(1, 21, label="")
        self.assertRaises(ValueError, observation.label, self.store, 20, "1", "incident")
        self.assertEqual(observation.label(self.store, 21, "1", "normal")["label"], "normal")

    def test_followup_requires_a_separate_subject_seen_after_completion(self):
        def snapshot(t, actor="self"):
            return observation.prior_reviews(self.store, "company", actor, t, "iam.risk", with_followup=True)

        self.add(1, 11, reviewed=50, actor="one")
        self.add(2, 12, reviewed=51, actor="two")
        self.add(3, 50, reviewed=52, actor="three")
        self.add(4, 51, reviewed=53, actor="one")
        self.add(5, 60, reviewed=62, actor="self")
        self.add(6, 60, reviewed=62, tenant="other")
        self.add(7, 60, reviewed=62)
        self.store._run("UPDATE sensor_cases SET fact='iam.login' WHERE id='7'")
        self.assertEqual(snapshot(63)[2:4], (3, 0))
        self.assertEqual(snapshot(63)[-1], 0)
        self.add(8, 54, reviewed=64, actor="four")
        self.assertEqual(snapshot(64)[-1], 0)
        self.assertEqual(snapshot(65)[-1], 1)
        self.add(9, 61, reviewed=66, label="incident")
        self.assertEqual(snapshot(67)[-1], 0)
        self.assertEqual(snapshot(67)[:-1], observation.prior_reviews(self.store, "company", "self", 67, "iam.risk"))

    def test_followup_is_frozen_at_capture_even_after_late_adjudication(self):
        from dynamic_immunity.control import long_cases

        for sql in long_cases.SCHEMA:
            self.store._run(sql)
        self.add(1, 1, reviewed=5)
        self.add(2, 6, label="")
        state = {"room": 3}
        event = dict(id="a", actor="self", tenant="company", time=8, fact="iam.risk", asset="", session="")
        observation.capture(self.store, state, event, 8)
        observation.label(self.store, 9, "2", "normal")
        observation.capture(self.store, state, dict(event, id="b", time=10), 10)
        data = {r["id"]: r["counts"] for r in observation.cases(self.store, 10)}
        self.assertEqual(data["a"]["fact_followup"], 0)
        self.assertEqual(data["b"]["fact_followup"], 1)
        self.assertNotIn("fact_followup", data["1"])

    def test_trace_ages_are_past_only_scoped_and_fixed_when_recorded(self):
        from dynamic_immunity.control import long_cases

        for sql in long_cases.SCHEMA:
            self.store._run(sql)
        for i, (tenant, actor, ts, fact) in enumerate([
            ("company", "other", 6, "iam.risk"), ("company", "self", 8, "iam.login"),
            ("company", "self", 10, "iam.risk"), ("company", "self", 11, "iam.risk"),
            ("elsewhere", "self", 9, "iam.risk"),
        ]):
            self.store._run("INSERT INTO historical_signals VALUES(?,?,?,?,?,?,?)",
                            (str(i), tenant, actor, ts, fact, "zone", "source"))
        event = dict(id="trace", actor="self", tenant="company", time=10, fact="iam.risk", asset="", session="")
        observation.capture(self.store, {"room": 1}, event, 20)
        self.store._run("INSERT INTO historical_signals VALUES(?,?,?,?,?,?,?)",
                        ("late", "company", "self", 9, "iam.risk", "zone", "source"))
        counts = observation.cases(self.store, 20)[0]["counts"]
        self.assertEqual([counts[k] for k in ("actor_age_1", "actor_age_2", "fact_age_1", "fact_age_2")],
                         [2, 0, 4, 0])

    def test_history_is_bounded_before_deduplicating_other_principals(self):
        self.add(0, 1, reviewed=2, label="incident")
        for i in range(1, 100):
            self.add(i, 1, reviewed=i + 2)
        counts = observation.prior_reviews(self.store, "company", "unknown", 102, "iam.risk")
        self.assertEqual(counts, (64, 0, 64, 0, 1, 6))

    def test_capture_never_backfills_a_review_completed_after_the_event(self):
        from dynamic_immunity.control import long_cases

        for sql in long_cases.SCHEMA:
            self.store._run(sql)
        self.add(0, 1, reviewed=5)
        self.add(1, 2, reviewed=15)
        self.add(2, 3, label="")
        event = dict(id="late", actor="person", tenant="company", time=10, fact="iam.risk", asset="", session="")
        state = {"room": 3}
        observation.capture(self.store, state, event, 20)
        observation.label(self.store, 25, "2", "incident")
        observation.capture(self.store, state, dict(event, id="next", time=26), 27)
        raw = {r["id"]: r["counts"] for r in observation.cases(self.store, 27)}
        self.assertEqual(raw["late"]["fact_normal"], 1)
        self.assertEqual(raw["late"]["fact_incident"], 0)
        self.assertEqual(raw["next"]["fact_normal"], 2)
        self.assertEqual(raw["next"]["fact_incident"], 1)
        self.assertNotIn("fact_normal", raw["0"])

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
