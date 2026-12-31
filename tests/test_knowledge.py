"""Exercise actual local transactions with synthetic labels and a scripted model."""
import json
import sqlite3
import unittest
from unittest.mock import patch

import test_engine
import test_response
import test_virtual_patch
from test_defender import Scripted, call
from dynamic_immunity import knowledge as kg, knowledge_view as view
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.immune import label_review, ontology
from dynamic_immunity.ops import virtual_patch


def tearDownModule():
    test_engine.tearDownModule()


class Knowledge(unittest.TestCase):
    def setUp(self):
        self.e, self.clock = test_engine.make_engine()
        self.store = self.e.store
        self.addCleanup(self.store.close)
        self.model = Scripted("trial", [call("finish", verdict="attack", confidence=.98,
                                             summary="private model output")]*10)
        self.worker = Defender(self.e, Roster(self.e.config, providers=[self.model]))

    def incident(self, key, actor=None, surface="server", rule="redacted", drill=False):
        args = dict(principal=actor or key, surface=surface, stage="normal", danger=1, ts=self.clock(),
                    rules=[rule])
        self.store.touch_incident(id=key, **args)
        self.store.add_event(id=key+"-event", kind="http.request", action="allow", flagged=True, drill=drill,
                             payload=json.dumps({"view": {"route": "/private-not-for-graph"}}), incident=key, **args)
        return self.store.incident(key)

    def test_consult_only_checked_relevant_history(self):
        self.incident("private-first")
        self.worker.investigate("private-first")
        case = self.incident("second")
        self.assertFalse(kg.recall(self.e, case, 0)[0])
        row = label_review.report(self.e, "private-first")
        label_review.decide(self.e, "private-first", row["proof"], "benign")
        self.assertEqual(kg.recall(self.e, case, 0)[0], {"confirmed_normal": 1, "confirmed_attack": 0})
        for other in (dict(case, principal="private-first"), dict(case, surface="agent"), dict(case, rules=["b"])):
            self.assertFalse(kg.recall(self.e, other, 0)[0])
        self.assertFalse(kg.recall(self.e, case, 1)[0])
        self.worker.investigate("second")
        prompt = self.model.calls[-1]["prompt"]
        self.assertIn("confirmed_normal", prompt)
        self.assertNotIn("private-first", prompt)
        path = view.trace(self.store, self.clock(), kg.ref(kg.LOCAL, "incident", "second"))
        self.assertIn("consulted", {r["relation"] for r in path["edges"]})
        self.assertTrue(any(n["kind"] == "snapshot" and "models" in n["details"] for n in path["nodes"]))
        for word in ("private", "redacted", "trial", row["proof"]):
            self.assertNotIn(word, json.dumps(path))
        self.assertEqual(len(self.model.calls), 2)
        self.e.config["knowledge"]["recall"] = False
        self.assertEqual(kg.recall(self.e, case, 0), ({}, []))
        self.e.config["knowledge"]["recall"] = True
        self.assertFalse(view.trace(self.store, self.clock()+91*kg.DAY, path["root"])["nodes"])

    def test_rollback_disabled_and_graph_fault_do_not_change_guard(self):
        def failing(e):
            kg.Graph(e).node("event", "a")
            raise sqlite3.OperationalError("untrusted log")
        with self.assertLogs("dynamic_immunity.knowledge") as logs:
            kg.record(self.e, failing)
        self.assertNotIn("untrusted", str(logs.output))
        self.assertEqual(view.recent(self.store, self.clock(), "event"), [])
        self.assertEqual(view.overview(self.e)["stage"], "incomplete")
        self.e.config["knowledge"]["enabled"] = False
        self.incident("off")
        self.assertEqual(self.worker.investigate("off")["verdict"], "attack")
        self.assertEqual(view.recent(self.store, self.clock()), [])
        self.e.config["knowledge"]["enabled"] = True
        self.store._run("DROP TABLE knowledge_edges")
        self.store._run("DELETE FROM work_done")        # or the verdict on "off" would do for this one
        self.incident("failure")
        with self.assertLogs("dynamic_immunity.knowledge"):
            self.assertEqual(self.worker.investigate("failure")["verdict"], "attack")

    def test_graph_is_scoped_bounded_and_ages_out(self):
        a, b = kg.Graph(self.e), kg.Graph(self.e, kg.LAB)
        one = a.node("event", "private")
        isolated = b.node("event", "private")
        with self.assertRaises(sqlite3.IntegrityError):
            a.link(one, "incorrect", isolated)
        for i in range(7):
            two = a.node("incident", i)
            a.link(one, "a", two)
            a.link(two, "b", one)
        trace = view.trace(self.store, self.clock(), one, limit=5)
        self.assertEqual(len(trace["nodes"]), 5)
        self.assertTrue(trace["truncated"])
        with self.assertRaises(ValueError):
            view.trace(self.store, self.clock(), one, depth=8)
        with patch.object(self.e, "clock", return_value=self.clock()+kg.MAX_AGE+1):
            kg.prune(self.e)
        self.assertFalse(self.store._all("SELECT 1 FROM knowledge_edges"))

    def test_workflow_relationships_disappear_on_forget(self):
        self.store._run("INSERT INTO workflow_studies VALUES(?,?,?,NULL,NULL,?,?,?)",
                        ("test", 1, "new", "", "", ""))
        history = {"graph": [dict(subject="private", object="internal", status="supported", relation="predicts",
                                  fit=[9, 9], dev=[5, 5])]}
        ontology.remember(self.e, "test", {"scope":"company-a"}, history)
        self.assertEqual(len(view.recent(self.store, self.clock(), "relationship")), 1)
        self.store._run("DELETE FROM workflow_studies WHERE id='test'")
        self.assertFalse(view.recent(self.store, self.clock(), "relationship"))

    def test_historical_import_is_idempotent_and_does_not_invent_votes(self):
        case = self.incident("historical")
        self.assertEqual(kg.reconcile(self.e)["indexed"]["incidents"], 1)
        self.assertEqual(kg.reconcile(self.e)["indexed"], {})
        self.assertFalse(kg.recall(self.e, case, 0)[0])
        self.assertEqual(view.recent(self.store, self.clock(), "incident")[0]["status"], "historical")
        self.assertEqual(view.recent(self.store, self.clock(), "snapshot"), [])

    def test_no_recall_after_event_changes_and_policy_drift(self):
        self.incident("before")
        self.worker.investigate("before")
        proof = label_review.report(self.e, "before")["proof"]
        label_review.decide(self.e, "before", proof, "attack")
        case = self.incident("later")
        self.assertTrue(kg.recall(self.e, case, 0)[0])
        self.store._run("UPDATE events SET payload='{}' WHERE incident='before'")
        self.assertFalse(kg.recall(self.e, case, 0)[0])

    def test_local_drill_cannot_consult_prior_human_data(self):
        self.incident("confirmed")
        self.worker.investigate("confirmed")
        proof = label_review.report(self.e, "confirmed")["proof"]
        label_review.decide(self.e, "confirmed", proof, "attack")
        drill = self.incident("training", drill=True)
        self.assertEqual(kg.recall(self.e, drill, 0), ({}, []))

    def test_exercise_isolated_and_reopenable(self):
        from dynamic_immunity.immune import arena_league
        result = arena_league.practice(self.e, 8, 2)
        self.assertNotIn("skipped", result)
        root = view.recent(self.store, self.clock(), "exercise")[0]
        timeline = view.trace(self.store, self.clock(), root["id"])
        self.assertTrue(all(n["scope"] == kg.LAB for n in timeline["nodes"]))
        self.assertTrue({"task", "learner", "test"} <= {n["kind"] for n in timeline["nodes"]})
        self.assertEqual(view.recent(self.store, self.clock(), "incident"), [])

    def test_no_drill_can_become_a_reviewed_vote(self):
        self.incident("training", drill=True)
        self.worker.investigate("training")
        self.assertFalse(view.recent(self.store, self.clock(), "pattern"))
        self.assertFalse(view.recent(self.store, self.clock(), "incident"))


class PatchGraph(test_virtual_patch.Fixture, unittest.TestCase):
    def test_qualification_approval_withdrawal_and_source_scope(self):
        self.start(mode="source")
        pending = self.pilot()
        virtual_patch.withdraw(self.engine, self.box, test_virtual_patch.KEY, false_positive=True)
        store, now = self.engine.store, self.engine.clock()
        record = view.recent(store, now, "patch")[0]
        self.assertEqual(record["status"], "false_positive")
        timeline = view.trace(store, now, record["id"], depth=5)
        kinds = {n["kind"] for n in timeline["nodes"]}
        self.assertTrue({"incident", "advisory", "review", "approval", "software", "test", "snapshot"} <= kinds)
        self.assertNotIn(pending["approval"], json.dumps(timeline))
        self.assertNotIn(str(self.home), json.dumps(timeline))


class UpdateGraph(test_response.Home, unittest.TestCase):
    def test_code_runtime_and_detector_receipts_share_a_case(self):
        result = self.scan()
        self.assertEqual(result["state"], "matched")
        now, store = self.engine.clock(), self.engine.store
        change = view.recent(store, now, "update")[0]
        trace = view.trace(store, now, change["id"], depth=5)
        self.assertTrue({"service", "exposure", "advisory", "incident", "software", "artifact", "snapshot"}
                        <= {r["kind"] for r in trace["nodes"]})
        self.assertIn("source", {edge["relation"] for edge in trace["edges"]})
        self.assertTrue(any(row["details"].get("missed") == 3 and row["details"].get("unresolved") == 1
                            for row in trace["nodes"]))
        self.assertNotIn(str(self.home), json.dumps(trace))
