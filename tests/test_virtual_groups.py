"""One approval can cover several independent risk patterns on the same deployed service."""
from functools import partial
import sqlite3
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity.control import gates
from dynamic_immunity.control.model import digest
from dynamic_immunity.defender import catalog, transport
from dynamic_immunity.demo import virtual_patch as demo, watch as sample
from dynamic_immunity.events import tool_event
from dynamic_immunity.immune import lifecycle, virtual_rules as rules
from dynamic_immunity.ops import virtual_patch as virtual
from dynamic_immunity.outbox.review import overview
from test_virtual_patch import Fixture, KEY
from test_watch import WatchHome


class Automatic(WatchHome, unittest.TestCase):
    def test_one_routed_choice_per_incident_and_no_model_on_the_request_path(self):
        with patch.object(sample, "create", partial(sample.create, grouped=True)):
            self.start_watch("source", "web.request")
        profile = dict(provider="custom", auth=["none"], model="example", allow=["research"],
                       url=catalog.PRESETS["ollama"].url + "/test")
        self.settings["defender"]["gateway"] = dict(
            mode="routed", routes={"research": ["review"]}, profiles={"review": profile},
            limits=dict(daily_calls=1, max_input_bytes=4096, max_output_tokens=256))
        self.reload()
        reply = dict(choices=[dict(message=dict(content='{"choice":1}'))])
        with patch.object(transport, "request", return_value=reply) as send:
            first = self.asset()["virtual"][0]
            self.assertEqual(first["author"], "review")
            self.assertEqual(first["state"], "awaiting_approval")
            self.assertEqual(self.asset()["virtual"][0]["approval"], first["approval"])
            row = self.status()
            report = row["record"]["checks"]["validation"]
            self.assertEqual([g["unique"] for g in report["groups"]], [2, 2])
            self.assertEqual((report["protected"], report["false_positives"]), (4, 0))
            self.assertTrue(all(part["method"] == "get" for part in row["record"]["proposal"]["selector"]["any"]))
            self.assertNotIn("method", row["record"]["proposal"]["baseline"]["any"][0])
            grant = self.box.get(first["approval"])
            self.assertIn("조건 2개", overview(self.box, grant))
            self.assertIn("2 alternatives", grant["body"])
            for raw in ("scope=", "archive", "orders", "validation", "training-subject", "service.py"):
                self.assertNotIn(raw, str(send.call_args))
                self.assertNotIn(raw, grant["body"])
            self.assertFalse(self.request("archive").blocked)
            self.assertEqual(self.vote(row)["state"], "pilot")
            self.health()
            self.assertEqual(self.health(31)["state"], "active")
            self.assertTrue(self.request("all").blocked)
            self.assertTrue(self.request("archive").blocked)
            self.assertFalse(self.request("mine").blocked)
            send.assert_called_once()
        self.assertEqual(self.health(false_positives=1)["state"], "false_positive")
        self.assertFalse(self.request("all").blocked)
        self.assertFalse(self.request("archive").blocked)
        self.assertEqual(self.asset()["virtual"][0]["state"], "false_positive")
        self.assertFalse(self.box.pending())


class Groups(Fixture, unittest.TestCase):
    def grouped(self, target=rules.WEB, **settings):
        with patch.object(demo, "create", partial(demo.create, grouped=True)):
            self.start(target=target, **settings)

    def test_runtime_gates_preserve_normal_operations_and_withdraw_together(self):
        for target, tools, sources, allowed in (
                (rules.TOOL, ("reports", "reports"), ("agent-lab", "sync-lab"), "status"),
                (rules.MCP, ("mcp__reports__export", "mcp__reports__archive"),
                 ("mcp-proxy", "mcp-proxy"), "mcp__reports__read")):
            with self.subTest(target=target):
                self.grouped(target)
                self.activate()
                for tool, source in zip(tools, sources):
                    result = self.engine.evaluate(tool_event("session", tool, {}, source=source))
                    self.assertIn("virtual.export", [r.rule for r in result.reasons])
                normal = tool_event("other", allowed, {}, source=sources[0])
                self.assertNotIn("virtual.export", [r.rule for r in self.engine.evaluate(normal).reasons])
        self.grouped("database.read")
        db = gates.virtual_database(self.engine, ":memory:", "reader")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE orders(title, private_notes, archive_notes)")
        db.execute("INSERT INTO orders VALUES ('title', 'a', 'b')")
        queries = ["SELECT private_notes FROM orders", "SELECT archive_notes FROM orders"]
        self.assertEqual([db.execute(q).fetchone()[0] for q in queries], ["a", "b"])
        self.activate()
        for query in queries:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute(query)
        self.assertEqual(db.execute("SELECT title FROM orders").fetchone(), ("title",))
        self.assertEqual(self.health(healthy=False)["state"], "unhealthy")
        self.assertEqual([db.execute(q).fetchone()[0] for q in queries], ["a", "b"])

    def test_missing_support_normal_collision_and_operator_keep_hold_the_whole_grant(self):
        for mutate in (lambda rows: rows.pop(3),
                       lambda rows: rows[4]["fields"].update(args="scope=archive"),
                       lambda rows: rows[3]["fields"].update(args="scope=all"),
                       lambda rows: rows[3]["fields"].update(args="scope=unseen")):
            self.grouped()
            self.replace_panel("validation", lambda p: mutate(p["cases"]))
            self.assertEqual(self.prepare()["state"], "rejected")
            self.assertFalse(self.box.pending())
        self.grouped()
        lifecycle.keep(self.engine, "server", "GET /api/export?scope=archive", source="operator")
        self.assertEqual(self.prepare()["state"], "rejected")
        self.assertFalse(self.box.pending())

    def test_no_partial_or_unbounded_cover_no_spend_on_incomplete_evidence(self):
        for mutate in (lambda p: p["cases"].pop(3),
                       lambda p: p["cases"][4]["fields"].update(args="scope=all"),
                       lambda p: p["cases"][0].update(subject="validation-subject-0")):
            self.grouped(author="ai")
            model = Mock()
            self.worker.gap_author = Mock(return_value=model)
            self.replace_panel("training", mutate)
            with self.assertRaises(ValueError):
                self.prepare()
            model.complete.assert_not_called()
            self.assertFalse(self.box.pending())
        rows = self.read("training.json")["cases"][4:]
        for i in range(rules.MAX_GROUPS + 1):
            rows.extend([dict(expect="protect", fields=dict(rows[0]["fields"], args=f"scope=type{i}"))] * 2)
        self.assertFalse(rules._choices(rows, rules.WEB))
        self.assertTrue(rules._choices(rows[:-2], rules.WEB))

    def test_new_evidence_cannot_repackage_failed_scopes(self):
        self.grouped()
        self.activate()
        old = self.status()["record"]["proposal"]["selector"]
        self.health(false_positives=1)
        self.replace_panel("validation", lambda p: p["cases"][0].update(subject="new-subject"))
        fresh = self.prepare()["record"]["proposal"]["selector"]
        self.assertTrue(all("method" in part for part in fresh["any"]))
        for part in old["any"]:
            self.assertIn(digest(part), rules.failed_scope(fresh))

    def test_each_resource_needs_its_own_control_and_values_stay_paired(self):
        self.grouped("cloud.write")
        for key in ("training", "validation"):
            def separate(doc):
                for row in doc["cases"][2:4]:
                    row["fields"]["resource"] = "archive"
            self.replace_panel(key, separate)
        with self.assertRaises(ValueError):
            self.prepare()
        for key in ("training", "validation"):
            self.replace_panel(key, lambda doc: doc["cases"][5]["fields"].update(
                resource="archive", qualifier="title"))
        self.activate()
        for resource in ("orders", "archive"):
            for qualifier in ("private_notes", "archive_notes", "title"):
                check = virtual.check_operation(self.engine, "cloud.write", "actor", resource, qualifier)
                expected = qualifier == ("private_notes" if resource == "orders" else "archive_notes")
                self.assertEqual(check["decision"] == "deny", expected)

    def test_mixed_specificity_is_stable_and_overlapping_support_is_not_double_counted(self):
        self.grouped()
        cases = self.read("training.json")["cases"]
        cases[4]["fields"].update(args="scope=all", method="post")
        cases[3]["fields"]["method"] = "post"
        choices = rules._choices(cases, rules.WEB)
        self.assertEqual(choices, rules._choices(cases[::-1], rules.WEB))
        rule = choices[0][0]
        self.assertEqual(sorted(map(len, rule["any"])), [2, 3])
        self.assertFalse(rules.matches(rule, cases[4]["fields"]))
        # Two identical branches have no exclusive support, even if the union looks perfect.
        duplicate = {"any": rule["any"] * 2}
        score = rules._assess(cases, duplicate, "path_clean")
        self.assertEqual(score["protected"], 4)
        self.assertFalse(rules._clean(score))

    def test_approval_cannot_be_reused_after_changing_one_group(self):
        self.grouped()
        pending = self.prepare()
        row = self.engine.store.get("virtual:" + KEY)
        row["record"]["proposal"]["selector"]["any"][0]["args"] = "scope=mine"
        self.engine.store.put("virtual:" + KEY, row)
        self.assertFalse(self.vote(pending)["done"])
        self.assertFalse(self.request("mine").blocked)
