"""Exercise actual application gates and independently approved deployment and recovery."""
import sqlite3
import unittest
from unittest.mock import patch

from dynamic_immunity.control import gates
from dynamic_immunity.events import tool_event
from dynamic_immunity.ops import response, update
from dynamic_immunity.ops import virtual_patch as virtual
from test_virtual_patch import Fixture, KEY


class Gates(Fixture, unittest.TestCase):
    def test_pilot_is_scoped_and_cannot_expand_on_duplicate_samples(self):
        self.start()
        pending = self.pilot()
        people = [f"demo-{i}" for i in range(1, 101)]
        def pilot(who):
            return virtual.in_pilot(pending["approval"], "ip:" + who, self.plan["pilot_percent"])
        inside = next(p for p in people if pilot(p))
        outside = next(p for p in people if not pilot(p))
        self.assertTrue(self.request(who=inside).blocked)
        self.assertFalse(self.request(who=outside).blocked)
        self.assertFalse(self.request("mine", inside).blocked)
        self.assertEqual(self.health()["probes"], 1)
        self.now += 32
        self.assertEqual(self.monitor()["state"], "pilot")
        self.assertEqual(self.health()["state"], "active")
        self.assertTrue(self.request(who=outside).blocked)
        self.assertFalse(self.request("mine", outside).blocked)
        self.engine.store.close()
        self.open()
        self.assertTrue(self.request(who=outside).blocked)
        self.assertEqual(self.status()["hits"], 3)
        self.assertEqual(self.health(false_positives=1)["state"], "false_positive")
        self.assertFalse(self.request(who=outside).blocked)
        self.assertEqual(self.status()["history"][-1]["state"], "false_positive")
        self.assertEqual(self.prepare()["state"], "false_positive")
        self.assertFalse(self.box.pending())

    def test_bad_or_wrong_health_cannot_extend_authentication(self):
        self.start()
        self.pilot()
        self.assertEqual(self.health(approval="another")["probes"], 0)
        self.assertEqual(self.health(proof="other")["probes"], 0)
        self.update_file("health.json", mac="0"*64)
        self.assertEqual(self.monitor()["state"], "stale")
        self.start()
        self.activate()
        self.now += virtual.HEARTBEAT
        self.assertFalse(self.request().blocked)
        self.assertFalse(self.status()["enforcing"])
        self.assertEqual(self.monitor()["state"], "health_timeout")

    def test_pilot_and_live_rollback_never_replace_existing_rules(self):
        for phase in ("pilot", "active"):
            self.start()
            protected = self.engine.rules
            self.pilot() if phase == "pilot" else self.activate()
            self.assertEqual(self.health(healthy=False)["state"], "unhealthy")
            self.assertFalse(self.request().blocked)
            self.assertEqual(self.engine.rules, protected)

    def test_expiry_not_extended_by_health_or_hits(self):
        self.start(ttl_seconds=600)
        self.activate()
        for _ in range(2):
            self.assertEqual(self.health(225)["state"], "active")
            self.assertTrue(self.request().blocked)
        self.now = self.status()["expires"]
        self.assertFalse(self.request().blocked)
        self.assertEqual(self.monitor()["state"], "expired")

    def test_tampering_and_service_drift_cannot_enforce(self):
        self.start()
        self.activate()
        state = self.status()
        self.engine.store._run("UPDATE outbox_approvals SET title='changed' WHERE id=?", (state["approval"],))
        self.assertFalse(self.request().blocked)
        self.assertEqual(self.monitor()["state"], "stale")
        self.start()
        self.activate()
        self.update_file("runtime.json", version="2.0.0")
        self.assertFalse(self.request().blocked)
        self.assertEqual(self.monitor()["state"], "stale")
        self.start("source")
        self.activate()
        self.write("review.json", {})
        self.assertEqual(self.monitor()["state"], "stale")
        self.assertFalse(self.request().blocked)

    def test_observe_mode_never_denies(self):
        self.start()
        self.update_file("config.json", mode="observe")
        self.engine.store.close()
        self.open()
        self.activate()
        self.assertFalse(self.request().blocked)
        self.assertFalse(self.status()["enforcing"])

    def test_sqlite_rechecks_already_open_statements_and_only_the_named_column(self):
        self.start(target="database.read")
        db = gates.virtual_database(self.engine, ":memory:", "test-actor")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE orders(title, private_notes)")
        db.execute("INSERT INTO orders VALUES ('demo','private')")
        sql = "SELECT private_notes FROM orders"
        self.assertEqual(db.execute(sql).fetchone(), ("private",))
        self.activate()
        with self.assertRaises(sqlite3.DatabaseError):
            db.execute(sql)
        self.assertEqual(db.execute("SELECT title FROM orders").fetchone(), ("demo",))
        self.health(healthy=False)
        self.assertEqual(db.execute(sql).fetchone(), ("private",))

    def test_agent_and_mcp_use_their_real_event_paths(self):
        for kind, tool, allowed, source in (
                ("agent.tool", "reports", "status", "agent-lab"),
                ("mcp.call", "mcp__reports__export", "mcp__reports__read", "mcp-proxy")):
            self.start(target=kind)
            def decision(value):
                return self.engine.evaluate(tool_event("session", value, {}, source=source))
            self.assertNotIn("virtual.export", [r.rule for r in decision(tool).reasons])
            self.activate()
            self.assertTrue(decision(tool).blocked)
            self.assertIn("virtual.export", [r.rule for r in decision(tool).reasons])
            self.assertNotIn("virtual.export", [r.rule for r in decision(allowed).reasons])
            virtual.withdraw(self.engine, self.box, KEY)
            self.assertNotIn("virtual.export", [r.rule for r in decision(tool).reasons])

    def test_registered_non_web_boundaries_and_recovery_exclusion(self):
        for target in ("host.execute", "network.egress", "iam.grant", "cloud.write", "jenkins.deploy"):
            self.start(target=target)
            self.activate()
            self.assertEqual(virtual.check_operation(self.engine, target, "lab", "orders", "private_notes")["decision"], "deny")
            self.assertEqual(virtual.check_operation(self.engine, target, "lab", "orders", "title")["decision"], "pass")
            self.assertEqual(virtual.check_operation(self.engine, "service.access", "lab", "orders", "private_notes")["decision"], "pass")
        for excluded in ("backup.delete", "recovery.restore", "arbitrary"):
            with self.assertRaises(ValueError):
                virtual.check_operation(self.engine, excluded, "lab", "orders", "title")


class Repair(Fixture, unittest.TestCase):
    def test_patch_survives_failed_deployment_and_retires_only_on_verified_repair(self):
        for failed in (True, False):
            with self.subTest(failed=failed), patch("urllib.request.urlopen", side_effect=AssertionError):
                self.start(failed=failed)
                self.activate()
                ticket = self.status()["approval"]
                self.assertTrue(self.request().blocked)
                pending, = response.run(self.engine, self.box, name="orders", prepare=True)["results"]
                self.assertEqual(pending["state"], "awaiting_approval")
                self.assertNotEqual(pending["approval"], ticket)
                self.assertTrue(self.request().blocked)
                self.assertFalse(update.execute_once(self.engine, self.box, self.box.get(ticket))["done"])
                self.assertTrue(self.box.decide(pending["approval"], "approved", "test-deployer"))
                grant = self.box.get(pending["approval"])
                execute = update._run
                during = []

                def inspect_after_switch(command, *args):
                    result = execute(command, *args)
                    if command[-1] == "deploy":
                        # A worker can observe the replacement before its health checks finish.
                        during.append((self.monitor()["state"], self.request().blocked))
                    return result

                with patch.object(update, "_run", side_effect=inspect_after_switch):
                    result = update.execute_once(self.engine, self.box, grant)
                self.assertEqual(during, [("active", False)])
                self.assertEqual(result["verified"], not failed)
                if failed:
                    self.assertTrue(result["recovered"])
                self.assertEqual(self.status()["state"], "active" if failed else "fixed")
                self.assertEqual(self.request().blocked, failed)
                self.assertFalse(self.request("mine").blocked)
                self.assertFalse(self.worker.execute_approval(self.box.get(ticket))["done"])
