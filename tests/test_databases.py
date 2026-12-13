"""Catalog and SQL authorization boundaries. scripts/database_lab.py uses both real database servers."""
import argparse
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import test_outbox
from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import sql_gate
from dynamic_immunity.control.model import canonical, digest
from dynamic_immunity.onboarding import cli, databases, fleet, inventory, wizard

NOW = 1800000000
DB = "scope_confidential"
GENERATION = "a" * 32


def settings(*, audit=False, activity=None):
    roster = {"driver": "postgresql", "host": "data.example.invalid", "port": 5432, "catalog": "control",
              "ca": "ca.pem", "username_env": "DI_PRODUCT_DB_USER", "key_env": "DI_PRODUCT_READER",
              "prefix": "scope_"}
    role = {"domain": "database"}
    cfg = {"id": "cluster", "kind": "sql", "roster": roster, "profiles": {"databases": role}, "max_age": 90}
    if audit:
        role["signal"] = {"channel": "dbs", "map": {"big": "database.bulk"}}
        cfg.update(zone="storage", source={"sql": digest(["postgresql", roster["host"], 5432])}, group_by="/database")
    if activity is not None:
        cfg["activity"] = activity
    return cfg


class DatabaseInventory(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.root = self.engine.home.parent
        self.path = self.root / "inventory.json"
        self.config = settings()
        self.data = ([(DB, 123)], [], [], [])

    def poll(self, **kwargs):
        self.path.write_bytes(canonical({"tenant": "org", "catalogs": [self.config], **kwargs}))
        with patch.object(databases, "_snapshot", return_value=self.data):
            return inventory.reconcile(self.engine, self.path)

    def signed(self):
        self.config = settings(audit=True)
        self.data[1].append((DB, GENERATION, NOW, 123))
        self.path.write_bytes(canonical({"tenant": "org", "catalogs": [self.config]}))
        setup = fleet.prepare(self.path, self.root / "forward.json", ["office=dbs"], ["office"])
        keys = [setup["identity_env"], *setup["channels"].values(), *setup["sites"]["office"].values(),
                *setup["guards"]["office"].values()]
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in keys})
        env.start()
        self.addCleanup(env.stop)

    def test_wizard_and_cli_do_not_connect_or_overwrite(self):
        answers = ["8", "org", "dbs", str(self.path), "mysql", "db.example.invalid", "3306", "control",
                   "scope_", "server.pem", "DI_PRODUCT_USER", "DI_PRODUCT_PASSWORD", "no", "yes", "10", "yes"]
        args = argparse.Namespace()
        with patch.object(wizard, "_ask", side_effect=answers), redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()), patch.object(databases, "_connect") as connect:
            args.task = wizard.start(args)
            self.assertEqual(cli.run(args), 0)
            self.assertEqual(cli.run(args), 2)
            connect.assert_not_called()
        cfg = json.loads(self.path.read_bytes())["catalogs"][0]
        self.assertEqual((cfg["roster"]["driver"], cfg["activity"]), ("mysql", 10))
        self.assertNotIn("forward", cfg)
        if os.name != "nt":
            self.assertFalse(self.path.stat().st_mode & 0o077)

    def test_only_literal_scope_and_fixed_database_destinations(self):
        for field, value in (("prefix", ""), ("prefix", "%"), ("host", "a,b"), ("host", "/tmp/socket"),
                             ("host", "db:999"), ("host", "db?x=1"), ("ca", "../ca.pem"), ("port", True),
                             ("key_env", "HOME"), ("catalog", "host=other"), ("query", "SELECT 1")):
            cfg = settings()
            cfg["roster"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                databases.validate(cfg)
        with self.assertRaises(ValueError):
            databases.validate(settings(audit=True, activity=1))
        self.assertFalse(databases.validate(settings()))

    def test_native_sql_is_read_only_bounded_and_parameterized(self):
        for driver in ("mysql", "postgresql"):
            roster = dict(self.config["roster"], driver=driver)
            db, cur = Mock(), Mock()
            db.cursor.return_value = cur
            with patch.object(databases, "_connect", return_value=db):
                databases._snapshot(self.root, roster, True, NOW)
            calls = cur.execute.call_args_list
            self.assertTrue(any("READ ONLY" in item.args[0] for item in calls))
            self.assertEqual(calls[-1].args[0], "ROLLBACK")
            statements = [item.args for item in calls if "SELECT" in item.args[0]]
            self.assertEqual(len(statements), 3)
            for sql, params in statements:
                self.assertIn("LIMIT ", sql)
                self.assertNotIn("scope_", sql)
                self.assertEqual(params[0], "scope_")
            db.close.assert_called_once()

    def test_driver_errors_do_not_expose_connection_data(self):
        self.poll()
        args = argparse.Namespace(task="database-check", inventory=self.path)
        out = io.StringIO()
        with patch.object(databases, "_connect", side_effect=RuntimeError("private_address")), redirect_stdout(out):
            self.assertEqual(cli.run(args), 2)
            result = inventory.reconcile(self.engine, self.path)
        self.assertNotIn("private_address", out.getvalue() + str(result))
        self.assertEqual(result["stages"], {"catalog_error": 1})
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["database_listed"], 0)

    def test_database_presence_is_not_evidence(self):
        report = self.poll()
        self.assertEqual((report["database_listed"], report["database_feeds"], report["database_checked"]), (1, 0, 0))
        self.assertEqual(report["stages"], {"listed": 1})
        self.assertNotIn(DB, str(report))
        self.data[0].append(("scope_other", 124))
        self.assertEqual(self.poll()["listed"], 2)
        self.data[0].pop()
        self.assertEqual(len(self.poll()["removed"]), 1)
        self.data[0].clear()
        self.assertEqual(self.poll()["stages"], {"catalog_error": 1})

    def test_no_coalescing_duplicate_or_overflowing_results(self):
        for rows in ([(DB, 1), (DB, 1)], [("other", 1)], [(DB, 1)] * 4097):
            self.data = (rows, [], [], [])
            self.assertEqual(self.poll()["catalog_errors"], 1)

    def test_counters_expire_and_reset_without_becoming_a_gate(self):
        self.config = settings(activity=100)
        self.assertEqual(self.poll()["stages"], {"database_metrics_missing": 1})
        self.data[3].append((DB, 90, 23))
        self.assertEqual(self.poll()["stage"], "connected")
        self.assertEqual(self.poll()["database_metrics"], 1)
        self.clock.now += 10
        self.data[3][0] = (DB, 10, 1)
        report = self.poll()
        self.assertTrue(report["systems"][0]["database"]["activity"]["reset"])
        self.assertEqual(report["database_feeds"], 0)
        self.assertEqual(report["database_checked"], 0)
        self.assertFalse(report["recent_gate_checks"])
        self.clock.now += 100
        expired = inventory.status(self.engine, history=True)
        self.assertEqual(expired["database_metrics"], 0)
        self.assertEqual(expired["daily"][0]["database_metrics"], 3)
        self.assertTrue(self.poll()["systems"][0]["database"]["activity"]["reset"])

    def test_grant_requires_current_oid_and_heartbeat(self):
        self.signed()
        self.data[1][0] = (DB, GENERATION, NOW, 122)
        self.assertEqual(self.poll(forward="forward.json")["stages"], {"awaiting_grant": 1})
        self.data[1][0] = (DB, GENERATION, NOW, 123)
        current = self.poll(forward="forward.json")
        self.assertEqual(current["stages"], {"idle": 1})
        self.assertEqual(current["guards"][0]["eligible"], 1)
        self.assertEqual(current["database_checked"], 0)
        self.clock.now += 90
        stale = self.poll(forward="forward.json")
        self.assertEqual(stale["stages"], {"database_stale": 1})
        self.assertEqual(stale["guards"][0]["eligible"], 0)

    def test_only_the_current_generation_can_emit_reviewed_events_once(self):
        self.signed()
        self.data[2].extend([(DB, "b"*32, "old", "big", NOW, "private_user"),
                             (DB, GENERATION, "new", "big", NOW, "private_user"),
                             (DB, GENERATION, "unknown", "small", NOW, "private_user")])
        current = self.poll(forward="forward.json")
        self.assertEqual(current["systems"][0]["emitted"], 1)
        self.assertEqual(self.poll(forward="forward.json")["systems"][0]["emitted"], 0)
        self.data[1][0] = (DB, "c"*32, NOW, 123)
        next_poll = self.poll(forward="forward.json")
        self.assertEqual(len(next_poll["removed"]), 1)
        self.assertEqual(next_poll["systems"][0]["records"], 0)
        exchange = self.engine.home / "connections"
        blob = canonical(current) + b"".join(p.read_bytes() for p in exchange.iterdir())
        self.assertIn(b"database.bulk", blob)
        for raw in (DB, "private_user", GENERATION):
            self.assertNotIn(raw.encode(), blob)

    def test_untrusted_future_duplicate_and_invalid_evidence_withdraw_membership(self):
        self.signed()
        row = (DB, GENERATION, "test", "big", NOW, "user")
        for rows in ([row, row], [(*row[:4], NOW+1, "user")], [(*row[:-1], "")]):
            self.data[2][:] = rows
            report = self.poll(forward="forward.json")
            self.assertEqual(report["catalog_errors"], 1)
            self.assertFalse(report["guards"][0]["eligible"])

    def test_profile_export_is_guard_scoped_private_and_inactive(self):
        self.signed()
        self.data[0].append(("scope_untrusted", 124))
        self.poll(forward="forward.json")
        args = argparse.Namespace(inventory=self.path, group="cluster", directory=self.root/"profiles", node="office",
                                  username_env="DI_PRODUCT_APP_LOGIN", key_env="DI_PRODUCT_APP_KEY",
                                  endpoint="https://site.example.invalid:9443", dns_suffix="workload.example.invalid")
        with patch.object(databases, "_snapshot", return_value=self.data):
            with self.assertRaises(ValueError):
                databases.applications(argparse.Namespace(**{**vars(args), "key_env": "DI_PRODUCT_READER"}), NOW)
            with self.assertRaises((KeyError, ValueError)):
                databases.applications(argparse.Namespace(**{**vars(args), "node": "other"}), NOW)
            with self.assertRaises(ValueError):
                databases.applications(args, NOW+100)
            result = databases.applications(args, NOW)
            with self.assertRaises(ValueError):
                databases.applications(args, NOW)
        self.assertEqual(result, {"stage": "prepared", "active": False, "profiles": 1, "skipped": 1,
                                  "certificates_issued": 0})
        self.assertNotIn(DB, str(result))
        folder, = args.directory.iterdir()
        files = {p.name: json.loads(p.read_bytes()) for p in folder.iterdir()}
        self.assertEqual(set(files), {"identity.json", "database.json", "client.json"})
        self.assertEqual(files["identity.json"]["dns"], folder.name + ".cluster.workload.example.invalid")
        self.assertEqual(files["database.json"]["generation"], GENERATION)
        self.assertEqual(files["client.json"]["node"], "office")
        self.assertNotIn("DI_PRODUCT_READER", str(files))


class DatabaseAlert(test_outbox.OutboxCase):
    def test_surge_goes_to_all_authorized_local_channel_fixtures_once(self):
        engine, clock = make_engine()
        self.addCleanup(engine.store.close)
        clock.now = NOW
        path = engine.home / "inventory.json"
        path.write_bytes(canonical({"tenant": "org", "catalogs": [settings(activity=50)]}))
        box = self.outbox()
        for i in range(11):
            clock.now += 10
            writes = i * 10 + 1000 * max(i - 8, 0)
            with patch.object(databases, "_snapshot", return_value=([(DB, 123)], [], [], [(DB, 0, writes)])):
                report = inventory.reconcile(engine, path, outbox=box)
                self.assertEqual(report["database_surges"], int(i >= 9))
        self.assertEqual(self.total_requests(), 0)
        self.assertEqual(box.pump(), [])
        outputs = [self.slack.posts(), self.discord.calls("/messages"), self.telegram.sent, self.webhook.documents]
        for channel in outputs:
            self.assertEqual(len(channel), 1)
            self.assertIn("Database activity increased", str(channel))
            self.assertNotIn(DB, str(channel))


class DatabaseGuard(unittest.TestCase):
    def setUp(self):
        self.client, self.conn = Mock(), Mock()
        self.conn.info = {}
        self.conn.invalidated = False
        self.conn.connection.driver_connection.autocommit = False
        self.client.permits.return_value = True
        self.actor = "user"
        self.queries = {"pinned query": "database.write", "other query": "database.read"}
        self.guard = sql_gate._Checks(self.client, "bound", self.queries, lambda: self.actor)

    def execute(self, query="pinned query"):
        self.guard.execute(self.conn, None, query, ("private_value",), None, False)

    def test_checks_each_statement_and_rechecks_write_at_commit(self):
        self.execute()
        self.execute()
        self.execute("other query")
        self.client.permits.return_value = False
        with self.assertRaises(PermissionError):
            self.guard.commit(self.conn)
        self.assertEqual(self.client.permits.call_count, 4)
        self.client.permits.assert_called_with("database.write", actor="user", expected_member="bound")
        self.assertNotIn("private_value", str(self.client.mock_calls))
        self.conn.invalidate.assert_called_once()

    def test_actor_change_cannot_mix_writes(self):
        self.execute()
        self.actor = "different"
        with self.assertRaises(PermissionError):
            self.execute()
        self.conn.invalidate.assert_called_once()

    def test_rollback_resets_pool_identity_and_missing_actor_fails(self):
        self.execute()
        self.guard.reset(self.conn)
        self.actor = "different"
        self.execute()
        self.guard.commit(self.conn)
        self.assertFalse(self.conn.info)
        self.actor = None
        with self.assertRaises(PermissionError):
            self.execute()

    def test_autocommit_and_unregistered_sql_are_not_executed(self):
        self.queries["unregistered"] = "database.read"
        with self.assertRaises(PermissionError):
            self.execute("unregistered")
        self.conn.connection.driver_connection.autocommit = True
        with self.assertRaises(PermissionError):
            self.execute()
        self.client.permits.assert_not_called()

    def test_transport_or_identity_provider_failure_aborts(self):
        self.client.permits.side_effect = RuntimeError("sensitive")
        with self.assertRaises(PermissionError) as error:
            self.execute()
        self.assertNotIn("sensitive", str(error.exception))
        self.conn.invalidate.assert_called_once()

    def test_invalid_target_cannot_be_registered(self):
        with self.assertRaises(ValueError):
            sql_gate._Checks(self.client, "bound", {"pinned": "database.admin"}, lambda: "user")
