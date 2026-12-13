"""The native grants run in scripts/database_views_lab.py. These checks need no external drivers."""
import copy
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_managed_gate
from test_engine import tearDownModule  # noqa: F401

from dynamic_immunity.control import managed_client, service, sql_windows
from dynamic_immunity.control.model import canonical, digest
from dynamic_immunity.onboarding import databases, inventory, membership, sql_views, wizard

NOW = test_managed_gate.NOW


def fixture(pg=True):
    db = {"driver": "postgresql" if pg else "mysql", "host": "sql.example.invalid", "port": 5432 if pg else 3306,
          "database": "ledger", "generation": "a"*32, "ca": "database-ca.pem"}
    host = {} if pg else {"host": "127.0.0.1"}
    return {"format": sql_views.PROFILE, "tenant": "office", "database": db,
            "member": databases.member_id(db, "ledger", db["generation"]),
            "client": {"tenant": "office", "node": "branch", "channel": "dbs",
                       "origin": "https://gate.example.invalid:9443", "cert": "client.pem",
                       "key": "client.key", "ca": "site-ca.pem"},
            "rules": {"table": "orders", "columns": ["id", "total"], "update": ["total"],
                      "worker": {"login": "publisher", "username_env": "DI_PRODUCT_PUB_USER",
                                 "key_env": "DI_PRODUCT_PUB_KEY", **host},
                      "accounts": [{"login": "reader", "view": "east", "actor": "sensitive-id", **host},
                                   {"login": "editor", "view": "west", "actor": "another-id", **host}]}}


class ViewPreparation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_no_unreviewed_identifiers_or_credential_aliases(self):
        for sections, changes in (
            ([], {"table": "a.b"}), ([], {"table": "di_reserved"}), ([], {"columns": ["*", "total"]}),
            ([], {"columns": ["id", "total", "id"]}), ([], {"columns": ["id", "total\n"]}),
            ([], {"update": ["unlisted"]}), ([], {"update": ["total", "total"]}),
            (["worker"], {"login": "reader"}), (["worker"], {"host": "%"}),
            (["worker"], {"username_env": "DB_USER"}), (["accounts", 0], {"host": "x'y"}),
            (["accounts", 0], {"actor": ""}), (["accounts", 0], {"actor": "another-id"}),
            (["accounts", 0], {"view": "west_edit"}), (["accounts", 0], {"login": "public"}),
            (["accounts", 0], {"login": "root"}), (["accounts", 0], {"login": "x'y"}),
            (["accounts", 0], {"extra": "statement"}), (["accounts", 0], {"view": "../x"}),
        ):
            cfg = fixture(False)
            position = cfg["rules"]
            for key in sections:
                position = position[key]
            position.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                sql_views.statements(cfg)

    def test_definitions_bind_login_column_lease_and_live_connection(self):
        for pg in (True, False):
            cfg = fixture(pg)
            statements, revoke = sql_views.statements(cfg)
            grants = [s for s in statements if s.startswith("GRANT")]
            views = [s for s in statements if " VIEW " in s]
            self.assertEqual(len(views), 4)
            for view in views:
                for expected in ("pg_catalog.pg_locks" if pg else "IS_USED_LOCK",
                                 "clock_timestamp" if pg else "SYSDATE", "lock_token", "from_ms", "until_ms",
                                 "SESSION_USER" if pg else "USER()", "5000"):
                    self.assertIn(expected, view)
            self.assertEqual(len(grants), 5)
            self.assertTrue(all("orders" not in g and "GRANT OPTION" not in g for g in grants))
            self.assertTrue(all(g.startswith("REVOKE ") and "orders" not in g for g in revoke))
            self.assertNotIn("sensitive-id", str(statements))
            self.assertNotIn("DI_PRODUCT_", str(statements))
            self.assertNotIn("sensitive-id", sql_views.probe(cfg, cfg["rules"]["accounts"][0]).decode())

    def test_read_only_template_excludes_edit_views(self):
        for pg in (True, False):
            cfg = fixture(pg)
            cfg["rules"]["update"] = []
            statements, _ = sql_views.statements(cfg)
            self.assertNotIn("_edit", str(statements))
            self.assertFalse(any("UPDATE" in s and "di_window_" not in s for s in statements))
            self.assertEqual(sum(" VIEW " in s for s in statements), 2)

    def test_generation_change_invalidates_old_plan(self):
        cfg = fixture()
        old = sql_views.window_table(cfg)
        cfg["database"]["generation"] = "b"*32
        with self.assertRaises(ValueError):
            sql_views.statements(cfg)
        cfg["member"] = databases.member_id(cfg["database"], "ledger", "b"*32)
        sql_views.validate(cfg)
        self.assertNotEqual(sql_views.window_table(cfg), old)

    def test_batch_drafts_contain_no_credentials_and_only_current_members(self):
        apps = self.root/"apps"
        apps.mkdir()
        cfg = fixture()
        for token in ("a", "b"):
            db = dict(cfg["database"], generation=token*32, username_env="DI_PRODUCT_APP_USER",
                      key_env="DI_PRODUCT_APP_KEY")
            member = databases.member_id(db, db["database"], db["generation"])
            path = apps/member
            path.mkdir()
            (path/"identity.json").write_bytes(canonical({"member": member}))
            (path/"database.json").write_bytes(canonical(db))
            (path/"client.json").write_bytes(canonical(cfg["client"]))
            (path/"client.key").write_text("private_material")
        args = SimpleNamespace(all=True, profile=apps, directory=self.root/"draft", rules=self.root/"roles.json")
        args.rules.write_bytes(canonical(cfg["rules"]))
        with patch.object(databases, "_connect") as connect:
            result = sql_views.prepare(args)
            connect.assert_not_called()
        self.assertEqual(result["profiles"], 2)
        pins = service.read(args.directory/"digests.json")
        self.assertEqual(digest(pins), result["digest"])
        for member, expected in pins.items():
            folder = args.directory/member
            self.assertFalse((folder/"client.key").exists())
            self.assertEqual(digest(service.read(folder/"worker.json")), expected)
            self.assertEqual({f.name for f in folder.iterdir()}, {"worker.json", "install.sql", "withdraw.sql",
                                                                  "check-east.sql", "check-west.sql"})
            for f in folder.iterdir():
                self.assertNotIn("private_material", f.read_text())
                self.assertNotIn("DI_PRODUCT_APP", f.read_text())
                if os.name != "nt":
                    self.assertEqual(f.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            sql_views.prepare(args)

    def test_public_artifacts_require_a_matching_plan(self):
        cfg = fixture()
        pin = digest(cfg)
        cfg["rules"]["accounts"][0]["actor"] = "different"
        with self.assertRaises(ValueError):
            sql_windows.Writer(self.root, cfg, pin)

    def test_interactive_draft_as_an_alternative_to_offline_json(self):
        cfg = fixture()
        self.root.joinpath("database.json").write_bytes(canonical(dict(cfg["database"],
            username_env="DI_PRODUCT_APP_USER", key_env="DI_PRODUCT_APP_PASSWORD")))
        self.root.joinpath("identity.json").write_bytes(canonical({"member": cfg["member"]}))
        self.root.joinpath("client.json").write_bytes(canonical(cfg["client"]))
        responses = ["9", str(self.root), str(self.root/"views"), "", "orders", "id total", "total",
                     "publisher", "DI_PRODUCT_PUB_USER", "DI_PRODUCT_PUB_KEY",
                     "reader", "sensitive-id", "east", "yes", "editor", "another-id", "west", "no", "yes"]
        args = SimpleNamespace()
        with patch.object(wizard, "_ask", side_effect=responses), redirect_stderr(io.StringIO()):
            self.assertEqual(wizard.start(args), "database-views")
        self.assertEqual(sql_views.prepare(args)["digest"], digest(cfg))
        self.assertEqual(service.read(self.root/"views"/"worker.json"), cfg)

    def test_incomplete_batch_never_leaves_partial_approval_files(self):
        profile = self.root / ("db-" + "1"*40)
        profile.mkdir()
        plan = self.root/"bad"
        args = SimpleNamespace(profile=self.root, directory=plan, all=True, rules=fixture()["rules"])
        with self.assertRaises((ValueError, OSError)):
            sql_views.prepare(args)
        self.assertFalse(plan.exists())


class LeaseAuthority(unittest.TestCase):
    def setUp(self):
        case = self.case = test_managed_gate.Checks()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.member = "db-" + "c"*40
        case.members[self.member] = "db"
        case.sync()
        case.poll()
        self.guard = case.gate
        self.route = self.guard.opts["routes"]["db"]
        self.route["sql_views"] = True
        self.guard.refresh()

    def request(self, *, cert="e"*64, until=NOW+100, peer=None, **overrides):
        req = {"tenant": "org", "node": "office", "channel": "db", "expected_member": self.member,
               "nonce": os.urandom(32).hex(), "actors": ["private-operator", "another"], "write": False,
               "plan": "1"*64, "applied": None, **overrides}
        return self.guard.handle(req, peer or self.member+".apps.example.invalid", NOW-1, cert, sql_views=True,
                                 valid_until=until)

    def test_window_bounded_by_health_roster_and_certificate(self):
        self.assertEqual(self.request()["until_ms"], (NOW+5)*1000)
        self.assertEqual(self.request(until=NOW+2)["until_ms"], (NOW+2)*1000)
        self.case.clock.now += 29
        self.assertEqual(self.request()["until_ms"], (NOW+30)*1000)
        self.case.clock.now += 1
        with self.assertRaises(ValueError):
            self.request()

    def test_scope_identity_and_target_rejections(self):
        for change in ({"write": True}, {"write": 1}, {"actors": ["x", "x"]}, {"actors": [""]},
                       {"actors": []}, {"actors": [str(i) for i in range(33)]}, {"actors": [1]},
                       {"expected_member": "alpha"}, {"cert": test_managed_gate.CERT}, {"until": NOW},
                       {"tenant": "other"}, {"plan": "invalid"}, {"node": "unknown"}, {"applied": 1}):
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError, TypeError)):
                self.request(**change)
        self.route.pop("sql_views")
        with self.assertRaises(ValueError):
            self.request()

    def test_direct_refresh_is_not_an_application_receipt(self):
        first = self.request()
        self.assertEqual(first["levels"], [1, 1])
        self.assertEqual(self.case.signal(self.member)["accepted"], 1)
        self.assertEqual(self.request(applied=first["request"])["levels"], [0, 1])
        self.assertEqual(self.guard.refresh()["checked"], 0)
        packet = service.read(self.guard.receipts)["payload"]
        self.assertEqual(len(packet["sql_windows"]), 1)
        self.assertNotIn("private-operator", json.dumps(packet))
        self.assertEqual(packet["checks"], {})
        self.case.clock.now += 6
        self.guard.refresh()
        self.assertNotIn("sql_windows", service.read(self.guard.receipts)["payload"])

    def test_acknowledgements_cannot_cross_plans_actors_or_certificates(self):
        token = self.request()["request"]
        for change in ({"plan": "2"*64}, {"cert": "f"*64}, {"actors": ["another"]}):
            self.request(applied=token, **change)
        self.guard.refresh()
        self.assertFalse(self.guard._sql_last)
        self.request(applied=token)
        self.assertTrue(self.guard._sql_last)
        self.guard.withdraw()
        self.assertFalse(self.guard._sql_last)
        self.assertFalse(self.guard._sql_pending)

    def test_withdraw_and_changed_generation_invalidate_membership(self):
        first = self.request()
        del self.case.members[self.member]
        self.case.sync()
        self.case.poll()
        with self.assertRaises((KeyError, ValueError)):
            self.request(applied=first["request"])
        self.assertFalse(self.guard._sql_last)

    def test_only_checked_worker_reports_are_visible_until_exact_deadline(self):
        first = self.request()
        self.request(applied=first["request"])
        self.guard.refresh()
        receipt = service.read(self.guard.receipts)["payload"]
        key, data = next(iter(receipt["sql_windows"].items()))
        row = {}
        membership._attach_window(receipt, row, key, data["ref"], NOW*1000)
        self.assertEqual(row["sql_window"]["read_only"], 2)
        with self.assertRaises(ValueError):
            membership._attach_window(receipt, row, key, "another", NOW*1000)
        with self.assertRaises(ValueError):
            membership._attach_window(receipt, row, key, data["ref"], data["until_ms"])
        store = self.case.observer.store
        report = store.get("connections")
        report["systems"][0].update(row)
        store.put("connections", report)
        self.assertEqual(inventory.status(self.case.observer)["database_window_reports"], 1)
        self.case.clock.now += 5
        status = inventory.status(self.case.observer)
        self.assertEqual(status["database_window_reports"], 0)
        self.assertNotIn("sql_window", status["systems"][0])


class Publisher(unittest.TestCase):
    def setUp(self):
        cfg = fixture()
        with patch.object(sql_windows, "Client"):
            self.writer = sql_windows.Writer(Path.cwd(), cfg, digest(cfg))
        self.db = self.writer.db = Mock()
        self.window = {"revision": 2, "levels": [1, 2], "from_ms": NOW*1000, "until_ms": NOW*1000+5000,
                       "decision": "projected", "request": "7"*64}

    def test_an_invalid_response_never_becomes_a_database_window(self):
        client = object.__new__(managed_client.Client)
        for change in ({"levels": [False, 2]}, {"levels": [0]}, {"levels": [0, 3]}, {"revision": True},
                       {"until_ms": NOW*1000+5001}, {"decision": "pass"}, {"from_ms": NOW*1000+5000}):
            with self.subTest(change=change), patch.object(client, "_post", return_value={**self.window, **change}), \
                    self.assertRaises(ValueError):
                client.sql_window("bound", ["a", "b"], True, "1"*64, None)
        with patch.object(client, "_post", return_value=self.window), self.assertRaises(ValueError):
            client.sql_window("bound", ["a", "b"], False, "1"*64, None)

    def test_offline_or_failed_publication_closes_session_and_discards_ack(self):
        self.writer.applied = "9"*64
        self.writer.client.sql_window.side_effect = RuntimeError("sensitive")
        report = self.writer.tick()
        self.assertEqual(report, {"stage": "unavailable", "profiles": 2})
        self.db.close.assert_called_once()
        self.assertIsNone(self.writer.db)
        self.assertIsNone(self.writer.applied)

    def test_earlier_revision_and_modified_plan_are_rejected(self):
        self.writer.high = 3
        with self.assertRaises(ValueError):
            self.writer._apply(self.window)
        self.writer.cfg = copy.deepcopy(self.writer.cfg)
        self.writer.cfg["client"]["node"] = "other"
        self.assertEqual(self.writer.tick()["stage"], "unavailable")
        self.writer.client.sql_window.assert_not_called()

    def test_check_readback_before_commit_and_confirmation(self):
        self.writer.client.sql_window.return_value = self.window
        cur = self.db.cursor.return_value
        cur.fetchall.side_effect = [[(True,)], [(True,)], []]
        self.assertEqual(self.writer.tick()["stage"], "unavailable")
        self.assertIsNone(self.writer.applied)
        self.db.commit.assert_not_called()
        self.db.close.assert_called_once()
