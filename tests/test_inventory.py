"""Live read-only reconciliation, source isolation, shadow learning, signed telemetry and redaction."""
import hmac
import io
import json
import os
import secrets
import sqlite3
import threading
import time
import unittest
from contextlib import closing, redirect_stdout
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import gates, model, service, stream
from dynamic_immunity.demo import extensions, onboarding
from dynamic_immunity.onboarding import inventory, sources
from dynamic_immunity.store import Store


class Inventory(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = 1700000200
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent / "assets"
        self.root.mkdir()
        self.manifest = self.root / "systems.json"
        self.record = {"actor": "private-user", "time": int(self.clock()), "event": "read",
                       "secret": "untrusted-private-field"}
        env = patch.dict(os.environ, {key: secrets.token_hex() for key in (
            "DI_ID", "DI_WEB", "DI_DB", "DI_PRODUCT_TEST", "DI_MONITOR_TEST", "DI_SITE_CLIENT")})
        env.start()
        self.addCleanup(env.stop)

    def put(self, file, data):
        path = self.root / file
        path.write_bytes(model.canonical(data))
        return path

    def connect(self, *assets, **kw):
        self.put("systems.json", {"tenant": "org", "systems": list(assets), **kw})
        result = inventory.reconcile(self.engine, self.manifest)
        encoded = json.dumps(result)
        for value in ("private-user", "untrusted-private-field", os.environ["DI_PRODUCT_TEST"], str(self.root)):
            self.assertNotIn(value, encoded)
        return result

    def one(self, source, **kw):
        result = self.connect({"id": "one", "source": source, **kw})
        return result["systems"][0]

    def test_auto_enroll_directory_drift_addition_removal_staleness_and_watch_expiry(self):
        def read():
            return inventory.reconcile(self.engine, self.root, "org", outbox=outbox)
        outbox = Mock()
        path = self.put("hr.json", [self.record])
        self.assertEqual(read()["observing"], 1)
        self.put("vdi.json", [{"State": "Connected", "TimeGenerated": self.record["time"], "UserName": "private-user"}])
        self.assertEqual(read()["observing"], 2)
        self.assertEqual(read()["recent_gate_checks"], 0)
        self.put("hr.json", {"user": "private-user", "action": "read", "timestamp": self.record["time"]})
        self.assertEqual(read()["stages"], {"schema_drift": 1, "observing": 1})
        self.assertEqual(outbox.notify.call_count, 1)
        read()
        self.assertEqual(outbox.notify.call_count, 1)
        path.unlink()
        self.assertEqual(read()["removed"], ["hr"])
        self.clock.now += 301
        self.assertEqual(read()["stages"], {"stale": 1})
        self.clock.now += 61
        self.assertEqual(inventory.status(self.engine, True)["stage"], "expired")
        self.assertTrue(inventory.status(self.engine, True)["history"])

    def test_continuous_passive_activity_never_promotes_an_unreviewed_record(self):
        outbox = Mock()
        def cycle():
            report = inventory.reconcile(self.engine, self.root, "org", outbox=outbox)
            return report["systems"][0]["activity"]
        rows = [dict(self.record, id=n) for n in range(9)]
        self.put("app.json", rows)
        self.assertEqual(cycle()["window"], 9)
        self.assertEqual(cycle()["new_records"], 0)
        self.put("app.json", rows + [dict(self.record, event="private-operation", label="normal")])
        self.assertEqual(cycle()["new_types"], 1)
        self.assertEqual(cycle()["new_types"], 0)
        outbox.notify.assert_called_once()
        self.assertFalse(self.engine.store.get("adapter_registry"))
        persisted = str([row["value"] for row in self.engine.store._all("SELECT value FROM kv")])
        for raw in ("private-user", "private-operation", "untrusted-private-field"):
            self.assertNotIn(raw, persisted)

    def test_unknown_schema_and_csv_inventory(self):
        (self.root / "activity.csv").write_text("subject,operation,created_at\nprivate-user,go,1700000200\n")
        path = self.root / "cmdb.csv"
        path.write_text("id,file,domain\nalpha,activity.csv,pam\nbeta,missing.csv,cloud\n")
        result = inventory.reconcile(self.engine, path, "org")
        self.assertEqual((result["observing"], result["attention"]), (1, 1))
        self.assertEqual(result["systems"][0]["format"], "inferred")
        self.assertEqual(result["systems"][0]["domain"], "pam")
        self.put("unknown.json", {"operation": "go", "time": self.record["time"], "subject": "a", "user": "b"})
        self.assertEqual(self.one({"file": "unknown.json"})["stage"], "mapping_required")

    def test_incremental_log_rotation_poison_and_incomplete_lines(self):
        log = self.root / "events.jsonl"
        data = model.canonical(self.record)
        def run():
            return self.one({"file": log.name})
        log.write_bytes(data[:-1])
        self.assertEqual(run()["stage"], "waiting_for_events")
        with log.open("ab") as f:
            f.write(b"}\n")
        self.assertEqual(run()["records"], 1)
        self.assertEqual(run()["stage"], "idle")
        with log.open("ab") as f:
            f.write(b"invalid\n" + b"x" * 70000 + b"\n" + data + b"\n")
        self.assertEqual(run()["rejected"], 2)
        self.assertEqual(run()["stage"], "idle")
        log.rename(self.root / "old")
        log.write_bytes(data + b"\n")
        self.assertEqual(run()["records"], 1)
        log.write_bytes(data.replace(b"read", b"write") + b"\n")
        self.assertEqual(run()["records"], 1)
        self.clock.now += 400
        self.assertEqual(run()["stage"], "stale")

    def test_ordinary_sqlite_snapshot_only(self):
        db = self.root / "db.sqlite"
        with closing(sqlite3.connect(db)) as conn:
            conn.executescript("CREATE TABLE activity(actor TEXT,event TEXT,time INTEGER);"
                               "CREATE VIEW generated AS SELECT * FROM activity;")
            conn.execute("INSERT INTO activity VALUES(?,?,?)", ("private-user", "read", self.record["time"]))
            conn.commit()
        before = db.read_bytes()
        for table in ("generated", "activity WHERE 1", "sqlite_master", "unknown"):
            self.assertEqual(self.one({"sqlite": db.name, "table": table})["stage"], "source_error")
        self.assertEqual(self.one({"sqlite": db.name, "table": "activity"}, domain="database")["domain"], "database")
        self.assertEqual(db.read_bytes(), before)

    def test_credential_isolation_no_redirects_and_approved_reads_only(self):
        calls = []
        token = "Bearer " + os.environ["DI_PRODUCT_TEST"]
        payload = model.canonical({"results": [self.record]})
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append(self.path)
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/private")
                    self.end_headers()
                    return
                if not hmac.compare_digest(self.headers.get("Authorization", ""), token):
                    self.send_error(401)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
            thread = threading.Thread(target=http.serve_forever, args=(.01,), daemon=True)
            thread.start()
            try:
                origin = "http://127.0.0.1:" + str(http.server_port)
                source = {"url": origin + "/events", "envelope": "/results", "key_env": "DI_PRODUCT_TEST"}
                self.assertEqual(self.one(source)["stage"], "observing")
                for changes in ({"url": origin + "/redirect"}, {"key_env": "OPENAI_API_KEY"},
                                {"url": origin + "/?key=bad"}, {"url": "http://user@127.0.0.1/"},
                                {"url": "http://external.invalid/"}, {"method": "POST"}):
                    self.assertEqual(self.one({**source, **changes})["stage"], "source_error")
                self.assertEqual(calls, ["/events", "/redirect"])
            finally:
                http.shutdown()
                thread.join(timeout=2)

    def test_cli_strict_coverage_and_stale_success_after_invalid_inventory(self):
        home = self.root.parent / "cli"
        self.put("app.json", dict(self.record, time=int(time.time())))
        def run(*args):
            with redirect_stdout(io.StringIO()) as stdout:
                code = cli.main(["--home", str(home), "onboard", *args])
            return code, json.loads(stdout.getvalue())
        args = ("connect", str(self.root), "--tenant", "org")
        self.assertEqual(run(*args)[0], 0)
        code, report = run(*args, "--require-gates")
        self.assertEqual((code, report["stages"]), (2, {"gate_unverified": 1}))
        self.assertEqual(run(*args)[0], 0)
        self.assertEqual(run("connect", str(self.root / "missing"))[0], 2)
        self.assertEqual(run("connections")[1]["stage"], "inventory_error")
        self.assertEqual(run(*args)[0], 0)
        code, report = run("connections", "--history")
        self.assertEqual((code, report["daily"][0]["polls"]), (0, 4))

    def test_parallel_api_failures_do_not_interrupt_other_sources(self):
        barrier = threading.Barrier(2)
        def requested(source):
            barrier.wait(timeout=5)
            if source["url"].endswith("/offline"):
                raise OSError("not connected")
            return [self.record]
        with patch.object(sources, "_api", side_effect=requested):
            result = self.connect(*[{"id": k, "source": {"url": "https://test.invalid/" + k}}
                                    for k in ("offline", "online")])
        self.assertEqual(result["stages"], {"source_error": 1, "observing": 1})

    def test_scope_restrictions_and_partial_failure(self):
        self.put("db.json", self.record)
        bad = {"id": "bad", "source": {"file": "../assets/db.json"}}
        good = {"id": "good", "source": {"file": "db.json"}}
        self.assertEqual(self.connect(bad, good)["observing"], 1)
        with self.assertRaises(ValueError):
            self.connect(good, good)
        with self.assertRaises(ValueError):
            inventory.reconcile(self.engine, self.manifest, "other")
        self.put("other.json", {"tenant": "other", "systems": []})
        with self.assertRaises(ValueError):
            inventory.reconcile(self.engine, self.root / "other.json")
        self.assertEqual(self.one({"file": str(self.root / "db.json")})["stage"], "source_error")
        self.assertEqual(self.one({"file": "db.json", "url": "https://ignored.invalid/"})["stage"], "source_error")
        self.assertEqual(self.one({"file": "db.json"}, design={"training": "db.json"})["stage"], "design_error")

    def test_sign_only_authorized_sources_no_leaks_and_real_central_correlation(self):
        cfg = {"tenant": "org", "audience": "central", "identity_env": "DI_ID", "sources": {}}
        assets = []
        for domain, fact in (("database", "database.bulk"), ("web", "web.anomaly")):
            key = "DI_DB" if domain == "database" else "DI_WEB"
            cfg["sources"][domain] = {"zone": domain, "format": "json", "domain": domain, "key_env": key,
                                      "map": {"read": fact}}
            filename = domain + ".json"
            self.put(filename, [self.record, dict(self.record, event="ignore"), dict(self.record, time=123)])
            assets.append({"id": domain, "source": {"file": filename}})
        self.put("collector.json", cfg)
        result = self.connect(*assets, forward="collector.json")
        self.assertEqual([r["emitted"] for r in result["systems"]], [1, 1])
        self.assertEqual([r["stale_skipped"] for r in result["systems"]], [1, 1])
        self.assertFalse(any(r["emitted"] for r in self.connect(*assets, forward="collector.json")["systems"]))
        spool = self.engine.home / "connections/central.jsonl"
        for value in ("private-user", "untrusted-private-field", "ignore", "read"):
            self.assertNotIn(value, spool.read_text())
        central = Store(":memory:")
        self.addCleanup(central.close)
        receiver = dict(cfg, spool=str(spool))
        del receiver["identity_env"]
        self.assertEqual(service.spool(central, receiver, self.clock())["accepted"], 2)
        self.assertEqual(len(stream.process(central, "org", self.clock())["cases"]), 1)
        self.assertEqual(service.spool(central, receiver, self.clock())["accepted"], 0)
        cfg["sources"]["web"]["key_env"] = "DI_DB"
        self.put("collector.json", cfg)
        with self.assertRaises(ValueError):
            self.connect(*assets, forward="collector.json")

    def test_later_reviewed_panel_automatically_enrolls_and_old_days_expire(self):
        reviewed = self.root.parent / "reviewed"
        reviewed.mkdir()
        self.put("billing.json", [r["event"] for r in onboarding.panel("live")])
        def watch():
            return inventory.reconcile(self.engine, self.root, "org", reviewed=reviewed)["systems"][0]
        self.assertEqual(watch()["stage"], "mapping_required")
        (reviewed / "billing.json").write_bytes(model.canonical(onboarding.panel("train")))
        self.assertEqual(watch()["design"]["stage"], "candidate")
        days = inventory.status(self.engine, True)["daily"]
        self.assertEqual((days[0]["polls"], days[0]["observing"]), (2, 1))
        self.clock.now += 91 * 86400
        self.assertEqual(watch()["stage"], "stale")
        self.assertEqual(len(inventory.status(self.engine, True)["daily"]), 1)
        with self.assertRaises(ValueError):
            inventory.reconcile(self.engine, self.root, "org", reviewed=self.root)

    def test_generated_decoder_shadow_review_and_rehearsal(self):
        training = onboarding.panel("offline")
        live = onboarding.panel("fresh")
        self.put("training.json", training)
        self.put("live.json", [r["event"] for r in live])
        def run():
            return self.one({"file": "live.json"}, design={"training": "training.json"})
        item = run()
        self.assertEqual(item["stage"], "observing", item)
        self.assertEqual(item["format"], "generated")
        self.assertEqual(item["design"]["stage"], "candidate")
        self.assertEqual(item["design"]["mode"], "observe")
        self.assertEqual(item["shadow"]["would_deny"], sum(r["label"] == "incident" for r in live))
        self.assertEqual(run()["design"]["stage"], "unchanged")
        self.put("live.json", [dict(live[0]["event"], trace=[])])
        self.assertEqual(run()["stage"], "schema_drift")
        self.put("training.json", onboarding.panel("offline", 2))
        self.put("live.json", [r["event"] for r in onboarding.panel("fresh", 2)])
        self.assertEqual(run()["design"]["revision"], 2)
        self.clock.now += 21601
        self.assertEqual(run()["design"]["stage"], "rehearsal")
        self.assertFalse(self.engine.store.get("adapter_registry"))

    def test_auto_create_callbacks_from_reviewed_pairs(self):
        for key in (*extensions.plugins.NATIVES, "framed"):
            with self.subTest(key=key):
                self.put("training.json", extensions.examples(key, "offline"))
                self.put("live.json", [r["event"] for r in extensions.examples(key, "online")])
                asset = {"id": key, "source": {"file": "live.json"},
                         "design": {"training": "training.json", "fields": ["/mode", "/approval"]}}
                item, = self.connect(asset)["systems"]
                self.assertEqual(item["stage"], "observing", item)
                design = item["design"]
                self.assertEqual(design["plugin"], "local-callback" if key == "framed" else key)
                self.assertTrue((self.engine.home / design["directory"] / "sdk/product.py").is_file())
                self.assertEqual(design["mode"], "observe")
                self.assertEqual(item["shadow"]["would_deny"], 4)

    def test_collector_scope_checked_before_contact(self):
        spec = extensions.specification("framed")
        self.put("spec.json", spec)
        source = {"spec": "spec.json", "origin": "tls://device.invalid", "key_env": "DI_PRODUCT_TEST"}
        with patch.object(sources.kit, "collect", return_value=[self.record]) as reader:
            self.assertEqual(self.one(source)["stage"], "source_error")
            reader.assert_not_called()
            self.put("spec.json", dict(spec, tenant="org", system="one"))
            self.assertEqual(self.one(source)["stage"], "observing")
            reader.assert_called_once()

    def test_monitor_uses_its_own_key_node_contract_and_freshness(self):
        self.put("live.json", self.record)
        body = {"tenant": "org", "system": "one", "contract": "a" * 64, "node": "edge", "domain": "service",
                "mode": "gate", "pilot": False, "active": 1, "high": 1, "healthy": True, "health_at": self.clock(),
                "observations": {"total": 2, "denied": 1, "drift": 0, "revision": 1, "last_check": self.clock()}}
        endpoint = Mock(cfg={"clients": {"DI_SITE_CLIENT": ["service.read"]}, "targets": ["service.read"],
                             "identity_env": "DI_ID", "monitor_env": "DI_MONITOR_TEST"})
        endpoint.telemetry.return_value = body
        with gates.server(endpoint, 0, signed_only=True) as http:
            thread = threading.Thread(target=http.serve_forever, args=(.01,), daemon=True)
            thread.start()
            try:
                settings = {"node": "edge", "key_env": "DI_MONITOR_TEST", "port": http.server_port,
                            "contract": "a" * 64}
                def run(**changes):
                    return self.one({"file": "live.json"}, monitor=dict(settings, **changes))
                self.assertEqual(run()["gate"]["denied"], 1)
                with closing(HTTPConnection("127.0.0.1", http.server_port)) as client:
                    client.request("GET", "/status")
                    self.assertEqual(client.getresponse().status, 403)
                self.assertEqual(run(key_env="DI_SITE_CLIENT")["stage"], "gate_unverified")
                self.assertEqual(run(node="elsewhere")["stage"], "gate_unverified")
                self.assertEqual(run(contract="b" * 64)["stage"], "gate_unverified")
                body["observations"]["last_check"] -= 300
                self.assertEqual(run()["stage"], "awaiting_checks")
                self.clock.now += 31
                self.assertEqual(run()["stage"], "gate_unverified")
                endpoint.check.assert_not_called()
            finally:
                http.shutdown()
                thread.join(timeout=2)
        endpoint.cfg["monitor_env"] = "DI_SITE_CLIENT"
        with self.assertRaises(ValueError):
            gates.server(endpoint, 0)
