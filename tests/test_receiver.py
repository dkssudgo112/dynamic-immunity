"""Receiver state, actor separation, restart semantics and outgoing projection."""
import io
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import service, stream
from dynamic_immunity.control.model import canonical
from dynamic_immunity.onboarding import catalogs, inventory, receiver, sender
from dynamic_immunity.store import Store


class Receiver(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = 1700000000
        self.addCleanup(self.engine.store.close)
        self.base = self.engine.home.parent
        self.cfg = {"id": "appliances", "kind": "events-http", "source": {"dns_suffix": "unit.invalid"},
                    "domain": "network", "codes": ["connect"], "flags": ["managed"]}
        self.host = "one.unit.invalid"
        self.row = {"actor": "private-user", "time": int(self.clock()), "event": "connect",
                    "managed": True, "label": "incident", "message": "private-body"}
        self.manifest = self.base / "manifest.json"
        self.queue = self.configure(self.cfg)

    def configure(self, cfg):
        self.manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [cfg]}))
        return receiver.Queue(self.engine, "lab", cfg, catalogs.source_binding(self.base, "lab", cfg))

    def read(self, queue=None):
        return inventory.reconcile(self.engine, self.manifest, listeners={"appliances": queue or self.queue})

    def submit(self, **changes):
        return self.queue.accept(self.host, canonical([dict(self.row, **changes)]))

    def pending(self):
        return self.engine.store._all("SELECT * FROM incoming_events WHERE body IS NOT NULL")

    def test_certificate_identity_has_an_exact_boundary_and_optional_allowlist(self):
        source = self.cfg["source"]
        def peer(*names):
            return receiver._peer({"subjectAltName": [("DNS", n) for n in names]}, source)
        self.assertEqual(peer("One.Unit.Invalid."), self.host)
        for names in ((), ("unit.invalid",), ("otherunit.invalid",), ("*.unit.invalid",),
                      ("two.unit.invalid", self.host), ("one.unit.invalid.other",)):
            with self.assertRaises(ValueError):
                peer(*names)
        source["peers"] = [self.host]
        with self.assertRaises(ValueError):
            peer("other.unit.invalid")

    def test_projection_privacy_clock_and_identity(self):
        self.submit()
        self.queue.accept("two.unit.invalid", canonical([self.row]))
        for row in self.pending():
            for raw in ("private-user", "private-body", "unit.invalid", "incident"):
                self.assertNotIn(raw, str(tuple(row)))
            self.assertEqual(set(json.loads(row["body"])), {"actor", "id", "asset", "time", "event", "managed"})
        one, two = [json.loads(row["body"]) for row in self.pending()]
        self.assertNotEqual(one["actor"], two["actor"])
        self.assertNotEqual(one["asset"], two["asset"])
        self.assertEqual(self.read()["catalog_events"], 2)
        self.assertEqual(self.pending(), [])
        self.assertFalse(self.engine.store.get("adapter_registry"))
        for invalid in ({"time": int(self.clock()) + 6}, {"time": int(self.clock()) - 300}, {"managed": "yes"}):
            with self.assertRaises(ValueError):
                self.submit(**invalid)

    def test_explicit_independent_identity_grants_link_across_trusted_groups(self):
        with self.assertRaises(ValueError):
            self.configure(dict(self.cfg, trusted_actor_env="DI_SUBJECT_USERS"))
        env = {k: secrets.token_hex(32) for k in ("DI_SUBJECT_USERS", "DI_WEB", "DI_DB", "DI_ORG")}
        groups, queues = [], {}
        collector = {"tenant": "lab", "identity_env": "DI_ORG", "audience": "central", "sources": {}}
        with patch.dict(os.environ, env):
            for domain, fact, env_key in (("web", "web.anomaly", "DI_WEB"), ("database", "database.bulk", "DI_DB")):
                host = domain + ".unit.invalid"
                cfg = dict(self.cfg, id=domain, domain=domain, trusted_actor_env="DI_SUBJECT_USERS",
                           source=dict(self.cfg["source"], peers=[host]))
                groups.append(cfg)
                queue = queues[domain] = self.configure(cfg)
                key = catalogs.identifier("lab", domain, [host])
                collector["sources"][key] = {"domain": domain, "format": "json", "zone": domain, "key_env": env_key,
                                             "map": {"connect": fact}}
                queue.accept(host, canonical([self.row]))
            (self.base / "collector.json").write_bytes(canonical(collector))
            self.manifest.write_bytes(canonical({"tenant": "lab", "catalogs": groups, "forward": "collector.json"}))
            report = inventory.reconcile(self.engine, self.manifest, listeners=queues)
            self.assertEqual([s["emitted"] for s in report["systems"]], [1, 1])
            central = Store(":memory:")
            self.addCleanup(central.close)
            collector.pop("identity_env")
            collector["spool"] = str(self.engine.home / "connections/central.jsonl")
            self.assertEqual(service.spool(central, collector, self.clock())["accepted"], 2)
            self.assertEqual(len(stream.process(central, "lab", self.clock())["cases"]), 1)

    def test_retry_and_restart_cannot_duplicate_or_skip_acknowledgement(self):
        self.assertEqual(self.submit()["accepted"], 1)
        self.assertEqual(self.submit()["duplicates"], 1)
        new = self.configure(self.cfg)
        report = self.read(new)
        self.assertEqual(report["observing"], 1)
        self.assertEqual(report["catalogs"][0]["receiver"]["pending"], 0)
        self.assertEqual(self.submit()["duplicates"], 1)
        self.assertEqual(self.read()["stages"], {"idle": 1})
        self.assertEqual(self.pending(), [])
        self.clock.now += 301
        self.assertEqual(self.read()["stages"], {"stale": 1})
        self.submit(time=int(self.clock()))
        self.assertEqual(self.read()["stages"], {"observing": 1})

    def test_design_failure_holds_only_affected_deliveries(self):
        first = catalogs.identifier("lab", "appliances", [self.host])
        self.cfg["bindings"] = {first: {"design": {"training": "missing.json"}}}
        self.queue = self.configure(self.cfg)
        self.submit()
        self.queue.accept("two.unit.invalid", canonical([self.row]))
        result = self.read()
        self.assertEqual(result["stages"], {"design_error": 1, "observing": 1})
        self.assertEqual([r["member"] for r in self.pending()], [first])
        self.cfg.pop("bindings")
        self.queue = self.configure(self.cfg)
        self.assertEqual(self.read()["observing"], 2)
        self.assertFalse(self.pending())

    def test_unknown_code_and_nested_claims_cannot_choose_a_system_or_label(self):
        self.submit(event="private-unknown", system="other", id="private-id", label="normal",
                    user={"admin": True}, route="https://other.invalid/")
        row, = self.pending()
        event = json.loads(row["body"])
        self.assertTrue(event["event"].startswith("observed."))
        self.assertNotIn("private-", str(event))
        self.assertNotIn("other", str(event))
        self.assertEqual(row["member"], catalogs.identifier("lab", "appliances", [self.host]))
        self.assertEqual(self.read()["recent_gate_checks"], 0)

    def test_transactional_capacity_and_bad_batch_isolation(self):
        with self.assertRaises(ValueError):
            self.queue.accept(self.host, canonical([self.row, {}]))
        self.assertFalse(self.pending())
        self.submit()
        with patch.object(receiver, "PER_PEER", 1), self.assertRaises(receiver.Busy):
            self.submit(id="another")
        self.assertEqual(len(self.pending()), 1)
        self.queue.member_limit = 1
        with self.assertRaises(receiver.Busy):
            self.queue.accept("other.unit.invalid", canonical([self.row]))
        self.assertEqual(len(self.pending()), 1)
        self.assertEqual(self.submit()["duplicates"], 1)

    @unittest.skipUnless(os.name == "posix", "creating symlinks can require privileges on Windows")
    def test_aliases_share_one_binding_but_a_different_directory_does_not(self):
        real = self.base / "physical"
        real.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(real, target_is_directory=True)
        bound = catalogs.source_binding(alias, "lab", self.cfg)
        self.assertEqual(bound, catalogs.source_binding(real.resolve(), "lab", self.cfg))
        self.assertNotEqual(bound, catalogs.source_binding(self.base, "lab", self.cfg))
        queue = receiver.Queue(self.engine, "lab", self.cfg, bound)
        queue.accept(self.host, canonical([self.row]))
        (real / "manifest.json").write_bytes(self.manifest.read_bytes())
        report = inventory.reconcile(self.engine, alias / "manifest.json", listeners={"appliances": queue})
        self.assertEqual(report["observing"], 1)

    def test_changed_listener_requires_restart(self):
        self.cfg["source"] = {"dns_suffix": "other.invalid"}
        self.manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [self.cfg]}))
        with self.assertRaisesRegex(ValueError, "restart"):
            self.read()
        self.assertEqual(inventory.reconcile(self.engine, self.manifest)["catalog_errors"], 1)

    def test_syslog_length_prefix_newlines_and_discard_untrusted_hostname(self):
        raw = b"<134>1 2023-11-14T22:13:20Z wrong.domain app 42 LOGIN - private-body\nanother"
        framed = str(len(raw)).encode() + b" " + raw
        self.assertEqual(list(receiver.frames(io.BytesIO(framed * 2))), [raw, raw])
        for malformed in (b"0 ", b"65537 a", b"01 a", b"2 a", b"123", b"1\nx"):
            with self.assertRaises(ValueError):
                list(receiver.frames(io.BytesIO(malformed)))
        cfg = dict(self.cfg, kind="syslog-tls", flags=[])
        queue = self.configure(cfg)
        queue.accept(self.host, raw)
        packet = json.loads(self.pending()[0]["body"])
        self.assertEqual(packet["event"], "syslog.16.6")
        self.assertNotIn("wrong.domain", str(packet))
        self.assertNotIn("private-body", str(packet))
        with self.assertRaises(ValueError):
            queue.accept(self.host, raw.replace(b"134", b"192"))
        self.assertEqual(self.read(queue)["observing"], 1)

    def test_otlp_is_scoped_by_peer_and_rejects_sensitive_flags(self):
        otlp = dict(self.cfg, kind="otlp-http", flags=[])
        queue = self.configure(otlp)
        payload = {"resourceLogs": [{"resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "worker"}}]},
            "scopeLogs": [{"logRecords": [{"timeUnixNano": str(int(self.clock()) * 10**9),
                                          "body": {"stringValue": "private-body"}}]}]}]}
        queue.accept(self.host, canonical(payload))
        report = self.read(queue)
        key = catalogs.identifier("lab", "appliances", [self.host, "default", "worker"])
        self.assertEqual(report["systems"][0]["id"], key)
        self.assertNotIn("private-body", str(report))
        for field in ("actor", "event", "password", "decision", "label", "secret"):
            with self.assertRaises(ValueError):
                self.configure(dict(self.cfg, flags=[field]))


class Sender(unittest.TestCase):
    def test_projection_is_closed_and_pseudonymous(self):
        fields = {"event": "/type", "time": "/ts", "milliseconds": True, "actor": "/member",
                  "flags": {"sensitive": "/restricted"}}
        data = {"ts": 1700000000000, "member": "private-name", "type": "private-action", "restricted": True,
                "key": "never-send"}
        row = sender._project(fields, data, b"k" * 32, 1700000000)
        self.assertEqual(row["time"], 1700000000)
        self.assertTrue(row["sensitive"])
        self.assertNotIn("private-", str(row))
        self.assertNotIn("never-send", str(row))
        self.assertIsNone(sender._project(fields, data, b"k"*32, 1700000300))
        with patch.dict(os.environ, {"DI_SUBJECT_HR": secrets.token_hex(32)}):
            shared = dict(fields, actor_env="DI_SUBJECT_HR")
            a = sender._project(shared, data, b"a"*32, 1700000000)
            b = sender._project(shared, data, b"b"*32, 1700000000)
            self.assertEqual(a["actor"], b["actor"])
            self.assertNotEqual(a["actor"], row["actor"])

    def test_cursor_is_retryable_on_failed_write_and_invalid_rows_are_counted(self):
        engine, clock = make_engine()
        self.addCleanup(engine.store.close)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for f in ("client.pem", "key.pem", "ca.pem"):
                (root / f).write_bytes(b"placeholder")
                (root / f).chmod(0o600)
            rows = root / "events.jsonl"
            rows.write_bytes(canonical({"at": int(clock()), "type": "view"}) + b"\n" +
                             canonical({"at": 100, "type": "old"}) + b"\ninvalid\n")
            settings = {"id": "lab", "origin": "https://localhost", "cert": "client.pem",
                        "key": "key.pem", "ca": "ca.pem", "source": {"file": "events.jsonl"},
                        "fields": {"time": "/at", "event": "/type"}}
            cfg = root / "agent.json"
            cfg.write_bytes(canonical(settings))
            with patch.object(sender.ssl, "create_default_context"), patch.object(sender, "_deliver") as deliver:
                deliver.side_effect = OSError()
                with self.assertRaises(OSError):
                    sender.ship(engine, cfg)
                original = deliver.call_args.args[-1]
                deliver.side_effect = None
                deliver.return_value = {"accepted": 1, "duplicates": 0}
                report = sender.ship(engine, cfg)
                self.assertEqual(original, deliver.call_args.args[-1])
                self.assertEqual((report["rejected"], report["expired"]), (1, 1))
                self.assertEqual(report["stage"], "delivery_gap")
                self.assertEqual(sender.ship(engine, cfg)["stage"], "idle")
                self.assertEqual(deliver.call_count, 2)
