"""Desktop enrollment, identity confinement and two-stage authorization."""
import argparse
import base64
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import adapters, managed, node, release, service
from dynamic_immunity.control.model import canonical, check_policy, digest
from dynamic_immunity.onboarding import cli, fleet, guacamole, inventory, membership, wizard

NOW = 1800000000
BROKER = "b"*64
SENSOR = "c"*64
A = (3, None, "vnc", "업무용")
B = (4, 9, "rdp", "Account service")
ONE = guacamole.member_id(*A)
TWO = guacamole.member_id(*B)


def spec(share=False):
    return {"id": "desks", "kind": "guacamole", "max_age": 60, "zone": "remote", "group_by": "connection",
            "source": {"sql": digest(["postgresql", "db.example.invalid", 5432])},
            "roster": {"driver": "postgresql", "host": "db.example.invalid", "port": 5432, "catalog": "guacamole_db",
                       "ca": "db.pem", "username_env": "DI_PRODUCT_READER", "key_env": "DI_PRODUCT_PASSWORD"},
            "broker": {"node": "office", "channel": "desktop", "driver": "postgresql",
                       "tls_dir": "/etc/desktop", "endpoint": "https://site.example.invalid:9443",
                       "cert_sha256": BROKER, "share_sessions": share},
            "profiles": {"desktop": {"domain": "vdi", "signal": {"channel": "desktop",
                                                                "map": {"connected": "vdi.new_session"}}}}}


def encoded(user):
    return base64.urlsafe_b64encode(user.encode()).decode().rstrip("=")


class Directory(unittest.TestCase):
    def setUp(self):
        self.observer, self.clock = make_engine()
        self.addCleanup(self.observer.store.close)
        self.root = self.observer.home.parent

    def test_wizard_prepares_both_paths_without_accessing_a_server_or_issuing_keys(self):
        for guard in (False, True):
            directory = self.root/("guard" if guard else "observe")
            answers = ["11", "lab", "desks", str(directory), "postgresql", "db.example.invalid", "5432",
                       "guacamole_db", "db.pem", "DI_PRODUCT_READER", "DI_PRODUCT_PASSWORD", "yes" if guard else "no"]
            if guard:
                answers += ["broker.pem", "office", "https://site.example.invalid:9443", "/etc/desktop",
                            "desktop", "remote", "no"]
            args = argparse.Namespace()
            with patch.object(wizard, "_ask", side_effect=answers+["yes"]), redirect_stderr(io.StringIO()), \
                    redirect_stdout(io.StringIO()), patch.object(guacamole, "read") as read, \
                    patch.object(guacamole.virtualization, "fingerprint", return_value=BROKER):
                args.task = wizard.start(args)
                self.assertEqual(cli.run(args), 0)
                self.assertEqual(cli.run(args), 2)
                read.assert_not_called()
            path = directory/"inventory.json"
            entry, = service.read(path)["catalogs"]
            self.assertEqual(guacamole.validate(entry), guard)
            if guard:
                self.assertEqual(entry, spec())
            self.assertEqual(list(directory.iterdir()), [path])
            with patch.object(guacamole, "read", return_value=[A, B]):
                result = guacamole.inspect(path, NOW)
            self.assertEqual((result["total"], result["checks"]), (2, 0))
            self.assertNotIn(A[-1], str(result))

    def test_only_fixed_metadata_columns_and_read_only_transactions(self):
        for driver in ("postgresql", "mysql"):
            db = MagicMock()
            cursor = db.cursor.return_value
            cursor.fetchall.return_value = [A]
            with patch.object(guacamole.databases, "_connect", return_value=db):
                self.assertEqual(guacamole.read(self.root, {"driver": driver}), [A])
            statements = [c.args[0] for c in cursor.execute.call_args_list]
            self.assertIn("READ ONLY", statements[0])
            self.assertEqual(statements[1].split(" FROM ")[0],
                             "SELECT connection_id, parent_id, protocol, connection_name")
            self.assertNotIn("parameter", statements[1])
            self.assertEqual(statements[-1], "ROLLBACK")
            db.close.assert_called_once()
        with patch.object(guacamole.databases, "_connect", side_effect=OSError("connection secret")), \
                self.assertRaises(ValueError) as caught:
            guacamole.read(self.root, spec()["roster"])
        self.assertNotIn("secret", str(caught.exception))

    def test_provider_signal_and_server_fields_cannot_be_substituted(self):
        for key, value in (("driver", "mysql"), ("endpoint", "http://127.0.0.1"), ("endpoint", "https://a/path"),
                           ("tls_dir", "/etc/../keys"), ("tls_dir", "tmp/keys"), ("share_sessions", 1),
                           ("cert_sha256", "x"*64), ("arbitrary", "value")):
            cfg = spec()
            cfg["broker"][key] = value
            with self.assertRaises(ValueError):
                guacamole.validate(cfg)
        cfg = spec()
        cfg["profiles"]["desktop"]["signal"]["map"]["connected"] = "vdi.risk"
        with self.assertRaises(ValueError):
            guacamole.validate(cfg)

    def test_build_rejects_configuration_drift_and_unverified_dependencies_before_compiling(self):
        path = self.root/"inventory.json"
        cfg = spec()
        checksum = guacamole.binding("lab", cfg)
        for change in (True, False):
            cfg["broker"]["share_sessions"] = change
            path.write_bytes(canonical({"tenant": "lab", "catalogs": [cfg]}))
            args = argparse.Namespace(inventory=path, sha256=checksum, war=path, output=self.root/"test.jar")
            with patch.object(guacamole.subprocess, "run") as compiler, self.assertRaises(ValueError) as failure:
                guacamole.build(args)
            self.assertIn("digest" if change else "WAR", str(failure.exception))
            compiler.assert_not_called()
            self.assertFalse(args.output.exists())


class BrokerBase(unittest.TestCase):
    share = True

    def setUp(self):
        self.observer, self.clock = make_engine()
        local, _ = make_engine()
        self.addCleanup(self.observer.store.close)
        self.addCleanup(local.store.close)
        self.clock.now = NOW
        self.root = self.observer.home.parent
        self.path = self.root/"inventory.json"
        self.spec = spec(self.share)
        self.digest = guacamole.binding("lab", self.spec)
        self.path.write_bytes(canonical({"tenant": "lab", "catalogs": [self.spec], "forward": "collector.json"}))
        draft = fleet.prepare(self.path, self.root/"collector.json", ["office=desktop"], ["office"])
        pins = [draft["identity_env"], draft["channels"]["desktop"], draft["sites"]["office"]["desktop"],
                *draft["guards"]["office"].values(), "DI_NETWORK"]
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in pins})
        env.start()
        self.addCleanup(env.stop)
        folder = self.observer.home/"connections"
        self.central = folder/"central.jsonl"
        self.rows = [A, B]
        self.poll()
        self.forward = service.read(self.root/"collector.json")
        grant = self.forward["fleet_sites"]["office"]
        targets = ["vdi.connect"]
        route = {"catalog": "desks", "targets": targets, "broker": self.spec["broker"], "binding": self.digest}
        options = {"exchange": str(folder), "source": {"dns_suffix": "example.invalid"},
                   "credentials": draft["guards"]["office"], "routes": {"desktop": route},
                   "sensors": {SENSOR: {"source": "outside", "channels": ["desktop"]}}}
        external = {"format": "json", "domain": "network", "zone": "network", "key_env": "DI_NETWORK",
                    "map": {"alert": "network.alert"}}
        cfg = {**grant, "sources": {**grant["sources"], "outside": external}, "identity_env": draft["identity_env"],
               "node": "office", "canary": "pilot", "targets": targets, "fleet_gate": options}
        rule = check_policy({"format": "di.control.v1", "tenant": "lab", "revision": 1, "ttl": 90,
                             "parent": "", "targets": targets,
                             "clauses": [["network.alert", "vdi.new_session"]]})
        local.store.put("control_slot", {"current": {"revision": 1}, "high": 1, "healthy": True, "end": NOW})
        for mocked in (patch.object(release, "pins"), patch.object(node.Node, "_check", return_value=rule)):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.site = node.Node(local.store, cfg, self.clock)
        self.gate = managed.Managed(self.site)
        self.assertEqual(self.gate.refresh()["stage"], "ready")

    def poll(self):
        with patch.object(guacamole, "read", return_value=self.rows):
            return inventory.reconcile(self.observer, self.path, require_gates=True)

    def check(self, phase="check", *, cert=BROKER, nonce="1"*64, **overrides):
        req = {"tenant": "lab", "node": "office", "channel": "desktop", "member": ONE, "nonce": nonce,
               "phase": phase, "actor": encoded("east"), "binding": self.digest, **overrides}
        return self.gate.handle(req, "broker.example.invalid", NOW-10, cert, desktop=True)["decision"]

    def alert(self):
        req = {"tenant": "lab", "node": "office", "channel": "desktop", "member": ONE,
               "nonce": secrets.token_hex(32), "record": {"actor": "east", "event": "alert", "time": NOW}}
        return self.gate.handle(req, "sensor.example.invalid", NOW-1, SENSOR, signal=True)


class LocalOnly(BrokerBase):
    share = False

    def test_local_only(self):
        self.check()
        self.assertEqual(self.check("opened"), "recorded")
        self.gate.refresh()
        result = self.poll()
        self.assertEqual((result["desktops_opened"], result["desktop_emitted"]), (1, 0))
        self.assertNotIn("desktop_feedback", service.read(self.gate.receipts)["payload"])
        self.assertFalse(self.central.exists())
        self.alert()
        self.assertEqual(self.check(nonce="2"*64), "deny")


class Broker(BrokerBase):
    def test_checks_are_not_openings(self):
        self.assertEqual(self.check(), "pass")
        self.gate.refresh()
        result = self.poll()
        self.assertEqual((result["desktops"], result["desktops_checked"], result["desktops_opened"]), (2, 1, 0))
        self.assertFalse(self.central.exists())
        self.assertEqual(self.check("opened"), "recorded")
        self.gate.refresh()
        result = self.poll()
        self.assertEqual((result["desktops_opened"], result["desktop_emitted"]), (1, 1))
        event = adapters.verify(self.forward, json.loads(self.central.read_bytes()), NOW)
        self.assertEqual(event["fact"], "vdi.new_session")
        public = canonical(result) + self.central.read_bytes() + self.gate.receipts.read_bytes()
        for field in ("east", encoded("east"), A[-1], B[-1], ONE, BROKER):
            self.assertNotIn(field.encode(), public)
        self.clock.now += 61
        result = inventory.status(self.observer, history=True)
        self.assertEqual((result["desktops"], result["desktops_checked"], result["desktops_opened"]), (0, 0, 0))
        self.assertEqual(result["daily"][0]["desktop_emitted"], 1)

    def test_opening_needs_an_exact_recent_permit_even_after_restart(self):
        with self.assertRaises(ValueError):
            self.check("opened")
        self.check()
        self.gate = managed.Managed(self.site)
        self.gate.refresh()
        for change in ({"actor": encoded("west")}, {"member": TWO}, {"nonce": "a"*64}):
            with self.assertRaises(ValueError):
                self.check("opened", **change)
        self.assertEqual(self.check("opened"), "recorded")
        with self.assertRaises(ValueError):
            self.check("opened")
        with self.assertRaises(ValueError):
            self.check()
        self.check(nonce="2"*64)
        self.clock.now += 15
        with self.assertRaises(ValueError):
            self.check("opened", nonce="2"*64)

    def test_certificate_binding_and_actor_cannot_be_substituted(self):
        for change in ({"cert": SENSOR}, {"cert": "1"*64}, {"binding": "f"*64}, {"nonce": "wrong"},
                       {"tenant": "other"}, {"node": "other"}, {"member": ONE.upper()}, {"actor": ""},
                       {"actor": "not/base64="}, {"actor": encoded("east") + "="}, {"actor": encoded("a\nb")},
                       {"actor": encoded(" ")}, {"actor": encoded("a"*257)}, {"target": "vdi.session"}):
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                self.check(**change)
        request = {"tenant": "lab", "node": "office", "channel": "desktop", "target": "vdi.connect",
                   "nonce": "1"*64, "actor": "east", "session": None}
        for cert in (BROKER, "f"*64):
            with self.assertRaises(ValueError):
                self.gate.handle(request, ONE+".desks.example.invalid", NOW-3, cert)
        self.assertEqual(self.gate.refresh()["checked"], 0)

    def test_new_independent_evidence_vetoes_handoff_but_not_an_unrelated_user(self):
        self.check()
        self.check("opened")
        self.assertEqual(self.check(nonce="2"*64), "pass")
        self.alert()
        self.assertEqual(self.check("opened", nonce="2"*64), "deny")
        self.assertEqual(self.check(nonce="3"*64), "deny")
        with self.assertRaises(ValueError):
            self.check("opened", nonce="3"*64)
        self.assertEqual(self.check(nonce="4"*64, actor=encoded("다른사용자")), "pass")
        self.assertEqual(self.check(nonce="5"*64, member=TWO), "pass")
        self.gate.refresh()
        result = self.poll()
        self.assertEqual((result["desktops_checked"], result["desktops_opened"], result["desktop_emitted"]), (2, 1, 1))

    def test_renamed_object_needs_reenrollment_and_old_grants_expire(self):
        self.check()
        self.rows = [(3, None, "vnc", "Changed"), B]
        result = self.poll()
        self.assertEqual((len(result["removed"]), result["desktops_checked"]), (1, 0))
        for phase in ("opened", "check"):
            with self.assertRaises((KeyError, ValueError)):
                self.check(phase)
        self.assertEqual(self.check(member=guacamole.member_id(*self.rows[0]), nonce="3"*64), "pass")

    def test_malformed_snapshot_disables_the_roster_without_retiring_everyone(self):
        for bad in ([], [A, A], [A, (3, 4, "ssh", "other")], [A]*4097, [(True, None, "vnc", "test")],
                    [(1, -1, "vnc", "test")], [(1, 2, "other", "test")], [(1, 2, "ssh", "\n")]):
            self.rows = bad
            report = self.poll()
            self.assertEqual((report["removed"], report["desktops"], report["guards"][0]["eligible"]), ([], 0, 0))
            with self.assertRaises((KeyError, ValueError)):
                self.check()

    def test_delivery_error_does_not_acknowledge_before_durable_handoff(self):
        self.check()
        self.check("opened")
        self.gate.refresh()
        with patch.object(inventory, "append_frames", side_effect=OSError):
            result = self.poll()
        self.assertEqual(result["desktop_delivery_errors"], 1)
        self.assertNotIn("desktop_ack", service.read(self.gate.roster)["payload"])
        self.gate.refresh()
        self.assertEqual(self.poll()["desktop_emitted"], 1)
        self.gate.refresh()
        self.assertEqual(self.poll()["desktop_emitted"], 0)
        self.assertEqual(len(self.central.read_bytes().splitlines()), 1)

    def test_attempt_from_another_queue_is_rejected(self):
        self.check()
        self.check("opened")
        self.gate.refresh()
        proof = service.read(self.gate.receipts)["payload"]
        proof["guest_feedback"] = proof.pop("desktop_feedback")
        membership.seal(self.gate.receipts, membership.RECEIPT, self.gate.auth["receipt_env"], proof)
        self.assertEqual(self.poll()["guest_delivery_errors"], 1)
        self.assertFalse(self.central.exists())
