"""Fast boundaries for the libvirt observer, native veto and opt-in event delivery."""
import argparse
import io
import json
import os
import secrets
import struct
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import adapters, guest_feedback, hypervisor, managed, node, release, service
from dynamic_immunity.control.model import canonical, check_policy, digest
from dynamic_immunity.onboarding import (
    cli,
    fleet,
    inventory,
    libvirt_hook,
    libvirt_reader,
    membership,
    virtualization,
    wizard,
)

NOW = 1800000000
A = "d50a51b5-c0ac-498d-b17d-1b5e2f5ba6a9"
B = "d50a51b5-c0ac-498d-b17d-1b5e2f5ba6a8"
HOST = "a"*64
SENSOR = "b"*64


def guest(uid, state=1, generation="test"):
    return [uid, digest(generation), state, 1]


def settings(*, guard=True, share=True):
    cfg = {"id": "vms", "kind": "libvirt", "max_age": 60,
           "roster": {"uri": "qemu:///system", "prefix": ""}, "profiles": {"guest": {"domain": "virtualization"}}}
    if guard:
        cfg["roster"]["hook"] = {"permissions": ["snapshot", "suspend"], "node": "branch", "unix_group": "operators",
                                 "channel": "host", "cert_sha256": HOST, "share_attempts": share}
        cfg["profiles"]["guest"]["signal"] = {"channel": "host", "map": {"suspend": "virtualization.configuration"}}
        cfg.update(zone="compute", group_by="domain_uuid", source={"libvirt": "qemu:///system"})
    return cfg


class Catalog(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.path = self.engine.home.parent/"inventory.json"
        self.path.write_bytes(canonical({"tenant": "lab", "catalogs": [settings(guard=False)]}))

    def poll(self, rows, **options):
        with patch.object(virtualization, "read", return_value=rows):
            return inventory.reconcile(self.engine, self.path, **options)

    def test_reader_never_fetches_xml_secrets_or_connects_to_discovered_endpoints(self):
        binding, domain = Mock(), Mock()
        conn = binding.openReadOnly.return_value
        conn.getType.return_value = "QEMU"
        excluded = Mock()
        excluded.name.return_value = "elsewhere"
        conn.listAllDomains.return_value = [domain, excluded]
        domain.name.return_value = "team-secret"
        domain.UUIDString.return_value = A
        domain.state.return_value = 1, 4
        domain.isPersistent.return_value = 1
        rows = libvirt_reader.snapshot(binding, "team-")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], A)
        self.assertNotIn("team-secret", str(rows))
        binding.openReadOnly.assert_called_once_with("qemu:///system")
        binding.open.assert_not_called()
        domain.XMLDesc.assert_not_called()
        excluded.UUIDString.assert_not_called()
        conn.close.assert_called_once()

    def test_wizard_writes_an_inactive_prefix_profile_without_reading(self):
        args = argparse.Namespace()
        directory = self.path.parent/"private"
        answers = ["10", "lab", "vms", str(directory), "no", "team-", "yes"]
        with patch.object(wizard, "_ask", side_effect=answers), redirect_stderr(io.StringIO()), \
                redirect_stdout(io.StringIO()), patch.object(virtualization, "read") as read:
            args.task = wizard.start(args)
            self.assertEqual(cli.run(args), 0)
            self.assertEqual(cli.run(args), 2)
            read.assert_not_called()
        cfg = service.read(directory/"inventory.json")["catalogs"][0]
        self.assertFalse(virtualization.validate(cfg))
        self.assertEqual(cfg["roster"]["prefix"], "team-")
        self.assertEqual([p.name for p in directory.iterdir()], ["inventory.json"])

    def test_state_metrics_are_not_gate_checks(self):
        status = self.poll([guest(A), guest(B, 3)])
        self.assertEqual((status["guests"], status["guests_paused"], status["guests_running"]), (2, 1, 1))
        self.assertEqual(status["stage"], "connected")
        self.assertEqual(status["guests_checked"], 0)
        for raw in (A, B, digest("test")):
            self.assertNotIn(raw, str(status))
        monitored = self.poll([guest(A)], require_gates=True)
        self.assertEqual(monitored["stages"], {"gate_unverified": 1})
        self.assertEqual(len(monitored["removed"]), 1)
        self.clock.now += 61
        previous = inventory.status(self.engine, history=True)
        self.assertEqual(previous["guests"], 0)
        self.assertEqual(previous["daily"][0]["guests"], 3)

    def test_guarded_wizard_pins_worker_and_defaults_to_local_processing(self):
        args = argparse.Namespace()
        directory = self.path.parent / "draft"
        answers = ["10", "lab", "vms", str(directory), "yes", "yes", "operators", "host.pem", "branch",
                   "https://site.example.invalid:9443", "host", "compute", "suspend snapshot", "suspend", "no", "yes"]
        with patch.object(wizard, "_ask", side_effect=answers), redirect_stderr(io.StringIO()), \
                redirect_stdout(io.StringIO()), patch.object(virtualization, "read") as read, \
                patch.object(virtualization, "fingerprint", return_value=HOST):
            args.task = wizard.start(args)
            self.assertEqual(cli.run(args), 0)
            read.assert_not_called()
        self.assertEqual(service.read(directory/"inventory.json")["catalogs"], [settings(share=False)])
        worker = service.read(directory/"worker.json")
        self.assertIn(digest(worker), (directory/"di-libvirt-vms.service").read_text())
        self.assertIn(digest(worker["hook"]), (directory/"00-di-libvirt-vms.rules").read_text())
        self.assertFalse((directory/"client.key").exists())
        self.assertFalse(worker["hook"]["share_attempts"])

    def test_incomplete_or_ambiguous_inventory_preserves_previous_list(self):
        self.poll([guest(A)])
        for records in ([], [guest(B), guest(B)], [guest("not-a-uuid")], [guest(A, True)],
                        [guest(A, 8)], [guest(A)] * 4097, [guest("00000000-0000-0000-0000-000000000000")]):
            result = self.poll(records)
            self.assertEqual(result["removed"], [])
            self.assertEqual(result["stages"], {"catalog_error": 1})
            self.assertEqual(result["guests"], 0)

    def test_unknown_and_crashed_need_attention(self):
        result = self.poll([guest(A, 6), guest(B, 0)])
        self.assertEqual(result["attention"], 2)
        self.assertEqual(result["stages"], {"guest_unknown": 1, "guest_crashed": 1})

    def test_an_operator_cannot_mix_prefix_filters_with_the_guard(self):
        for change in ({"uri": "qemu+tcp://example.invalid/system"}, {"prefix": "renamable-"},
                       {"prefix": "bad\n"}, {"address": "ignored"}):
            cfg = settings()
            cfg["roster"].update(change)
            with self.assertRaises(ValueError):
                virtualization.validate(cfg)

    def test_closed_permission_vocabulary_and_denial_only_rule(self):
        cfg = settings()
        hook = cfg["roster"]["hook"]
        rule = virtualization.rule("vms", hook)
        self.assertNotIn("polkit.Result.YES", rule)
        self.assertIn("polkit.Result.NO", rule)
        self.assertIn("polkit.Result.NOT_HANDLED", rule)
        self.assertIn("domain_uuid", rule)
        self.assertNotIn("domain_name", rule)
        self.assertNotIn(HOST, rule)
        for param in ({"permissions": ["read-secure"]}, {"permissions": ["suspend", "suspend"]},
                      {"unix_group": '"evil"'}, {"cert_sha256": "x"*64}, {"share_attempts": 1}):
            with self.assertRaises(ValueError):
                virtualization.rule("vms", {**hook, **param})
        cfg["profiles"]["guest"]["signal"]["map"]["suspend"] = "virtualization.console"
        with self.assertRaises(ValueError):
            virtualization.validate(cfg)

    def test_helper_and_relay_reject_malformed_input_before_network(self):
        hook = settings()["roster"]["hook"]
        client = Mock()
        for malformed in (b"", b"a\tb\tc\td", b"\xff"):
            with self.assertRaises(ValueError):
                hypervisor.decision(malformed, hook, client)
        with patch.object(libvirt_hook.socket, "socket") as sock:
            for user in ("", "space name", "malformed\n", "@", "a"*66):
                self.assertFalse(libvirt_hook.check("vms", digest(hook), user, A, "suspend"))
            self.assertFalse(libvirt_hook.check("../escape", digest(hook), "east", A, "suspend"))
            sock.assert_not_called()
        client.hypervisor.assert_not_called()

    def test_wrong_local_peer_cannot_report_another_identity(self):
        hook = settings()["roster"]["hook"]
        with patch.object(hypervisor.socket, "SO_PEERCRED", 17, create=True):
            sock, client = Mock(), Mock()
            sock.getsockopt.return_value = struct.pack("3i", 11, 1001, 999)
            with self.assertRaises(ValueError):
                hypervisor.from_polkit(sock, 900, hook, client)
            sock.recv.assert_not_called()
            sock.getsockopt.return_value = struct.pack("3i", 11, 900, 999)
            sock.recv.return_value = b"x"*257
            self.assertFalse(hypervisor.from_polkit(sock, 900, hook, client))
            client.hypervisor.assert_not_called()


class NativeSite(unittest.TestCase):
    def setUp(self):
        self.observer, self.clock = make_engine()
        local, _ = make_engine()
        self.addCleanup(self.observer.store.close)
        self.addCleanup(local.store.close)
        self.clock.now = NOW
        self.root = self.observer.home.parent
        self.path = self.root/"inventory.json"
        self.cfg = settings()
        self.hook = self.cfg["roster"]["hook"]
        self.path.write_bytes(canonical({"tenant": "lab", "catalogs": [self.cfg], "forward": "central.json"}))
        draft = fleet.prepare(self.path, self.root/"central.json", ["branch=host"], ["branch"])
        pins = [draft["identity_env"], draft["channels"]["host"], draft["sites"]["branch"]["host"],
                *draft["guards"]["branch"].values(), "DI_NETWORK"]
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in pins})
        env.start()
        self.addCleanup(env.stop)
        self.connection = self.observer.home/"connections"
        self.central = self.connection/"central.jsonl"
        self.targets = ["virtualization.configure", "virtualization.snapshot"]
        self.rows = [guest(A), guest(B)]
        self.poll()
        self.forward = service.read(self.root/"central.json")
        grant = self.forward["fleet_sites"]["branch"]
        route = {"catalog": "vms", "targets": self.targets, "hypervisor": self.hook}
        options = {"exchange": str(self.connection), "source": {"dns_suffix": "example.invalid"},
                   "credentials": draft["guards"]["branch"], "routes": {"host": route},
                   "sensors": {SENSOR: {"source": "outside", "channels": ["host"]}}}
        external = {"format": "json", "domain": "network", "zone": "network", "key_env": "DI_NETWORK",
                    "map": {"alert": "network.alert"}}
        cfg = {**grant, "sources": {**grant["sources"], "outside": external}, "identity_env": draft["identity_env"],
               "node": "branch", "canary": "pilot", "targets": self.targets, "fleet_gate": options}
        rule = check_policy({"format": "di.control.v1", "tenant": "lab", "revision": 1, "ttl": 90,
                             "parent": "", "targets": self.targets,
                             "clauses": [["network.alert", "virtualization.configuration"]]})
        local.store.put("control_slot", {"current": {"revision": 1}, "high": 1, "healthy": True, "end": NOW})
        for mocked in (patch.object(release, "pins"), patch.object(node.Node, "_check", return_value=rule)):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.site = node.Node(local.store, cfg, self.clock)
        self.gate = managed.Managed(self.site)
        self.assertEqual(self.gate.refresh()["stage"], "ready")

    def poll(self):
        with patch.object(virtualization, "read", return_value=self.rows):
            return inventory.reconcile(self.observer, self.path, require_gates=True)

    def authorize(self, *, cert=HOST, **overrides):
        message = {"tenant": "lab", "node": "branch", "channel": "host", "actor": "east", "member": A,
                   "nonce": secrets.token_hex(32), "permission": "suspend", "binding": digest(self.hook), **overrides}
        return self.gate.handle(message, "host.example.invalid", NOW-10, cert, hypervisor=True)["decision"]

    def signal(self):
        request = {"tenant": "lab", "node": "branch", "channel": "host", "member": A,
                   "nonce": secrets.token_hex(32), "record": {"actor": "east", "event": "alert", "time": NOW}}
        return self.gate.handle(request, "sensor.example.invalid", NOW-1, SENSOR, signal=True)

    def test_identity_product_and_endpoint_are_not_interchangeable(self):
        for change in ({"cert": SENSOR}, {"cert": "c"*64}, {"member": A.upper()}, {"actor": "2user"},
                       {"member": "missing"}, {"permission": "delete"}, {"binding": "0"*64}, {"tenant": "other"},
                       {"node": "unknown"}, {"channel": "elsewhere"}, {"target": "virtualization.delete"}):
            with self.subTest(change=change), self.assertRaises((KeyError, ValueError)):
                self.authorize(**change)
        normal = {"tenant": "lab", "node": "branch", "channel": "host", "actor": "east", "session": None,
                  "target": self.targets[0], "nonce": secrets.token_hex(32)}
        for cert in (HOST, "d"*64):
            with self.assertRaises(ValueError):
                self.gate.handle(normal, A+".vms.example.invalid", NOW-5, cert)

    def test_first_native_intent_after_independent_signal_can_be_vetoed(self):
        self.signal()
        self.assertEqual(self.authorize(permission="snapshot"), "pass")  # No signal mapping for this permission.
        self.assertEqual(self.authorize(), "deny")
        self.assertEqual(self.authorize(actor="west"), "pass")
        self.assertEqual(self.authorize(member=B), "pass")
        self.assertEqual(self.gate.refresh()["checked"], 2)
        result = self.poll()
        self.assertEqual(result["guests_checked"], 2)
        self.assertEqual(result["guest_attempts"], 3)
        self.assertEqual(sum(row["gate"]["denied"] for row in result["systems"]), 1)
        self.assertEqual(result["stage"], "connected")

    def test_durable_receipt_replay_and_restart(self):
        nonce = "1"*64
        self.authorize(nonce=nonce)
        self.authorize(nonce=nonce)
        self.gate = managed.Managed(self.site)
        self.gate.refresh()
        result = self.poll()
        self.assertEqual(result["guest_attempts"], 1)
        self.assertEqual(self.gate.refresh()["checked"], 1)
        self.assertEqual(self.poll()["guest_attempts"], 0)
        line, = self.central.read_bytes().splitlines()
        event = adapters.verify(self.forward, json.loads(line), NOW)
        self.assertEqual(event["fact"], "virtualization.configuration")
        for word in (A, "east", nonce, HOST):
            self.assertNotIn(word.encode(), line + self.gate.receipts.read_bytes() + self.gate.roster.read_bytes())

    def test_failed_append_is_not_acknowledged(self):
        self.authorize()
        self.gate.refresh()
        with patch.object(inventory, "append_frames", side_effect=OSError):
            report = self.poll()
        self.assertEqual(report["guest_delivery_errors"], 1)
        self.assertNotIn("guest_ack", service.read(self.gate.roster)["payload"])
        self.gate.refresh()
        self.assertEqual(self.poll()["guest_attempts"], 1)
        self.assertTrue(self.central.is_file())

    def test_bad_source_mac_does_not_receive_a_central_signature(self):
        self.authorize()
        self.gate.refresh()
        path = self.gate.receipts
        payload = service.read(path)["payload"]
        payload["guest_feedback"]["items"][0][2]["mac"] = "0"*64
        membership.seal(path, membership.RECEIPT, self.gate.auth["receipt_env"], payload)
        self.assertEqual(self.poll()["guest_delivery_errors"], 1)
        self.assertFalse(self.central.exists())

    def test_removed_or_reassigned_guests_cannot_supply_old_evidence(self):
        self.authorize()
        self.gate.refresh()
        self.rows = [guest(B)]
        result = self.poll()
        self.assertEqual(len(result["removed"]), 1)
        self.assertEqual(result["guest_attempts"], 0)
        self.assertFalse(self.central.exists())
        with self.assertRaises((KeyError, ValueError)):
            self.authorize()
        self.rows.append(guest(A, generation="replacement"))
        self.assertEqual(self.poll()["catalogs"][0]["fleet"]["changed"], 1)
        with self.assertRaises((KeyError, ValueError)):
            self.authorize()
        self.clock.now += 1
        self.poll()
        self.assertEqual(self.authorize(), "pass")

    def test_receipt_page_limit_resumes_on_the_next_roster(self):
        with patch.object(guest_feedback, "PAGE", 1):
            self.authorize()
            self.authorize(member=B)
            self.gate.refresh()
            first = self.poll()
            self.assertEqual((first["guest_attempts"], first["guest_pending"]), (1, 1))
            self.assertEqual(first["stage"], "draining")
            self.gate.refresh()
            second = self.poll()
            self.assertEqual((second["guest_attempts"], second["guest_pending"]), (1, 0))
            self.assertEqual(second["stage"], "connected")
            self.assertEqual(len(self.central.read_bytes().splitlines()), 2)

    def test_stale_membership_fails_without_new_intent(self):
        self.clock.now += 30
        with self.assertRaises(ValueError):
            self.authorize()
        self.assertFalse(self.central.exists())
