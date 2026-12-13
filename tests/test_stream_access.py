"""Directory and authorization invariants for server-first and long-lived sessions, without network calls."""
import argparse
import asyncio
import io
import os
import secrets
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401
from test_mesh import ACTOR, NOW, PLAN, ROSTER, SENSOR, A, B

from dynamic_immunity.control import commands, managed, node, release, service, stream_transport
from dynamic_immunity.control import stream_access as access
from dynamic_immunity.control.model import canonical, check_policy, digest
from dynamic_immunity.onboarding import cli, fleet, inventory, mesh, stream_access, stream_agent, wizard


def plan():
    return dict(deepcopy(PLAN), clients={"front": "staff.example.invalid", "data": "staff.example.invalid"})


def setup(root, share=True, readers=None, inspection=None):
    (root/"roster.json").write_bytes(canonical(ROSTER))
    policy = plan()
    if inspection:
        policy["inspection"] = inspection
    if readers is not None:
        policy["readers"] = readers
    (root/"plan.json").write_bytes(canonical(policy))
    answers = ["13", "lab", "branch", str(root/"bundle"), "no", str(root/"roster.json"), "web=front store=data",
               "office", "ingress", "apps.example.invalid", str(root/"plan.json"), "", "yes" if share else "no", "yes"]
    args = argparse.Namespace()
    with patch.object(wizard, "_ask", side_effect=answers), redirect_stderr(io.StringIO()):
        args.task = wizard.start(args)
        with redirect_stdout(io.StringIO()) as out:
            if cli.run(args):
                raise AssertionError(out.getvalue())
    return root/"bundle"


class Draft(unittest.TestCase):
    def setUp(self):
        engine, self.clock = make_engine()
        self.addCleanup(engine.store.close)
        with patch.object(fleet, "directory") as read:
            self.root = setup(engine.home.parent, share=False).resolve(strict=True)
            read.assert_not_called()
        self.path = self.root/"inventory.json"
        self.cfg = service.read(self.path)["catalogs"][0]

    def test_menu_and_reviewed_profile_are_inactive_and_minimal(self):
        self.assertNotIn("proxy.pem", str(self.cfg))
        self.assertFalse(self.cfg["access"]["share_attempts"])
        (self.root/"managed.json").write_bytes(canonical([A, B]))
        report = mesh.inspect(self.path, NOW, kind="stream")
        self.assertEqual((report["eligible"], report["checks"]), (2, 0))
        self.assertNotIn("unreviewed", str(report))
        with self.assertRaises(ValueError):
            mesh.inspect(self.path, NOW)
        profile = self.root/"client.json"
        args = argparse.Namespace(inventory=self.path, output=profile, member="portal", loopback=True, sha256="0"*64)
        with self.assertRaises(ValueError):
            stream_access.profile(args)
        self.assertFalse(profile.exists())
        args.sha256 = digest(self.cfg)
        result = stream_access.profile(args)
        self.assertFalse(result["active"])
        self.assertEqual(service.read(profile), {"server": "portal.apps.example.invalid", "port": 8443,
                                                 "loopback": True})
        with self.assertRaises(FileExistsError):
            stream_access.profile(args)
        client = argparse.Namespace(profile=profile, sha256="0"*64)
        with self.assertRaises(ValueError):
            stream_access.run_socket(client, Mock())

    def test_listener_and_routing_scope_are_not_selected_by_inventory_rows(self):
        for change in (
            {"listen": "0.0.0.0"}, {"listen": "224.0.0.1"}, {"port": True}, {"port": 0},
            {"clients": {"front": "staff.example.invalid"}},
            {"clients": {"front": "staff.example.invalid", "data": "apps.example.invalid"}},
            {"channels": {"front": {"socket_dir": "/run/../control"}, "data": PLAN["channels"]["data"]}},
            {"channels": {"front": {"postgres_dir": "/"}, "data": PLAN["channels"]["data"]}},
            {"channels": {"front": {"socket_dir": "/run/x", "host": "other"}, "data": PLAN["channels"]["data"]}},
            {"channels": {"front": {"loopback": True, "port": 8443, "suffix": "internal.example.invalid"},
                          "data": PLAN["channels"]["data"]}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                stream_access.validate_access(dict(self.cfg["access"], plan=dict(plan(), **change)))
        with self.assertRaises(ValueError):
            stream_access.validate_access(self.cfg["access"], {8443})
        self.cfg["access"]["plan"]["port"] += 1
        with self.assertRaises(ValueError):
            stream_access.validate(self.cfg)

    def test_wrong_member_names_and_client_profile_extensions_are_refused(self):
        for invalid in ("a.b", ".", "../work", "", "UPPER", "bad:9020"):
            with self.assertRaises(ValueError):
                stream_access.profile(argparse.Namespace(inventory=self.path, sha256=digest(self.cfg), member=invalid))
        for bad in ({"server": "127.0.0.1"}, {"port": 65536}, {"loopback": 1}, {"ca": "other.pem"}):
            data = {"server": "portal.apps.example.invalid", "port": 8443, "loopback": False}
            with self.assertRaises(ValueError):
                stream_access.validate_profile({**data, **bad})

    def test_certificate_name_must_be_unambiguous_current_and_bound_to_its_type(self):
        tls = SimpleNamespace(session_reused=False, di_member="portal", getpeercert=Mock())
        for identity in (("DNS", ACTOR), ("URI", "spiffe://staff.example.invalid/ns/abc")):
            tls.getpeercert.return_value = {"subjectAltName": (identity,), "notAfter": "Mar  8 10:00:00 2099 GMT"}
            self.assertEqual(stream_transport._identity(tls)[:2], ("portal", identity[1]))
        for sans in ((), (("URI", ACTOR),), (("DNS", ACTOR), ("DNS", ACTOR))):
            tls.getpeercert.return_value["subjectAltName"] = sans
            with self.assertRaises(ValueError):
                stream_transport._identity(tls)
        tls.getpeercert.return_value = {"subjectAltName": (("DNS", ACTOR),), "notAfter": "Mar  8 10:00:00 2000 GMT"}
        with self.assertRaises(ValueError):
            stream_transport._identity(tls)
        tls.session_reused = True
        with self.assertRaises(ValueError):
            stream_transport._identity(tls)

    @unittest.skipUnless(os.name == "posix", "Unix socket permissions")
    def test_socket_and_key_privacy_before_any_network_activity(self):
        path = self.root/"local.sock"
        self.root.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "private directory"), stream_transport.private_socket(path):
            self.fail()
        self.root.chmod(0o700)
        path.write_text("do not replace")
        with self.assertRaises(ValueError), stream_transport.private_socket(path):
            self.fail()
        self.assertEqual(path.read_text(), "do not replace")
        for name in ("client.pem", "gateway-ca.pem", "client.key"):
            (self.root/name).touch()
        (self.root/"client.key").chmod(0o640)
        with self.assertRaisesRegex(ValueError, "owner-only"):
            stream_transport._context(self.root, "client", "gateway-ca")
        link = self.root/"portal.sock"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            asyncio.run(stream_transport._backend({"socket_dir": str(self.root.resolve())}, "portal", None))


class Site(unittest.TestCase):
    readers = None
    inspection = None

    def setUp(self):
        self.engine, self.clock = make_engine()
        local, _ = make_engine()
        self.addCleanup(local.store.close)
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.root = setup(self.engine.home.parent, readers=self.readers, inspection=self.inspection)
        self.path = self.root/"inventory.json"
        self.cfg = service.read(self.path)["catalogs"][0]
        self.forward = service.read(self.root/"collector.json")
        grant = self.forward["fleet_sites"]["office"]
        auth = self.forward["guards"]["office"]
        keys = [self.forward["identity_env"], "DI_NETWORK", *auth.values()]
        keys.extend(src["key_env"] for c in (self.forward, grant) for src in c["sources"].values())
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in keys})
        env.start()
        self.addCleanup(env.stop)
        self.rows = [A, B]
        self.assertEqual(self.poll()["stream_listed"], 2)
        exchange = self.engine.home/"connections"
        self.central = exchange/"central.jsonl"
        group = self.cfg["access"]
        routes = {k: {"catalog": "branch", "targets": commands.operation_scope((self.inspection or {}).get(k)),
                      "stream": stream_access.binding(group)} for k in ("front", "data")}
        targets = sorted({t for route in routes.values() for t in route["targets"]})
        opts = {"exchange": str(exchange), "source": {"dns_suffix": "example.invalid", "port": 8444},
                "routes": routes, "credentials": auth, "streams": {"branch": group},
                "sensors": {SENSOR: {"source": "outside", "channels": ["front", "data"]}}}
        source = {"format": "json", "domain": "network", "zone": "network", "key_env": "DI_NETWORK",
                  "map": {"alert": "network.alert"}}
        cfg = {**grant, "sources": {**grant["sources"], "outside": source}, "node": "office", "canary": "pilot",
               "targets": targets, "identity_env": self.forward["identity_env"], "fleet_gate": opts}
        rules = check_policy({"format": "di.control.v1", "tenant": "lab", "revision": 1, "ttl": 90, "parent": "",
                              "targets": targets, "clauses": [["network.alert", "service.access"]]})
        local.store.put("control_slot", {"current": {"revision": 1}, "high": 1, "healthy": True, "end": NOW})
        for mocked in (patch.object(release, "pins"), patch.object(node.Node, "_check", return_value=rules)):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.site = node.Node(local.store, cfg, self.clock)
        self.gate = managed.Managed(self.site)
        self.assertEqual(self.gate.refresh()["stage"], "ready")

    def poll(self):
        (self.root/"managed.json").write_bytes(canonical(self.rows))
        return inventory.reconcile(self.engine, self.path, require_gates=True)

    def admit(self, member="portal", actor=ACTOR):
        return access.admit(self.gate, "branch", member, actor)

    def signal(self, fingerprint=SENSOR):
        request = {"member": "portal", "tenant": "lab", "node": "office", "channel": "front", "nonce": "e"*64,
                   "record": {"event": "alert", "actor": ACTOR, "time": int(self.clock())}}
        return self.gate.handle(request, "sensor.example.invalid", NOW, fingerprint, signal=True)


class Directory(Site):
    def test_member_and_actor_scope_no_authorization_by_ordinary_site_client(self):
        self.assertNotIn("stream_names", self.gate.current)
        for member, actor in (("portal", "east.other.invalid"), ("missing", ACTOR), ("portal", "x."+ACTOR)):
            with self.assertRaises((KeyError, ValueError)):
                self.admit(member, actor)
        req = {"tenant": "lab", "node": "office", "channel": "front", "actor": ACTOR, "session": None,
               "nonce": "f"*64, "target": "service.access"}
        with self.assertRaises(ValueError):
            self.gate.handle(req, "portal.branch.example.invalid", NOW, "a"*64)
        with self.assertRaises(KeyError):
            self.signal("a"*64)
        self.assertIsNotNone(self.admit())

    def test_immediate_withdrawal_including_handshake_race_and_isolated_identity(self):
        initial, _ = self.admit()
        pending, _ = self.admit()
        other, _ = self.admit(actor="west.staff.example.invalid")
        elsewhere, _ = self.admit("warehouse")
        stop = Mock()
        self.gate.stream_stats.attach(initial, stop)
        self.assertEqual(self.signal()["accepted"], 1)
        stop.assert_called_once()
        with self.assertRaises(ValueError):
            self.gate.stream_stats.attach(pending, Mock())
        self.assertEqual(set(access.renew(self.gate, [initial, pending, other, elsewhere])), {other, elsewhere})
        self.assertIsNone(self.admit())
        self.assertEqual(self.gate.refresh()["checked"], 2)
        data = self.poll()
        self.assertEqual(data["stream_emitted"], 3)
        self.assertEqual(sum(row["gate"]["checks"] for row in data["systems"]), 5)
        self.assertEqual(sum(row["gate"]["denied"] for row in data["systems"]), 1)
        self.assertNotIn(ACTOR.encode(), self.central.read_bytes()+self.gate.receipts.read_bytes())

    def test_renewal_is_bound_to_signed_incarnation_even_when_removal_was_brief(self):
        old, _ = self.admit()
        self.rows = [B]
        self.poll()
        self.rows = [A, B]
        self.poll()
        self.clock.now += 1
        self.poll()
        new, _ = self.admit()
        self.assertNotEqual(old.ref, new.ref)
        self.assertEqual(set(access.renew(self.gate, [old, new])), {new})
        self.rows = [dict(A, role="store"), B]
        self.poll()
        self.assertEqual(access.renew(self.gate, [new]), {})

    def test_tamper_rollback_and_expiration_fail_closed(self):
        first, _ = self.admit()
        old = self.gate.roster.read_bytes()
        self.poll()
        access.renew(self.gate, [first])
        self.gate.roster.write_bytes(old)
        with self.assertRaises(ValueError):
            access.renew(self.gate, [first])
        self.poll()
        self.gate.roster.write_text("{}")
        with self.assertRaises(ValueError):
            access.renew(self.gate, [first])
        self.poll()
        self.clock.now += 31
        with self.assertRaises(ValueError):
            access.renew(self.gate, [first])

    def test_expiry_never_extends_past_health_and_directory(self):
        first, _ = self.admit()
        self.clock.now += 29.75
        deadline, wall = access.renew(self.gate, [first])[first]
        self.assertLessEqual(deadline-time.monotonic(), .25)
        self.assertLessEqual(wall-time.time(), .25)
        self.gate.pinned = lambda: False
        with self.assertRaises(ValueError):
            access.renew(self.gate, [first])

    def test_admission_is_not_backend_success_and_counters_are_expirable(self):
        ticket, _ = self.admit()
        self.gate.refresh()
        report = self.poll()
        self.assertEqual(report["stages"]["awaiting_backend"], 1)
        self.assertEqual(report["stream_opened"], 0)
        for succeeded in (False, True):
            self.gate.stream_stats.backend(ticket, NOW, opened=succeeded)
            self.gate.refresh()
            report = self.poll()
            self.assertEqual(report["stream_opened"], int(succeeded))
            self.assertEqual(report["stream_backend_errors"], int(not succeeded))
            self.assertEqual(report["guards"][0]["streams"]["opened"], int(succeeded))
        self.clock.now += 31
        stale = inventory.status(self.engine)
        self.assertEqual(stale["stream_opened"], 0)
        self.assertNotIn("streams", stale["guards"][0])
        self.assertFalse(any("stream_backend" in row for row in stale["systems"]))

    def test_ten_minutes_of_renewals_preserve_evidence_without_new_admissions(self):
        first, _ = self.admit()
        self.gate.stream_stats.backend(first, NOW, opened=True)
        for _ in range(60):
            self.clock.now += 10
            slot = self.site.store.get("control_slot")
            self.site.store.put("control_slot", dict(slot, end=self.clock.now))
            self.poll()
            self.assertIn(first, access.renew(self.gate, [first], active=True))
            self.gate.stream_stats.confirmed(first, self.clock())
            self.gate.refresh()
        result = self.poll()
        self.assertEqual((result["stream_checked"], result["stream_opened"]), (1, 1))
        self.assertEqual(sum(r.get("gate", {}).get("checks", 0) for r in result["systems"]), 1)
        self.assertEqual(len(self.central.read_bytes().splitlines()), 1)
        self.assertEqual(self.signal()["accepted"], 1)
        self.assertTrue(first.revoked.is_set())

    def test_mismatched_plan_is_not_a_valid_site_configuration(self):
        cfg = deepcopy(self.site.cfg)
        cfg["fleet_gate"]["streams"]["branch"]["plan"]["port"] = 8445
        with self.assertRaises(ValueError):
            managed._settings(cfg)


class Agent(Site):
    readers: ClassVar[dict] = {"c"*64: ["front"], "d"*64: ["data", "front"]}

    def directory(self, key="c"*64, actor=ACTOR):
        return access.directory(self.gate, "branch", actor, key)

    def test_certificate_and_role_limit_both_enrollment_and_connections(self):
        with self.assertRaises(KeyError):
            self.directory("e"*64)
        with self.assertRaises(ValueError):
            self.directory(actor="wrong.scope.example.invalid")
        self.assertEqual(set(self.directory()["services"]), {"portal"})
        self.assertEqual(set(self.directory("d"*64)["services"]), {"portal", "warehouse"})
        self.assertEqual(self.gate.refresh()["checked"], 0)
        self.assertEqual(self.poll()["stream_emitted"], 0)
        with self.assertRaises(ValueError):
            access.admit(self.gate, "branch", "warehouse", ACTOR, fingerprint="c"*64)
        with self.assertRaises(KeyError):
            access.admit(self.gate, "branch", "portal", ACTOR, fingerprint="e"*64)
        with self.assertRaises(ValueError):
            access.admit(self.gate, "branch", "portal", ACTOR, fingerprint="c"*64, expected="a"*64)
        ref = self.directory()["services"]["portal"][1]
        access.admit(self.gate, "branch", "portal", ACTOR, fingerprint="c"*64, expected=ref)
        self.signal()
        self.assertEqual(self.directory()["services"], {})
        self.assertIn("portal", self.directory(actor="other.staff.example.invalid")["services"])
        self.gate.refresh()
        public = canonical(self.poll())+self.gate.receipts.read_bytes()+self.central.read_bytes()
        for sensitive in (b"portal", b"warehouse", ACTOR.encode(), b"c"*64):
            self.assertNotIn(sensitive, public)

    def test_agent_profile_omits_backend_rules_and_rejects_unbound_and_expired_lists(self):
        output = self.root/"profile.json"
        args = argparse.Namespace(inventory=self.path, cert="client.pem", sha256=digest(self.cfg),
                                  loopback=True, output=output)
        with patch.object(stream_access.virtualization, "fingerprint", return_value="e"*64), self.assertRaises(ValueError):
            stream_access.agent_profile(args)
        with patch.object(stream_access.virtualization, "fingerprint", return_value="c"*64):
            result = stream_access.agent_profile(args)
        profile = service.read(output)
        self.assertEqual(result["digest"], digest(profile))
        stream_agent.validate(profile)
        self.assertNotIn("channels", profile)
        snapshot = self.directory()
        self.assertIn("portal", stream_agent.entries(snapshot, profile, NOW))
        for change in ({"client": "d"*64}, {"binding": "e"*64}, {"until": NOW-1}, {"until": NOW+33},
                       {"services": {"../portal": ["unix", "b"*64]}},
                       {"services": {stream_access.DIRECTORY: ["unix", "c"*64]}},
                       {"services": {"portal": ["unix", "invalid"]}},
                       {"services": {"portal": ["custom", "b"*64]}}, {"host": "outside.invalid"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                stream_agent.entries(dict(snapshot, **change), profile, NOW)

    def test_enrollment_names_must_validate_against_the_scoped_member(self):
        names = self.gate.current["stream_names"]
        key = next(k for k, alias in names.items() if alias == "portal")
        names[key] = "changed"
        with self.assertRaises(ValueError):
            self.directory()

    def test_missing_ambiguous_or_unassigned_certificate_grants_are_rejected(self):
        original = self.cfg["access"]
        for invalid in ({}, {"test": ["front", "data"]}, {"c"*64: ["front"]}, {"d"*64: ["front", "data", "other"]},
                        {"c"*64: ["front", "front", "data"]}):
            with self.assertRaises(ValueError):
                stream_access.validate_access(dict(original, plan=dict(original["plan"], readers=invalid)))


class Deadline(unittest.IsolatedAsyncioTestCase):
    async def test_no_extension_after_the_deadline_even_if_a_late_worker_reports_success(self):
        session = SimpleNamespace(revoked=Mock(is_set=lambda: False))
        writers = [(None, Mock()), (None, Mock())]
        stats = access.Sessions()

        async def watch():
            grant = (time.monotonic()+5, time.time()+5)
            live = stream_transport._Live(stats, session, time.time()+60, *writers, grant)
            live.wall = time.time()-1
            live.update(grant)
            self.assertFalse(live.allowed())
            await asyncio.sleep(0)

        with self.assertRaises(asyncio.CancelledError):
            await asyncio.create_task(watch())
        self.assertEqual(stats.snapshot()["expired"], 1)
        for _, writer in writers:
            writer.transport.abort.assert_called_once()
