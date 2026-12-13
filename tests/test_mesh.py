"""One reviewed grant for heterogeneous workloads, real inventory state and signed service generations."""
import argparse
import importlib.util
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import adapters, envoy, managed, node, release, service
from dynamic_immunity.control.model import canonical, check_policy, digest
from dynamic_immunity.onboarding import catalogs, cli, fleet, inventory, mesh, mesh_routes, wizard

NOW = 1800000000
GATEWAY, SENSOR = "a"*64, "b"*64
ACTOR = "east.staff.example.invalid"
NAME = "portal.services.example.invalid"
ROSTER = {"kind": "records", "file": "managed.json", "key": "/id", "role": "/role", "incarnation": "/uid"}
PLAN = {"listen": "127.0.0.1", "port": 8443, "channels": {
    "front": {"suffix": "backend.example.invalid", "port": 7443, "loopback": False},
    "data": {"socket_dir": "/run/di-services"}}}
A = {"id": "portal", "role": "web", "uid": "original", "address": "https://unreviewed.invalid"}
B = {"id": "warehouse", "role": "store", "uid": "first"}


def gate(dynamic=True):
    return {"node": "office", "cert_sha256": GATEWAY, "service_suffix": "services.example.invalid",
            "clients": "staff.example.invalid", "origin": "https://site.example.invalid:9444",
            "modes": {"front": "http", "data": "tcp"}, "dynamic": dynamic, "share_attempts": True}


def settings(dynamic=True):
    control = gate(dynamic)
    cfg = {"id": "branch", "kind": "envoy", "zone": "ingress", "mesh": control, "max_age": 60,
           "group_by": "destination.principal", "roster": deepcopy(ROSTER),
           "profiles": {role: {"domain": "service", "signal": {"channel": channel, "map": dict(mesh.FACTS)}}
                        for role, channel in (("web", "front"), ("store", "data"))}}
    if dynamic:
        cfg["discovery"] = {"tls_dir": "/etc/di", "plan": deepcopy(PLAN)}
    cfg["source"] = {"envoy": digest([control, cfg.get("discovery")])}
    return cfg


class Setup(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent

    def test_wizard_builds_a_complete_private_configuration_without_contacting_target_services(self):
        for dynamic in (False, True):
            target = self.root/("dynamic" if dynamic else "fixed")
            (self.root/"roster.json").write_bytes(canonical(ROSTER))
            (self.root/"plan.json").write_bytes(canonical(PLAN))
            answers = ["12", "lab", "branch", str(target), "no", str(self.root/"roster.json"),
                       "web=front:http store=data:tcp", "office", "ingress", "proxy.pem",
                       "https://site.example.invalid:9444", "/etc/di", "services.example.invalid", "staff.example.invalid",
                       str(self.root/"plan.json") if dynamic else "", "yes", "yes"]
            args = argparse.Namespace()
            with patch.object(wizard, "_ask", side_effect=answers), patch.object(fleet, "directory") as lookup, \
                    patch.object(mesh.virtualization, "fingerprint", return_value=GATEWAY), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                args.task = wizard.start(args)
                self.assertEqual(cli.run(args), 0)
                self.assertEqual(cli.run(args), 2)
                lookup.assert_not_called()
            path = target/"inventory.json"
            self.assertEqual(service.read(path)["catalogs"], [settings(dynamic)])
            self.assertTrue((target/"collector.json").is_file())
            self.assertEqual((target/"envoy-http.json").exists(), not dynamic)
            (target/"managed.json").write_bytes(canonical([A, B]))
            report = mesh.inspect(path, NOW)
            self.assertEqual((report["eligible"], report["checks"]), (2, 0))
            self.assertNotIn("portal", str(report))

    def test_kubernetes_rejects_mixed_pages_wrong_scope_and_unexpected_objects(self):
        roster = {"kind": "kubernetes-services", "namespace": "team", "source": {}, "role_label": mesh.LABEL}
        def page(alias, version="1", more=False):
            return {"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1",
                    "metadata": {"resourceVersion": version, "continue": "part2" if more else ""},
                    "items": [{"metadata": {"namespace": "team", "uid": alias, "name": alias,
                                            "labels": {mesh.LABEL: "web"}}}]}
        reader = Mock(side_effect=[page("one", more=True), page("two")])
        rows = list(fleet._services(roster, reader))
        self.assertEqual([(v.key, v.role) for v in rows], [("one", "web"), ("two", "web")])
        self.assertEqual(reader.call_args.args[0], "/api/v1/namespaces/team/services")
        self.assertEqual(reader.call_args.args[2], catalogs.METADATA)
        foreign = page("two")
        foreign["items"][0]["metadata"]["namespace"] = "foreign"
        private = page("two")
        private["items"][0]["spec"] = {"clusterIP": "ignored"}
        for invalid in (page("two", "2"), page("one"), private, foreign, page("bad/name")):
            with self.assertRaises(ValueError):
                list(fleet._services(roster, Mock(side_effect=[page("one", more=True), invalid])))
        gone = page("one")
        gone["items"][0]["metadata"]["deletionTimestamp"] = "2026-01-01"
        self.assertFalse(next(fleet._services(roster, Mock(return_value=gone))).active)

    def test_scope_has_no_inline_secrets_or_metadata_selected_transport(self):
        for roster in (dict(ROSTER, password="no"), dict(ROSTER, file="../credentials.json"),
                       {"kind": "kubernetes-services", "namespace": "team", "role_label": mesh.LABEL,
                        "source": {"origin": "http://127.0.0.1", "key_env": "DI_PRODUCT_X"}}):
            with self.assertRaises(ValueError):
                mesh.validate(dict(settings(), roster=roster))
        for key, bad in (("clients", "spiffe://staff.example.invalid/../"), ("service_suffix", "*.local"),
                         ("origin", "http://127.0.0.1:9000"), ("dynamic", 1), ("cert_sha256", "a")):
            with self.assertRaises(ValueError):
                mesh.validate_gate(dict(gate(), **{key: bad}))
        cfg = settings()
        cfg["profiles"]["web"]["signal"]["map"]["access"] = "service.privilege"
        with self.assertRaises(ValueError):
            mesh.validate(cfg)

    def test_no_listener_loops_or_unapproved_addresses(self):
        fixed = {"listen": "127.0.0.1", "port": 1234, "local_port": 4321, "mode": "tcp"}
        for changes in ({"local_port": 1234}, {"listen": "bad"}, {"port": 9444}, {"host": "new.example.invalid"}):
            with self.assertRaises(ValueError):
                mesh.bootstrap(gate(False), "/etc/tls", {"app": {**fixed, **changes}})
        for override in ({"socket_dir": "/run/../tmp"}, {"suffix": "not/name", "port": 443, "loopback": False},
                         {"suffix": "backend.example.invalid", "port": 8443, "loopback": True}):
            cfg = settings()
            cfg["discovery"]["plan"]["channels"]["front"] = override
            with self.assertRaises(ValueError):
                mesh_routes.validate(cfg["discovery"], cfg["mesh"])


class Identity(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("grpc") and importlib.util.find_spec("opentelemetry")
                         and importlib.util.find_spec("cryptography") and importlib.util.find_spec("opentelemetry.proto"),
                         "optional mesh and telemetry dependencies")
    def test_standard_wire_messages_and_otel_can_share_one_process(self):
        from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse

        from dynamic_immunity.onboarding import telemetry
        _, api = envoy.dependency()
        # A request encoded with the Envoy v3 API from xds-protos 1.86.0.
        wire = bytes.fromhex("0a520a0d2206636c69656e742a0350454d1209220767617465776179222c122a1203474554"
                             "1a110a06782d75736572120769676e6f72656422082f69676e6f7265642a06706f7274616c62080a06706f7274616c")
        request = api.CheckRequest.FromString(wire)
        request.DiscardUnknownFields()
        self.assertNotIn(b"ignored", request.SerializeToString())
        self.assertEqual(request.attributes.source.principal, "client")
        self.assertEqual(request.attributes.request.http.host, request.attributes.tls_session.sni)
        response = api.CheckResponse()
        response.status.code = 7
        response.denied_response.status.code = 403
        self.assertEqual(response.SerializeToString().hex(), "0a02080712050a03089303")
        partial = ExportTraceServiceResponse.FromString(telemetry.partial("traces", 23, True))
        self.assertEqual(partial.partial_success.rejected_spans, 23)

    def attributes(self, *, principal=ACTOR, host=NAME, server=NAME, mode="http"):
        http = SimpleNamespace(method="GET", host=host, body="", raw_body=b"",
                               headers={"x-forwarded-client-cert": "untrusted", "authorization": "ignored"})
        return SimpleNamespace(source=SimpleNamespace(principal=principal, certificate="mock"),
                               tls_session=SimpleNamespace(sni=NAME), destination=SimpleNamespace(principal=server),
                               request=SimpleNamespace(http=http, HasField=lambda _: mode == "http"))

    def test_only_a_consistent_identity_reaches_the_site(self):
        with patch.object(envoy, "certificate", return_value=(ACTOR, "c"*64)):
            request = envoy.project(self.attributes(host=NAME+":443"), gate(False))
            self.assertEqual(request, {"member": "portal", "mode": "http", "actor": ACTOR})
            self.assertEqual(envoy.project(self.attributes(mode="tcp"), gate(False))["mode"], "tcp")
            for change in ({"principal": "different"}, {"server": "cache.services.example.invalid"},
                           {"host": NAME+":443:80"}, {"host": "other."+NAME}, {"server": "*.services.example.invalid"}):
                with self.assertRaises(ValueError):
                    envoy.project(self.attributes(**change), gate(False))
            self.assertEqual(envoy.project(self.attributes(server="*.services.example.invalid"), gate())["actor"], ACTOR)
            invalid = self.attributes()
            invalid.request.http.raw_body = b"excluded"
            with self.assertRaises(ValueError):
                envoy.project(invalid, gate(False))

    def test_spiffe_prefix_is_exact(self):
        prefix = "spiffe://example.invalid/ns/team/sa/"
        cfg = dict(gate(False), clients=prefix)
        mesh.validate_gate(cfg)
        for value in ("batch", "other/team", "extra//", "../service", "role?query=token"):
            with patch.object(envoy, "certificate", return_value=(prefix+value, "f"*64)):
                attrs = self.attributes(principal=prefix+value)
                if value == "batch":
                    self.assertEqual(envoy.project(attrs, cfg)["actor"], prefix+value)
                else:
                    with self.assertRaises(ValueError):
                        envoy.project(attrs, cfg)


class LiveDirectory(unittest.TestCase):
    def setUp(self):
        self.observer, self.clock = make_engine()
        local, _ = make_engine()
        self.addCleanup(self.observer.store.close)
        self.addCleanup(local.store.close)
        self.clock.now = NOW
        self.root = self.observer.home.parent
        self.path = self.root/"inventory.json"
        self.cfg = settings()
        self.path.write_bytes(canonical({"tenant": "lab", "catalogs": [self.cfg], "forward": "collector.json"}))
        draft = fleet.prepare(self.path, self.root/"collector.json", ["office=front,data"], ["office"])
        names = [draft["identity_env"], *draft["channels"].values(), *draft["sites"]["office"].values(),
                 *draft["guards"]["office"].values(), "DI_NETWORK"]
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in names})
        env.start()
        self.addCleanup(env.stop)
        exchange = self.observer.home/"connections"
        self.router = exchange/"envoy-branch"
        self.central = exchange/"central.jsonl"
        self.rows = [A, B]
        initial = self.poll()
        self.assertEqual((initial["mesh_published"], initial["mesh_http_checked"]), (2, 0))
        self.forward = service.read(self.root/"collector.json")
        grant = self.forward["fleet_sites"]["office"]
        targets = [envoy.TARGET]
        routes = {k: {"catalog": "branch", "targets": targets, "gateway": self.cfg["mesh"]} for k in ("front", "data")}
        options = {"exchange": str(exchange), "source": {"dns_suffix": "example.invalid"},
                   "credentials": draft["guards"]["office"], "routes": routes,
                   "sensors": {SENSOR: {"source": "outside", "channels": ["front", "data"]}}}
        external = {"format": "json", "domain": "network", "zone": "network", "key_env": "DI_NETWORK",
                    "map": {"alert": "network.alert"}}
        cfg = {**grant, "sources": {**grant["sources"], "outside": external}, "identity_env": draft["identity_env"],
               "node": "office", "canary": "pilot", "targets": targets, "fleet_gate": options}
        rule = check_policy({"format": "di.control.v1", "tenant": "lab", "revision": 1, "ttl": 90,
                             "parent": "", "targets": targets, "clauses": [["network.alert", "service.access"]]})
        local.store.put("control_slot", {"current": {"revision": 1}, "high": 1, "healthy": True, "end": NOW})
        for mocked in (patch.object(release, "pins"), patch.object(node.Node, "_check", return_value=rule)):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.site = node.Node(local.store, cfg, self.clock)
        self.gate = managed.Managed(self.site)
        self.assertEqual(self.gate.refresh()["stage"], "ready")

    def poll(self):
        (self.root/"managed.json").write_bytes(canonical(self.rows))
        return inventory.reconcile(self.observer, self.path, require_gates=True)

    def ref(self, member="portal"):
        table = service.read(self.gate.roster)["payload"]["members"]
        return table[catalogs.identifier("lab", "branch", [member])][1]

    def check(self, member="portal", mode="http", actor=ACTOR, cert=GATEWAY, **changes):
        req = {"member": member, "mode": mode, "actor": actor,
               "ref": changes["ref"] if "ref" in changes else self.ref(member)}
        return self.gate.handle(req, "proxy.example.invalid", 0, cert, gateway=True)["decision"]

    def test_generation_is_mandatory_and_role_cannot_change_on_a_stale_route(self):
        old = self.ref()
        self.assertEqual(self.check(), "pass")
        self.gate.refresh()
        self.rows = [dict(A, uid="replacement", role="store"), B]
        result = self.poll()
        self.assertEqual((result["mesh_published"], result["mesh_http_checked"]), (1, 0))
        self.clock.now += 1
        self.assertEqual(self.poll()["mesh_published"], 2)
        self.assertNotEqual(self.ref(), old)
        for args in ({"mode": "http"}, {"mode": "tcp", "ref": old}, {"mode": "tcp", "ref": None}):
            with self.assertRaises(ValueError):
                self.check(**args)
        self.assertEqual(self.check(mode="tcp"), "pass")

    def test_no_rewrite_on_unchanged_inventory_and_no_untrusted_endpoint_in_files(self):
        timestamps = {f: f.stat().st_mtime_ns for f in self.router.iterdir()}
        self.assertEqual(len(timestamps), 3)
        self.poll()
        self.assertEqual(timestamps, {f: f.stat().st_mtime_ns for f in self.router.iterdir()})
        private = (self.router/"cds.json").read_bytes()
        self.assertIn(b"portal.backend.example.invalid", private)
        self.assertIn(b"/run/di-services/warehouse.sock", private)
        self.assertNotIn(b"unreviewed", private)
        self.assertIn(self.ref().encode(), (self.router/"lds.json").read_bytes())
        self.assertNotIn(b"portal", self.gate.roster.read_bytes())

    def test_excess_missing_or_ambiguous_members_are_withdrawn(self):
        ref = self.ref()
        for invalid in ([], [A, A], [dict(A, role="unrecognized")], [dict(A, id="../secret")]):
            self.rows = invalid
            report = self.poll()
            self.assertEqual(report["mesh_published"], 0)
            self.assertEqual(service.read(self.router/"lds.json")["resources"], [])
            with self.assertRaises((KeyError, ValueError)):
                self.check(ref=ref)

    def test_failure_to_publish_cannot_keep_an_old_route_alive(self):
        ref = self.ref()
        self.check()
        self.gate.refresh()
        with patch.object(mesh_routes, "_write", side_effect=OSError):
            result = self.poll()
        self.assertEqual(result["stage"], "attention")
        self.assertEqual(result["mesh_publication_errors"], 1)
        self.assertEqual(result["guards"][0]["eligible"], 0)
        self.assertEqual(result["guards"][0]["recent_checks"], 0)
        self.assertEqual(result["mesh_http_checked"], 0)
        self.assertIn(ref.encode(), (self.router/"lds.json").read_bytes())
        with self.assertRaises((KeyError, ValueError)):
            self.check(ref=ref)
        self.assertEqual(self.poll()["mesh_published"], 2)
        self.assertEqual(self.check(), "pass")

    def test_wrong_gateway_certificate_and_generic_client_cannot_request_a_mesh_grant(self):
        for cert in (SENSOR, "c"*64):
            with self.assertRaises((ValueError, KeyError)):
                self.check(cert=cert)
        for cert in (GATEWAY, "c"*64):
            with self.assertRaises(ValueError):
                self.gate.handle({"tenant": "lab", "node": "office", "channel": "front", "nonce": "4"*64,
                                  "actor": ACTOR, "target": envoy.TARGET, "session": None},
                                 "portal.branch.example.invalid", NOW-10, cert)
        config = dict(self.site.cfg)
        options = deepcopy(config["fleet_gate"])
        options["sensors"][GATEWAY] = options["sensors"].pop(SENSOR)
        with self.assertRaises(ValueError):
            managed._settings({**config, "fleet_gate": options})

    def test_check_every_operation_and_sample_once_across_restart(self):
        self.check()
        self.gate = managed.Managed(self.site)
        self.gate.refresh()
        for _ in range(3):
            self.assertEqual(self.check(), "pass")
        self.gate.refresh()
        result = self.poll()
        item = next(s for s in result["systems"] if "gate" in s)
        self.assertEqual((item["gate"]["checks"], result["mesh_emitted"]), (4, 1))
        self.assertEqual(adapters.verify(self.forward, json.loads(self.central.read_bytes()), NOW)["fact"],
                         "service.access")
        self.assertNotIn(ACTOR.encode(), self.central.read_bytes())
        self.clock.now += 15
        self.poll()
        # The roster and the independent health probe both need renewal during a new sample window.
        slot = self.site.store.get("control_slot")
        self.site.store.put("control_slot", dict(slot, end=self.clock.now))
        self.clock.now += 15
        self.check()
        self.gate.refresh()
        self.assertEqual(self.poll()["mesh_emitted"], 1)
        self.clock.now += 31
        result = inventory.status(self.observer, history=True)
        self.assertEqual((result["mesh_published"], result["mesh_http_checked"]), (0, 0))
        self.assertEqual(result["daily"][0]["mesh_emitted"], 2)

    def test_bad_feedback_is_not_acknowledged_or_reclassified(self):
        self.check()
        self.gate.refresh()
        with patch.object(inventory, "append_frames", side_effect=OSError):
            report = self.poll()
        self.assertEqual(report["mesh_delivery_errors"], 1)
        self.assertNotIn("mesh_ack", service.read(self.gate.roster)["payload"])
        self.gate.refresh()
        self.assertEqual(self.poll()["mesh_emitted"], 1)
        self.gate.refresh()
        self.assertEqual(self.poll()["mesh_emitted"], 0)
        self.assertEqual(len(self.central.read_bytes().splitlines()), 1)
