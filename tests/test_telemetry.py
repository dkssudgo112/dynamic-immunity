"""Multi-signal enrollment, receiver isolation and preservation of existing Collector routes."""
import argparse
import copy
import importlib.util
import io
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import model
from dynamic_immunity.onboarding import catalogs, collector, inventory, receiver, telemetry

NOW = 1700000000
PEER = "one.group.invalid"
ATTRS = {"service.name": "private-product", "service.namespace": "private-team"}
GROUP = {"id": "apps", "kind": "telemetry", "source": {"dns_suffix": "group.invalid"}}


def attributes(values):
    return {"attributes": [{"key": k, "value": {"stringValue": v}} for k, v in values.items()]}


def payload(signal, stamp=NOW, attrs=None, error=False):
    nanos = str(stamp * 10**9)
    resource = attributes(ATTRS if attrs is None else attrs)
    if signal == "traces":
        value = {"startTimeUnixNano": nanos, "endTimeUnixNano": nanos, "name": "private-body",
                 "traceId": "a"*32, "spanId": "b"*16, "status": {"code": 2 if error else 1}}
        return {"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": [value]}]}]}
    if signal == "logs":
        value = {"timeUnixNano": nanos, "body": {"stringValue": "private-body"}, "severityNumber": 17 if error else 9}
        return {"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": [value]}]}]}
    metric = {"name": "private-metric", "gauge": {"dataPoints": [{"timeUnixNano": nanos, "asInt": "12897531"}]}}
    return {"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"metrics": [metric]}]}]}


class Signals(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = NOW
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent.resolve()
        self.manifest = self.root / "inventory.json"
        self.settings = copy.deepcopy(GROUP)
        self.key = telemetry.identity("office", "apps", PEER, ATTRS, False)[0]
        self.start()

    def start(self, **options):
        self.settings.update(options)
        self.manifest.write_bytes(model.canonical({"tenant": "office", "catalogs": [self.settings]}))
        binding = catalogs.source_binding(self.root, "office", self.settings)
        self.queue = receiver.Queue(self.engine, "office", self.settings, binding)

    def send(self, signal, peer=PEER, **kw):
        return self.queue.accept(peer, model.canonical(payload(signal, **kw)), signal)

    def poll(self, **kw):
        report = inventory.reconcile(self.engine, self.manifest, listeners={"apps": self.queue}, **kw)
        stored = str([tuple(row) for table in ("kv", "incoming_events")
                      for row in self.engine.store._all("SELECT * FROM " + table)])
        for value in ("private-product", "private-team", "private-body", "private-metric", PEER,
                      "12897531", "a"*32, "b"*16):
            self.assertNotIn(value, stored)
            self.assertNotIn(value, str(report))
        return report

    def test_join_and_loss_of_one_signal_survives_a_restart(self):
        self.start(required=["metrics", "logs", "traces"], max_age=60)
        self.send("logs")
        self.send("metrics")
        first = self.poll()
        self.assertEqual(first["telemetry_gaps"], 1)
        self.assertEqual(first["systems"][0]["telemetry"]["missing"], ["traces"])
        self.assertFalse(first["catalogs"][0]["receiver"]["pending"])
        self.clock.now += 10
        self.send("traces", stamp=NOW + 10)
        self.start()
        report = self.poll()
        member, = report["systems"]
        self.assertEqual(member["id"], self.key)
        self.assertEqual(report["observing"], 1)
        self.assertEqual(report["expires"], NOW + 60)
        self.assertEqual(report["recent_gate_checks"], 0)
        self.assertEqual(self.poll(require_gates=True)["stages"], {"gate_unverified": 1})
        self.assertEqual(self.send("logs")["duplicates"], 1)
        self.assertEqual(self.poll()["systems"][0]["telemetry"]["signals"]["logs"]["received"], 1)
        self.clock.now += 50
        self.assertFalse(inventory.status(self.engine)["telemetry_metrics"])
        self.send("metrics", stamp=NOW + 60)
        report = self.poll()
        self.assertEqual(report["systems"][0]["telemetry"]["missing"], ["logs"])
        self.send("logs", stamp=NOW + 60)
        self.assertEqual(self.poll()["stage"], "connected")
        self.clock.now += 60
        self.assertEqual(self.poll()["stages"], {"stale": 1})

    def test_alert_threshold_late_ordering_and_freshness(self):
        self.start(error_limit=2)
        box = Mock()
        self.send("logs", error=True)
        self.send("traces", stamp=NOW-10, error=True)
        self.send("traces", error=True)
        self.assertEqual(self.poll(outbox=box)["telemetry_errors"], 1)
        self.assertTrue(box.notify.called)
        self.clock.now += 50
        report = self.poll()
        self.assertEqual(report["systems"][0]["telemetry"]["errors_60s"], 2)
        self.assertEqual(report["expires"], NOW+60)
        self.clock.now += 10
        self.send("logs", stamp=NOW-30)
        result = self.poll()
        self.assertEqual(result["telemetry_errors"], 0)
        self.assertEqual(result["systems"][0]["telemetry"]["signals"]["logs"]["last"], NOW)
        self.assertEqual(inventory.status(self.engine, history=True)["daily"][0]["telemetry_errors"], 2)
        self.start(error_limit=1, max_age=100)
        self.assertEqual(self.poll()["systems"][0]["telemetry"]["signals"]["logs"]["received"], 2)

    def test_expected_workload_not_silent_before_first_metric(self):
        self.start(bindings={self.key: {"domain": "database", "required": ["metrics"]}})
        missing = self.poll()
        self.assertEqual(missing["telemetry_gaps"], 1)
        self.assertEqual(missing["reachable"], 0)
        self.send("metrics")
        result = self.poll()
        self.assertEqual(result["catalog_metrics"], 1)
        self.assertEqual(result["systems"][0]["domain"], "database")
        self.assertEqual(result["catalog_events"], 0)

    def test_partial_rejection_is_per_resource_and_reports_dropped_record_count(self):
        for signal, field in (("logs", "rejectedLogRecords"), ("metrics", "rejectedDataPoints"),
                              ("traces", "rejectedSpans")):
            packet = payload(signal)
            key, = packet.keys()
            missing = payload(signal, attrs={})[key][0]
            packet[key].extend([missing, missing])
            result = self.queue.accept(PEER, model.canonical(packet), signal)
            self.assertEqual(result, {"accepted": 1, "duplicates": 0, "rejected": 2})
            self.assertEqual(json.loads(telemetry.partial(signal, 2, False))["partialSuccess"][field], "2")
        self.assertEqual(self.poll()["systems"][0]["records"], 3)
        self.assertEqual(self.queue.counts["rejected"], 6)

    def test_fail_closed_when_unknown_or_stale_without_acceptable_data(self):
        for signal in telemetry.SIGNALS:
            for invalid in ({"attrs": {}}, {"stamp": NOW-300}, {"stamp": NOW+6},
                            {"attrs": {"service.name": "unknown_service:python"}}):
                with self.assertRaises(model.Refused):
                    self.send(signal, **invalid)
            with self.assertRaises(model.Refused):
                self.queue.accept(PEER, model.canonical(payload(signal)), "events")
        with self.assertRaises(model.Refused):
            self.queue.accept(PEER, model.canonical(payload("traces")), "logs")
        with self.assertRaises(model.Refused):
            self.send("metrics", peer="other.invalid")
        self.assertFalse(self.poll()["total"])

    def test_identity_scopes_are_separate_and_command_does_not_disclose_peer(self):
        names = (ATTRS, dict(ATTRS, **{"deployment.environment.name": "two"}),
                 dict(ATTRS, **{"service.namespace": "other"}), {"host.name": "private-product"},
                 {"service.name": "unknown_service", "k8s.pod.uid": "private-product"})
        for attrs in names:
            self.send("metrics", attrs=attrs)
        self.send("metrics", peer="two.group.invalid")
        self.assertEqual(self.poll()["observing"], 6)
        answer = collector.member("office", "apps", {"peer": PEER, "attributes": ATTRS}, False)
        self.assertEqual(answer, {"id": self.key, "identity": "service.name"})
        self.start(instances=True)
        with self.assertRaises(model.Refused):
            self.send("metrics")
        for instance in ("a", "b"):
            self.send("logs", attrs=dict(ATTRS, **{"service.instance.id": instance}))
        self.assertEqual(self.poll()["total"], 2)

    def test_capacity_rollback_and_failed_ack_does_not_inflate_counters(self):
        self.start(member_limit=1)
        packet = payload("logs")
        packet["resourceLogs"] += payload("logs", attrs={"service.name": "different"})["resourceLogs"]
        with self.assertRaises(receiver.Busy):
            self.queue.accept(PEER, model.canonical(packet), "logs")
        self.assertFalse(self.poll()["total"])
        self.send("logs")
        with patch.object(self.queue, "finish", side_effect=OSError), self.assertRaises(OSError):
            self.poll()
        self.start()
        self.assertEqual(self.poll()["systems"][0]["telemetry"]["signals"]["logs"]["received"], 1)
        self.assertEqual(self.send("logs")["duplicates"], 1)
        self.assertEqual(self.poll()["systems"][0]["records"], 0)

    def test_metric_shapes_and_staleness_markers(self):
        packet = payload("metrics")
        metrics = packet["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        point = {"timeUnixNano": str(NOW * 10**9)}
        for key in ("sum", "histogram", "exponentialHistogram", "summary"):
            value = dict(point, asDouble=1.25) if key == "sum" else dict(point, count="4")
            metrics.append({"name": "private-metric", key: {"dataPoints": [value]}})
        metrics.append({"name": "removed", "sum": {"dataPoints": [dict(point, flags=1)]}})
        self.queue.accept(PEER, model.canonical(packet), "metrics")
        self.assertEqual(self.poll()["systems"][0]["records"], 5)

    def test_untrusted_names_cannot_supply_policy_or_expand_authority(self):
        for key, value in (("required", ["traces", "traces"]), ("codes", ["risk"]),
                           ("bindings", {self.key: {"monitor": {}}}), ("error_limit", -1)):
            with self.assertRaises(model.Refused):
                self.start(**{key: value})
            self.settings.pop(key)
        with patch.dict(sys.modules, {"google.protobuf.json_format": None}), self.assertRaises(telemetry.Unsupported):
            self.queue.accept(PEER, b"bad", "metrics", telemetry.PROTO)
        with self.assertRaises(telemetry.Unsupported):
            self.queue.accept(PEER, b"bad", "metrics", "application/xml")

    def test_verified_gate_requires_trusted_scope_and_fresh_operation_receipt(self):
        monitor = {"node": "site", "key_env": "DI_MONITOR_APP", "contract": "c" * 64, "port": 9900}
        self.start(bindings={self.key: {"domain": "service", "monitor": monitor}})
        with patch.object(inventory, "_monitor") as read:
            self.assertEqual(self.poll()["stages"], {"telemetry_gap": 1})
            read.assert_not_called()
            self.send("logs")
            read.return_value = {"health_at": NOW, "recent_checks": False}
            self.assertEqual(self.poll()["stages"], {"awaiting_checks": 1})
            read.assert_called_once_with(monitor, "office", self.key, "service", NOW)
            read.return_value["recent_checks"] = True
            self.assertEqual(self.poll(require_gates=True)["stage"], "connected")
            read.side_effect = ConnectionError
            self.assertEqual(self.poll()["stages"], {"gate_unverified": 1})

    def test_retirement_only_reclaims_unbound_ephemeral_resources(self):
        self.start(member_limit=2, retire_after=301, bindings={self.key: {"required": ["logs"]}})
        self.send("logs")
        self.send("logs", attrs={"service.name": "job"})
        self.assertEqual(self.poll()["observing"], 2)
        with self.assertRaises(receiver.Busy):
            self.send("logs", attrs={"service.name": "new-job"})
        self.clock.now += 301
        current = self.poll()
        self.assertEqual(current["total"], 1)
        self.assertEqual(current["systems"][0]["id"], self.key)
        self.assertEqual(current["systems"][0]["stage"], "stale")
        self.send("logs", attrs={"service.name": "new-job"}, stamp=NOW+301)
        self.assertEqual(self.poll()["total"], 2)

    def test_deferred_queue_retains_one_marker_per_wire_batch(self):
        packet = payload("logs")
        packet["resourceLogs"] += payload("logs", attrs={"service.name": "different"})["resourceLogs"]
        self.queue.accept(PEER, model.canonical(packet), "logs")
        with patch.object(receiver, "MAX_ROWS", 1):
            self.assertEqual(self.poll()["stage"], "draining")
        self.assertEqual(self.poll()["stage"], "connected")
        self.assertEqual(len(self.engine.store._all("SELECT ts FROM telemetry_receipts")), 1)
        self.assertFalse(self.engine.store._all("SELECT member FROM incoming_events"))
        self.assertEqual(self.queue.accept(PEER, model.canonical(packet), "logs")["duplicates"], 2)


class Setup(unittest.TestCase):
    def setUp(self):
        self.engine, _ = make_engine()
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent.resolve()
        self.base = self.root / "config.yaml"
        self.target = self.root / "draft"
        self.input = {"exporters": {"file": {"path": "private-destination"},
                                    "otlp_http": {"headers": {"secret": "private-token"}}},
                      "receivers": {"otlp": {"endpoint": "https://unused.invalid"}},
                      "service": {"pipelines": {
                          "logs/private": {"receivers": ["otlp"], "exporters": ["file", "otlp_http"]},
                          "metrics": {"receivers": ["otlp"], "exporters": ["file"]}}}}
        self.base.write_bytes(model.canonical(self.input))

    def prepare(self, *flags):
        cli = argparse.ArgumentParser()
        group = cli.add_subparsers()
        def add(verb, desc, *params):
            sub = group.add_parser(verb)
            for key in params:
                sub.add_argument(key)
            return sub
        collector.register(add)
        return collector.prepare(cli.parse_args(["telemetry-config", "office", "apps", str(self.target),
                                                "--endpoint", "https://observer.example.invalid:9443",
                                                "--peer", PEER, *flags]))

    def test_offline_draft_and_immutable_existing_outputs(self):
        report = self.prepare("--nginx", "web=9080", "--redis", "archive=6379", "--host", "desktop")
        self.assertEqual(report["expected_members"], 3)
        self.assertFalse(report["active"])
        self.assertEqual(collector.check(self.target, None)["stage"], "unchanged")
        hub = self.target / "observer/inventory.json"
        cfg = json.loads(hub.read_bytes())["catalogs"][0]
        self.assertEqual(cfg["source"]["peers"], [PEER])
        if os.name == "posix":
            self.assertEqual(hub.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            self.prepare()
        hub.write_bytes(b"{}")
        with self.assertRaises(model.Refused):
            collector.check(self.target, None)

    def interactive(self, rows, expected):
        stdin, stdout, stderr = io.StringIO("\n".join(rows) + "\n"), io.StringIO(), io.StringIO()
        with patch.object(stdin, "isatty", return_value=True), patch("sys.stdin", stdin), \
                patch("sys.stdout", stdout), patch("sys.stderr", stderr):
            self.assertEqual(cli.main(["--home", str(self.root/"wizard"), "onboard"]), expected)
        self.assertNotIn("private-token", stdout.getvalue() + stderr.getvalue())
        return json.loads(stdout.getvalue())

    def test_interactive_routes_require_confirmation_before_files_or_api_calls(self):
        options = ["2", "office", "", str(self.target), "https://observer.example.invalid:9443", "", PEER,
                   "", "node", "web=8888", ""]
        self.interactive([*options, "no"], 2)
        self.assertFalse(self.target.exists())
        result = self.interactive([*options, "yes"], 0)
        self.assertFalse(result["active"])
        self.assertEqual(result["expected_members"], 2)
        with patch("dynamic_immunity.onboarding.backups.draft") as draft:
            self.interactive(["5", "office", "", "source.json", "target.json", "managed", "", "no"], 2)
            draft.assert_not_called()

    def test_interactive_overlay_and_inventory_do_not_require_training(self):
        result = self.interactive(["3", "office", "apps", str(self.target), "https://127.0.0.1:9480",
                                   "", PEER, "", str(self.base), "metrics", "yes"], 0)
        self.assertEqual(result["mode"], "overlay")
        directory = self.root / "exports"
        directory.mkdir()
        import time
        (directory / "app.json").write_bytes(model.canonical({"time": int(time.time()), "event": "read", "actor": "a"}))
        report = self.interactive(["6", "office", str(directory), "yes"], 0)
        self.assertEqual(report["observing"], 1)

    @unittest.skipUnless(importlib.util.find_spec("opentelemetry"), "optional OTLP Protobuf support")
    def test_partial_success_serializes_standard_protobuf(self):
        try:
            from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
        except ImportError:
            self.skipTest("opentelemetry-proto missing")
        result = ExportTraceServiceResponse.FromString(telemetry.partial("traces", 23, True))
        self.assertEqual(result.partial_success.rejected_spans, 23)

    def test_select_preserves_previous_exporters_without_copying_config_or_secrets(self):
        report = self.prepare("--attach", str(self.base), "--pipeline", "logs/private")
        self.assertTrue(collector.check(self.target, self.base)["base_checked"])
        self.assertEqual(report["pipelines"], 1)
        overlay = self.target / "collector/collector.yaml"
        packet = json.loads(overlay.read_bytes())
        self.assertEqual(packet["service"]["pipelines"], {
            "logs/private": {"exporters": ["file", "otlp_http", collector.EXPORTER]}})
        self.assertNotIn("private-token", overlay.read_text())
        self.assertNotIn("private-destination", overlay.read_text())
        self.assertNotIn("unused.invalid", overlay.read_text())
        self.assertEqual(self.base.read_bytes(), model.canonical(self.input))
        self.base.write_bytes(b"{}")
        with self.assertRaises(model.Refused):
            collector.check(self.target, self.base)

    def test_overlay_explicit_scope_and_loopback_endpoints(self):
        args = ("--attach", str(self.base))
        for flags in (args, (*args, "--pipeline", "unknown"), (*args, "--all-pipelines", "--host", "foo"),
                      ("--nginx", "host=https://other.invalid"), ("--redis", "db=4317"), ("--member-limit", "0"),
                      ("--endpoint", "http://127.0.0.1:8888"), ("--endpoint", "https://user@other.invalid"),
                      ("--host", "box", "--nginx", "box=4321")):
            with self.assertRaises(model.Refused):
                self.prepare(*flags)
            self.assertFalse(self.target.exists())
        report = self.prepare(*args, "--all-pipelines")
        self.assertEqual(report["pipelines"], 2)

    def test_dynamic_or_ambiguous_destination_is_rejected(self):
        for value in (["\u0024{env:EXPORTER}"], ["file", collector.EXPORTER], "not-a-list", []):
            self.input["service"]["pipelines"]["metrics"]["exporters"] = value
            self.base.write_bytes(model.canonical(self.input))
            with self.assertRaises(model.Refused):
                self.prepare("--attach", str(self.base), "--all-pipelines")

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "optional YAML support")
    def test_static_yaml_rejects_aliases_duplicate_keys_and_never_resolves_substitutions(self):
        for raw in (b"a: 1\na: 2\n", b"a: &a [x]\nb: *a\n", b"root: [broken\n"):
            with self.assertRaises(model.Refused):
                collector._config(raw)
        self.base.write_text("exporters:\n  file:\n    path: \u0024{env:USER}\nservice:\n  pipelines:\n"
                             "    logs:\n      receivers: [otlp]\n      exporters: [file]\n")
        with patch.dict(os.environ, USER="private-person"):
            self.prepare("--attach", str(self.base), "--all-pipelines")
        self.assertNotIn("private-person", (self.target / "collector/collector.yaml").read_text())

    def test_missing_yaml_support_is_explicit_and_json_remains_available(self):
        with patch.dict(sys.modules, {"yaml": None}):
            with self.assertRaises(model.Refused):
                collector._config(b"service: {}")
            self.assertEqual(collector._config(model.canonical(self.input)), self.input)
