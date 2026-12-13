"""Typed multi-member feeds, inventory fidelity, admission evidence and failure isolation."""
import io
import json
import os
import secrets
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import client, model
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.onboarding import admission, catalogs, inventory, sources

NOW = 1700000200
KUBE = {"id": "cluster", "kind": "kubernetes", "namespace": "office",
        "source": {"origin": "https://cluster.invalid", "key_env": "DI_PRODUCT_READ"}}


def kube_page(names, version="3", cursor=""):
    return {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList",
            "metadata": {"resourceVersion": version, "continue": cursor},
            "items": [{"metadata": {"namespace": "office", "name": name, "uid": uid}} for name, uid in names]}


def otlp(service, timestamp=NOW):
    return {"resourceLogs": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": service}},
        {"key": "service.namespace", "value": {"stringValue": "payments"}}]},
        "scopeLogs": [{"logRecords": [{"timeUnixNano": str(timestamp * 10**9), "eventName": "task",
                                       "body": {"stringValue": "raw-private-message"}}]}]}]}


class Catalogs(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.clock.now = NOW
        self.root = self.engine.home.parent / "inputs"
        self.root.mkdir()
        self.manifest = self.root / "systems.json"
        self.row = {"event": "task", "actor": "private-account", "time": NOW, "client": "private-app"}
        self.group = {"id": "org", "kind": "records", "source": {"file": "audit.json"}, "group_by": "/client"}
        self.put("audit.json", [self.row])

    def put(self, path, data):
        (self.root / path).write_bytes(model.canonical(data))

    def read(self, *groups, systems=None, **kwargs):
        data = {"tenant": "lab", "catalogs": groups}
        if systems is not None:
            data["systems"] = systems
        self.put("systems.json", data)
        result = inventory.reconcile(self.engine, self.manifest, **kwargs)
        saved = str([row["value"] for row in self.engine.store._all("SELECT value FROM kv")])
        for secret in ("raw-private-message", "private-account", "private-app", "cluster.invalid"):
            self.assertNotIn(secret, saved)
            self.assertNotIn(secret, json.dumps(result))
        return result

    def test_shared_log_roster_unknown_missing_and_new(self):
        group = dict(self.group, roster={"file": "cmdb.csv", "group_by": "/ref"})
        (self.root / "cmdb.csv").write_text("ref\nprivate-app\nsecond\n")
        first = self.read(group)
        self.assertEqual(first["stages"], {"waiting_for_events": 1, "observing": 1})
        self.put("audit.json", [self.row, dict(self.row, client="second"), dict(self.row, client="unlisted")])
        second = self.read(group)
        self.assertEqual(second["catalog_events"], 2)
        self.assertEqual(second["catalog_errors"], 1)
        self.assertEqual(second["total"], 2)
        self.assertEqual(second["stage"], "attention")
        self.put("audit.json", [self.row])
        (self.root / "cmdb.csv").write_text("ref\nprivate-app\n")
        self.assertEqual(self.read(group)["removed"], [catalogs.identifier("lab", "org", ["second"])])

    def test_retired_member_can_return_without_disabling_other_sources(self):
        key = catalogs.identifier("lab", "org", ["private-app"])
        cfg = {"tenant": "lab", "audience": "central", "identity_env": "DI_ID", "sources": {
            key: {"format": "json", "domain": "web", "zone": "one", "key_env": "DI_WEB",
                  "map": {"task": "web.anomaly"}}}}
        self.put("forward.json", cfg)
        self.put("systems.json", {"tenant": "lab", "catalogs": [self.group], "forward": "forward.json"})
        self.put("audit.json", [dict(self.row, client="other")])
        first = inventory.reconcile(self.engine, self.manifest)
        self.assertEqual(first["observing"], 1)
        self.put("audit.json", [self.row])
        with patch.dict(os.environ, {"DI_ID": secrets.token_hex(32), "DI_WEB": secrets.token_hex(32)}):
            second = inventory.reconcile(self.engine, self.manifest)
            self.assertEqual(second["systems"][0]["emitted"], 1)
        self.put("audit.json", [dict(self.row, client="other")])
        third = inventory.reconcile(self.engine, self.manifest)
        self.assertEqual(third["removed"], [key])

    def test_feed_failure_cannot_remove_assets_or_stop_static_collection(self):
        self.put("other.json", self.row)
        app = [{"id": "static", "source": {"file": "other.json"}}]
        self.assertEqual(self.read(self.group, systems=app)["observing"], 2)
        (self.root / "audit.json").unlink()
        report = self.read(self.group, systems=app)
        self.assertEqual(report["stages"], {"catalog_error": 1, "observing": 1})
        self.assertEqual(report["removed"], [])
        self.put("audit.json", [self.row])
        self.assertEqual(self.read(self.group, systems=app)["stage"], "connected")
        self.assertEqual(self.read(self.group, systems=app, require_gates=True)["attention"], 2)

    def test_unknown_shared_service_is_auto_enrolled_with_only_explicit_reviewed_cases(self):
        reviewed = self.root.parent / "review"
        reviewed.mkdir()
        system = catalogs.identifier("lab", "org", ["private-app"])
        (reviewed / (system + ".json")).write_bytes(model.canonical(panel("train")))
        self.put("audit.json", [dict(r["event"], client="private-app") for r in panel("independent")])
        report = self.read(self.group, reviewed=reviewed)
        item, = report["systems"]
        self.assertEqual(item["stage"], "observing", item)
        self.assertEqual(item["format"], "generated")
        self.assertEqual(item["shadow"]["would_deny"], 12)
        self.assertEqual(report["recent_gate_checks"], 0)

    def test_otlp_append_only_replay_recovery_and_secret_elision(self):
        group = {"id": "apps", "kind": "otlp", "source": {"file": "otel.jsonl"}}
        file = self.root / "otel.jsonl"
        file.write_bytes(model.canonical(otlp("private-app")) + b"\n")
        with patch.object(sources, "request", side_effect=AssertionError):
            first = self.read(group)
            self.assertEqual(first["systems"][0]["id"], catalogs.identifier("lab", "apps", ["payments", "private-app"]))
            with file.open("ab") as f:
                f.write(b"bad\n" + model.canonical(otlp("https://other.invalid/test")) + b"\n")
            second = self.read(group)
            self.assertEqual(second["stages"], {"observing": 1, "idle": 1})
            self.assertEqual(second["catalogs"][0]["rejected"], 1)
            self.assertEqual(self.read(group)["stages"], {"idle": 2})
            self.clock.now += 301
            self.assertEqual(self.read(group)["stages"], {"stale": 2})

    def test_jenkins_last_completed_ignores_embedded_addresses(self):
        job = {"name": "private-app", "url": "https://other.invalid/", "lastCompletedBuild": {
            "timestamp": NOW * 1000, "fullDisplayName": "private-app", "number": 12,
            "result": "SUCCESS", "actions": []}}
        group = {"id": "jobs", "kind": "jenkins", "source": {"origin": "https://jenkins.invalid"}}
        with patch.object(sources, "request", return_value={"jobs": [job, {"name": "not-built"}]}) as read:
            report = self.read(group)
        self.assertEqual(report["stages"], {"observing": 1, "waiting_for_events": 1})
        self.assertEqual(read.call_count, 1)
        self.assertEqual(read.call_args.args[0].hostname, "jenkins.invalid")
        self.assertNotIn("other.invalid", read.call_args.args[1])

    def test_kubernetes_metadata_only_pages_cannot_exaggerate_coverage_or_follow_urls(self):
        a = kube_page([("one", "uid1")], cursor="https://other.invalid")
        b = kube_page([("two", "uid2")])
        with patch.object(sources, "request", side_effect=[a, b]) as reader:
            report = self.read(KUBE)
        self.assertEqual((report["total"], report["listed"], report["observing"]), (2, 2, 0))
        self.assertEqual(report["stage"], "attention")
        for call in reader.call_args_list:
            self.assertEqual(call.args[0].hostname, "cluster.invalid")
            self.assertTrue(call.args[1].startswith("/api/v1/namespaces/office/pods?"))
            self.assertEqual(call.kwargs["accept"], catalogs.METADATA)
        for last in (kube_page([], version="4"), kube_page([], cursor="https://other.invalid"), OSError()):
            with patch.object(sources, "request", side_effect=[a, last]):
                report = self.read(KUBE)
            self.assertEqual(report["stages"], {"catalog_error": 2})
            self.assertEqual(report["removed"], [])
        with patch.object(sources, "request", return_value=b):
            self.assertEqual(len(self.read(KUBE)["removed"]), 1)

    def test_refuse_wrong_namespace_and_full_kubernetes_payload(self):
        for item in ({"status": {}}, {"metadata": {"namespace": "other", "name": "one", "uid": "u"}}):
            page = kube_page([("one", "uid")])
            page["items"][0].update(item)
            with patch.object(sources, "request", return_value=page):
                self.assertEqual(self.read(KUBE)["catalog_errors"], 1)
        with patch.object(sources, "request", side_effect=AssertionError):
            self.assertEqual(self.read(dict(KUBE, namespace="../other"))["catalog_errors"], 1)

    def test_monitor_and_object_receipt_must_match_same_uid_revision_and_contract(self):
        hook = admission.webhook_id("lab", "cluster", "office") + ".dynamic-immunity.local/"
        event = {"apiVersion": "audit.k8s.io/v1", "verb": "create", "stage": "ResponseComplete",
                 "responseStatus": {"code": 201}, "objectRef": {"resource": "pods", "name": "app",
                 "namespace": "office"}, "annotations": {hook+"object": model.digest("uid"), hook+"result": "pass",
                 hook+"contract": "a"*64, hook+"revision": "1"}, "auditID": "one",
                 "stageTimestamp": NOW, "user": {"username": "private-account"}}
        log = self.root / "events.jsonl"
        log.write_bytes(model.canonical(event) + b"\n")
        gate = {"system": "cluster", "node": "office", "key_env": "DI_MONITOR_KUBE", "port": 9999,
                "contract": "a"*64}
        cfg = dict(KUBE, audit=log.name, admission=gate)
        telemetry = {"health_at": NOW, "recent_checks": True, "revision": 1}
        with patch.object(sources, "request", return_value=kube_page([("app", "uid")])) as reader, \
                patch.object(inventory, "_monitor", return_value=telemetry):
            self.assertEqual(self.read(cfg, require_gates=True)["recent_gate_checks"], 1)
            telemetry["revision"] = 2
            self.assertEqual(self.read(cfg)["stages"], {"gate_unverified": 1})
            telemetry["revision"] = 1
            reader.return_value = kube_page([("app", "different")])
            self.assertEqual(self.read(cfg)["stages"], {"listed": 1})
            bad = dict(event, annotations={**event["annotations"], hook+"contract": "b"*64,
                                          hook+"object": model.digest("different")})
            with log.open("ab") as f:
                f.write(model.canonical(bad) + b"\n")
            self.assertEqual(self.read(cfg)["recent_gate_checks"], 0)

    def test_azure_host_pool_health_and_continuation_scope(self):
        group = {"id": "pool", "kind": "azure-vdi", "subscription": "00000000-0000-0000-0000-000000000000",
                 "resource_group": "lab", "pool": "office",
                 "source": {"origin": "https://management.azure.com", "key_env": "DI_PRODUCT_AZURE"}}
        item = {"name": "office/host1.example.invalid", "properties": {
            "status": "Available", "lastHeartBeat": "2023-11-14T22:16:40.1234567Z"}}
        response = {"value": [item, {"name": "office/host2", "properties": {"status": "Unknown"}}]}
        with patch.object(sources, "request", return_value=response) as reader:
            report = self.read(group)
            self.assertEqual(report["stages"], {"observing": 1, "listed": 1})
            self.assertEqual(report["catalog_metrics"], 1)
            self.assertEqual(report["catalog_events"], 0)
            self.assertIn("/hostPools/office/sessionHosts?api-version=2024-04-03", reader.call_args.args[1])
        response["nextLink"] = "https://other.invalid/page"
        with patch.object(sources, "request", return_value=response) as reader:
            self.assertEqual(self.read(group)["stages"], {"catalog_error": 2})
            reader.assert_called_once()
        self.clock.now += 400
        with patch.object(sources, "request", return_value={"value": [item]}):
            self.assertEqual(self.read(group)["stages"], {"stale": 1})

    def test_prometheus_timestamp_and_down_status_come_from_same_job(self):
        group = {"id": "metrics", "kind": "prometheus", "job": "internal", "source": {"origin": "https://m.invalid"}}
        def response(value):
            return {"status": "success", "data": {"resultType": "vector", "result": [
                {"metric": {"job": "internal", "instance": "host"}, "value": [NOW, str(value)]}]}}
        for health, at, expected in ((1, NOW, "observing"), (1, NOW-500, "stale"), (0, NOW, "target_down")):
            with patch.object(sources, "request", side_effect=[response(health), response(at)]):
                self.assertEqual(self.read(group)["stages"], {expected: 1})
        with patch.object(sources, "request", side_effect=AssertionError):
            self.assertEqual(self.read(dict(group, job="not a valid job"))["catalog_errors"], 1)

    def test_vcenter_session_header_is_not_sent_elsewhere_and_govc_requires_pin(self):
        group = {"id": "vm", "kind": "vcenter",
                 "source": {"origin": "https://vm.invalid", "key_env": "DI_PRODUCT_VM"}}
        key = secrets.token_hex(32)
        connection = Mock()
        response = Mock(status=200)
        response.getheader.return_value = "application/json"
        response.read.return_value = model.canonical([{"vm": "vm-1", "power_state": "POWERED_ON"}])
        connection.getresponse.return_value = Mock(__enter__=Mock(return_value=response), __exit__=Mock())
        with patch.dict(os.environ, {"DI_PRODUCT_VM": key}), patch.object(sources, "HTTPSConnection",
                                                                       return_value=connection):
            self.assertEqual(self.read(group)["catalog_metrics"], 1)
            headers = connection.request.call_args.kwargs["headers"]
            self.assertEqual(headers["vmware-api-session-id"], key)
            self.assertNotIn("Authorization", headers)
            self.assertEqual(connection.request.call_args.args, ("GET", "/api/vcenter/vm"))
        govc = self.root / "govc"
        govc.write_bytes(b"inert")
        self.put("ca.pem", {})
        adapter = dict(group, kind="govc", folder="/lab/vm",
                       source=dict(group["source"], ca="ca.pem", username_env="DI_PRODUCT_USER"))
        with patch("subprocess.run", side_effect=AssertionError), patch.dict(os.environ, {
                "DI_GOVC_BIN": str(govc), "DI_GOVC_SHA256": "0"*64}):
            self.assertEqual(self.read(adapter)["catalog_errors"], 1)

    def test_member_names_are_data_and_duplicate_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            self.read(self.group, self.group)
        key = catalogs.identifier("lab", "org", ["private-app"])
        with self.assertRaises(ValueError):
            self.read(self.group, systems=[{"id": key, "source": {"file": "audit.json"}}])
        stdin = Mock(buffer=io.BytesIO(b'["private-app"]'))
        with patch("sys.stdin", stdin), redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(cli.main(["onboard", "member-id", "lab", "org"]), 0)
        self.assertEqual(json.loads(stdout.getvalue())["id"], key)


class Admission(unittest.TestCase):
    def setUp(self):
        self.product = Mock(binding={"contract": "a"*64})
        self.product.admit_pod.return_value = 7
        self.spec = {"containers": [{"image": "registry.invalid/name@sha256:" + "a"*64,
                                     "securityContext": {"readOnlyRootFilesystem": True}}],
                     "securityContext": {"runAsNonRoot": True}}
        self.request = {"kind": admission.POD, "resource": admission.RESOURCE, "uid": "request1",
                        "namespace": "office", "userInfo": {"username": "member"}, "operation": "CREATE",
                        "object": {"kind": "Pod", "apiVersion": "v1", "spec": self.spec,
                                   "metadata": {"namespace": "office", "uid": "object1"}}}

    def evaluate(self):
        packet = {"apiVersion": admission.API, "kind": "AdmissionReview", "request": self.request}
        return admission.evaluate(packet, "office", self.product)["response"]

    def test_projection_all_containers_and_receipt(self):
        answer = self.evaluate()
        self.assertEqual(answer["uid"], "request1")
        self.assertTrue(answer["allowed"])
        self.assertEqual(answer["auditAnnotations"]["revision"], "7")
        self.assertEqual(answer["auditAnnotations"]["object"], model.digest("object1"))
        self.product.admit_pod.assert_called_once_with(
            "member", {"pinned": True, "readOnly": True, "nonRoot": True}, dry_run=False)
        self.spec["initContainers"] = [{"image": "registry.invalid/name:trial",
                                        "securityContext": {"runAsNonRoot": False}}]
        self.request["dryRun"] = True
        self.assertNotIn("auditAnnotations", self.evaluate())
        self.product.admit_pod.assert_called_with(
            "member", {"pinned": False, "readOnly": False, "nonRoot": False}, dry_run=True)

    def test_review_scope_invalid_actor_and_missing_site_refuse(self):
        for key, value in (("operation", "DELETE"), ("namespace", "other"), ("userInfo", {}),
                           ("subResource", "status"), ("resource", {"resource": "services"})):
            with patch.dict(self.request, {key: value}):
                self.assertFalse(self.evaluate()["allowed"])
        self.product.admit_pod.assert_not_called()
        for value in (None, True, False, 0):
            self.product.admit_pod.return_value = value
            self.assertFalse(self.evaluate()["allowed"])
        self.product.admit_pod.side_effect = OSError()
        self.assertFalse(self.evaluate()["allowed"])

    def test_contract_namespace_and_unauthenticated_revision(self):
        cfg = admission.specification("lab", "cluster", "office", gate=True)
        for spec, namespace in ((cfg, "other"), (dict(cfg, mode="observe"), "office")):
            with self.assertRaises(ValueError):
                admission._binding(spec, namespace)
        with patch.dict(os.environ, {"DI_SITE_CLIENT": secrets.token_hex(32)}), \
                patch.object(client, "HTTPConnection") as http:
            key = model.secret("DI_SITE_CLIENT")
            def respond():
                proof = http.return_value.request.call_args.kwargs["headers"]["X-DI-Proof"]
                values = {"X-DI-Revision": "7", "X-DI-Proof": model.mac(key, ["verdict-v1", proof, 204]),
                          "X-DI-Release": model.mac(key, ["release-v1", proof, 204, 8])}
                return Mock(status=204, getheader=values.get)
            http.return_value.getresponse.side_effect = respond
            self.assertIsNone(client.approved_revision({"key_env": "DI_SITE_CLIENT", "port": 1234},
                                                       {"target": "cloud.write"}))
