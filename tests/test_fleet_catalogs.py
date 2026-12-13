"""No credentials, untrusted destinations, or new privileges can originate in a management directory."""
import io
import json
import os
import secrets
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import adapters, model, stream
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.onboarding import enrollment, fleet, inventory

NOW = 1780000000


def mapping(domain, channel, fact):
    return {"domain": domain, "signal": {"channel": channel, "map": {"change": fact}}}


class Directory(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = NOW
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent / "source"
        self.root.mkdir()
        self.directory = {"kind": "records", "file": "cmdb.json", "key": "/id", "role": "/class"}
        self.roles = {"workstations": mapping("host", "work", "host.file"),
                      "apps": mapping("web", "frontend", "web.anomaly")}
        self.catalog = {"id": "office", "kind": "fleet", "roster": self.directory, "zone": "private",
                        "source": {"file": "events.json"}, "group_by": "/machine", "profiles": self.roles}
        self.cfg = {"tenant": "lab", "catalogs": [self.catalog]}
        self.file = self.root / "inventory.json"
        self.spool = self.engine.home / "connections" / "central.jsonl"
        self.export = self.root / "collector.json"
        self.devices = [{"id": "private-a", "class": "workstations"}, {"id": "private-b", "class": "apps"}]
        self.rows = [{"machine": key, "actor": "private-user", "session": "private-session", "event": "change",
                      "time": NOW, "asset": "untrusted-asset", "id": "untrusted-id"} for key in ("private-a", "private-b")]
        self.write("cmdb.json", self.devices)
        self.write("events.json", self.rows)
        env = patch.dict(os.environ, DI_PRODUCT_READER=secrets.token_hex(32))
        env.start()
        self.addCleanup(env.stop)

    def write(self, name, data):
        (self.root / name).write_bytes(model.canonical(data))

    def poll(self, **kw):
        self.file.write_bytes(model.canonical(self.cfg))
        return inventory.reconcile(self.engine, self.file, **kw)

    def prepare(self):
        self.cfg["forward"] = "collector.json"
        self.file.write_bytes(model.canonical(self.cfg))
        response = fleet.prepare(self.file, self.export)
        for env in (response["identity_env"], *response["channels"].values()):
            os.environ[env] = secrets.token_hex(32)
        return json.loads(self.export.read_bytes())

    def frames(self):
        return [json.loads(line) for line in self.spool.read_bytes().splitlines()]

    def test_new_members_share_reviewed_channel_but_not_identities_or_authority(self):
        self.devices[1]["class"] = "workstations"
        self.write("cmdb.json", self.devices)
        pins = self.prepare()
        report = self.poll()
        self.assertEqual(report["stage"], "connected")
        self.assertEqual(report["observing"], 2)
        self.assertEqual(report["recent_gate_checks"], 0)
        self.assertEqual(self.poll(require_gates=True)["attention"], 2)
        self.assertEqual(len(self.frames()), 2)
        self.devices.append({"id": "private-c", "class": "workstations"})
        self.write("cmdb.json", self.devices)
        waiting = self.poll()
        self.assertEqual(waiting["stages"]["waiting_for_events"], 1)
        self.write("events.json", self.rows + [dict(self.rows[0], machine="private-c")])
        self.assertEqual(self.poll()["observing"], 3)
        frames = self.frames()
        self.assertEqual(len(frames), 3)
        self.assertTrue(all(f["event"]["source"] == "work" for f in frames))
        for key in ("id", "asset", "session", "actor"):
            self.assertEqual(len({f["event"][key] for f in frames}), 3)
        self.assertEqual(stream.accept(self.engine.store, pins, frames, self.clock())["accepted"], 3)
        with self.assertRaises(ValueError):
            adapters.normalize(pins, "work", self.rows[0])
        journal = self.engine.store.get("catalog_" + model.digest(["lab", "office"]))
        output = json.dumps([journal, frames, report, inventory.status(self.engine, True)])
        for sensitive in ("private-a", "private-b", "private-user", "private-session", "untrusted-asset", "untrusted-id"):
            self.assertNotIn(sensitive, output)

    def test_shared_ingress_cannot_establish_two_independent_zones(self):
        for role in self.roles.values():
            role["signal"]["link_actors"] = True
        pins = self.prepare()
        self.poll()
        frames = self.frames()
        self.assertEqual(len({f["event"]["actor"] for f in frames}), 1)
        self.assertEqual(len({f["event"]["session"] for f in frames}), 2)
        stream.accept(self.engine.store, pins, frames, self.clock())
        self.assertFalse(stream.process(self.engine.store, "lab", self.clock())["cases"])
        other = dict(self.catalog, id="fabric", zone="other", profiles={"gateway": mapping(
            "network", "routers", "network.unusual")})
        with self.assertRaises(ValueError):
            fleet.channels({"catalogs": [self.catalog, other]})
        other["source"] = {"file": "./events.json"}
        with self.assertRaises(ValueError):
            fleet.channels({"catalogs": [self.catalog, other]}, self.root)

    def test_pins_fail_closed_on_role_scope_and_feed_changes(self):
        self.prepare()
        self.poll()
        for old, replacement in (("group_by", "/other"), ("zone", "other"), ("source", {"file": "elsewhere.json"})):
            with patch.dict(self.catalog, {old: replacement}), self.assertRaises(ValueError):
                self.poll()
        self.roles["apps"]["signal"]["map"]["change"] = "web.sensitive"
        with self.assertRaises(ValueError):
            self.poll()
        self.assertEqual(len(self.frames()), 2)

    def test_cli_template_reads_no_product_and_does_not_overwrite(self):
        self.catalog["roster"] = {"kind": "netbox", "site_id": 1, "object": "devices",
                                  "source": {"origin": "https://inventory.invalid", "key_env": "DI_PRODUCT_READER"}}
        self.file.write_bytes(model.canonical(self.cfg))
        with patch("dynamic_immunity.onboarding.sources.request") as calls, redirect_stdout(io.StringIO()) as log:
            self.assertEqual(cli.main(["onboard", "fleet-config", str(self.file), str(self.export)]), 0)
            calls.assert_not_called()
        self.assertNotIn("inventory.invalid", log.getvalue() + self.export.read_text())
        self.assertNotIn(os.environ["DI_PRODUCT_READER"], self.export.read_text())
        self.assertFalse(json.loads(log.getvalue())["active"])
        with self.assertRaises(FileExistsError):
            fleet.prepare(self.file, self.export)
        with self.assertRaises(ValueError):
            fleet.prepare(self.file, self.engine.home / "bad.json")

    def test_role_change_filters_pre_change_records_and_loses_previous_receipts(self):
        self.prepare()
        self.poll()
        self.devices[0]["class"] = "apps"
        self.write("cmdb.json", self.devices)
        moved = self.poll()
        self.assertEqual(moved["observing"], 1)
        self.assertEqual(moved["catalogs"][0]["fleet"]["changed"], 1)
        self.assertEqual(len(self.frames()), 2)
        self.clock.now += 2
        self.assertEqual(self.poll()["observing"], 1)
        self.write("events.json", self.rows + [dict(self.rows[0], time=NOW + 2)])
        self.assertEqual(self.poll()["observing"], 2)
        events = [f["event"] for f in self.frames()]
        self.assertEqual(events[-1]["source"], "frontend")
        self.assertNotIn(events[-1]["asset"], {e["asset"] for e in events[:-1]})

    def test_failed_snapshot_cannot_retire_assets_or_advance_the_feed(self):
        self.catalog["source"] = {"file": "audit.jsonl"}
        file = self.root / "audit.jsonl"
        file.write_bytes(b"".join(model.canonical(r) + b"\n" for r in self.rows))
        self.prepare()
        self.poll()
        with file.open("ab") as f:
            f.write(model.canonical(dict(self.rows[0], id="later")) + b"\n")
        for invalid in ([], self.devices * 2, [dict(self.devices[0], id=None)]):
            self.write("cmdb.json", invalid)
            report = self.poll()
            self.assertEqual(report["stages"], {"catalog_error": 2})
            self.assertFalse(report["removed"])
            self.assertEqual(len(self.frames()), 2)
        self.write("cmdb.json", self.devices[:1])
        recovered = self.poll()
        self.assertEqual(len(recovered["removed"]), 1)
        self.assertEqual(len(self.frames()), 3)
        self.assertEqual(self.poll()["stages"], {"idle": 1})

    def test_missing_profiles_and_unlisted_records_produce_no_signed_events(self):
        self.prepare()
        self.write("cmdb.json", [dict(self.devices[0], **{"class": "unapproved"})])
        result = self.poll()
        coverage = result["catalogs"][0]["fleet"]
        self.assertEqual((coverage["unmapped"], coverage["unlisted_events"], coverage["unassigned_events"]), (1, 1, 1))
        self.assertEqual(result["stages"], {"role_unmapped": 1})
        self.assertFalse(self.spool.exists())

    def test_metadata_only_never_counts_as_observing(self):
        self.catalog.pop("source")
        self.catalog.pop("group_by")
        self.catalog["profiles"] = {"workstations": {"domain": "host"}, "apps": {"domain": "web"}}
        result = self.poll()
        self.assertEqual((result["listed"], result["observing"], result["attention"]), (2, 0, 2))

    def test_directory_fields_cannot_enroll_a_destination_or_trigger_an_action(self):
        self.devices[0].update(source={"url": "https://untrusted.invalid"}, monitor={"port": 1}, enabled=True,
                               design={"intent": "/not-an-intent"})
        self.write("cmdb.json", self.devices)
        with patch("dynamic_immunity.onboarding.sources.request") as client:
            result = self.poll()
            self.assertEqual(result["observing"], 2)
            self.assertFalse(any("design" in r or "gate" in r for r in result["systems"]))
            client.assert_not_called()
        for extra in ({"monitor": {}}, {"design": {"intent": "trust.json"}}, {"writer": {"secret_env": "READER"}}):
            with patch.dict(self.roles["apps"], extra):
                self.assertEqual(self.poll()["catalog_errors"], 1)

    def test_one_reviewed_shadow_design_for_new_members(self):
        self.catalog["profiles"] = {"apps": {"domain": "service", "design": {"training": "review.json"}}}
        training = panel("review")
        self.write("review.json", training)
        self.devices[0]["class"] = "apps"
        self.write("cmdb.json", self.devices)
        self.write("events.json", [dict(training[1]["event"], machine=d["id"],
                                        trace=[{"member": "local", "at_ms": NOW * 1000}]) for d in self.devices])
        with patch.object(enrollment, "design", wraps=enrollment.design) as spy:
            result = self.poll()
            self.assertEqual(spy.call_count, 1)
        self.assertEqual(result["observing"], 2)
        self.assertTrue(all(r["shadow"]["decoded"] == 1 for r in result["systems"]))
        self.assertEqual(len({r["design"]["shared"] for r in result["systems"]}), 1)
        self.assertFalse(result["healthy_gates"])

    def test_retire_and_rapid_rejoin_requires_fresh_evidence(self):
        self.prepare()
        self.poll()
        self.write("cmdb.json", self.devices[1:])
        self.write("events.json", self.rows[1:])
        self.assertEqual(len(self.poll()["removed"]), 1)
        self.write("cmdb.json", self.devices)
        self.write("events.json", self.rows)
        self.assertEqual(self.poll()["observing"], 1)
        self.clock.now += 5
        self.write("events.json", [dict(self.rows[0], time=NOW + 5), self.rows[1]])
        self.assertEqual(self.poll()["observing"], 2)
        subjects = [r["event"]["asset"] for r in self.frames() if r["event"]["source"] == "work"]
        self.assertEqual(len(set(subjects)), 2)

    def test_overlapping_inventory_groups_and_untrusted_vars(self):
        self.catalog["roster"] = {"kind": "ansible", "file": "list.json", "group": "managed"}
        tree = {"_meta": {"hostvars": {"private-a": {"ansible_host": "elsewhere", "transport": "unsafe"},
                                        "unrelated": {"role": "apps"}}},
                "all": {"children": ["managed", "other"]},
                "managed": {"children": ["workstations", "apps"]},
                "workstations": {"hosts": ["private-a", "private-b"]},
                "apps": {"children": ["nested"]}, "nested": {"hosts": ["private-b"]},
                "other": {"hosts": ["unrelated"]}}
        self.write("list.json", tree)
        self.prepare()
        report = self.poll()
        self.assertEqual(report["total"], 2)
        self.assertEqual(report["stages"], {"observing": 1, "role_conflict": 1})
        self.assertEqual(len(self.frames()), 1)
        self.assertNotIn("elsewhere", json.dumps(report))
        tree["nested"]["children"] = ["managed"]
        self.write("list.json", tree)
        self.assertEqual(self.poll()["stages"], {"catalog_error": 2})

    def test_netbox_pagination_rebuilds_an_authorized_request_for_each_page(self):
        self.catalog["roster"] = {"kind": "netbox", "object": "vms", "site_id": 25,
                                  "source": {"origin": "https://assets.invalid", "key_env": "DI_PRODUCT_READER"}}
        one = {"site": {"id": 25}, "id": 1, "role": {"slug": "apps"}, "created": "2026-01-01T00:00:00Z",
               "status": {"value": "active"}}
        first = {"count": 2, "next": "https://other.invalid/page", "results": [one]}
        last = {"count": 2, "next": None, "results": [dict(one, id=2, status={"value": "offline"})]}
        self.write("events.json", [dict(self.rows[0], machine="1"), dict(self.rows[1], machine="2")])
        self.prepare()
        with patch("dynamic_immunity.onboarding.sources.request", side_effect=[first, last]) as request:
            result = self.poll()
        self.assertEqual(result["stages"], {"observing": 1, "inactive": 1})
        self.assertEqual([call.args[0].hostname for call in request.call_args_list], ["assets.invalid"] * 2)
        self.assertTrue(all(call.args[1].startswith("/api/virtualization/virtual-machines/?")
                            for call in request.call_args_list))
        self.assertIn("offset=1", request.call_args_list[-1].args[1])
        for bad in [dict(last, count=3), dict(last, results=[one]),
                    dict(last, results=[dict(one, id=2, site={"id": 1})]), dict(last, next="more")]:
            with patch("dynamic_immunity.onboarding.sources.request", side_effect=[first, bad]):
                result = self.poll()
            self.assertEqual(result["catalog_errors"], 1)
            self.assertFalse(result["removed"])

    def test_servicenow_declared_assignment_pagination_and_count(self):
        calls, pages = [], []
        token = os.environ["DI_PRODUCT_READER"]
        class Fake(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                path = urlsplit(self.path)
                calls.append((path.path, parse_qs(path.query), self.headers.get("Authorization") == "Bearer " + token))
                count, rows = pages.pop(0)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Link", "<https://untrusted.invalid>; rel=next")
                if count is not None:
                    self.send_header("X-Total-Count", count)
                self.end_headers()
                self.wfile.write(model.canonical({"result": rows}))
        group = "f" * 32
        with HTTPServer(("127.0.0.1", 0), Fake) as server:
            worker = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
            worker.start()
            try:
                self.catalog["roster"] = {"kind": "servicenow", "assignment_group": group,
                    "active_statuses": ["1"], "source": {"origin": f"http://127.0.0.1:{server.server_port}",
                                                         "key_env": "DI_PRODUCT_READER"}}
                one = {"sys_id": "a" * 32, "assignment_group": group, "sys_class_name": "workstations",
                       "sys_created_on": "2026-01-11 13:15:16", "install_status": "1"}
                two = dict(one, sys_id="b" * 32, sys_class_name="apps")
                self.write("events.json", [dict(r, machine=o["sys_id"]) for r, o in zip(self.rows, [one, two])])
                self.prepare()
                pages.extend([(2, [one]), (2, [two])])
                self.assertEqual(self.poll()["observing"], 2)
                self.assertEqual([c[1]["sysparm_offset"] for c in calls], [["0"], ["1"]])
                for path, query, authorized in calls:
                    self.assertTrue(authorized)
                    self.assertEqual(path, "/api/now/table/cmdb_ci")
                    self.assertEqual(query["sysparm_query"], [f"assignment_group={group}^ORDERBYsys_id"])
                for broken in [[(None, [one])], [(1, [dict(one, assignment_group="e"*32)])],
                               [(2, [one]), (2, [])]]:
                    pages.extend(broken)
                    failure = self.poll()
                    self.assertFalse(failure["removed"])
                    self.assertEqual(failure["stages"], {"catalog_error": 2})
            finally:
                server.shutdown()
                worker.join(3)

    def test_otlp_instance_mapping_and_unknown_instance(self):
        self.catalog.update(format="otlp", group_by="service.instance.id")
        def resource(key):
            return {"resource": {"attributes": [
                    {"key": "service.name", "value": {"stringValue": "gateway"}},
                    {"key": "service.instance.id", "value": {"stringValue": key}}]},
                    "scopeLogs": [{"logRecords": [{"eventName": "change", "timeUnixNano": str(NOW * 10**9),
                                                   "body": {"stringValue": "private-body"}}]}]}
        self.write("events.json", {"resourceLogs": [resource(k) for k in ("private-a", "private-b", "unknown")]})
        self.prepare()
        result = self.poll()
        self.assertEqual(result["observing"], 2)
        self.assertEqual(result["catalogs"][0]["fleet"]["unlisted_events"], 1)
        self.assertEqual(len(self.frames()), 2)
        self.assertNotIn("private-body", self.spool.read_text())

    def receivers(self):
        self.cfg["forward"] = "collector.json"
        self.write("inventory.json", self.cfg)
        status = fleet.prepare(self.file, self.export, ["east=frontend", "west=work,frontend"])
        for env in [status["identity_env"], *status["channels"].values(),
                    *(v for group in status["sites"].values() for v in group.values())]:
            os.environ[env] = secrets.token_hex(32)
        return json.loads(self.export.read_bytes())

    def test_explicit_site_allowlist_and_non_replayable_destinations(self):
        forward = self.receivers()
        result = self.poll()
        self.assertEqual(sum(r["emitted"] for r in result["systems"]), 2)
        east = forward["fleet_sites"]["east"]
        lines = (self.spool.parent / "site-east.jsonl").read_bytes().splitlines()
        self.assertEqual(len(lines), 1)
        frame = json.loads(lines[0])
        self.assertEqual(adapters.verify(east, frame, NOW)["source"], "frontend")
        for cfg in (forward, forward["fleet_sites"]["west"]):
            with self.assertRaises(ValueError):
                adapters.verify(cfg, frame, NOW)
        before = self.spool.read_bytes()
        self.assertEqual(sum(sum(r["site_emitted"].values()) for r in self.poll()["systems"]), 0)
        self.assertEqual(before, self.spool.read_bytes())

    def test_site_write_failure_replays_only_failed_destination(self):
        self.receivers()
        broken = self.spool.parent / "site-west.jsonl"
        broken.mkdir(parents=True)
        first = self.poll()
        self.assertEqual(first["stages"], {"delivery_error": 2})
        self.assertEqual(len(self.frames()), 2)
        broken.rmdir()
        second = self.poll()
        self.assertEqual(second["stage"], "connected")
        self.assertEqual(len(broken.read_bytes().splitlines()), 2)
        self.assertEqual(len(self.frames()), 2)
        self.assertEqual(len((broken.parent / "site-east.jsonl").read_bytes().splitlines()), 1)

    def test_site_configuration_cannot_reuse_keys_or_invent_a_channel(self):
        forward = self.receivers()
        key = forward["fleet_sites"]["west"]["sources"]["work"]["key_env"]
        primary = forward["sources"]["work"]["key_env"]
        with patch.dict(os.environ, {key: os.environ[primary]}), self.assertRaises(ValueError):
            self.poll()
        forward["fleet_sites"]["east"]["sources"]["forged"] = forward["sources"]["frontend"]
        self.write("collector.json", forward)
        with self.assertRaises(ValueError):
            self.poll()
        self.assertFalse(self.spool.exists())

    def test_site_route_validation(self):
        self.write("inventory.json", self.cfg)
        for routes in (["central=work"], ["../else=work"], ["a=unknown"], ["a=work,work"], ["a=work", "a=frontend"]):
            with self.assertRaises(ValueError):
                fleet.prepare(self.file, self.export, routes)
            self.assertFalse(self.export.exists())

    def test_unknown_or_unsafe_signal_configuration(self):
        for options in ({"map": {"change": "network.unusual"}}, {"format": "azure"},
                        {"fields": {"asset": "controlled"}}, {"link_actors": "yes"}, {"channel": "work"}):
            with patch.dict(self.roles["apps"]["signal"], options), self.assertRaises(ValueError):
                fleet.channels(self.cfg)
        get = Mock()
        with self.assertRaises(ValueError):
            list(fleet._servicenow({"kind": "servicenow", "source": {}, "assignment_group": "abc^OR",
                                    "active_statuses": ["1"]}, get))
        get.assert_not_called()

    def test_directory_preview_contains_no_grants_or_inventory_variables(self):
        self.catalog.pop("profiles")
        self.catalog["roster"] = {"kind": "ansible", "file": "groups.json", "group": "managed"}
        self.write("groups.json", {"_meta": {"hostvars": {"private-a": {"password": "do-not-copy-variable"}}},
                    "managed": {"children": ["workstations", "mystery"]},
                    "workstations": {"hosts": ["private-a"]}, "mystery": {"hosts": ["private-b"]}})
        self.write("inventory.json", self.cfg)
        draft = self.root / "draft.json"
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["onboard", "fleet-draft", str(self.file), str(draft)]), 0)
        self.assertEqual(json.loads(output.getvalue())["catalogs"][0]["generic"], 1)
        for value in ("private-a", "private-b", "do-not-copy-variable", "hostvars", "password"):
            self.assertNotIn(value, draft.read_text() + output.getvalue())
        config = json.loads(draft.read_bytes())
        self.assertNotIn("forward", config)
        self.assertEqual(config["catalogs"][0]["profiles"], {
            "mystery": {"domain": "service"}, "workstations": {"domain": "host"}})
        self.assertEqual(inventory.reconcile(self.engine, draft)["observing"], 2)
        with self.assertRaises(ValueError):
            fleet.draft(self.file, draft)
        self.assertFalse(self.spool.exists())

    def test_draft_never_activates_operator_supplied_signals_or_obeys_remote_roles(self):
        self.write("inventory.json", self.cfg)
        with self.assertRaises(ValueError):
            fleet.draft(self.file, self.export)
        self.catalog.pop("profiles")
        self.write("inventory.json", self.cfg)
        self.write("cmdb.json", [dict(row, **{"class": "../untrusted"}) for row in self.devices])
        with self.assertRaises(ValueError):
            fleet.draft(self.file, self.export)
        self.assertFalse(self.export.exists())
