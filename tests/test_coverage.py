"""What an independent inventory can and cannot conclude from the current evidence."""
import io
import json
import os
import time
import unittest
from contextlib import closing, redirect_stdout
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control.model import canonical, digest
from dynamic_immunity.dashboard.server import Api
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.onboarding import catalogs, coverage, enrollment, inventory, membership, scope
from dynamic_immunity.store import Store


class Coverage(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.clock.now = 1700000200
        self.addCleanup(self.engine.store.close)
        self.root = self.engine.home.parent.resolve() / "inputs"
        self.root.mkdir()
        self.manifest = self.put("inventory.json", {"tenant": "lab", "systems": []})
        self.registry = self.root / "assets.csv"
        self.listed("private-a")
        self.roster = {"kind": "records", "file": "assets.csv", "key": "/id", "role": "/role", "incarnation": "/rev"}
        self.direct = {"system": True, "domain": "service"}
        self.group = {"id": "estate", "roster": self.roster, "profiles": {"reports": [self.direct]}}
        self.groups = [self.group]
        self.source = self.root / "scope.json"
        self.event = {"actor": "sensitive-user", "time": self.clock.now, "event": "read"}

    def listed(self, *names, rev="one"):
        self.registry.write_text("id,role,rev\n" + "".join(f"{name},reports,{rev}\n" for name in names))

    def put(self, name, data):
        target = self.root / name
        target.write_bytes(canonical(data))
        return target

    def poll(self, **opts):
        self.put("scope.json", {"tenant": "lab", "groups": self.groups})
        return inventory.reconcile(self.engine, self.manifest, scope=self.source, **opts)["coverage"]

    def test_direct_missing_local_lookup_and_operator_history(self):
        self.listed("private-a", "private-b", "private-c")
        self.put("inventory.json", {"tenant": "lab", "systems": [
            {"id": "private-a", "source": {"file": "events.json"}, "domain": "service"}]})
        self.put("events.json", self.event)
        outbox = Mock()
        self.assertEqual(self.poll(outbox=outbox)["gaps"], {"missing": 2})
        self.listed("private-c", "private-b", "private-a")
        summary = self.poll(outbox=outbox)
        self.assertEqual((summary["observe_only"], summary["checked"]), (1, 0))
        outbox.notify.assert_called_once()
        self.assertNotIn("private-", str(outbox.notify.call_args))
        detail = coverage.status(self.engine, history=True)
        self.assertEqual(len(detail["history"]), 2)
        self.assertEqual(next(iter(detail["daily"].values()))["needs_review"], 4)
        self.assertNotIn("private-", str(detail))
        self.assertNotIn("private-", str(self.engine.store.get("coverage_registers")))
        gaps = coverage.status(self.engine, gaps=True, resolve=self.source)
        self.assertEqual({r["local_name"] for r in gaps["assets"]}, {"private-b", "private-c"})
        self.listed("private-a", "private-b", "private-c", rev="new")
        self.assertNotIn("local_name", str(coverage.status(self.engine, resolve=self.source)))
        self.listed("private-a")
        self.assertEqual(self.poll(outbox=outbox)["retired"], 2)
        self.assertEqual(outbox.notify.call_count, 2)
        self.assertEqual(outbox.notify.call_args.kwargs["severity"], "info")
        self.direct["targets"] = ["service.read"]
        self.assertEqual(self.poll()["gaps"], {"unverified_gate": 1})
        self.assertEqual(len(coverage.status(self.engine, history=True)["history"]), 1)
        inventory.reconcile(self.engine, self.manifest)
        self.assertIsNone(coverage.public_summary(self.engine))
        with self.assertRaises(ValueError):
            coverage.status(self.engine)

    def test_explicit_paths_only_and_duplicate_claims(self):
        for extra in ({"url": "somewhere"}, {"targets": ["database.read"]}, {"backend": True},
                      {"observer": "../../other"}, {"targets": ["service.read"] * 2}):
            with self.assertRaises(ValueError):
                scope.validate_path(dict(self.direct, **extra))
        self.groups.append(dict(self.group, id="second"))
        self.assertEqual(self.poll()["gaps"], {"duplicate_binding": 2})
        self.groups.pop()
        self.registry.write_text("id,role,rev\nprivate-a,unapproved,1\nnot/a/path,reports,1\n")
        self.assertEqual(self.poll()["gaps"], {"invalid_system_id": 1, "role_unmapped": 1})
        self.listed("same", "same")
        lost = self.poll()
        self.assertEqual((lost["stage"], lost["expected"], lost["retired"]), ("unverified", 2, 0))

    def test_file_expiry_maintains_denominator_and_stops_old_results(self):
        self.group["max_age"] = 15
        self.direct["targets"] = ["service.write", "service.read"]
        os.utime(self.registry, (self.clock.now, self.clock.now))
        self.assertEqual(self.poll()["expires"], self.clock.now+15)
        self.clock.now += 15
        self.assertEqual(coverage.status(self.engine)["summary"]["stage"], "expired")
        self.assertEqual(inventory.status(self.engine)["coverage"]["stage"], "expired")
        missing = self.poll()
        self.assertEqual((missing["expected"], missing["required_operations"], missing["retired"]), (1, 2, 0))
        self.assertEqual(missing["gaps"], {"register_unavailable": 1})
        self.registry.write_text("id,role,rev\n")
        os.utime(self.registry, (self.clock.now, self.clock.now))
        self.assertEqual(self.poll()["expected"], 1)

    def test_observe_exports_automatically_but_never_retire_on_failure(self):
        self.group["profiles"]["reports"] = [{"exports": "audit", "domain": "service"}]
        (self.root / "audit").mkdir()
        self.put("audit/private-a.json", self.event)
        self.put("audit/unknown.json", self.event)
        summary = self.poll()
        self.assertEqual((summary["observe_only"], summary["unlisted_exports"], summary["stage"]), (1, 1, "attention"))
        self.assertNotIn("private-a", str(inventory.status(self.engine)))
        self.registry.unlink()
        self.assertEqual(self.poll()["gaps"], {"register_unavailable": 1})
        self.assertFalse(inventory.status(self.engine)["removed"])
        self.listed("private-a", rev="two")
        self.assertEqual(self.poll()["with_observations"], 0)
        self.clock.now += 1
        self.put("audit/private-a.json", dict(self.event, time=self.clock.now))
        self.assertEqual(self.poll()["recovered"], 1)
        self.put("audit/private-a.ndjson", self.event)
        self.assertEqual(self.poll()["gaps"], {"unsafe_export": 1})
        (self.root / "audit/private-a.ndjson").unlink()
        os.link(self.root / "audit/private-a.json", self.root / "another.json")
        self.assertEqual(self.poll()["gaps"], {"unsafe_export": 1})

    def test_only_reviewed_files_can_start_a_shared_observation_design(self):
        rule = {"exports": "audit", "domain": "service", "design": {"training": "audit/private-a.json"}}
        self.group["profiles"]["reports"] = [rule]
        with self.assertRaises(ValueError):
            self.poll()
        rule["design"]["training"] = "cases.json"
        self.listed("private-a", "private-b")
        (self.root / "audit").mkdir()
        for member in ("private-a", "private-b"):
            rows = panel(member, 1, start=self.clock.now-100, schema_change=True)
            self.put("audit/"+member+".json", [row["event"] for row in rows])
        self.assertEqual(self.poll()["gaps"], {"design_error": 2})
        self.put("cases.json", panel("reviewed", 1, start=self.clock.now-100, schema_change=True))
        with patch.object(enrollment, "design", wraps=enrollment.design) as design:
            result = self.poll()
            design.assert_called_once()
        self.assertEqual((result["observe_only"], result["confirmed_operations"]), (2, 0))
        for entry in coverage.status(self.engine)["assets"]:
            self.assertEqual(entry["paths"][0]["candidate"]["mode"], "observe")
        rule["design"]["intent"] = "grant"
        with self.assertRaises(ValueError):
            self.poll()

    def test_multitarget_receipts_do_not_refresh_each_other(self):
        now = self.clock.now
        item = {"domain": "database"}
        ops = ["database.read", "database.write"]
        packet = {"checks": {"member": ["current", now, 4, 1, ops]}, "revision": 2,
                  "health_at": now, "node": "test", "until": now+30}
        membership._attach(packet, item, "member", "current", now)
        self.assertEqual(item["gate"]["target_at"], {})
        packet["target_times"] = {"member": [now, now-299]}
        membership._attach(packet, item, "member", "current", now+1)
        self.assertEqual(item["gate"]["target_at"], {"database.read": now})
        for invalid in ([now], [True, now], [now+1, now], [now-3, now-1]):
            packet["target_times"]["member"] = invalid
            with self.assertRaises(ValueError):
                membership._attach(packet, item, "member", "current", now)
        packet.pop("target_times")
        ops.pop()
        membership._attach(packet, item, "member", "current", now)
        self.assertEqual(item["gate"]["target_at"], {"database.read": now})

    def peer(self):
        self.group["profiles"]["reports"] = [{
            "observer": "east", "catalog": "branch", "channel": "sales", "domain": "service",
            "require_generation": True, "targets": ["service.access"], "backend": True}]
        self.peer_home = self.root / "other"
        self.peers = ["east="+str(self.peer_home)]
        now = self.clock.now
        key = catalogs.identifier("lab", "branch", ["private-a"])
        row = {"id": key, "catalog": "branch", "channel": "sales", "stage": "observing",
               "domain": "service", "reachable": True, "latest": now, "level": "metadata", "format": "stream",
               "directory_revision": digest(["directory-entry-v1", "lab", key, "one"]),
               "gate": {"recent_checks": True, "revision": 1, "health_at": now, "expires": now+30,
                        "target_at": {"service.access": now}},
               "stream_backend": {"opened": True, "expires": now+30, "at": now}}
        self.snapshot = {"tenant": "lab", "stage": "connected", "at": now, "expires": now+30, "systems": [row]}
        return row

    def collect(self, **flags):
        with closing(Store(self.peer_home / "immunity.db")) as store:
            store.put("connections", self.snapshot)
            for key in ("receiver_stopped", "inventory_invalid"):
                store.put(key, flags.get(key, False))
        return self.poll(peers=self.peers)

    def test_stream_backend_and_command_evidence_are_independently_required(self):
        row = self.peer()
        self.group["profiles"]["reports"][0]["targets"].append("service.read")
        row["stage"] = "awaiting_commands"
        self.assertEqual(self.collect()["gaps"], {"missing_checks": 1})
        row["gate"]["target_at"]["service.read"] = self.clock.now
        self.assertEqual(self.collect()["checked"], 1)
        row["stage"] = "command_policy_unavailable"
        self.assertEqual(self.collect()["gaps"], {"command_policy_unavailable": 1})
        row["stage"] = "observing"
        row["stream_backend"].clear()
        self.assertEqual(self.collect()["gaps"], {"awaiting_backend": 1})

    def test_local_read_only_peer_needs_a_live_gate_and_backend_and_matching_generation(self):
        row = self.peer()
        self.assertEqual(self.poll(peers=self.peers)["stage"], "unverified")
        self.assertFalse(self.peer_home.exists())
        self.assertEqual(self.collect()["checked"], 1)
        for field, value, expected in (
            ("directory_revision", "", "generation_unverified"), ("directory_revision", "different", "generation_mismatch"),
            ("domain", "database", "domain_mismatch"), ("channel", "hr", "channel_mismatch"),
            ("gate", {}, "unverified_gate"), ("stream_backend", {}, "awaiting_backend"),
            ("stage", "checked", "invalid_evidence"), ("stage", "gate_unverified", "missing_checks"),
        ):
            old, row[field] = row[field], value
            with self.subTest(field=field, issue=expected):
                self.assertEqual(self.collect()["gaps"], {expected: 1})
            row[field] = old
        self.assertEqual(self.collect(receiver_stopped=True)["unavailable"], {"east": "observer_unavailable"})
        self.assertEqual(self.collect(inventory_invalid=True)["checked"], 0)
        self.snapshot["tenant"] = "elsewhere"
        self.assertEqual(self.collect()["confirmed_operations"], 0)
        self.snapshot["tenant"] = "lab"
        self.assertEqual(self.collect()["checked"], 1)
        self.clock.now += 30
        self.assertEqual(self.poll(peers=self.peers)["unavailable"], {"east": "observer_expired"})

    def test_dashboard_counts_expire_on_the_oldest_operation_without_names(self):
        row = self.peer()
        row["gate"]["target_at"]["service.access"] -= 299
        self.assertEqual(self.collect()["stage"], "met")
        api = Api(self.engine)
        stats = api.overview()["coverage"]
        self.assertEqual(stats["checked"], 1)
        for value in ("estate", "private-a", "service.access", "branch", "sales"):
            self.assertNotIn(value, str(stats)+api.metrics())
        self.assertIn("immunity_coverage_verified 1", api.metrics())
        self.clock.now += 1
        self.assertIn("immunity_coverage_verified 0", api.metrics())
        self.assertEqual(coverage.status(self.engine)["summary"]["confirmed_operations"], 0)
        self.assertEqual(self.collect()["gaps"], {"missing_checks": 1})
        row["gate"]["target_at"]["service.access"] = self.clock.now
        self.collect()
        for flag in ("inventory_invalid", "receiver_stopped"):
            self.engine.store.put(flag, True)
            self.assertEqual(coverage.status(self.engine)["summary"]["stage"], "expired")
            self.assertEqual(api.overview()["coverage"]["checked"], 0)
            self.engine.store.put(flag, False)

    def test_cached_comparison_expires_with_peer_health_receipt_or_backend(self):
        row = self.peer()
        api = Api(self.engine)
        for field, key, delta in (("gate", "health_at", -30), ("gate", "expires", 1),
                                  ("stream_backend", "expires", 1), ("stream_backend", "at", -299)):
            with self.subTest(source=field, key=key):
                old = row[field][key]
                row[field][key] = self.clock.now + delta
                self.assertEqual(self.collect()["stage"], "met")
                self.clock.now += 1
                self.assertEqual(coverage.status(self.engine)["summary"]["stage"], "expired")
                self.assertEqual(inventory.status(self.engine)["coverage"]["checked"], 0)
                self.assertIn("immunity_coverage_verified 0", api.metrics())
                self.clock.now -= 1
                row[field][key] = old
        self.assertEqual(self.collect()["stage"], "met")
        self.clock.now -= 6
        self.assertEqual(inventory.status(self.engine)["stage"], "expired")
        self.assertEqual(coverage.status(self.engine)["summary"]["checked"], 0)
        self.assertIn("immunity_coverage_verified 0", api.metrics())

    def test_cli_prepares_inactive_bundle_and_reads_summary_without_names(self):
        home = self.engine.home.parent / "observer"
        def invoke(*args):
            with redirect_stdout(io.StringIO()) as output:
                code = cli.main(["--home", str(home), "onboard", *map(str, args)])
            return code, json.loads(output.getvalue())
        dest = self.root / "bundle"
        code, draft = invoke("coverage-config", "lab", "estate", dest, "--roster", self.put("roster.json", self.roster),
                             "--role", "reports=service", "--exports")
        self.assertEqual((code, draft["active"]), (0, False))
        self.registry.replace(dest / "assets.csv")
        args = ("connect", dest / "inventory.json", "--scope", dest / "scope.json")
        self.assertEqual(invoke(*args)[0], 2)
        self.assertEqual(invoke("coverage", "--gaps", "--resolve", dest / "scope.json")[1]["assets"][0]["local_name"],
                         "private-a")
        self.put("bundle/audit/private-a.json", dict(self.event, time=int(time.time())))
        self.assertEqual(invoke(*args)[0], 0)
        code, summary = invoke("coverage", "--summary", "--history")
        self.assertEqual((code, summary["summary"]["observe_only"]), (0, 1))
        self.assertNotIn("assets", summary)
        self.assertNotIn("private-a", str(summary))
