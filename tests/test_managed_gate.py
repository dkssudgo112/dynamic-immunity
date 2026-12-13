"""The runtime test uses real TLS in scripts/managed_gate_lab.py. Here exercise clocks and failure boundaries."""
import copy
import json
import os
import secrets
import unittest
from unittest.mock import patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity.control import managed, node, release, service
from dynamic_immunity.control.model import canonical, check_policy
from dynamic_immunity.onboarding import fleet, inventory, membership

NOW = 1700000000
CERT = "d" * 64
OPERATIONS = {"db": ("database.bulk", "database.read"), "os": ("host.process", "host.file"),
              "desktop": ("vdi.risk", "vdi.session")}


class Checks(unittest.TestCase):
    def setUp(self):
        self.observer, self.clock = make_engine()
        site, _ = make_engine()
        self.addCleanup(self.observer.store.close)
        self.addCleanup(site.store.close)
        self.clock.now = NOW
        self.root = self.observer.home.parent / "inventory"
        self.root.mkdir()
        self.path = self.root / "inventory.json"
        self.members = {"alpha": "db", "beta": "db", "server": "os", "vdi": "desktop"}
        profiles = {key: {"domain": fact.partition(".")[0], "signal": {"channel": key, "map": {"flag": fact}}}
                    for key, (fact, _) in OPERATIONS.items()}
        self.path.write_bytes(canonical({"tenant": "org", "forward": "sign.json", "catalogs": [{
            "id": "apps", "kind": "fleet", "zone": "products", "profiles": profiles, "group_by": "/device",
            "roster": {"kind": "records", "file": "members.json", "key": "/id", "role": "/role"},
            "source": {"file": "events.json"}}]}))
        self.sync()
        draft = fleet.prepare(self.path, self.root / "sign.json", ["office=db,os,desktop"], ["office"])
        names = ["DI_SENSOR", draft["identity_env"], *draft["channels"].values(),
                 *draft["sites"]["office"].values(), *draft["guards"]["office"].values()]
        env = patch.dict(os.environ, {k: secrets.token_hex(32) for k in names})
        env.start()
        self.addCleanup(env.stop)
        self.first = self.poll()
        grant = service.read(self.root / "sign.json")["fleet_sites"]["office"]
        grant["sources"]["outside"] = {"format": "json", "zone": "router", "domain": "network",
                                        "key_env": "DI_SENSOR", "map": {"flag": "network.alert"}}
        options = {"exchange": str(self.observer.home / "connections"), "source": {"dns_suffix": "example.invalid"},
                   "credentials": draft["guards"]["office"],
                   "routes": {channel: {"catalog": "apps", "targets": [target]}
                              for channel, (_, target) in OPERATIONS.items()},
                   "sensors": {CERT: {"source": "outside", "channels": list(OPERATIONS)}}}
        targets = sorted(v[1] for v in OPERATIONS.values())
        self.cfg = {**grant, "identity_env": draft["identity_env"], "node": "office", "canary": "pilot",
                    "targets": targets, "fleet_gate": options}
        self.rule = check_policy({"format": "di.control.v1", "tenant": "org", "revision": 1, "ttl": 90,
            "parent": "", "targets": targets, "clauses": sorted(sorted([v[0], "network.alert"])
                                                              for v in OPERATIONS.values())})
        site.store.put("control_slot", {"current": {"revision": 1}, "high": 1, "healthy": True, "end": NOW})
        for mocked in (patch.object(release, "pins"), patch.object(node.Node, "_check", return_value=self.rule)):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.site = node.Node(site.store, self.cfg, self.clock)
        self.gate = managed.Managed(self.site)
        self.assertEqual(self.gate.refresh()["stage"], "ready")

    def sync(self):
        (self.root / "members.json").write_bytes(canonical([{"id": k, "role": r} for k, r in self.members.items()]))
        (self.root / "events.json").write_bytes(canonical([{"device": key, "event": "flag", "time": int(self.clock()),
            "actor": "private-operator", "session": "private-session"} for key in self.members]))

    def poll(self):
        return inventory.reconcile(self.observer, self.path, require_gates=True)

    def signal(self, key, cert=CERT, **extra):
        return self.gate.handle({"tenant": "org", "node": "office", "channel": self.members[key], "member": key,
            "nonce": secrets.token_hex(32), "record": {"actor": "private-operator", "session": "private-session",
            "event": "flag", "time": int(self.clock()), **extra}}, "sensor.example.invalid", NOW-10, cert, signal=True)

    def check(self, key, *, issued=NOW-5, peer=None, cert="c"*64, **overrides):
        channel = self.members.get(key, "db")
        request = {"tenant": "org", "node": "office", "channel": channel, "target": OPERATIONS[channel][1],
                   "nonce": secrets.token_hex(32), "actor": "private-operator", "session": "private-session"}
        result = self.gate.handle({**request, **overrides}, peer or key + ".apps.example.invalid", issued, cert)
        return result["decision"]

    def test_all_three_identity_kinds_share_the_exact_normalization(self):
        for key in ("alpha", "server", "vdi"):
            self.assertEqual(self.check(key), "pass")
            self.assertEqual(self.signal(key)["accepted"], 1)
            self.assertEqual(self.signal(key)["accepted"], 0)
            self.assertEqual(self.check(key), "deny")
        self.assertEqual(self.check("alpha", actor="different"), "pass")
        self.assertEqual(self.check("beta"), "pass")
        self.assertEqual(self.check("server", actor="different"), "deny")
        self.assertEqual(self.check("vdi", session="different"), "pass")
        self.assertEqual(self.gate.refresh()["checked"], 4)
        report = self.poll()
        self.assertEqual(report["stage"], "connected")
        self.assertEqual(report["recent_gate_checks"], 4)
        self.assertEqual(report["checked_by_target"], {"database.read": 2, "host.file": 1, "vdi.session": 1})
        self.assertEqual(sum(row["gate"]["denied"] for row in report["systems"]), 4)
        self.assertEqual(report["monitored"], 4)
        for value in ["private-operator", "private-session", "alpha", "beta"]:
            for content in [json.dumps(report), self.gate.roster.read_text(), self.gate.receipts.read_text()]:
                self.assertNotIn(value, content)

    def test_expiration_clears_both_receipt_and_member_coverage(self):
        self.check("alpha")
        self.gate.refresh()
        self.assertEqual(self.poll()["checked_by_target"], {"database.read": 1})
        self.clock.now += membership.TTL
        report = inventory.status(self.observer, history=True)
        self.assertEqual(report["stage"], "expired")
        self.assertFalse(report["guards"][0]["receipt_verified"])
        self.assertFalse(report["guards"][0]["recent_checks"])
        self.assertFalse(any("gate" in r or r["reachable"] for r in report["systems"]))
        self.assertEqual(report["history"][0]["checked_by_target"], {"database.read": 1})

    def test_enrollment_is_not_coverage_and_unchecked_members_do_not_inherit_receipts(self):
        self.assertEqual(self.first["recent_gate_checks"], 0)
        self.assertEqual(self.first["observing"], 4)
        self.assertEqual(self.first["attention"], 4)
        self.check("server")
        self.gate.refresh()
        result = self.poll()
        self.assertEqual(result["recent_gate_checks"], 1)
        self.assertEqual(result["attention"], 3)
        self.assertEqual(self.poll()["recent_gate_checks"], 0, "only the previous challenge is eligible")

    def test_changed_directory_refuses_removed_subject_on_first_check(self):
        self.assertEqual(self.check("alpha"), "pass")
        del self.members["alpha"]
        self.sync()
        self.poll()
        with self.assertRaises((ValueError, KeyError)):
            self.check("alpha")
        self.assertEqual(self.check("beta"), "pass")
        self.members["alpha"] = "db"
        self.sync()
        self.poll()
        self.clock.now += 2
        self.sync()
        self.poll()
        with self.assertRaises(ValueError):
            self.check("alpha")
        self.assertEqual(self.check("alpha", issued=NOW+1), "pass")

    def test_truncated_or_altered_spool_denies_checks_and_withdraws_receipts(self):
        self.check("beta")
        self.gate.refresh()
        value = self.gate.spool.read_bytes()
        for changed in [value[:-1], b"X" + value[1:]]:
            self.gate.spool.write_bytes(changed)
            with self.assertRaises(ValueError):
                self.check("beta")
            self.assertFalse(self.gate.receipts.exists())
        self.gate.spool.write_bytes(value)
        self.assertEqual(self.check("beta"), "pass")

    def test_older_valid_roster_rejected_across_restart(self):
        prior = self.gate.roster.read_bytes()
        self.poll()
        self.assertEqual(self.gate.refresh()["stage"], "ready")
        self.gate.roster.write_bytes(prior)
        restarted = managed.Managed(self.site)
        self.assertEqual(restarted.refresh()["stage"], "unavailable")

    def test_client_claims_cannot_override_the_asset_channel_or_tenant(self):
        for changed in ({"asset": "beta"}, {"channel": "os", "target": "host.file"}, {"target": "backup.delete"},
                        {"target": "database.admin"}, {"node": "other"}, {"tenant": "different"},
                        {"cert": CERT}, {"peer": "alpha.other.example.invalid"}, {"nonce": "bad"}):
            with self.assertRaises((ValueError, KeyError)):
                self.check("alpha", **changed)
        self.assertFalse(self.gate.refresh()["checked"])

    def test_sensor_cannot_serve_as_a_client_or_invent_a_source(self):
        with self.assertRaises(KeyError):
            self.signal("alpha", cert="a"*64)
        with self.assertRaises(ValueError):
            self.signal("alpha", event="unregistered")
        with self.assertRaises(ValueError):
            self.signal("alpha", time=NOW+4)
        with self.assertRaises(ValueError):
            self.signal("alpha", asset="private")
        self.assertEqual(self.check("alpha"), "pass")
        self.cfg["sources"]["outside"]["zone"] = "products"
        with self.assertRaises(ValueError):
            managed.Managed(self.site)

    def test_expiry_health_and_rollback(self):
        self.check("beta")
        self.gate.refresh()
        self.clock.now += membership.TTL
        with self.assertRaises(ValueError):
            self.check("beta")
        self.assertEqual(self.poll()["recent_gate_checks"], 0)
        self.assertEqual(self.gate.refresh()["stage"], "unavailable")
        self.site.store.put("control_slot", {**self.site.sync(), "end": int(self.clock()), "rolled_back": 1})
        self.assertEqual(self.gate.refresh()["stage"], "unavailable")
        self.assertFalse(self.gate.receipts.exists())

    def test_budget_and_configuration_fail_closed(self):
        self.site._record(1, "budget_exceeded", "test")
        self.assertEqual(self.gate.refresh()["stage"], "unavailable")
        self.assertEqual(managed.Managed(self.site, pinned=lambda: False).refresh()["stage"], "unavailable")

    def test_receipt_tampering_and_scope_changes(self):
        self.check("server")
        self.gate.refresh()
        report = service.read(self.gate.receipts)
        report["payload"]["revision"] = 7
        self.gate.receipts.write_bytes(canonical(report))
        self.assertFalse(self.poll()["recent_gate_checks"])
        self.check("server")
        self.gate.refresh()
        self.members["server"] = "db"
        self.sync()
        self.assertFalse(self.poll()["recent_gate_checks"])

    def test_identity_key_mismatch_and_separation(self):
        with patch.dict(os.environ, {self.cfg["identity_env"]: secrets.token_hex(32)}):
            self.assertEqual(self.gate.refresh()["stage"], "unavailable")
        forged = copy.deepcopy(self.cfg)
        forged["fleet_gate"]["credentials"]["receipt_env"] = "DI_SENSOR"
        with self.assertRaises(ValueError):
            managed._settings(forged)
        forged = copy.deepcopy(self.cfg)
        forged["fleet_gate"]["routes"]["db"]["targets"] = ["vdi.session"]
        with self.assertRaises(ValueError):
            managed._settings(forged)
