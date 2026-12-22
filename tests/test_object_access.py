"""Fictitious records, isolated authority and disposable OpenSSH roles."""
import copy
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from test_engine import Clock
from dynamic_immunity.control import client, gates, model, node, release
from dynamic_immunity.control import credential_response as response
from dynamic_immunity.control.object_access import CREDENTIAL, OBJECT, SLOT, Source
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store


@unittest.skipUnless(release.signing_tool(), "OpenSSH required")
class SiteFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.keys = {role: Path(temp.name) / role for role in release.ROLES}
        for key in cls.keys.values():
            subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", str(key)],
                           check=True, capture_output=True)
        cls.pins = {r: " ".join(p.with_suffix(".pub").read_text().split()[:2]) for r, p in cls.keys.items()}

    def setUp(self):
        env = patch.dict(os.environ, DI_IDENTITY=secrets.token_hex(32), DI_GATE=secrets.token_hex(32))
        env.start()
        self.addCleanup(env.stop)
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name)
        self.clock = Clock()
        self.store = Store(self.root / "events.db")
        self.addCleanup(self.store.close)
        self.box = Outbox(self.root, {}, self.store, clock=self.clock)
        self.actions = {"web.request": ["view"], "database.read": ["query"], "cloud.write": ["edit"],
                        "agent.tool": ["retrieve"]}
        self.spec = dict(mode="source", system="orders", issuer="staff", revision=1, actions=self.actions,
                         source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
        self.cfg = dict(tenant="local", node="site", canary="pilot", audience="site", keys=self.pins,
                        identity_env="DI_IDENTITY", targets=list(self.actions) + ["service.read", "backup.delete"],
                        clients={"DI_GATE": list(self.actions)}, object_access=self.spec)
        self.items = {}
        for ref, actor in (("ticket-a", "customer-a"), ("ticket-b", "customer-b"),
                           ("ticket-c", "support-c"), ("ticket-d", "customer-a")):
            self.items[ref] = dict(tenant="local", issuer="staff", system="orders", actor=actor,
                                   ref=ref, issued=999000, expires=1100000, state="active")
        self.rows = {target: dict(tenant="local", system="orders", target=target, resource="order:628",
                                  action=actions[0], owner="customer-a", delegates=["support-c"], expires=1050000)
                     for target, actions in self.actions.items()}
        self.writes = []
        self.authority = Source(Path(__file__), lambda *args: dict(self.items[args[-1]]),
                                lambda *args: dict(self.rows[args[2]]), self.revoke)
        self.connect()

    def revoke(self, item, deadline, clock):
        self.writes.append(item["ref"])
        if clock() < deadline and self.items[item["ref"]] == item:
            self.items[item["ref"]]["state"] = "revoked"
            return True
        return False

    def connect(self):
        self.site = node.Node(self.store, self.cfg, self.clock, authority=self.authority)
        self.access = self.site.objects

    def gateway(self):
        self.authority = None
        self.spec.pop("source_sha256")
        self.path = self.root / "issuer.db"
        self.spec.update(mode="gateway", directory=str(self.path))
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE di_credentials(tenant,system,issuer,ref,actor,issued,expires,state)")
        self.db.execute("CREATE TABLE di_object_grants(tenant,system,target,resource,action,owner,delegates,expires)")
        for item in self.items.values():
            self.db.execute("INSERT INTO di_credentials VALUES(?,?,?,?,?,?,?,?)", tuple(item[k] for k in CREDENTIAL))
        for row in self.rows.values():
            self.db.execute("INSERT INTO di_object_grants VALUES(?,?,?,?,?,?,?,?)",
                            (*[row[k] for k in OBJECT], row["owner"], json.dumps(row["delegates"]), row["expires"]))
        self.db.commit()
        self.connect()

    def context(self, ref="ticket-a", target="web.request", **overrides):
        ctx = dict(tenant="local", system="orders", actor=self.items[ref]["actor"], credential=ref,
                   target=target, action=self.actions[target][0], resource="order:628")
        return {**ctx, **overrides}

    def cases(self):
        return [{"context": self.context(ref, target), "expected": expected} for target in self.actions
                for ref, expected in (("ticket-a", "pass"), ("ticket-b", "deny"))]

    def packet(self):
        return response.validate_access(self.access, self.cases(), self.keys["validation"])

    def sign(self, packet):
        ticket = response.request(self.access, packet, self.box)
        self.assertTrue(self.box.decide(ticket, "approved", "operator"))
        return response.approve(self.access, packet, self.box, ticket, model.digest(packet), self.keys["approval"])

    def enable(self):
        signed = self.sign(self.packet())
        self.assertEqual(response.apply(self.access, signed, self.box)["state"], "active")
        return signed

    def check(self, expected, **changes):
        self.assertEqual(self.site.check(self.context(**changes))["decision"], expected)


class Objects(SiteFixture):
    def test_older_processes_cannot_skip_a_newly_enrolled_target(self):
        old = copy.deepcopy(self.cfg)
        del old["object_access"]["actions"]["database.read"]
        previous = node.Node(self.store, old, self.clock, authority=self.authority)
        del old["object_access"]
        plain = node.Node(self.store, old, self.clock)
        request = {"actor": "customer-b", "target": "database.read"}
        self.assertEqual(plain.check(request)["decision"], "pass")
        self.enable()
        for other in (plain, previous):
            with self.assertRaises(model.Refused):
                other.check(request)
        self.assertEqual(self.site.check(request)["decision"], "deny")

    def test_existing_control_and_normal_work_are_preserved(self):
        self.check("deny")
        self.assertEqual(self.site.check(dict(actor="customer-a", target="service.read"))["decision"], "pass")
        self.enable()
        self.connect()
        self.assertEqual(self.site.check(dict(actor="customer-a", target="backup.delete"))["decision"], "deny")
        for target in self.actions:
            self.check("pass", target=target)
            self.check("pass", target=target, ref="ticket-c")
            self.check("deny", target=target, ref="ticket-b")
            self.check("deny", target=target, tenant="other")
            self.check("deny", target=target, system="other")
            self.check("deny", target=target, resource="order:111")
            self.check("deny", target=target, action="delete")
            self.check("deny", target=target, actor="customer-b")
            self.assertEqual(self.site.check({"actor": "customer-a", "target": target})["decision"], "deny")
        report = response.status(self.access)
        self.assertEqual(report["incidents"][0]["attempts"], 4)
        self.assertFalse(report["responses"] or self.writes)
        self.assertNotIn("order:628", json.dumps(report))
        self.assertNotIn("ticket-b", json.dumps(report))
        self.assertNotIn("customer-b", json.dumps(report))
        self.rows["web.request"]["delegates"] = []
        self.check("deny", ref="ticket-c")
        self.rows["web.request"]["expires"] = int(self.clock())
        self.check("deny")
        del self.rows["web.request"]
        self.check("deny")

    def test_guard_cannot_replace_a_native_veto_or_recovery(self):
        self.enable()
        request = self.context()
        actor = node.claims(self.cfg, {"actor": request["actor"]})["actor"]
        self.site.active = {"revision": 5}
        self.store._run("INSERT INTO control_leases VALUES('test',5,'web.request','actor',?,?,'waiting','')",
                        (actor, int(self.clock()+100)))
        self.assertEqual(self.site.check(request)["reason"], "containment")
        self.assertEqual(self.site._decide("database.read", {"actor": actor}, None)["decision"], "deny")
        self.assertNotIn("web.request", gates.snapshot(self.site)["scopes"])
        self.spec["actions"]["backup.delete"] = ["delete"]
        with self.assertRaises(model.Refused):
            self.connect()

    def test_labelled_replay_needs_real_objects_and_both_outcomes_per_operation(self):
        for edit in ("incomplete", "incorrect", "unavailable", "duplicate", "credential"):
            cases = self.cases()
            if edit == "incomplete":
                cases.pop()
            elif edit == "incorrect":
                cases[1]["expected"] = "pass"
            elif edit == "unavailable":
                cases[1]["context"]["resource"] = "missing"
            elif edit == "duplicate":
                cases.append(cases[0])
            else:
                cases[1]["context"]["credential"] = "ticket-a"
            with self.assertRaises(model.Refused):
                response.validate_access(self.access, cases, self.keys["validation"])
        with self.assertRaises(model.Refused):
            response.validate_access(self.access, self.cases(), self.keys["approval"])
        self.assertFalse(self.access.active())

    def test_administrator_countersignature_and_immutable_plan(self):
        packet = self.packet()
        ticket = response.request(self.access, packet, self.box)
        def sign():
            return response.approve(self.access, packet, self.box, ticket, model.digest(packet), self.keys["approval"])
        with self.assertRaises(model.Refused):
            sign()
        self.box.decide(ticket, "deny", "admin")
        with self.assertRaises(model.Refused):
            sign()
        approved = self.sign(packet)
        wrong = copy.deepcopy(approved)
        wrong["packet"]["body"]["proof"]["cases"] += 1
        with self.assertRaises(model.Refused):
            response.apply(self.access, wrong, self.box)
        self.check("deny")
        response.apply(self.access, approved, self.box)
        with self.assertRaises(model.Refused):
            response.apply(self.access, approved, self.box)
        self.store.put(SLOT, wrong)
        self.check("deny")
        self.cfg.pop("object_access")
        with self.assertRaises(model.Refused):
            self.connect()

    def test_source_pin_and_issuer_errors_fail_closed(self):
        self.enable()
        for change in [dict(issued=True), dict(issued=int(self.clock()+1)), dict(state="suspended"),
                       dict(expires=int(self.clock())), dict(issuer="other"), dict(tenant="other"),
                       dict(system="other"), dict(ref="ticket-b")]:
            with patch.dict(self.items["ticket-a"], change):
                self.check("deny")
        with self.assertRaises(model.Refused):
            self.site.check(self.context(owner="customer-a"))
        self.spec["source_sha256"] = "0"*64
        with self.assertRaises(model.Refused):
            self.connect()

    def test_existing_signed_gateway_for_products_without_source(self):
        self.gateway()
        self.enable()
        server = gates.server(self.site, 0)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        cfg = dict(key_env="DI_GATE", port=server.server_port, tenant="local", system="orders")
        def ask(ref, target):
            ctx = self.context(ref, target)
            return client.permits_object(cfg, **{k:v for k,v in ctx.items() if k not in ("tenant", "system")})
        for target in self.actions:
            self.assertTrue(ask("ticket-a", target))
            self.assertTrue(ask("ticket-c", target))
            self.assertFalse(ask("ticket-b", target))
            self.assertFalse(client.permits(cfg, target, actor="customer-a"))
        self.db.execute("INSERT INTO di_object_grants SELECT * FROM di_object_grants")
        self.db.commit()
        self.assertFalse(ask("ticket-a", "database.read"))
        self.db.execute("DROP TABLE di_credentials")
        self.db.commit()
        self.assertFalse(ask("ticket-a", "web.request"))
