"""Temporary protection around the real local approval store, using only synthetic records."""
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.demo import virtual_patch as demo
from dynamic_immunity.demo.response import CVE, pin
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.ops import virtual_patch as virtual
from dynamic_immunity.outbox import Outbox

KEY = demo.NAME


class Fixture:
    def start(self, mode="runtime", target="web.request", failed=False, **changes):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "demo"
        env = patch.dict(os.environ, {demo.HEALTH: secrets.token_hex(32)})
        env.start()
        self.addCleanup(env.stop)
        demo.create(self.home, mode, target, failed)
        self.now = int(time.time()) + 1
        if changes:
            config.init_home(self.home, dict(virtual_patches={KEY: changes}))
        self.open()

    def open(self):
        self.engine = Engine.open(self.home)
        self.addCleanup(self.engine.store.close)
        self.engine.clock = lambda: self.now
        self.box = Outbox(self.home, self.engine.config, self.engine.store, clock=self.engine.clock)
        self.worker = Defender(self.engine, outbox=self.box)
        self.plan = self.engine.config["virtual_patches"][KEY]

    def read(self, filename):
        return json.loads((self.home / filename).read_bytes())

    def write(self, filename, data):
        (self.home / filename).write_text(json.dumps(data), encoding="utf-8")

    def update_file(self, filename, **fields):
        self.write(filename, dict(self.read(filename), **fields))

    def replace_panel(self, group, change):
        path = self.home / (group + ".json")
        panel = self.read(path)
        change(panel)
        self.write(path, panel)
        self.plan[group] = pin(path)
        config.init_home(self.home, {"virtual_patches": {KEY: {group: self.plan[group]}}})

    def prepare(self):
        return virtual.prepare(self.worker, KEY)

    def status(self):
        return virtual.status(self.engine, KEY)

    def vote(self, pending, decision="approved"):
        identifier = pending["approval"]
        self.assertTrue(self.box.decide(identifier, decision, "test-admin"))
        return self.worker.execute_approval(self.box.get(identifier))

    def pilot(self):
        pending = self.prepare()
        self.assertEqual(pending["state"], "awaiting_approval")
        self.assertEqual(self.vote(pending)["state"], "pilot")
        return pending

    def health(self, advance=1, **changes):
        self.now += advance
        row = self.status()
        body = dict(approval=row["approval"], proof=row["proof"], observed=self.now,
                    healthy=True, false_positives=0, samples=5)
        body.update(changes)
        self.write("health.json", virtual.attest(demo.HEALTH, body))
        return self.monitor()

    def monitor(self):
        return virtual.monitor(self.engine, self.box, KEY)

    def activate(self):
        self.pilot()
        self.assertEqual(self.health()["state"], "pilot")
        self.assertEqual(self.health(31)["state"], "active")

    def request(self, value="all", who="example-client"):
        return self.engine.evaluate(http_event("GET", "/api/export?scope=" + value, {}, client_ip=who))


class Decisions(Fixture, unittest.TestCase):
    def setUp(self):
        self.start()

    def test_advisory_cannot_promote_by_timeout_or_optional_review(self):
        rule = dict(surface="server", match={"all": [
            dict(field="path_clean", op="eq", value="/api/export"), dict(field="args", op="eq", value="scope=all")]})
        draft = lifecycle.propose(self.engine, rule, origin="cve", evidence=[], preventive=True)
        self.assertTrue(draft["accepted"])
        self.now += self.engine.config["learning"]["observe_seconds"] + 1
        self.assertIn(draft["id"], lifecycle.cycle(self.engine, reviewer=lambda _: (True, ""))["held"])
        self.assertFalse(self.request().blocked)
        old = self.engine.store.antibody(draft["id"])
        old["state"] = "active"
        self.engine.store.save_antibody(old)
        self.engine.reload()
        self.assertFalse(self.request().blocked)

    def test_durable_decision_and_no_replay_or_unapproved_global_veto(self):
        pending = self.prepare()
        self.assertEqual(pending["record"]["context"]["priority"], "emergency")
        self.assertEqual(self.prepare()["approval"], pending["approval"])
        self.assertFalse(self.request().blocked)
        self.assertEqual(self.status()["shadow_matches"], 1)
        forged = dict(self.box.get(pending["approval"]), decision="approved", by="fake")
        self.assertFalse(self.worker.execute_approval(forged)["done"])
        self.assertFalse(self.status()["enforcing"])
        self.assertEqual(self.vote(pending, "denied")["state"], "denied")
        self.assertFalse(self.worker.execute_approval(forged)["done"])
        self.assertEqual(self.prepare()["state"], "denied")
        self.assertFalse(self.box.pending())

    def test_approval_tamper_expiry_and_withdrawal(self):
        pending = self.prepare()
        self.engine.store._run("UPDATE outbox_approvals SET body='changed' WHERE id=?", (pending["approval"],))
        self.assertFalse(self.vote(pending)["done"])
        self.assertFalse(self.request().blocked)
        self.start()
        row = self.prepare()
        self.now = int(self.box.get(row["approval"])["expires"]) + 1
        self.assertEqual(self.monitor()["state"], "expired")
        self.start()
        row = self.pilot()
        virtual.withdraw(self.engine, self.box, KEY)
        self.assertFalse(self.worker.execute_approval(self.box.get(row["approval"]))["done"])
        self.assertFalse(self.request().blocked)

    def test_changes_between_evaluation_and_approval_are_not_grants(self):
        for path in ("validation.json", "training.json", "runtime.json", "advisory.json"):
            with self.subTest(path=path):
                self.start()
                pending = self.prepare()
                self.write(path, {})
                self.assertEqual(self.vote(pending)["state"], "stale")
                self.assertFalse(self.status()["enforcing"])

    def test_source_review_binding_and_no_implicit_mode_switch(self):
        self.start("source")
        pending = self.prepare()
        self.assertEqual(pending["record"]["context"]["review"]["provider"], "claude")
        (self.home / "sample/service.py").write_text("# changed")
        self.assertEqual(self.vote(pending)["state"], "stale")
        self.assertFalse(self.request().blocked)
        self.start("runtime")
        self.assertFalse((self.home / "sample").exists())
        with patch("dynamic_immunity.feeds.response.source_context", side_effect=AssertionError), \
                patch("dynamic_immunity.feeds.code_review.inspect", side_effect=AssertionError):
            self.activate()
        self.start("runtime", source={})
        with self.assertRaises(ValueError):
            self.prepare()

    def test_disjoint_coverage_and_rejection_without_approval(self):
        for col in ("id", "subject"):
            self.start()
            first = self.read("training.json")["cases"][0]
            self.replace_panel("validation", lambda doc: doc["cases"][0].update({col: first[col]}))
            with self.assertRaisesRegex(ValueError, "overlaps"):
                self.prepare()
            self.assertFalse(self.box.pending())
        self.start()
        self.replace_panel("validation", lambda doc: doc["cases"][2]["fields"].update(args="scope=all"))
        self.assertEqual(self.prepare()["state"], "rejected")
        self.assertFalse(self.box.pending())

    def test_binding_to_affected_asset_and_scheduled_deduplication(self):
        self.assertEqual(virtual.prepare(self.worker, KEY, focus=["CVE-2099-99999"])["state"], "out_of_scope")
        self.assertFalse(self.box.pending())
        for delta in (dict(exposure="unknown"), dict(version="1.0.1"), dict(service="other"),
                      dict(sha256="0"*64), dict(observed=self.now - 1000)):
            self.start()
            self.update_file("runtime.json", **delta)
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.box.pending())
        self.start(automatic=True)
        self.assertEqual(self.worker.settings["timers"]["virtual-patch"], 60)
        for _ in range(2):
            self.assertEqual(self.worker._handle("virtual-patch", {})["results"][0]["state"], "awaiting_approval")
        self.assertEqual(len(self.box.pending()), 1)

    def test_missing_vendor_fix_still_allows_temporary_protection(self):
        doc = self.read("config.json")
        del doc["updates"]["orders"]["response"]["candidate"]
        self.write("config.json", doc)
        self.engine.store.close()
        self.open()
        self.activate()
        self.assertTrue(self.request().blocked)

    def test_urgency_changes_wait_never_replaces_approval(self):
        for exposure, tier, wait in (("external", "high", 1800), ("internal", "internal", 3600),
                                     ("isolated", "standard", 86400)):
            self.start()
            self.write("links.json", [])
            self.update_file("runtime.json", exposure=exposure)
            row = self.prepare()
            self.assertEqual((row["state"], row["record"]["context"]["priority"]), ("observing", tier))
            self.assertFalse(self.request().blocked)
            self.assertFalse(self.box.pending())
            self.now += wait
            self.update_file("runtime.json", observed=self.now)
            self.assertEqual(self.monitor()["state"], "awaiting_approval")
            self.assertFalse(self.request().blocked)
        self.start()
        self.write("links.json", [])
        self.engine.store.put("kev_catalog", dict(fetched=self.now, ids=[CVE]))
        self.assertEqual(self.prepare()["state"], "awaiting_approval")

    def test_ai_only_sees_counts_and_approved_options(self):
        self.start("source", author="ai")
        model = Mock()
        model.name = "test-reviewer"
        model.complete.return_value = '{"choice":1}'
        self.worker.gap_author = Mock(return_value=model)
        pending = self.prepare()
        prompt = model.complete.call_args.args[1]
        for raw in ("orders", "service.py", "/api/export", "scope=all", "validation", "training-subject"):
            self.assertNotIn(raw, prompt)
        self.assertEqual(pending["record"]["proposal"]["selector"]["method"], "get")
        self.assertEqual(self.vote(pending)["state"], "pilot")
        model.complete.assert_called_once()
        self.start(author="ai")
        model.complete.return_value = '{"choice":0,"command":"no"}'
        self.worker.gap_author = Mock(return_value=model)
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.box.pending())
