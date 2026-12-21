"""Long-lived drift plus independent fresh evidence on disposable control nodes."""
import copy
import json
import os
from pathlib import Path
import secrets
import sqlite3
import unittest
from unittest.mock import patch

from dynamic_immunity.control import gates, long_cases, model, node, persistence, policy, release, service, stream
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store
import test_control as lab
from test_engine import tearDownModule

DAY = long_cases.DAY
RIGHT = dict(actor="alex", kind="credential", object="additional-device", state="present")
BASE = [dict(actor="alex", kind="agent", object="endpoint", state="enabled")]
FACTS = [model.PERSISTENCE, *lab.FACTS[:2]]


class Inventory(lab.Isolated):
    def setUp(self):
        super().setUp()
        secrets_env = patch.dict(os.environ, DI_OBSERVER=secrets.token_hex(32))
        secrets_env.start()
        self.addCleanup(secrets_env.stop)
        self.config.update(history_days=180, learn=False)
        self.inventory = self.config["inventory"] = dict(
            key_env="DI_OBSERVER", zone="identity-audit", source="inventory-sensor",
            baseline=str(self.engine.home / "baseline.json"), snapshot=str(self.engine.home / "observation.json"))
        self.reference = persistence.baseline(self.config, BASE)
        self.inventory["fingerprint"] = self.reference["fingerprint"]
        Path(self.inventory["baseline"]).write_bytes(model.canonical(self.reference))
        self.outbox = Outbox(self.engine.home, self.engine.config, self.store, clock=self.clock)

    def snapshot(self, items=None, cfg=None):
        current = dict(complete=True, observed=int(self.clock()), items=BASE + [RIGHT] if items is None else items)
        signed = persistence.attest(cfg or self.config, current, self.clock())
        Path(self.inventory["snapshot"]).write_bytes(model.canonical(signed))
        return signed

    def tick(self):
        return service.central(self.engine, self.config, self.outbox)


class Drift(Inventory):
    def test_quiet_drift_is_visible_before_another_event_and_survives_restart(self):
        frame = self.snapshot()
        for raw in ("additional-device", "alex", "endpoint"):
            self.assertNotIn(raw, json.dumps([frame, self.reference]))
        file = self.engine.home / "private.db"
        with patch.object(self.outbox, "notify") as notify:
            for i in range(2):
                db = Store(file)
                with patch.object(self.engine, "store", db):
                    try:
                        report = self.tick()["inventory"]
                        self.assertEqual((report["added"], report["confirmed"]), (1 - i, i))
                        self.assertEqual(self.tick()["inventory"]["newly_confirmed"], 0)
                    finally:
                        db.close()
                self.clock.now += 150 * DAY
                self.snapshot()
            self.assertEqual(notify.call_count, 2)

    def test_drift_plus_three_month_history_has_a_reviewable_timeline(self):
        stream.accept(self.store, self.config, lab.frames(self.config, self.clock(), facts=lab.FACTS[:1]), self.clock())
        self.snapshot()
        self.tick()
        self.clock.now += 90 * DAY
        self.snapshot()
        result = self.tick()
        self.assertEqual(len(result["long_cases"]), 1)
        case, = long_cases.review(self.store, "example")
        self.assertEqual(case["span"], 90 * DAY)
        self.assertIsNone(case["estimated_rate"])
        self.assertEqual([e["fact"] for e in case["timeline"]], [lab.FACTS[0], model.PERSISTENCE])
        self.assertNotIn("long_cases", self.tick())
        self.clock.now += 181 * DAY
        self.snapshot()
        self.assertEqual(self.tick()["inventory"]["confirmed"], 0)
        self.assertFalse(long_cases.review(self.store, "example"))

    def test_stale_tampered_incomplete_or_wrong_audience_cannot_refresh_evidence(self):
        signed = self.snapshot()
        self.tick()
        self.clock.now += DAY
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")
        signed["body"]["observed"] += DAY
        Path(self.inventory["snapshot"]).write_bytes(model.canonical(signed))
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")
        self.snapshot(cfg=dict(self.config, audience="other"))
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")
        with self.assertRaises(ValueError):
            persistence.attest(self.config, dict(complete=False, items=[], observed=int(self.clock())), self.clock())
        self.snapshot()
        Path(self.inventory["baseline"]).write_text("{}")
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")

    def test_replay_conflict_clearance_and_reappearance(self):
        frame = self.snapshot()
        self.tick()
        self.snapshot(BASE)
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")
        self.clock.now += 1
        self.snapshot(BASE)
        self.assertEqual(self.tick()["inventory"]["cleared"], 1)
        Path(self.inventory["snapshot"]).write_bytes(model.canonical(frame))
        self.assertEqual(self.tick()["inventory"]["state"], "unavailable")
        self.clock.now += 30 * DAY
        self.snapshot()
        self.assertEqual(self.tick()["inventory"]["confirmed"], 0)

    def test_unhealthy_agent_changed_values_and_missing_objects_are_review_only(self):
        for items in ([], [dict(BASE[0], state="disabled")], BASE + [dict(RIGHT, state="disabled")]):
            self.clock.now += 1
            self.snapshot(items)
            self.tick()
            self.clock.now += 40 * DAY
            self.snapshot(items)
            report = self.tick()["inventory"]
            self.assertEqual((report["differences"], report["confirmed"]), (1, 0))

    def test_no_shared_trust_or_reserved_fact_on_wire(self):
        self.inventory["key_env"] = "DI_SOURCE_0"
        with self.assertRaises(ValueError):
            self.snapshot()
        self.inventory.update(key_env="DI_OBSERVER", zone="boundary0")
        with self.assertRaises(ValueError):
            self.snapshot()
        event = lab.frames(self.config, self.clock())[0]["event"]
        with self.assertRaises(ValueError):
            model.check_event(dict(event, fact=model.PERSISTENCE))


class Protection(Inventory):
    @classmethod
    def setUpClass(cls):
        if not release.signing_tool():
            raise unittest.SkipTest("OpenSSH signing required")
        lab.Signed.setUpClass.__func__(cls)

    def setUp(self):
        super().setUp()
        self.config.update(self.trust, node="pilot", audience="pilot")
        self.site = node.Node(self.memory(), self.config, self.clock)
        self.candidate = policy.learn("example", lab.dataset("train", FACTS), ["database.read"], 1)

    def reviewed(self):
        packet = release.validate(self.candidate, lab.dataset("independent", FACTS), self.config,
                                  self.keys["validation"], self.clock())
        ticket = release.request(packet, self.config, self.outbox, self.clock())
        with self.assertRaises(ValueError):
            release.approve(packet, self.config, self.outbox, ticket, self.keys["approval"], self.clock())
        self.assertTrue(self.outbox.decide(ticket, "approved", "test-reviewer"))
        signed = release.approve(packet, self.config, self.outbox, ticket, self.keys["approval"], self.clock())
        return release.publish(signed, self.config, self.keys["publication"], self.clock())

    def alert(self, actor="alex", facts=lab.FACTS[:2]):
        stream.accept(self.site.store, self.config, lab.frames(self.config, self.clock(), actor, facts), self.clock())

    def check(self, actor="alex"):
        return self.site.check(dict(actor=actor, target="database.read"))["decision"]

    def test_long_drift_alone_never_blocks_and_verified_combination_blocks_only_the_subject(self):
        self.snapshot()
        self.site.drain()
        self.clock.now += 120 * DAY
        self.snapshot()
        self.alert()
        self.site.drain()
        self.assertEqual(self.check(), "pass")
        self.clock.now += 301
        self.snapshot()
        self.site.install(self.reviewed())
        self.assertEqual(self.check(), "pass")
        self.alert("ben")
        self.site.drain()
        self.assertEqual((self.check(), self.check("ben")), ("pass", "pass"))
        self.alert()
        self.assertEqual(self.site.drain()["issued"], 1)
        self.assertEqual((self.check(), self.check("ben")), ("deny", "pass"))
        db = gates.guarded_database(self.site, ":memory:", "alex")
        self.addCleanup(db.close)
        with self.assertRaises(sqlite3.DatabaseError):
            db.execute("SELECT 1")
        self.clock.now += 100
        self.snapshot()
        self.assertEqual(self.site.drain()["issued"], 0)
        self.clock.now += 21
        self.site.drain()
        self.assertEqual(self.check(), "pass")
        self.assertEqual(db.execute("SELECT 1").fetchone(), (1,))

    def test_current_events_can_arrive_first_and_rollback_releases_only_supplement(self):
        self.snapshot()
        self.site.install(self.reviewed())
        self.alert()
        self.site.drain()
        self.assertEqual(self.check(), "pass")
        self.clock.now += DAY
        self.alert()
        self.assertEqual(self.site.drain()["inventory"]["state"], "unavailable")
        self.assertEqual(self.check(), "pass")
        self.clock.now += 1
        self.snapshot()
        self.site.drain()
        self.assertEqual(self.check(), "deny")
        self.assertTrue(self.site.probe(None, service_ok=False)["rolled_back"])
        self.assertEqual(self.check(), "pass")

    def test_independent_labels_and_pinned_baseline_required(self):
        with self.assertRaises(ValueError):
            release.validate(self.candidate, lab.dataset("train", FACTS), self.config,
                             self.keys["validation"], self.clock())
        bad = lab.dataset("independent", FACTS)
        bad[-1]["facts"] = FACTS
        with self.assertRaises(ValueError):
            release.validate(self.candidate, bad, self.config, self.keys["validation"], self.clock())
        artifact = self.reviewed()
        changed = copy.deepcopy(self.config)
        changed["inventory"]["fingerprint"] = model.digest("another reference")
        with self.assertRaises(ValueError):
            node.Node(self.memory(), changed, self.clock).install(artifact)
        with self.assertRaises(ValueError):
            model.check_policy(dict(self.candidate["policy"], clauses=[["iam.active", model.PERSISTENCE]]))
