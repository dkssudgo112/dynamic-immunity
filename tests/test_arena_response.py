"""Exercise Arena grants against simulated business events, an isolated DB and a test clock."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import config, edge
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.demo import virtual_patch as demo
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import arena, arena_memory as memory, label_review, lifecycle
from dynamic_immunity.ops import virtual_patch
from dynamic_immunity.outbox import Outbox, review
from test_arena_memory import contract, event


class Response(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "site"
        config.init_home(self.home)
        self.now = 1000000.
        self.open()
        arena.spar(generations=3, profile="typical", seed=5, source=self.e)
        self.case = contract()
        self.e.config["learning"]["contracts"] = [self.case]

    def open(self):
        self.e = Engine.open(self.home, clock=lambda: self.now)
        self.addCleanup(self.e.store.close)
        self.box = Outbox(self.home, self.e.config, self.e.store, clock=self.e.clock)
        self.worker = Defender(self.e, Roster(self.e.config, providers=[]), outbox=self.box)

    def request(self, **scope):
        self.case["arena_response"] = scope
        return memory.request_reviews(self.e, self.box)

    def vote(self, identifier, decision="approved"):
        self.assertTrue(self.box.decide(identifier, decision, "manager"))
        return next(o for o in self.box.pump() if o["id"] == identifier)

    def apply(self, **scope):
        self.key, = self.request(**scope)
        row = self.worker.execute_approval(self.vote(self.key))
        self.assertTrue(row["done"], row)
        self.ab = row["antibody"]
        return self.e.store.antibody(self.ab)

    def clients(self):
        by_group = {}
        for n in range(1, 255):
            ip = f"192.0.2.{n}"
            by_group[virtual_patch.in_pilot(self.key, "ip:" + ip, 25)] = ip
            if len(by_group) == 2:
                return by_group[True], by_group[False]
        self.fail("could not sample both cohorts")

    def live(self, who, scope="all"):
        return self.e.evaluate(http_event("GET", f"/api/export?scope={scope}&project=juniper",
                                          {}, b"", who, ts=self.now))

    def test_high_wait_is_per_rule_and_does_not_shorten_other_lifecycles(self):
        ab = self.apply(priority="high", reference="OPS-123")
        self.assertEqual(ab["state"], "observing")
        self.assertEqual(self.e.config["learning"]["observe_seconds"], 86400)
        self.assertEqual(memory.status(self.e)[0]["eligible_at"], self.now + 1800)
        self.assertEqual(ab["expires"], self.now + 86400)
        self.now += 1799
        self.assertFalse(lifecycle.cycle(self.e)["promoted"])
        self.assertFalse(self.e.evaluate(event()).blocked)
        self.now += 1
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [self.ab])
        self.assertTrue(self.e.evaluate(event()).blocked)
        self.assertFalse(self.e.evaluate(event("mine")).blocked)

    def test_short_drill_clock_cannot_skip_standard_site_observation(self):
        self.e.config["learning"]["observe_seconds"] = 20
        self.apply(priority="standard")
        self.now += 86399
        self.assertFalse(lifecycle.cycle(self.e)["promoted"])
        self.assertFalse(self.e.evaluate(event()).blocked)
        self.now += 1
        self.assertEqual(lifecycle.cycle(self.e)["promoted"], [self.ab])

    def test_expired_decision_does_not_get_a_new_ttl_when_consumed_late(self):
        ticket, = self.request(priority="emergency", reference="OPS-11", ttl_seconds=90)
        approved = self.vote(ticket)
        self.now += 90
        self.assertEqual(self.worker.execute_approval(approved)["state"], "stale")
        self.assertFalse(self.e.store.antibodies())

    def test_other_process_can_revoke_before_cached_engine_refresh(self):
        self.apply(priority="emergency", reference="OPS-66", pilot_percent=25)
        inside, _ = self.clients()
        self.assertTrue(self.live(inside).blocked)
        other = Engine.open(self.home, clock=self.e.clock)
        self.addCleanup(other.store.close)
        self.assertTrue(lifecycle.report_false_positive(other, self.ab))
        self.assertFalse(self.live(inside).blocked)

    def test_health_signature_must_match_the_independent_monitor(self):
        path = self.home / "bad-monitor.json"
        env = "DI_TEST_ARENA_HEALTH"
        with patch.dict(os.environ, {env: "h" * 40}):
            self.apply(priority="emergency", reference="OPS-95", pilot_percent=25,
                       health=str(path), health_env=env)
            inside, _ = self.clients()
            report = dict(approval=self.key, proof=self.box.get(self.key)["payload"]["proof"],
                          observed=int(self.now), healthy=True, false_positives=0, samples=2)
            path.write_text(json.dumps({"report": report, "mac": "invalid"}), encoding="utf-8")
            self.assertFalse(self.live(inside).blocked)
            self.assertIn(self.ab, lifecycle.cycle(self.e)["rejected"])

    def test_emergency_independent_validation_and_grant_before_pilot(self):
        self.key, = self.request(priority="emergency", reference="OPS-234", pilot_percent=25)
        inside, outside = self.clients()
        pending = self.box.get(self.key)
        self.assertIn("25%", pending["body"])
        self.assertIn("25%", review.overview(self.box, pending))
        self.assertFalse(self.live(inside).blocked)
        self.assertFalse(self.worker.execute_approval(dict(pending, decision="approved"))["done"])
        result = self.worker.execute_approval(self.vote(self.key))
        self.assertEqual(result["live_state"], "active")
        self.assertEqual(memory.status(self.e)[0]["phase"], "pilot")
        self.assertTrue(self.live(inside).blocked)
        self.assertFalse(self.live(outside).blocked)
        self.assertFalse(self.live(inside, "mine").blocked)
        self.assertFalse(self.e.store.principal("ip:" + inside)["blocked_until"])
        self.assertNotIn("engine", edge.snapshot(self.e))
        self.assertIsNone(edge.binary(self.e))
        self.assertEqual(self.e.store.antibody(result["antibody"])["evidence"], [])
        # A limited grant must not become an unrestricted denial in the next exercise.
        with tempfile.TemporaryDirectory() as t:
            clone, _ = arena.private_engine(self.e, Path(t))
            self.addCleanup(clone.store.close)
            self.assertNotIn(result["antibody"], {r.id for r in clone.rules})

    def test_no_extension_by_traffic_restart_or_late_cycle(self):
        record = self.apply(priority="emergency", reference="OPS-234", pilot_percent=25, ttl_seconds=600)
        inside, _ = self.clients()
        self.now += 400
        self.assertTrue(self.live(inside).blocked)
        self.assertEqual(self.e.store.antibody(self.ab)["expires"], record["expires"])
        self.e.store.close()
        self.open()
        self.e.config["learning"]["contracts"] = [self.case]
        self.now += 199
        self.assertTrue(self.live(inside).blocked)
        self.now += 1
        self.assertFalse(self.live(inside).blocked)
        self.assertIn(self.ab, lifecycle.cycle(self.e)["expired"])
        self.assertEqual(self.e.store.antibody(self.ab)["state"], "retired")
        self.assertFalse(memory.request_reviews(self.e, self.box))

    def test_false_positive_rolls_back_only_the_approved_rule(self):
        others = {r.id for r in self.e.rules}
        self.apply(priority="emergency", reference="OPS-41", pilot_percent=25)
        inside, _ = self.clients()
        self.assertTrue(self.live(inside).blocked)
        self.e.store.add_corpus("server", json.dumps({"view": event().view}), 100, principal="verified", vouched=True)
        self.assertIn(self.ab, lifecycle.cycle(self.e)["rejected"])
        self.assertFalse(self.live(inside).blocked)
        self.assertEqual(others, {r.id for r in self.e.rules})
        self.assertIn("false_positive", memory.status(self.e)[0]["note"])
        self.assertFalse(memory.request_reviews(self.e, self.box))

    def test_explicit_denial_cannot_start_a_pilot(self):
        identifier, = self.request(priority="emergency", reference="OPS-41", pilot_percent=25)
        self.assertFalse(self.worker.execute_approval(self.vote(identifier, "denied"))["done"])
        self.assertFalse(self.e.store.antibodies())
        self.assertFalse(memory.request_reviews(self.e, self.box))

    def test_change_after_vote_and_stale_veto(self):
        identifier, = self.request(priority="high", reference="OPS-41")
        granted = self.vote(identifier)
        self.case["arena_response"]["priority"] = "emergency"
        self.assertEqual(self.worker.execute_approval(granted)["state"], "stale")
        self.assertFalse(self.e.store.antibodies())
        self.apply(priority="emergency", reference="OPS-41", pilot_percent=25)
        inside, _ = self.clients()
        self.assertTrue(self.live(inside).blocked)
        self.e.store._run("UPDATE outbox_approvals SET title='edited' WHERE id=?", (self.key,))
        self.assertFalse(self.live(inside).blocked)
        self.assertIn(self.ab, lifecycle.cycle(self.e)["rejected"])

    def test_emergency_cannot_replace_independent_labels_or_bypass_reviewer(self):
        site = copy.deepcopy(self.case)
        self.case["allow"][0] = "GET /api/export?scope=all&project=normal"
        self.assertFalse(self.request(priority="emergency", reference="OPS-21"))
        self.case.update(site)
        self.key, = self.request(priority="emergency", reference="OPS-21", pilot_percent=25)
        vote = self.vote(self.key)
        result = memory.resolve(self.e, self.box, vote, reviewer=lambda record: (False, "needs review"))
        self.assertEqual(result["live_state"], "observing")
        self.assertIn(result["antibody"], lifecycle.cycle(self.e)["held"])
        self.assertFalse(self.live(self.clients()[0]).blocked)

    def test_no_promotion_after_concurrent_operator_veto(self):
        self.apply(priority="high", reference="OPS-26")
        self.now += 1800

        def revoke(record):
            lifecycle.report_false_positive(self.e, record["id"])
            return True, "ok"

        self.assertFalse(lifecycle.cycle(self.e, reviewer=revoke)["promoted"])
        self.assertEqual(self.e.store.antibody(self.ab)["state"], "rejected")

    def test_invalid_and_mixed_priorities_cannot_fall_back_to_weaker_controls(self):
        for scope in (dict(priority="unknown"), dict(priority="high"), dict(priority="emergency"),
                      dict(priority="emergency", reference="OPS-9", pilot_percent=26),
                      dict(priority="emergency", reference="OPS-9", ttl_seconds=3601),
                      dict(priority="incident", incident="unknown"), dict(priority="high", virtual_patch="site"),
                      dict(priority="standard", pilot_percent=10), dict(priority="high", reference="OPS-1", ttl_seconds=10),
                      dict(priority="emergency", reference="OPS-9", health="relative")):
            with self.subTest(scope=scope):
                self.assertFalse(self.request(**scope))
        self.assertFalse(self.box.pending())
        self.assertFalse(self.e.store.antibodies())

    def test_risk_from_virtual_patch_is_rechecked_before_approval(self):
        with patch.object(virtual_patch, "arena_risk", return_value=("emergency", "verified")) as priority:
            key, = self.request(virtual_patch="local-service")
            self.assertEqual(self.box.get(key)["payload"]["response"]["priority"], "emergency")
            priority.return_value = ("high", "changed")
            self.assertFalse(self.worker.execute_approval(self.vote(key))["done"])
        self.assertFalse(self.e.store.antibodies())

    def test_pending_request_cannot_authorize_a_later_expansion(self):
        old, = self.request(priority="high", reference="OPS-7")
        self.case["arena_response"] = dict(priority="emergency", reference="OPS-7", pilot_percent=25)
        self.worker._handle("cycle", {})
        self.assertEqual(self.box.get(old)["decision"], "withdrawn")
        self.assertFalse(self.box.decide(old, "approved", "operator"))
        new, = self.box.pending()
        self.assertNotEqual(new["id"], old)
        self.assertEqual(new["payload"]["response"]["priority"], "emergency")
        self.assertFalse(self.e.store.antibodies())
        self.assertFalse(memory.request_reviews(self.e, self.box))

    def test_urgent_reassessment_replaces_only_an_observer_with_a_new_grant(self):
        initial = self.apply(priority="standard")
        self.assertEqual(initial["state"], "observing")
        next_id, = self.request(priority="emergency", reference="OPS-83", pilot_percent=25)
        self.assertNotEqual(next_id, self.key)
        self.assertEqual(self.e.store.antibody(self.ab)["state"], "retired")
        self.key = next_id
        inside, _ = self.clients()
        self.assertFalse(self.live(inside).blocked)
        second = self.worker.execute_approval(self.vote(next_id))
        self.assertEqual(second["live_state"], "active")
        self.assertNotEqual(second["antibody"], self.ab)
        self.assertTrue(self.live(inside).blocked)

    def test_operator_retirement_is_never_overridden_by_a_higher_risk(self):
        self.apply(priority="standard")
        lifecycle.retire(self.e, self.ab)
        self.assertFalse(self.request(priority="emergency", reference="OPS-9"))
        self.assertEqual(self.e.store.antibody(self.ab)["retirement"], "operator")

    def test_virtual_deployment_supplies_risk_without_reusing_an_approval(self):
        import time
        self.e.store.close()
        self.home = self.home.parent / "linked"
        with patch.dict(os.environ, {demo.HEALTH: "k" * 40}):
            demo.create(self.home, "runtime", "web.request")
            self.case["arena_response"] = {"virtual_patch": demo.NAME}
            config.init_home(self.home, {"learning": {"contracts": [self.case]}})
            self.now = int(time.time()) + 1
            self.open()
            arena.spar(generations=3, profile="typical", seed=5, source=self.e)
            ticket, = memory.request_reviews(self.e, self.box)
            self.assertEqual(self.box.get(ticket)["payload"]["response"]["priority"], "emergency")
            self.assertFalse(self.e.store.antibodies())
            self.assertFalse(self.box.get(ticket)["decision"])

    def test_real_incident_needs_confirmed_local_evidence_and_is_scoped_by_subject(self):
        actor = "ip:192.0.2.32"
        args = dict(principal=actor, surface="server", stage="normal", danger=0, ts=self.now, rules=[])
        self.e.store.touch_incident(id="local-case", **args)
        self.e.store.add_event(id="local-event", kind="http.request", action="allow", flagged=True,
                               drill=False, payload=json.dumps({"view": event().view}), incident="local-case", **args)
        label_review.capture(self.e, self.e.store.incident("local-case"),
                             dict(verdict="attack", confidence=.98), "independent")
        self.assertFalse(self.request(priority="incident", incident="local-case"))
        record = label_review.report(self.e, "local-case")
        label_review.decide(self.e, "local-case", record["proof"], "attack")
        self.now += 30
        ab = self.apply(priority="incident", incident="local-case")
        self.assertEqual(ab["state"], "active")
        self.assertTrue(self.live("192.0.2.32").blocked)
        self.assertFalse(self.live("192.0.2.31").blocked)
        self.assertFalse(self.live("192.0.2.32", "mine").blocked)
        self.now += 870
        self.assertFalse(self.live("192.0.2.32").blocked)

    def test_signed_monitor_false_positive_is_honored_while_worker_is_asleep(self):
        path = self.home / "independent.json"
        env = "DI_TEST_ARENA_HEALTH"
        with patch.dict(os.environ, {env: "s" * 40}):
            self.apply(priority="emergency", reference="OPS-7", pilot_percent=25, health=str(path), health_env=env)
            inside, _ = self.clients()
            self.assertTrue(self.live(inside).blocked)
            grant = self.box.get(self.key)
            report = dict(approval=self.key, proof=grant["payload"]["proof"], observed=int(self.now),
                          healthy=True, false_positives=1, samples=3)
            path.write_text(json.dumps(virtual_patch.attest(env, report)), encoding="utf-8")
            self.assertFalse(self.live(inside).blocked)
            report.update(false_positives=0)
            path.write_text(json.dumps(virtual_patch.attest(env, report)), encoding="utf-8")
            self.assertFalse(self.live(inside).blocked)
            self.assertIn(self.ab, lifecycle.cycle(self.e)["rejected"])

    def test_authenticated_monitor_timeout_and_wrong_grant_fail_safe(self):
        path = self.home / "monitor.json"
        env = "DI_TEST_ARENA_HEALTH"
        with patch.dict(os.environ, {env: "m" * 40}):
            self.apply(priority="emergency", reference="OPS-92", pilot_percent=25,
                       health=str(path), health_env=env)
            inside, _ = self.clients()
            self.now += virtual_patch.HEARTBEAT
            report = dict(approval="different", proof=self.box.get(self.key)["payload"]["proof"],
                          observed=int(self.now), healthy=True, false_positives=0, samples=3)
            path.write_text(json.dumps(virtual_patch.attest(env, report)), encoding="utf-8")
            self.assertFalse(self.live(inside).blocked)
            self.assertIn(self.ab, lifecycle.cycle(self.e)["rejected"])
            self.assertIn("health_timeout", self.e.store.antibody(self.ab)["note"])

    def test_observe_only_installation_never_enforces_an_urgent_grant(self):
        self.e.config["mode"] = "observe"
        self.apply(priority="emergency", reference="OPS-41", pilot_percent=25)
        self.assertFalse(self.live(self.clients()[0]).blocked)
