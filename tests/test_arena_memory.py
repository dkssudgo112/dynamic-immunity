"""Private replay, operator evidence and durable human handoff. No network or model required."""
import contextlib
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
from threading import Barrier
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import cli, config
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import arena, arena_memory as lessons, lifecycle
from dynamic_immunity.outbox import Outbox


def contract():
    return {"surface": "server",
            "deny": [f"GET /api/export?scope=all&project={name}" for name in ("oak", "elm", "box")],
            "allow": [f"GET /api/export?scope=mine&project={name}" for name in ("oak", "elm", "box")]}


def event(scope="all"):
    return http_event("GET", f"/api/export?scope={scope}&project=juniper", {}, b"", "192.0.2.99", dry_run=True)


def no_writer(_engine):
    return []


class DefenseMemory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "site"
        config.init_home(self.home)
        self.now = 1000000.
        self.open()

    def open(self):
        self.e = Engine.open(self.home, clock=lambda: self.now)
        self.addCleanup(self.e.store.close)
        self.box = Outbox(self.home, self.e.config, self.e.store, clock=self.e.clock)
        self.worker = Defender(self.e, outbox=self.box)

    def learn(self):
        return arena.spar(generations=3, profile="typical", seed=5, source=self.e)

    def ticket(self):
        self.learn()
        self.e.config["learning"]["contracts"] = [contract()]
        identifier, = lessons.request_reviews(self.e, self.box)
        return identifier

    def grant(self, identifier, decision="approved"):
        self.assertTrue(self.box.decide(identifier, decision, "test-operator"))
        return next(x for x in self.box.pump() if x["id"] == identifier)

    def test_next_day_uses_lessons_without_changing_live_rules_or_event_history(self):
        self.assertFalse(self.e.evaluate(event()).blocked)
        before = (self.e.store.events(), self.e.store.antibodies(), self.e.store.corpus())
        result = self.learn()
        self.assertGreater(result["defenses"]["saved"], 0)
        self.assertEqual(before, (self.e.store.events(), self.e.store.antibodies(), self.e.store.corpus()))
        self.assertFalse(self.box.pending())
        self.assertFalse(self.e.evaluate(event()).blocked)
        self.e.store.close()
        self.now += 86400
        self.open()
        options = dict(source=self.e, writer=no_writer, generations=1, profile="typical", seed=17)
        cold = arena.spar(**options, remember=False)
        warm = arena.spar(**options)
        self.assertEqual(cold["exam"][1], warm["exam"][1])
        self.assertGreater(warm["exam"][0], cold["exam"][0])
        self.assertEqual(result["defenses"]["saved"], warm["defenses"]["restored"])
        self.assertEqual(warm["defenses"]["saved"], 0)
        for kind in ("legit", "newcomers"):
            passed, total = warm["generations"][0][kind]
            self.assertEqual(passed, total)
        self.assertFalse(self.e.store.antibodies())
        self.assertEqual(lessons.request_reviews(self.e, self.box), [])
        self.assertFalse(self.e.evaluate(event()).blocked)

    def test_scheduled_training_saves_summary_and_reuses_rules(self):
        self.e.config["learning"]["strategy_search"] = False
        first = self.worker.spar()
        self.assertGreater(first["defenses"]["saved"], 0)
        self.now += 86400
        second = self.worker.spar()
        self.assertGreater(second["defenses"]["restored"], 0)
        self.assertEqual(self.e.store.get("arena_last")["defenses"], second["defenses"])
        self.assertFalse(self.e.store.antibodies())
        self.assertFalse(self.box.pending())

    def test_operator_grant_only_starts_observation_and_contract_removal_retires(self):
        identifier = self.ticket()
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.assertEqual(len(self.box.pending()), 1)
        ticket = self.box.get(identifier)
        self.assertNotIn("project=", json.dumps(ticket))
        self.assertNotIn("scope=", json.dumps(ticket))
        self.assertFalse(self.e.store.antibodies())
        fake = dict(ticket, decision="approved", by="forged")
        self.assertFalse(self.worker.execute_approval(fake)["done"])
        real = self.grant(identifier)
        self.assertFalse(self.worker.execute_approval(dict(real, payload={}))["done"])
        # Require an independent review on every host, regardless of locally installed AI CLIs.
        reviewer = Mock(return_value=(True, "independent replay passed"))
        with patch.object(self.worker, "_promotion_reviewer", return_value=reviewer):
            resolved = self.worker.execute_approval(real)
        self.assertTrue(resolved["done"], resolved)
        self.assertFalse(self.worker.execute_approval(real)["done"])
        ab = self.e.store.antibody(resolved["antibody"])
        self.assertEqual(ab["state"], "observing")
        self.assertEqual(ab["rule"]["_arena_approval"], identifier)
        self.assertEqual(ab["evidence"], [])
        self.e.config["learning"]["contain_while_observing"] = True
        self.assertFalse(self.e.evaluate(event()).blocked)
        self.now += 86401
        reviewer.assert_not_called()
        self.assertEqual(lifecycle.cycle(self.e)["held"], [ab["id"]])
        self.assertEqual(lifecycle.cycle(self.e, reviewer=reviewer)["promoted"], [ab["id"]])
        reviewer.assert_called_once()
        self.assertTrue(self.e.evaluate(event()).blocked)
        self.assertFalse(self.e.evaluate(event("mine")).blocked)
        # The private clock and the real clock have unrelated epochs.
        inherited = arena.spar(source=self.e, generations=1, profile="typical", seed=17, writer=no_writer)
        self.assertEqual(inherited["defenses"]["restored"], 0)
        self.assertGreater(inherited["exam"][0], 0)
        self.assertEqual(lessons.status(self.e)[0]["live_state"], "active")
        self.e.config["learning"]["contracts"] = []
        self.assertIn(ab["id"], lifecycle.cycle(self.e)["expired"])
        self.assertFalse(self.e.evaluate(event()).blocked)
        self.assertEqual(self.learn()["defenses"]["restored"], 0)
        self.assertFalse(lessons.request_reviews(self.e, self.box))

    def test_denial_cannot_be_retried_by_next_run(self):
        identifier = self.ticket()
        reply = self.worker.execute_approval(self.grant(identifier, "denied"))
        self.assertFalse(reply["done"])
        self.assertEqual(reply["state"], "denied")
        self.assertFalse(self.learn()["defenses"]["restored"])
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.assertFalse(self.e.store.antibodies())

    def test_changed_contract_after_vote_invalidates_ticket(self):
        granted = self.grant(self.ticket())
        self.e.config["learning"]["contracts"][0]["deny"][1] += "&changed=1"
        self.assertEqual(self.worker.execute_approval(granted)["state"], "stale")
        self.assertFalse(self.e.store.antibodies())

    def test_disk_policy_change_invalidates_cached_worker_decision(self):
        granted = self.grant(self.ticket())
        path = self.home / "config.json"
        saved = json.loads(path.read_bytes())
        saved["mode"] = "observe"
        path.write_text(json.dumps(saved), encoding="utf-8")
        self.assertEqual(self.worker.execute_approval(granted)["state"], "stale")
        self.assertFalse(self.e.store.antibodies())

    def test_an_operator_retirement_is_not_reset_by_another_exercise(self):
        reply = self.worker.execute_approval(self.grant(self.ticket()))
        self.assertTrue(lifecycle.retire(self.e, reply["antibody"]))
        self.assertEqual(self.learn()["defenses"]["restored"], 0)
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.assertFalse(self.e.evaluate(event()).blocked)

    def test_changed_observation_policy_or_rule_invalidates_the_grant(self):
        granted = self.grant(self.ticket())
        self.e.config["learning"]["observe_seconds"] = 0
        self.assertEqual(self.worker.execute_approval(granted)["state"], "stale")
        identifier, = lessons.request_reviews(self.e, self.box)
        granted = self.grant(identifier)
        records = self.e.store.get(lessons.KEY)
        records[granted["payload"]["candidate"]]["match"]["all"][0]["value"] = "/other"
        self.e.store.put(lessons.KEY, records)
        self.assertFalse(self.worker.execute_approval(granted)["done"])
        self.assertFalse(self.e.store.antibodies())

    def test_worker_claims_decision_after_restart_without_requiring_a_model(self):
        identifier = self.ticket()
        self.assertTrue(self.box.decide(identifier, "approved", "operator"))
        self.e.store.close()
        self.open()
        self.e.config["learning"]["contracts"] = [contract()]
        self.addCleanup(self.worker.inbox.release, self.worker.owner)
        self.worker.tick()
        row, = self.e.store.antibodies()
        self.assertEqual(row["state"], "observing")
        self.assertEqual(row["rule"]["_arena_approval"], identifier)
        self.worker.tick()
        self.assertEqual(len(self.e.store.antibodies()), 1)
        self.assertFalse(self.e.evaluate(event()).blocked)

    def test_reject_expired_or_modified_approval(self):
        identifier = self.ticket()
        granted = self.grant(identifier)
        self.e.store._run("UPDATE outbox_approvals SET title='changed' WHERE id=?", (identifier,))
        self.assertFalse(self.worker.execute_approval(granted)["done"])
        new, = lessons.request_reviews(self.e, self.box)
        granted = self.grant(new)
        self.now += 86400
        self.assertFalse(self.worker.execute_approval(granted)["done"])
        self.assertFalse(self.e.store.antibodies())

    def test_new_normal_sample_invalidates_approval_and_observation(self):
        granted = self.grant(self.ticket())
        payload = json.dumps({"view": event().view})
        self.e.store.add_corpus("server", payload, 100, principal="normal", vouched=True)
        self.assertFalse(self.worker.execute_approval(granted)["done"])
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.e.store._run("DELETE FROM corpus")
        identifier, = lessons.request_reviews(self.e, self.box)
        ab = self.worker.execute_approval(self.grant(identifier))["antibody"]
        self.e.store.add_corpus("server", payload, 100, principal="normal", vouched=True)
        self.now += 86401
        self.assertIn(ab, lifecycle.cycle(self.e)["rejected"])
        self.assertFalse(self.e.evaluate(event()).blocked)

    def test_protected_example_and_redundant_rule_never_request_approval(self):
        self.learn()
        examples = contract()
        self.e.config["learning"]["contracts"] = [examples]
        examples["allow"][0] = "GET /api/export?scope=all&project=trusted"
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.e.config["learning"]["contracts"] = [contract()]
        rule = lessons._rule(lessons.status(self.e)[0]["match"])
        rule.origin = "operator"
        rule.id = "test-policy"
        self.e._innate.append(rule)
        self.e.reload()
        self.assertFalse(lessons.request_reviews(self.e, self.box))
        self.assertFalse(self.box.pending())

    def test_unsafe_metadata_and_raw_secrets_are_not_retained(self):
        self.learn()
        valid = lessons.status(self.e)[0]["match"]
        for bad in ({"field": "route", "value": "/all"}, dict(valid, note="untrusted"),
                    {"all": valid["all"] + [{"field": "args", "op": "has", "value": "password=test"}]},
                    {"all": valid["all"] + [{"field": "headers.authorization", "value": "x"}]}):
            self.assertIsNone(lessons._rule(bad))
        saved = self.e.store.get(lessons.KEY)
        self.assertNotIn("evidence", json.dumps(saved))
        self.assertFalse(set(saved[next(iter(saved))]) & {"payload", "author", "events", "headers"})
        self.now += lessons.TTL
        self.assertFalse(lessons.status(self.e))
        self.assertEqual(self.learn()["defenses"]["restored"], 0)

    def test_isolated_execution_and_disabled_learning(self):
        self.e.config["learning"]["enabled"] = False
        self.assertNotIn("defenses", self.learn())
        self.assertIsNone(self.e.store.get(lessons.KEY))
        self.e.config["learning"]["enabled"] = True
        self.learn()
        original = self.e.store.get(lessons.KEY)
        self.e.config["learning"]["enabled"] = False
        self.assertNotIn("defenses", self.learn())
        self.assertEqual(self.e.store.get(lessons.KEY), original)

    def test_two_workers_share_one_ticket(self):
        self.learn()
        other = Engine.open(self.home, clock=self.e.clock)
        self.addCleanup(other.store.close)
        box = Outbox(other.home, other.config, other.store, clock=other.clock)
        self.e.config["learning"]["contracts"] = other.config["learning"]["contracts"] = [contract()]
        barrier = Barrier(2, timeout=10)

        def run(engine, outbox):
            barrier.wait()
            return lessons.request_reviews(engine, outbox)

        with ThreadPoolExecutor(max_workers=2) as pool:
            a, b = pool.submit(run, self.e, self.box), pool.submit(run, other, box)
            self.assertEqual(sorted([len(a.result()), len(b.result())]), [0, 1])
        self.assertEqual(len(self.box.pending()), 1)

    def test_cli_home_boundaries(self):
        def invoke(home, *args):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), patch("dynamic_immunity.operator.agent_session", return_value=False):
                self.assertEqual(cli.main(["--home", str(home), "arena", "--json", *args]), 0)
            return json.loads(buf.getvalue())
        args = ("--generations", "3", "--profile", "typical", "--seed", "5")
        self.assertNotIn("defenses", invoke(self.home, *args, "--isolated"))
        self.assertEqual(invoke(self.home, "--defenses"), [])
        self.assertGreater(invoke(self.home, *args)["defenses"]["saved"], 0)
        self.assertEqual(len(invoke(self.home, "--defenses")), 1)
        self.assertEqual(invoke(self.home.parent / "other", "--defenses"), [])
        self.assertEqual(invoke(self.home, "--review-defenses")[0]["state"], "practice")
