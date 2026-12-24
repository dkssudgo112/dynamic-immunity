"""Several machines, one defence: what a hub and its nodes tell each other."""

import json
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from dynamic_immunity import config as cfg
from dynamic_immunity import fleet
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle

ATTACK = "/search?q=1%27%20union%20select%20password%20from%20users--"
HEADERS = {"Host": "shop.test", "User-Agent": "Mozilla/5.0", "Accept": "text/html"}
TOKEN = "t" * 40


class Fleet(unittest.TestCase):
    def setUp(self):
        self.now = 1_800_000_000.0
        self.hub_engine = self.machine("hub")
        self.a = self.machine("a")
        self.b = self.machine("b")
        self.hub = fleet.Hub(self.hub_engine, "hub")
        self.link_a = self.link(self.a, "a")
        self.link_b = self.link(self.b, "b")

    def machine(self, name):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        cfg.init_home(home, {"fleet": {"node": name}})
        engine = Engine(home, clock=lambda: self.now)
        self.addCleanup(engine.store.close)
        return engine

    def link(self, engine, name):
        return fleet.Link(engine, lambda body: self.hub.handle(name, json.loads(body)), name)

    def request(self, engine, target, ip, status=None):
        event = http_event("GET", target, HEADERS, b"", ip)
        decision = engine.evaluate(event)
        if status is not None:
            engine.feedback(event.id, status=status)
        return decision

    def attack_until_blocked(self, engine, ip):
        for _ in range(6):
            if self.request(engine, ATTACK, ip).stage == "blocked":
                return
        self.fail("the client was not blocked")

    def settle(self, rounds=2):
        """Let every machine talk to the hub, after the few seconds an event waits for its outcome."""
        self.now += 10
        sent = 0
        for _ in range(rounds):
            for link in (self.link_a, self.link_b):
                sent += link.step()["sent"]
        return sent

    def rule(self, rule_id="ab-export"):
        return {"id": rule_id, "state": "active", "origin": "defender", "surface": "server", "signature": "sig-" + rule_id,
                "rule": {"title": "Export of the customer table", "surface": "server", "action": "deny", "danger": 20,
                         "match": {"field": "path_clean", "op": "contains", "value": "/customers/export"}}}

    # ── verdicts ──────────────────────────────────────────
    def test_a_client_blocked_on_one_node_is_blocked_on_the_others(self):
        self.attack_until_blocked(self.a, "203.0.113.5")
        self.assertEqual(self.request(self.b, "/", "203.0.113.5").action, "allow")
        self.settle()
        for engine in (self.b, self.hub_engine):
            decision = self.request(engine, "/", "203.0.113.5")
            self.assertEqual((decision.action, decision.stage), ("deny", "blocked"))
        self.assertEqual(self.request(self.b, "/", "203.0.113.6").action, "allow")

    def test_what_arrived_from_the_fleet_is_not_sent_on(self):
        self.attack_until_blocked(self.a, "203.0.113.5")
        self.settle()
        logged = len(self.hub_engine.store.verdicts_after(0))
        for _ in range(3):
            self.assertEqual(self.settle(), 0)
        self.assertEqual(len(self.hub_engine.store.verdicts_after(0)), logged)

    def test_a_question_of_patrol_is_no_verdict_for_the_others(self):
        for engine in (self.a, self.b):
            self.request(engine, "/projects/7", "198.51.100.4", status=200)
        rows = [row for row in self.a.store.passed_requests(0) if row["principal"] == "ip:198.51.100.4"]
        self.a.open_case("ip:198.51.100.4", rows, reason="unusual requests, named by patrol", source="defender")
        self.settle()
        for engine, stage in ((self.a, "watch"), (self.b, "normal"), (self.hub_engine, "normal")):
            state = engine.store.principal("ip:198.51.100.4")
            self.assertEqual((engine.stage_of(state), "_strong" in state["labels"]), (stage, False))
        self.a.escalate("ip:198.51.100.4", stage="quarantine", source="defender")
        self.settle()
        self.assertEqual(self.b.stage_of(self.b.store.principal("ip:198.51.100.4")), "quarantine")

    def test_a_release_reaches_every_machine_and_does_not_come_back(self):
        self.attack_until_blocked(self.a, "203.0.113.5")
        self.settle()
        self.assertTrue(self.b.release("ip:203.0.113.5"))
        self.settle()
        for engine in (self.a, self.b, self.hub_engine):
            self.assertEqual(self.request(engine, "/", "203.0.113.5").action, "allow")
        self.assertEqual(self.settle(), 0)

    def test_a_block_carries_the_time_it_has_left(self):
        self.attack_until_blocked(self.a, "203.0.113.5")
        until = self.a.store.principal("ip:203.0.113.5")["blocked_until"]
        self.settle()
        self.assertAlmostEqual(self.b.store.principal("ip:203.0.113.5")["blocked_until"], until, delta=1.0)
        self.now = until + 5
        self.assertNotEqual(self.request(self.b, "/", "203.0.113.5").stage, "blocked")

    def test_a_node_that_joins_later_learns_who_is_blocked(self):
        self.attack_until_blocked(self.a, "203.0.113.5")
        self.settle()
        late = self.machine("late")
        self.link(late, "late").step()
        self.assertEqual(self.request(late, "/", "203.0.113.5").stage, "blocked")

    def test_what_the_hub_decides_reaches_the_nodes(self):
        self.hub_engine.escalate("ip:198.51.100.9", stage="blocked", seconds=600, reason="seen in the logs", source="defender")
        self.settle()
        for engine in (self.a, self.b):
            self.assertEqual(self.request(engine, "/", "198.51.100.9").stage, "blocked")

    # ── rules ─────────────────────────────────────────────
    def test_rules_are_written_on_the_hub_and_apply_on_the_nodes(self):
        self.hub_engine.store.save_antibody(self.rule())
        self.hub_engine.bump_rules()
        self.assertEqual(self.request(self.a, "/customers/export", "198.51.100.1").action, "allow")
        self.settle()
        for engine in (self.a, self.b):
            decision = self.request(engine, "/customers/export", "198.51.100.2")
            self.assertEqual(decision.action, "deny")
            self.assertEqual([reason.rule for reason in decision.reasons], ["ab-export"])
            self.assertTrue(engine.store.antibody("ab-export")["rule"]["fleet"])

    def test_a_rule_the_hub_withdraws_is_withdrawn_on_the_nodes(self):
        self.hub_engine.store.save_antibody(self.rule())
        self.hub_engine.bump_rules()
        self.settle()
        lifecycle.retire(self.hub_engine, "ab-export", reason="it matched the nightly export")
        self.settle()
        self.assertEqual(self.a.store.antibody("ab-export")["state"], "retired")
        self.assertEqual(self.request(self.a, "/customers/export", "198.51.100.3").action, "allow")

    def test_a_rule_of_the_nodes_own_is_left_alone(self):
        own = self.rule("ab-own")
        self.a.store.save_antibody(own)
        self.a.bump_rules()
        self.hub_engine.store.save_antibody(self.rule())
        self.hub_engine.bump_rules()
        self.settle()
        self.assertEqual(self.a.store.antibody("ab-own")["state"], "active")
        self.assertNotIn("fleet", self.a.store.antibody("ab-own")["rule"])
        self.assertIsNone(self.hub_engine.store.antibody("ab-own"))

    def test_a_rule_that_is_not_well_formed_is_not_taken(self):
        bad = self.rule("ab-bad")
        bad["rule"]["match"] = {"field": "target", "op": "regex", "value": "(a+)+$"}
        self.hub_engine.store.save_antibody(bad)
        self.hub_engine.bump_rules()
        self.settle()
        self.assertIsNone(self.a.store.antibody("ab-bad"))

    # ── evidence ──────────────────────────────────────────
    def test_what_a_node_recorded_reaches_the_hub(self):
        decision = self.request(self.a, ATTACK, "203.0.113.5")
        self.request(self.a, "/projects/7", "198.51.100.4", status=200)
        self.settle()
        store = self.hub_engine.store
        event = store.event(decision.event_id)
        self.assertEqual((event["principal"], event["action"], event["flagged"]), ("ip:203.0.113.5", "deny", 1))
        self.assertIn("innate.srv.sqli", event["rules"])
        incident = store.incident(decision.incident)
        self.assertEqual((incident["principal"], incident["events"]), ("ip:203.0.113.5", 1))
        self.assertEqual([i["id"] for i in store.incidents(pending=True)], [decision.incident])
        samples = [json.loads(payload)["view"]["path"] for payload in store.corpus("server")]
        self.assertEqual(samples, ["/projects/7"])

    def test_what_a_client_got_through_on_another_node_is_kept_when_it_is_caught(self):
        self.request(self.b, "/export?reach=team&stage=closed", "203.0.113.5", status=200)      # nothing objected there
        self.settle()
        self.request(self.a, "/export?reach=team&stage=draft", "203.0.113.5", status=200)       # nor here
        decision = self.request(self.a, ATTACK, "203.0.113.5")
        self.settle()
        store = self.hub_engine.store
        self.assertEqual(store.corpus("server"), [])
        passed = store.passed_before(decision.incident, "ip:203.0.113.5", self.now)
        self.assertEqual([json.loads(row["payload"])["view"]["target"] for row in passed],
                         ["/export?reach=team&stage=closed", "/export?reach=team&stage=draft"])

    def test_counts_and_disputes_arrive_once_when_an_answer_is_lost(self):
        self.hub_engine.store.save_antibody(self.rule())
        self.hub_engine.bump_rules()
        self.settle()
        for n in range(4):
            self.request(self.a, "/customers/export", f"198.51.100.{20 + n}")
        self.a.dispute("ab-export", "ip:198.51.100.77")
        answers = []

        def lossy(body):
            answers.append(self.hub.handle("a", json.loads(body)))
            if len(answers) == 1:
                raise OSError("the answer did not arrive")
            return answers[-1]
        link = fleet.Link(self.a, lossy, "a")
        self.now += 10
        with self.assertRaises(OSError):
            link.step()
        link.step()
        link.step()
        here, there = self.a.store.antibody("ab-export"), self.hub_engine.store.antibody("ab-export")
        self.assertEqual(here["hits"], 5)
        self.assertEqual((there["hits"], there["hostile_matches"], there["benign_matches"]),
                         (here["hits"], here["hostile_matches"], here["benign_matches"]))
        self.assertEqual(there["rule"]["disputed_by"], ["ip:198.51.100.77"])

    def test_enough_disputes_across_nodes_narrow_a_rule_everywhere(self):
        self.hub_engine.store.save_antibody(self.rule())
        self.hub_engine.bump_rules()
        self.settle()
        self.a.dispute("ab-export", "ip:198.51.100.71")
        self.b.dispute("ab-export", "ip:198.51.100.72")
        self.settle(rounds=3)
        for engine in (self.hub_engine, self.a, self.b):
            self.assertEqual(engine.store.antibody("ab-export")["rule"]["scope"], "untrusted")

    # ── over the network ──────────────────────────────────
    def test_the_hub_answers_only_who_can_sign(self):
        server = fleet.make_server(self.hub_engine, ("127.0.0.1", 0), TOKEN)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.attack_until_blocked(self.a, "203.0.113.5")
        self.now += 10
        result = fleet.Link(self.a, fleet.http_sender(url, TOKEN, "a"), "a").step()
        self.assertGreater(result["sent"], 0)
        self.assertEqual(self.request(self.hub_engine, "/", "203.0.113.5").stage, "blocked")
        with self.assertRaisesRegex(ValueError, "403") as rejected:
            fleet.Link(self.b, fleet.http_sender(url, "x" * 40, "b"), "b").step()
        self.assertTrue(rejected.exception.__cause__.closed)

        body = json.dumps({"node": "b", "seq": 1, "push": {}, "have": {}}).encode()

        def post(when, node, signed_body, sent_body):
            request = urllib.request.Request(url + "/fleet/sync", data=sent_body, method="POST", headers={
                "X-Immunity-Node": node, "X-Immunity-Time": when,
                "X-Immunity-Signature": fleet.sign(TOKEN, when, node, signed_body)})
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status
            except urllib.error.HTTPError as exc:
                exc.close()
                return exc.code
        current = repr(time.time())
        self.assertEqual(post(current, "b", body, body), 200)
        self.assertEqual(post(repr(time.time() - 3600), "b", body, body), 403)       # an old exchange, sent again
        self.assertEqual(post(current, "b", body, body.replace(b'"b"', b'"c"')), 403)   # changed on the way
        self.assertEqual(post(current, "c", body, body), 400)                        # signed, but in another node's name

    def test_no_secret_no_fleet(self):
        with self.assertRaisesRegex(ValueError, "shared secret"):
            fleet.token_of(self.a)


if __name__ == "__main__":
    unittest.main()
