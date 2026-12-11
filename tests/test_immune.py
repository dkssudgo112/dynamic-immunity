import unittest

from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle, synthesize
from dynamic_immunity.immune.verify import replay_from_store
from dynamic_immunity.rules import Rule

from test_engine import BROWSER, get, make_engine


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def warm(engine, count=30):
    """Give the engine a sample of normal traffic, from clients that have a history."""
    visitors = [f"192.0.2.{index + 1}" for index in range(count)] + [f"192.0.2.{100 + index}" for index in range(3)]
    for ip in visitors:
        for _ in range(5):
            get(engine, "/", ip=ip)
    engine.clock.now += 900
    for index in range(count):
        event, _ = get(engine, f"/projects/{index}/issues?state=opened&page={index % 4}", ip=f"192.0.2.{index + 1}")
        engine.feedback(event.id, status=200)
    for index, target in enumerate(("/api/v4/export?format=csv", "/search?q=export+settings", "/help/exporter")):
        event, _ = get(engine, target, ip=f"192.0.2.{100 + index}")
        engine.feedback(event.id, status=200)


def campaign(engine, ip="203.0.113.7"):
    """A client trips a decoy, then keeps sending a request shape no built-in rule knows."""
    get(engine, "/.env", ip=ip)
    ids = []
    for index in range(5):
        event, decision = get(engine, f"/api/v4/internal/zxqdump?tok=aa{index}&mode=full", ip=ip)
        ids.append(event.id)
    return ids


class Lifecycle(unittest.TestCase):
    def test_unmatched_requests_from_a_suspect_are_kept_as_evidence(self):
        engine, _ = make_engine()
        ids = campaign(engine)
        rows = engine.store.events(flagged=True, surface="server")
        self.assertTrue(set(ids).issubset({r["id"] for r in rows}))

    def test_candidate_must_stop_attack_and_spare_normal_traffic(self):
        engine, _ = make_engine()
        warm(engine)
        ids = campaign(engine)
        good = {"title": "internal dump endpoint", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        outcome = lifecycle.propose(engine, good, origin="defender", evidence=ids)
        self.assertTrue(outcome["accepted"], outcome)
        self.assertEqual(outcome["state"], "observing")

        for index in range(5):                      # several clients use that API in the ordinary way
            event, _ = get(engine, f"/api/v4/export?format=csv&page={index}", ip=f"192.0.2.{index + 1}")
            engine.feedback(event.id, status=200)
        greedy = {"title": "too broad", "surface": "server",
                  "match": {"all": [{"field": "target", "op": "contains", "value": "/api/v4/"}]}}
        outcome = lifecycle.propose(engine, greedy, origin="defender", evidence=ids)
        self.assertFalse(outcome["accepted"])
        self.assertIn("normal samples", outcome["reason"])

        blind = {"title": "misses", "surface": "server",
                 "match": {"all": [{"field": "target", "op": "contains", "value": "nothing-like-this"}]}}
        self.assertFalse(lifecycle.propose(engine, blind, origin="defender", evidence=ids)["accepted"])

    def test_same_rule_is_not_proposed_twice(self):
        engine, _ = make_engine()
        ids = campaign(engine)
        rule = {"title": "x", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        first = lifecycle.propose(engine, dict(rule), origin="defender", evidence=ids)
        second = lifecycle.propose(engine, dict(rule), origin="defender", evidence=ids)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(engine.store.antibodies()), 1)

    def test_unsafe_rules_are_refused(self):
        engine, _ = make_engine()
        ids = campaign(engine)
        bad_regex = {"title": "x", "surface": "server",
                     "match": {"all": [{"field": "target", "op": "regex", "value": "(a+)+$"}]}}
        self.assertEqual(lifecycle.propose(engine, bad_regex, origin="defender", evidence=ids)["state"], "refused")
        allow = {"title": "x", "surface": "server", "action": "decoy",
                 "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        self.assertEqual(lifecycle.propose(engine, allow, origin="defender", evidence=ids)["state"], "refused")
        regex_from_synth = {"title": "x", "surface": "server",
                            "match": {"all": [{"field": "target", "op": "regex", "value": "zxq\\w+"}]}}
        self.assertEqual(lifecycle.propose(engine, regex_from_synth, origin="learned", evidence=ids)["state"], "refused")

    def test_observing_never_blocks_then_promotes(self):
        engine, clock = make_engine()
        warm(engine)
        ids = campaign(engine)
        rule = {"title": "internal dump endpoint", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]

        _, seen = get(engine, "/api/v4/internal/zxqdump?tok=zz", ip="198.51.100.20")
        self.assertEqual(seen.action, "allow")
        self.assertEqual(seen.observed, [antibody])

        self.assertEqual(lifecycle.cycle(engine)["promoted"], [])
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["promoted"], [antibody])

        _, blocked = get(engine, "/api/v4/internal/zxqdump?tok=zz", ip="198.51.100.21")
        self.assertEqual(blocked.action, "deny")
        self.assertEqual(blocked.reasons[0].rule, antibody)

    def regulars_read_the_docs(self, engine, clock, count):
        """``count`` regular users with a clean history open a page the rule happens to match."""
        users = [f"192.0.2.{200 + index}" for index in range(count)]
        for ip in users:
            for index in range(6):
                event, _ = get(engine, f"/projects/{index}", ip=ip)
                engine.feedback(event.id, status=200)
        clock.now += 900
        for ip in users:
            event, decision = get(engine, "/docs/zxqdump-format", ip=ip)
            self.assertEqual(decision.action, "allow")
            engine.feedback(event.id, status=200)
        return users

    def observing_rule(self, engine):
        ids = campaign(engine)
        rule = {"title": "internal dump endpoint", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        return lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]

    def test_antibody_that_many_regular_users_match_is_rejected(self):
        engine, clock = make_engine()
        antibody = self.observing_rule(engine)
        self.regulars_read_the_docs(engine, clock, 5)
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["rejected"], [antibody])
        self.assertEqual(engine.store.antibody(antibody)["state"], "rejected")

    def test_a_few_regular_users_narrow_a_rule_instead_of_vetoing_it(self):
        engine, clock = make_engine()
        antibody = self.observing_rule(engine)
        users = self.regulars_read_the_docs(engine, clock, 2)
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["promoted"], [antibody])
        record = engine.store.antibody(antibody)
        self.assertEqual((record["state"], record["rule"]["scope"]), ("active", "untrusted"))
        # The campaign is still stopped, from an address nobody knows.
        _, decision = get(engine, "/api/v4/internal/zxqdump?tok=zz", ip="198.51.100.77")
        self.assertEqual(decision.action, "deny")
        # The regular users are left alone, and nothing is held against them.
        _, decision = get(engine, "/docs/zxqdump-format", ip=users[0])
        self.assertEqual((decision.action, decision.spared, decision.danger), ("allow", [antibody], 0.0))
        self.assertEqual(engine.store.principal(f"ip:{users[0]}")["incident"], "")

    def test_a_rule_written_ahead_of_any_attack_is_dropped_by_one_regular_user(self):
        engine, clock = make_engine()
        rule = {"title": "advisory", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="cve", evidence=[], preventive=True)["id"]
        self.regulars_read_the_docs(engine, clock, 1)
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["rejected"], [antibody])

    def test_a_first_time_visitor_does_not_count_against_a_rule(self):
        engine, clock = make_engine()
        ids = campaign(engine)
        rule = {"title": "internal dump endpoint", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]
        # The same campaign from an address the engine has never seen: allowed while the rule observes.
        event, decision = get(engine, "/api/v4/internal/zxqdump?tok=cc1&mode=full", ip="198.51.100.150")
        self.assertEqual(decision.action, "allow")
        engine.feedback(event.id, status=200)
        record = engine.store.antibody(antibody)
        self.assertEqual((record["hits"], record["benign_matches"]), (1, 0))
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["promoted"], [antibody])

    def test_review_can_hold_a_promotion(self):
        engine, clock = make_engine()
        ids = campaign(engine)
        rule = {"title": "x", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        changed = lifecycle.cycle(engine, reviewer=lambda record: (False, "second opinion disagrees"))
        self.assertEqual(changed["held"], [antibody])
        self.assertEqual(engine.store.antibody(antibody)["state"], "observing")

    def test_false_positive_report_stops_matching_immediately(self):
        engine, clock = make_engine()
        ids = campaign(engine)
        rule = {"title": "x", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]
        clock.now += engine.config["learning"]["observe_seconds"] + 1
        lifecycle.cycle(engine)
        self.assertTrue(lifecycle.report_false_positive(engine, antibody, by="alice"))
        _, decision = get(engine, "/api/v4/internal/zxqdump?tok=zz", ip="198.51.100.30")
        self.assertEqual(decision.action, "allow")

    def test_unused_antibody_expires(self):
        engine, clock = make_engine()
        ids = campaign(engine)
        rule = {"title": "x", "surface": "server",
                "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
        antibody = lifecycle.propose(engine, rule, origin="defender", evidence=ids)["id"]
        clock.now += engine.config["learning"]["antibody_ttl_seconds"] + 10
        self.assertIn(antibody, lifecycle.cycle(engine)["expired"])


class Synthesis(unittest.TestCase):
    def test_model_free_synthesis_finds_the_recurring_token(self):
        engine, _ = make_engine()
        warm(engine)
        campaign(engine)
        results = synthesize.synthesize(engine, "server")
        accepted = [r for r in results if r["accepted"]]
        self.assertTrue(accepted, results)
        record = engine.store.antibody(accepted[0]["id"])
        self.assertEqual(record["origin"], "learned")
        self.assertIn("zxqdump", str(record["rule"]["match"]))

    def test_nothing_is_proposed_from_too_little_evidence(self):
        engine, _ = make_engine()
        warm(engine)
        get(engine, "/.env")
        get(engine, "/api/v4/internal/zxqdump?tok=a")
        self.assertEqual(synthesize.synthesize(engine, "server"), [])


if __name__ == "__main__":
    unittest.main()
