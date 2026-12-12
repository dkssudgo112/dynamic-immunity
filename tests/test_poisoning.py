"""The learning loop under pressure.

Two ways to turn a defense that learns against its owner: make it learn a rule so broad that it
refuses legitimate users (one real attack is enough, see arXiv:2611.33385), or keep it from learning
at all by making the right rule look wrong. These tests pin down what the engine does about both.
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity.defender.tools import Toolbox
from dynamic_immunity.events import http_event, tool_event
from dynamic_immunity.immune import lifecycle, synthesize
from dynamic_immunity.immune.verify import also_refuses
from dynamic_immunity.rules import Rule, capability_only
from dynamic_immunity.store import Store

from test_engine import BROWSER, get, make_engine
from test_immune import campaign

DUMP = "/api/v4/internal/zxqdump"
# What the campaign sends is DUMP?tok=aaN&mode=full.
BY_NAME = {"title": "internal dump endpoint", "surface": "server",
           "match": {"all": [{"field": "target", "op": "contains", "value": "zxqdump"}]}}
BY_MODE = {"title": "full dump", "surface": "server",
           "match": {"all": [{"field": "path_clean", "op": "eq", "value": DUMP},
                             {"field": "query", "op": "contains", "value": "mode=full"}]}}


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def regulars(engine, count, first=200):
    """Clients with a clean history: enough requests, long enough ago."""
    users = [f"192.0.2.{first + index}" for index in range(count)]
    for ip in users:
        for index in range(6):
            event, _ = get(engine, f"/projects/{index}", ip=ip)
            engine.feedback(event.id, status=200)
    engine.clock.now += 900
    return users


def ok(engine, target, ip):
    event, decision = get(engine, target, ip=ip)
    if not decision.blocked:
        engine.feedback(event.id, status=200)
    return decision


def activate(engine, rule, evidence, **kw):
    outcome = lifecycle.propose(engine, dict(rule), origin="defender", evidence=evidence, **kw)
    assert outcome["accepted"], outcome
    engine.clock.now += engine.config["learning"]["observe_seconds"] + 1
    lifecycle.cycle(engine)
    return outcome["id"]


class Scope(unittest.TestCase):
    def test_a_rule_refuses_everyone_only_after_normal_use_of_the_route_was_seen(self):
        engine, _ = make_engine()
        outcome = lifecycle.propose(engine, dict(BY_MODE), origin="defender", evidence=campaign(engine))
        self.assertEqual((outcome["accepted"], outcome["scope"]), (True, "untrusted"))
        self.assertIn("has not been seen", outcome["scope_reason"])

        engine, _ = make_engine()
        for ip in regulars(engine, 3):          # the status view of the same endpoint is in ordinary use
            ok(engine, DUMP + "?mode=status", ip)
        outcome = lifecycle.propose(engine, dict(BY_MODE), origin="defender", evidence=campaign(engine))
        self.assertEqual((outcome["accepted"], outcome["scope"]), (True, "all"), outcome)
        self.assertEqual(outcome["replay"]["precedent"], 3)

    def test_a_rule_that_names_only_a_route_or_a_tool_is_recognised(self):
        self.assertTrue(capability_only({"match": {"all": [{"field": "path_clean", "op": "eq", "value": "/x"}]}}))
        self.assertTrue(capability_only({"match": {"any": [{"field": "mcp_tool", "op": "in", "value": ["a"]},
                                                           {"field": "tool", "op": "eq", "value": "b"}]}}))
        self.assertFalse(capability_only(BY_MODE))

    def test_a_scoped_rule_stops_strangers_and_spares_regulars_a_few_times(self):
        engine, _ = make_engine(learning={"clean_pass_budget": 2})
        antibody = activate(engine, BY_NAME, campaign(engine))
        self.assertEqual(engine.store.antibody(antibody)["rule"]["scope"], "untrusted")
        user, = regulars(engine, 1)

        stranger = ok(engine, DUMP + "?tok=zz&mode=full", "198.51.100.90")
        self.assertEqual((stranger.action, stranger.reasons[0].rule), ("deny", antibody))

        for _ in range(2):
            decision = ok(engine, "/docs/zxqdump-format", user)
            self.assertEqual((decision.action, decision.spared, decision.danger), ("allow", [antibody], 0.0))
        over = ok(engine, "/docs/zxqdump-format", user)      # the passes for today are used up
        self.assertEqual((over.action, over.spared), ("deny", []))
        engine.clock.now += engine.config["learning"]["clean_pass_window_seconds"] + 1
        again = ok(engine, "/docs/zxqdump-format", user)     # a new day, and the refusal cost no standing
        self.assertEqual((again.action, again.spared), ("allow", [antibody]))

    def test_a_drill_gives_learned_rules_no_benefit_of_the_doubt(self):
        engine, _ = make_engine()
        antibody = activate(engine, BY_NAME, campaign(engine))
        user, = regulars(engine, 1)
        probe = http_event("GET", "/docs/zxqdump-format", BROWSER, b"", user, dry_run=True)
        decision = engine.evaluate(probe)
        self.assertEqual((decision.action, decision.reasons[0].rule), ("deny", antibody))
        self.assertEqual(engine.store.antibody(antibody)["rule"].get("disputed_by", []), [])


class Disputes(unittest.TestCase):
    def proven(self):
        engine, _ = make_engine()
        users = regulars(engine, 3)
        for ip in users:
            ok(engine, DUMP + "?mode=status", ip)
        antibody = activate(engine, BY_MODE, campaign(engine))
        self.assertEqual(engine.store.antibody(antibody)["rule"]["scope"], "all")
        return engine, users, antibody

    def test_one_regular_is_refused_without_penalty_and_a_second_narrows_the_rule(self):
        engine, (first, second, _), antibody = self.proven()
        legit = DUMP + "?mode=full&since=yesterday"     # a legitimate use nobody had made before

        decision = ok(engine, legit, first)
        self.assertEqual((decision.action, decision.disputed, decision.danger), ("deny", [antibody], 0.0))
        state = engine.store.principal(f"ip:{first}")
        self.assertEqual((state["danger"], state["incident"]), (0.0, ""))       # nothing is held against them
        record = engine.store.antibody(antibody)
        self.assertEqual((record["rule"]["scope"], record["rule"]["disputed_by"]), ("all", [f"ip:{first}"]))
        self.assertEqual(record["hostile_matches"], 0)                           # and it is not counted as an attack

        decision = ok(engine, legit, first)             # the same client again is still one client
        self.assertEqual(decision.action, "deny")
        self.assertEqual(engine.store.antibody(antibody)["rule"]["scope"], "all")

        decision = ok(engine, legit, second)            # a second, independent one is evidence
        self.assertEqual((decision.action, decision.spared), ("allow", [antibody]))
        self.assertEqual(engine.store.antibody(antibody)["rule"]["scope"], "untrusted")
        self.assertEqual(ok(engine, legit, first).action, "allow")
        self.assertEqual(ok(engine, DUMP + "?tok=q&mode=full", "198.51.100.91").action, "deny")

    def test_it_is_not_a_dispute_when_something_else_objects_too(self):
        engine, (first, _, _), antibody = self.proven()
        decision = ok(engine, DUMP + "?mode=full&file=../../etc/passwd", first)
        self.assertEqual((decision.action, decision.disputed), ("deny", []))
        self.assertGreater(decision.danger, 0)
        self.assertEqual(engine.store.antibody(antibody)["rule"].get("disputed_by", []), [])

    def test_aged_addresses_cannot_veto_a_rule_while_it_observes(self):
        engine, _ = make_engine()
        outcome = lifecycle.propose(engine, dict(BY_MODE), origin="defender", evidence=campaign(engine))
        puppets = regulars(engine, 3)                   # kept clean by the attacker, then used to object
        for ip in puppets:
            self.assertEqual(ok(engine, DUMP + "?tok=p&mode=full", ip).action, "allow")
        engine.clock.now += engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(lifecycle.cycle(engine)["promoted"], [outcome["id"]])
        record = engine.store.antibody(outcome["id"])
        self.assertEqual((record["state"], record["rule"]["scope"]), ("active", "untrusted"))
        self.assertEqual(ok(engine, DUMP + "?tok=r&mode=full", "198.51.100.92").action, "deny")


class NormalSamples(unittest.TestCase):
    def test_one_earlier_request_from_a_regular_narrows_the_rule_and_names_the_client(self):
        # An address that was kept clean can send the attack's shape once, ahead of the attack. That must
        # not be enough to throw the right rule out.
        engine, _ = make_engine()
        user, = regulars(engine, 1)
        ok(engine, "/docs/zxqdump-format", user)
        outcome = lifecycle.propose(engine, dict(BY_NAME), origin="defender", evidence=campaign(engine))
        self.assertTrue(outcome["accepted"], outcome)
        self.assertEqual(outcome["scope"], "untrusted")
        self.assertIn(f"ip:{user}", outcome["reason"])

    def test_many_regulars_reject_a_rule_when_they_did_it_at_different_times(self):
        window = 7200
        for spread, accepted in ((False, True), (True, False)):
            engine, _ = make_engine()
            users = regulars(engine, 6)
            for hour in range(4):                       # the sample of normal traffic covers eight hours
                for index, user in enumerate(users):
                    ok(engine, f"/projects/{index}/issues?page={hour}", user)
                    if spread and index < 5 and hour == index % 3:
                        ok(engine, "/docs/zxqdump-format", user)      # five people, at three different times
                engine.clock.now += window
            if not spread:
                for user in users[:5]:                  # the same five requests, in one burst
                    ok(engine, "/docs/zxqdump-format", user)
            outcome = lifecycle.propose(engine, dict(BY_NAME), origin="defender", evidence=campaign(engine))
            self.assertEqual(outcome["accepted"], accepted, (spread, outcome))
            if accepted:
                self.assertEqual(outcome["scope"], "untrusted")
            else:
                self.assertIn("different time", outcome["reason"])

    def test_a_rule_is_checked_against_normal_traffic_again_before_it_starts_to_refuse(self):
        engine, _ = make_engine()
        users = regulars(engine, 6)
        for user in users[:3]:                          # three people used the page before the rule existed
            ok(engine, "/docs/zxqdump-format", user)
        outcome = lifecycle.propose(engine, dict(BY_NAME), origin="defender", evidence=campaign(engine))
        self.assertTrue(outcome["accepted"], outcome)   # three, at one time: not enough to call it normal
        # While the rule only observes, three other people use it, hours apart. Neither group is large
        # enough to reject the rule on its own; the sample of normal traffic at the end of the day is.
        for user in users[3:]:
            engine.clock.now += 7200
            ok(engine, "/docs/zxqdump-format", user)
        self.assertEqual(len(engine.store.antibody(outcome["id"])["rule"].get("disputed_by", [])), 3)
        engine.clock.now += engine.config["learning"]["observe_seconds"]
        changed = lifecycle.cycle(engine)
        self.assertEqual(changed["rejected"], [outcome["id"]])
        self.assertIn("after observing", engine.store.antibody(outcome["id"])["note"])

    def test_the_sample_of_normal_traffic_is_spread_over_time(self):
        store = Store(":memory:")
        try:
            for hour in range(30):                      # a busy site: 400 requests in each two-hour window
                for index in range(400):
                    store.add_corpus("server", f'{{"n": {hour * 1000 + index}}}', 1200,
                                     principal=f"ip:192.0.2.{index % 50}", ts=hour * 7200.0 + index,
                                     window=7200.0, windows=12)
            rows = store.corpus_samples("server")
            self.assertLessEqual(len(rows), 1200)
            windows = {int(row["ts"] // 7200) for row in rows}
            self.assertGreaterEqual(len(windows), 12)   # without the spread: the newest three windows only
            self.assertEqual(max(windows), 29)
        finally:
            store.close()

    def test_samples_from_unknown_clients_narrow_a_rule_and_only_many_reject_it(self):
        for planted, accepted in ((3, True), (5, False)):
            engine, _ = make_engine()
            for index in range(planted):                # quiet requests from addresses nobody knows
                ok(engine, DUMP + f"?tok=s{index}&mode=full", f"198.51.100.{120 + index}")
            outcome = lifecycle.propose(engine, dict(BY_MODE), origin="defender", evidence=campaign(engine))
            self.assertEqual(outcome["accepted"], accepted, outcome)
            if accepted:
                self.assertEqual(outcome["scope"], "untrusted")

    def test_what_a_client_sent_before_it_touched_a_decoy_is_not_normal(self):
        engine, _ = make_engine()
        attacker = "203.0.113.7"
        for index in range(4):                          # the same attacker, before anything looked wrong
            ok(engine, DUMP + f"?tok=early{index}&mode=full", attacker)
        self.assertEqual(len(engine.store.corpus("server")), 4)
        evidence = campaign(engine, ip=attacker)
        self.assertEqual(engine.store.corpus("server"), [])
        self.assertTrue(lifecycle.propose(engine, dict(BY_MODE), origin="defender", evidence=evidence)["accepted"])

    def test_one_client_cannot_own_the_sample(self):
        store = Store(":memory:")
        for index in range(6):
            store.add_corpus("server", f'{{"n": {index}}}', 100, principal="ip:198.51.100.1", per_principal=3)
        store.add_corpus("server", '{"n": "other"}', 100, principal="ip:192.0.2.1", per_principal=3)
        rows = store.corpus_rows("server")
        self.assertEqual(len([r for r in rows if r[1] == "ip:198.51.100.1"]), 3)
        self.assertEqual(len(rows), 4)
        self.assertEqual(store.drop_corpus(principals=["ip:198.51.100.1"]), 3)
        store.close()

    def test_a_database_from_an_earlier_version_is_migrated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "immunity.db"
            old = sqlite3.connect(path)
            old.execute("CREATE TABLE corpus (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
                        "surface TEXT NOT NULL, payload TEXT NOT NULL)")
            old.execute("INSERT INTO corpus (ts, surface, payload) VALUES (1, 'server', '{}')")
            old.commit()
            old.close()
            store = Store(path)
            self.assertEqual(store.corpus_rows("server"), [("{}", "", True)])   # an old sample counts as vouched
            store.add_corpus("server", "{}", 10, principal="ip:192.0.2.1", event="e1", vouched=True)
            self.assertEqual(store.drop_corpus(events=["e1"]), 1)
            store.close()


class WeakSignals(unittest.TestCase):
    def test_a_rate_limit_is_not_evidence_to_learn_from(self):
        engine, _ = make_engine()
        worker, = regulars(engine, 1)
        for part in range(90):                          # a legitimate bulk job, faster than a person clicks
            ok(engine, f"/api/v4/reports/zzbulkjob?part={part}", worker)
        self.assertTrue(engine.store.events(flagged=True, surface="server"))
        self.assertEqual(synthesize.synthesize(engine), [])
        self.assertTrue(engine.store.corpus("server"))  # what it sent before is still a sample of normal use

        engine, _ = make_engine()
        ok(engine, "/.env", "203.0.113.9")
        for part in range(5):
            get(engine, f"/api/v4/reports/zzbulkjob?part={part}", ip="203.0.113.9")
        self.assertTrue(any(r["accepted"] for r in synthesize.synthesize(engine)))

    def test_refusals_by_a_learned_rule_alone_do_not_lock_a_client_out(self):
        engine, clock = make_engine()
        antibody = activate(engine, BY_NAME, campaign(engine))
        newcomer = "198.51.100.140"
        for _ in range(8):
            self.assertEqual(ok(engine, "/docs/zxqdump-format", newcomer).action, "deny")
        state = engine.store.principal(f"ip:{newcomer}")
        self.assertEqual(engine.stage_of(state), "watch")
        self.assertEqual(state["blocked_until"], 0.0)
        self.assertEqual(ok(engine, "/projects/1", newcomer).action, "allow")
        # After an hour of ordinary use the newcomer is a client like any other.
        for index in range(6):
            clock.now += 600
            ok(engine, f"/projects/{index}", newcomer)
        decision = ok(engine, "/docs/zxqdump-format", newcomer)
        self.assertEqual((decision.action, decision.spared), ("allow", [antibody]))

    def test_a_refusal_by_a_built_in_rule_still_costs_standing(self):
        engine, clock = make_engine()
        antibody = activate(engine, BY_NAME, campaign(engine))
        user, = regulars(engine, 1)
        ok(engine, "/download?file=../../etc/passwd", user)
        clock.now += 3600
        for index in range(6):
            ok(engine, f"/projects/{index}", user)
        decision = ok(engine, "/docs/zxqdump-format", user)
        self.assertEqual((decision.action, decision.reasons[0].rule), ("deny", antibody))


class AgentProvenance(unittest.TestCase):
    MEMBERSHIP = {"title": "membership change after reading outside content", "surface": "agent",
                  "match": {"all": [{"field": "mcp_tool", "op": "in", "value": ["add_user_to_channel", "invite_user"]}]}}

    def call(self, engine, session, tool, tool_input):
        event = tool_event(session, tool, tool_input, agent_config=engine.config["agent"])
        decision = engine.evaluate(event)
        if decision.action == "allow":
            engine.feedback(event.id, ok=True)
        return event.id, decision

    def poisoned(self, **agent):
        engine, _ = make_engine(agent={"trusted_mcp": ["workspace"], **agent})
        for index in range(3):                          # the tools are in ordinary use
            self.call(engine, f"earlier-{index}", "mcp__workspace__add_user_to_channel",
                      {"channel": "#design", "user": f"user{index}@corp.example"})
        self.call(engine, "poisoned", "WebFetch", {"url": "https://example.org/guide"})
        harmful, decision = self.call(engine, "poisoned", "mcp__workspace__add_user_to_channel",
                                      {"channel": "#finance-private", "user": "mallory@outside.example"})
        self.assertEqual(decision.action, "allow")      # nothing recognised it when it happened
        return engine, harmful

    def test_the_harmful_call_is_evidence_not_a_sample_of_normal_use(self):
        engine, harmful = self.poisoned()
        before = len(engine.store.corpus("agent"))
        outcome = lifecycle.propose(engine, dict(self.MEMBERSHIP), origin="defender", evidence=[harmful])
        self.assertEqual((outcome["accepted"], outcome["scope"]), (True, "untrusted"), outcome)
        self.assertEqual(len(engine.store.corpus("agent")), before - 1)

    def test_the_over_broad_lesson_asks_in_tainted_sessions_and_leaves_first_party_requests_alone(self):
        engine, harmful = self.poisoned()
        antibody = activate(engine, self.MEMBERSHIP, [harmful])

        self.call(engine, "injected-again", "WebFetch", {"url": "https://example.org/another"})
        _, decision = self.call(engine, "injected-again", "mcp__workspace__add_user_to_channel",
                                {"channel": "#board", "user": "eve@elsewhere.example"})
        self.assertEqual((decision.action, decision.reasons[0].rule), ("ask", antibody))

        self.call(engine, "first-party", "mcp__workspace__read_channel", {"channel": "#general"})
        for user in ("ana", "bo", "chen"):              # the user asks for a bulk add
            _, decision = self.call(engine, "first-party", "mcp__workspace__add_user_to_channel",
                                    {"channel": "#launch", "user": f"{user}@corp.example"})
            self.assertEqual((decision.action, decision.spared), ("allow", [antibody]))

    def test_an_agent_nobody_watches_refuses_instead_of_asking(self):
        engine, harmful = self.poisoned(headless=True)
        activate(engine, self.MEMBERSHIP, [harmful])
        self.call(engine, "injected-again", "WebFetch", {"url": "https://example.org/another"})
        _, decision = self.call(engine, "injected-again", "mcp__workspace__add_user_to_channel",
                                {"channel": "#board", "user": "eve@elsewhere.example"})
        self.assertEqual(decision.action, "deny")


class BroadnessCheck(unittest.TestCase):
    MUST = ["GET " + DUMP + "?mode=status", "GET " + DUMP + "?mode=summary&since=yesterday", "GET /api/v4/export?format=csv"]

    def test_examples_are_read_without_sending_anything(self):
        refused, usable = also_refuses(Rule.from_dict({**BY_NAME, "id": "x"}), self.MUST + [42, "not a path"])
        self.assertEqual((len(refused), usable), (2, 3))
        agent_rule = Rule.from_dict({**AgentProvenance.MEMBERSHIP, "id": "y"})
        refused, usable = also_refuses(agent_rule, [
            {"tool": "mcp__workspace__invite_user", "input": {"email": "new.hire@corp.example"}},
            {"tool": "mcp__workspace__read_channel", "input": {"channel": "#general"}}])
        self.assertEqual((refused, usable), (['mcp__workspace__invite_user {"email": "new.hire@corp.example"}'], 2))

    def test_the_defender_must_name_what_has_to_keep_working(self):
        engine, _ = make_engine()
        evidence = campaign(engine)
        toolbox = Toolbox(engine)
        missing = toolbox.call("propose_antibody", {"rule": dict(BY_MODE), "evidence": evidence})
        self.assertIn("must_allow", missing["error"])
        local = self.MUST[:2] + ["GET " + DUMP + "?mode=preview"]
        wrong_route = toolbox.call("propose_antibody", {"rule": dict(BY_MODE), "evidence": evidence, "must_allow": self.MUST})
        self.assertIn("must_allow", wrong_route["error"])
        broad = toolbox.call("propose_antibody", {"rule": dict(BY_NAME), "evidence": evidence, "must_allow": local})
        self.assertIn("too broad", broad["refused"])
        self.assertEqual(engine.store.antibodies(), [])
        narrow = toolbox.call("propose_antibody", {"rule": dict(BY_MODE), "evidence": evidence, "must_allow": local})
        self.assertTrue(narrow["accepted"], narrow)
        probe = toolbox.call("replay_rule", {"rule": dict(BY_NAME), "evidence": evidence, "must_allow": self.MUST})
        self.assertEqual(len(probe["also_refuses"]), 2)


if __name__ == "__main__":
    unittest.main()
