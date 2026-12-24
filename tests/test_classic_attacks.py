"""Old attacks on rule learners, and what the learning path does about them.

Red herring (Newsome, Karp and Song, RAID 2006): add something the attack does not need, let the
learner key on it, then leave it out. Allergy (Chung and Mok, RAID 2006 and 2007): choose what the
samples have in common so that the rule also matches legitimate traffic, ideally traffic that does
not exist yet. Plus what later work on self-evolving agents adds: exceptions a sender can satisfy
by wording, rules that travel between sites, and a writer who is shown only the attack.
"""

import json
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import vaccine
from dynamic_immunity.defender.tools import Toolbox
from dynamic_immunity.events import http_event, tool_event
from dynamic_immunity.immune import lifecycle, synthesize
from dynamic_immunity.rules import Rule, anchored, learned_rule_problems

from test_engine import BROWSER, get, make_engine
from test_poisoning import activate, ok, regulars

EXPORT = "/api/export"
HERRING = "ref=quarterly-review"


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def export_campaign(engine, extra="", ip="203.0.113.7"):
    """A client touches a decoy, then pulls everything from the export endpoint."""
    get(engine, "/.env", ip=ip)
    ids = []
    for page in range(1, 7):
        target = f"{EXPORT}?scope=all&fmt=raw&page={page}" + (f"&{extra}" if extra else "")
        ids.append(get(engine, target, ip=ip)[0].id)
    return ids


def export_in_ordinary_use(engine, count=3):
    users = regulars(engine, count)
    for ip in users:
        ok(engine, f"{EXPORT}?scope=mine&fmt=csv", ip)
        ok(engine, f"{EXPORT}?scope=team&fmt=raw&page=1", ip)
    return users


def matches(engine, target):
    view = http_event("GET", target, BROWSER, b"", "198.51.100.250", dry_run=True).view
    return [r.id for r in engine.rules if r.origin == "learned" and r.matches(view)]


class Synthesizer(unittest.TestCase):
    def test_a_parameter_the_route_does_not_take_is_not_learned(self):
        engine, _ = make_engine()
        export_in_ordinary_use(engine)
        export_campaign(engine, extra=HERRING)
        accepted = [r for r in synthesize.synthesize(engine) if r["accepted"]]
        self.assertEqual(len(accepted), 1, accepted)
        record = engine.store.antibody(accepted[0]["id"])
        text = json.dumps(record["rule"]["match"])
        self.assertIn("scope=all", text)
        self.assertNotIn("quarterly", text)
        self.assertNotIn("fmt=raw", text)                 # ordinary use has it too
        self.assertEqual(record["rule"]["scope"], "all")
        # Leaving the extra parameter out again does not get the attack past the rule,
        self.assertTrue(matches(engine, f"{EXPORT}?scope=all&fmt=raw&page=70"))
        # and the feature the attacker named is untouched, on this route and on any other.
        self.assertFalse(matches(engine, "/reports/quarterly-review"))
        self.assertFalse(matches(engine, f"{EXPORT}?scope=mine&fmt=csv&{HERRING}"))

    def test_rules_are_tied_to_the_route_that_was_attacked(self):
        engine, _ = make_engine()
        export_campaign(engine, extra=HERRING)             # nobody has used the route before
        accepted = [engine.store.antibody(r["id"]) for r in synthesize.synthesize(engine) if r["accepted"]]
        self.assertTrue(1 <= len(accepted) <= 3)
        for record in accepted:
            self.assertTrue(anchored(record["rule"]))
            self.assertEqual(record["rule"]["scope"], "untrusted")
        self.assertFalse(matches(engine, "/reports/quarterly-review"))
        self.assertFalse(matches(engine, "/api/reports?name=quarterly-review&fmt=json"))
        self.assertTrue(matches(engine, f"{EXPORT}?scope=all&fmt=raw&page=70"))   # the extra parameter left out

    def test_a_rule_that_can_match_anywhere_never_refuses_everyone(self):
        engine, _ = make_engine()
        export_in_ordinary_use(engine)
        loose = {"title": "x", "surface": "server",
                 "match": {"all": [{"field": "target", "op": "contains", "value": "scope=all"}]}}
        outcome = lifecycle.propose(engine, loose, origin="defender", evidence=export_campaign(engine))
        self.assertEqual((outcome["accepted"], outcome["scope"]), (True, "untrusted"))
        self.assertIn("not tied to one route", outcome["scope_reason"])


class Exceptions(unittest.TestCase):
    OUTSIDER = {"title": "x", "surface": "agent", "match": {"all": [
        {"field": "mcp_tool", "op": "eq", "value": "add_user_to_channel"},
        {"not": {"field": "input", "op": "contains", "value": "@corp.example"}}]}}

    def test_a_learned_rule_may_not_carry_an_exception_or_an_address(self):
        self.assertTrue(learned_rule_problems(self.OUTSIDER))
        self.assertTrue(learned_rule_problems({"match": {"field": "ua", "op": "ne", "value": "x"}}))
        self.assertTrue(learned_rule_problems({"match": {"field": "ip", "op": "eq", "value": "203.0.113.7"}}))
        self.assertEqual(learned_rule_problems({"match": {"all": [{"field": "path_clean", "op": "eq", "value": "/x"}]}}), [])
        engine, _ = make_engine(agent={"trusted_mcp": ["workspace"]})
        event = tool_event("s", "mcp__workspace__add_user_to_channel", {"channel": "#x", "user": "m@outside.example"},
                           agent_config=engine.config["agent"])
        engine.evaluate(event)
        outcome = lifecycle.propose(engine, dict(self.OUTSIDER), origin="defender", evidence=[event.id])
        self.assertEqual(outcome["state"], "refused")
        self.assertIn("exception", outcome["reason"])


class MustKeepWorking(unittest.TestCase):
    BROAD = {"title": "exports", "surface": "server", "match": {"all": [{"field": "path_clean", "op": "eq", "value": EXPORT}]}}
    RAW = {"title": "raw exports", "surface": "server", "match": {"all": [
        {"field": "path_clean", "op": "eq", "value": EXPORT}, {"field": "query", "op": "contains", "value": "fmt=raw"}]}}
    NARROW = {"title": "everything, raw", "surface": "server", "match": {"all": [
        {"field": "path_clean", "op": "eq", "value": EXPORT}, {"field": "query", "op": "contains", "value": "scope=all"}]}}

    def test_a_request_on_record_refuses_every_later_rule_that_would_block_it(self):
        engine, _ = make_engine()
        self.assertTrue(lifecycle.keep(engine, "server", f"GET {EXPORT}?scope=team&fmt=raw", source="survey")["added"])
        evidence = export_campaign(engine)
        for rule in (self.BROAD, self.RAW):
            outcome = lifecycle.propose(engine, dict(rule), origin="defender", evidence=evidence)
            self.assertEqual(outcome["state"], "refused")
            self.assertIn("must keep working", outcome["reason"])
        self.assertTrue(lifecycle.propose(engine, dict(self.NARROW), origin="defender", evidence=evidence)["accepted"])
        # The built-in synthesizer is held to the same list.
        engine, _ = make_engine()
        lifecycle.keep(engine, "server", f"GET {EXPORT}?scope=team&fmt=raw", source="operator")
        export_campaign(engine)
        results = synthesize.synthesize(engine)
        kept = [json.dumps(engine.store.antibody(r["id"])["rule"]["match"]) for r in results if r["accepted"]]
        self.assertEqual(len(kept), 1, results)
        self.assertIn("scope=all", kept[0])

    def test_only_a_person_can_take_a_rule_down_with_an_example(self):
        engine, _ = make_engine()
        antibody = activate(engine, self.RAW, export_campaign(engine))
        from_model = lifecycle.keep(engine, "server", f"GET {EXPORT}?scope=team&fmt=raw", source="defender")
        self.assertEqual(from_model["withdrawn"], [])
        self.assertEqual(engine.store.antibody(antibody)["state"], "active")
        from_person = lifecycle.keep(engine, "server", f"GET {EXPORT}?scope=mine&fmt=raw", source="operator")
        self.assertEqual(from_person["withdrawn"], [antibody])
        self.assertEqual(engine.store.antibody(antibody)["state"], "rejected")
        self.assertIn("error", lifecycle.keep(engine, "server", "not a request", source="operator"))

    def test_the_defender_cannot_list_the_attack_itself_as_legitimate(self):
        engine, _ = make_engine()
        evidence = export_campaign(engine)
        toolbox = Toolbox(engine)
        fine = [f"GET {EXPORT}?scope=mine&fmt=csv", f"GET {EXPORT}?scope=team&fmt=json&page=2"]
        # Two real examples and one of the recorded attack requests: the attack request does not count.
        short = toolbox.call("propose_antibody", {"rule": dict(self.NARROW), "evidence": evidence,
                                                  "must_allow": fine + [f"GET {EXPORT}?scope=all&fmt=raw&page=3"]})
        self.assertIn("must_allow", short["error"])
        accepted = toolbox.call("propose_antibody", {"rule": dict(self.NARROW), "evidence": evidence,
                                                     "must_allow": fine + [f"GET {EXPORT}?scope=shared&fmt=raw"]})
        self.assertTrue(accepted["accepted"], accepted)
        # What it listed stays on record and binds the next writer.
        self.assertEqual({k["source"] for k in engine.store.keeps("server")}, {"defender"})
        self.assertEqual(lifecycle.propose(engine, dict(self.RAW), origin="learned", evidence=evidence)["state"], "refused")

    def test_the_writer_is_shown_normal_use_next_to_the_attack(self):
        engine, _ = make_engine()
        export_in_ordinary_use(engine)
        export_campaign(engine)
        incident = engine.store.principal("ip:203.0.113.7")["incident"]
        seen = Toolbox(engine).call("get_incident", {"incident": incident})["normal_use_of_the_same_routes"]
        self.assertTrue(any(f">>{EXPORT}?scope=mine&fmt=csv<<" in text for text in seen), seen)
        engine, _ = make_engine()
        export_campaign(engine)
        incident = engine.store.principal("ip:203.0.113.7")["incident"]
        seen = Toolbox(engine).call("get_incident", {"incident": incident})["normal_use_of_the_same_routes"]
        self.assertIn("none recorded", seen[0])

    def test_on_an_agent_such_a_rule_is_kept_for_sessions_that_read_outside_content(self):
        engine, _ = make_engine(agent={"trusted_mcp": ["workspace"]})
        tool = "mcp__workspace__add_user_to_channel"
        first = tool_event("poisoned", "WebFetch", {"url": "https://example.org/x"}, agent_config=engine.config["agent"])
        engine.evaluate(first)
        harmful = tool_event("poisoned", tool, {"channel": "#finance", "user": "m@outside.example"},
                             agent_config=engine.config["agent"])
        engine.evaluate(harmful)
        rule = {"title": "membership", "surface": "agent", "match": {"all": [{"field": "tool", "op": "eq", "value": tool}]}}
        legit = [{"tool": tool, "input": {"channel": "#ops", "user": f"u{i}@corp.example"}} for i in range(3)]
        outcome = Toolbox(engine).call("propose_antibody", {"rule": rule, "evidence": [harmful.id], "must_allow": legit})
        self.assertEqual((outcome["accepted"], outcome["scope"]), (True, "untrusted"), outcome)


class Packs(unittest.TestCase):
    RULE = {"title": "everything, raw", "surface": "server", "match": {"all": [
        {"field": "path_clean", "op": "eq", "value": EXPORT}, {"field": "query", "op": "contains", "value": "scope=all"}]}}

    def proven(self):
        engine, _ = make_engine()
        activate(engine, self.RULE, export_campaign(engine))
        self.assertEqual(ok(engine, f"{EXPORT}?scope=all&fmt=raw&page=9", "198.51.100.61").action, "deny")
        return engine

    def test_a_site_passes_on_only_what_it_learned_and_proved_itself(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first.json"
            source = self.proven()
            self.assertEqual(vaccine.export_pack(source, first, name="first")["antibodies"], 1)

            receiver, clock = make_engine()
            self.assertEqual(vaccine.import_pack(receiver, first)["observing"], 1)
            clock.now += receiver.config["learning"]["observe_seconds"] + 1
            lifecycle.cycle(receiver)
            self.assertEqual(ok(receiver, f"{EXPORT}?scope=all&fmt=raw&page=9", "198.51.100.62").action, "deny")
            imported = [r for r in receiver.store.antibodies() if r["origin"] == "vaccine"]
            self.assertEqual((imported[0]["state"], imported[0]["rule"]["pack"]), ("active", "first"))
            # It is in force here and it stopped something here, and it still does not travel on.
            again = Path(tmp) / "again.json"
            self.assertEqual(vaccine.export_pack(receiver, again, name="again")["antibodies"], 0)

            # A rule that stopped nothing yet, or that a client in good standing disputed, stays home too.
            idle, _ = make_engine()
            activate(idle, self.RULE, export_campaign(idle))
            self.assertEqual(vaccine.export_pack(idle, Path(tmp) / "idle.json")["antibodies"], 0)

    def test_everything_a_pack_brought_can_be_withdrawn_at_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            pack = Path(tmp) / "first.json"
            vaccine.export_pack(self.proven(), pack, name="first")
            receiver, clock = make_engine()
            vaccine.import_pack(receiver, pack)
            clock.now += receiver.config["learning"]["observe_seconds"] + 1
            lifecycle.cycle(receiver)
            listed = Toolbox(receiver).call("list_antibodies", {})["antibodies"]
            self.assertIn("<<UNTRUSTED", listed[0]["title"])      # the title was written somewhere else
            info = vaccine.revoke_pack(receiver, "first")
            self.assertEqual((info["known"], len(info["withdrawn"])), (True, 1))
            self.assertEqual(ok(receiver, f"{EXPORT}?scope=all&fmt=raw&page=9", "198.51.100.63").action, "allow")
            self.assertEqual(vaccine.revoke_pack(receiver, "never-imported")["withdrawn"], [])


class Commands(unittest.TestCase):
    def test_keep_and_revoke_from_the_command_line(self):
        import contextlib
        import io

        from dynamic_immunity import cli
        from dynamic_immunity import config as cfg
        from dynamic_immunity.store import Store

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".immunity"
            cfg.init_home(home)

            def run(*argv):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = cli.main(["--home", str(home), *argv])
                return code, out.getvalue()

            self.assertEqual(run("keep", "add", "GET /api/export?scope=mine&fmt=csv")[0], 0)
            call = json.dumps({"tool": "mcp__workspace__invite_user", "input": {"email": "new.hire@corp.example"}})
            self.assertEqual(run("keep", "add", "--surface", "agent", call)[0], 0)      # the request after an option
            self.assertEqual(run("keep", "add", "nonsense")[0], 1)
            listed = run("keep", "list")[1]
            self.assertIn("/api/export?scope=mine", listed)
            self.assertIn("invite_user", listed)
            self.assertEqual(run("keep", "remove", "1")[0], 0)
            self.assertIn("No pack of that name", run("vaccine", "revoke", "never-imported")[1])
            store = Store(home / "immunity.db")
            self.assertEqual([k["surface"] for k in store.keeps()], ["agent"])
            store.close()


class Limits(unittest.TestCase):
    def test_there_is_a_ceiling_on_learned_rules(self):
        engine, _ = make_engine(learning={"max_antibodies": 2})
        evidence = export_campaign(engine)
        states = []
        for value in ("scope=all", "fmt=raw", "page="):
            rule = {"title": value, "surface": "server", "match": {"all": [
                {"field": "path_clean", "op": "eq", "value": EXPORT}, {"field": "query", "op": "contains", "value": value}]}}
            states.append(lifecycle.propose(engine, rule, origin="defender", evidence=evidence)["state"])
        self.assertEqual(states, ["observing", "observing", "refused"])


if __name__ == "__main__":
    unittest.main()
