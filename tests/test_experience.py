import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import cli, experience, weak_spots
from dynamic_immunity.defender import prompts
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import ProviderError, Roster
from dynamic_immunity.events import http_event, stored_view, unusual_headers
from dynamic_immunity.immune import lifecycle

from test_defender import Scripted
from test_engine import make_engine
from test_immune import warm


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def view(method, target, body=""):
    return http_event(method, target, {"content-type": "application/json"} if body else {}, body, "0.0.0.0", dry_run=True).view


def found(route, pattern, title="wide export"):
    return {"why": "a wide range hands out what belongs to others", "must_allow": ["GET %s?reach=own" % route], "rule": {
        "title": title, "surface": "server", "action": "deny", "match": {"all": [
            {"field": "route", "op": "eq", "value": route}, {"field": "args", "op": "regex", "value": pattern}]}}}


def service(name, route, harm, ordinary=("own", "team")):
    return {"service": name, "rules": [], "ordinary": [view("GET", "%s?reach=%s&page=%d" % (route, reach, n)) for reach in ordinary for n in range(6)],
            "harm": [{"page": route, "kind": "combination", "title": "wide export", "why": "everybody's rows", "requests": [
                {"view": view("GET", "%s?reach=%s" % (route, reach)), "respelled": [], "answer": 900} for reach in harm]}]}


class Writer(Scripted):
    """Writes what the guide says: every line "refuse X" becomes a rule for the page it is shown."""

    def __init__(self, guides=()):
        super().__init__("writer", [])
        self.guides, self.asked = list(guides), []

    def complete(self, system, prompt, *, role="triage", timeout=180):
        self.asked.append((system, prompt))
        if system == prompts.GUIDE_SYSTEM:
            return json.dumps({"guide": self.guides.pop(0)})
        guide, _, shown = prompt.partition("Ordinary requests of the application")
        pages = [page for page in ("/loans/export", "/visits/export") if page in shown]
        return json.dumps({"rules": [found(page, "^reach=%s$" % line.split()[1]) for line in guide.splitlines() if line.startswith("refuse ")
                                     for page in pages]})


def team(*writers):
    return Roster({}, providers=list(writers))


LONG = "\nGo through the pages one by one and look for exports. " * 5


class Case(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()

    def test_only_what_got_through_is_harm_and_ordinary_use_comes_without_its_sender(self):
        warm(self.engine)
        spot = {"id": "weak_1", "page": "/loans/export", "kind": "combination", "state": "open", "created": 1.0, "title": "wide export", "why": "all rows",
                "requests": [{"event": n, "ts": 1.0, "view": {**view("GET", "/loans/export?reach=" + n), "ip": "203.0.113.9"}, "respelled": [], "answer": 10,
                              "passed": n == "all"} for n in ("all", "every")], "tried": [], "returned": 0}
        self.engine.store.save_weak_spot(spot, 1.0)
        self.engine.store.save_weak_spot({**spot, "id": "weak_2", "page": "/other", "state": "dismissed"}, 1.0)
        one = experience.case(self.engine, "loans")
        self.assertEqual([[r["view"]["query"] for r in h["requests"]] for h in one["harm"]], [["reach=all"]])
        self.assertTrue(one["ordinary"])
        self.assertNotIn("203.0.113.9", json.dumps(one))
        self.assertFalse({"ip", "ua"} & set().union(*one["ordinary"]))

    def test_a_forged_header_is_part_of_the_case_and_ordinary_ones_are_not(self):
        sent = {"X-Role": "admin", "User-Agent": "Mozilla/5.0", "Authorization": "Bearer secret", "X-Forwarded-For": "203.0.113.9"}
        spot = {"id": "weak_1", "page": "/notes", "kind": "role", "state": "open", "created": 1.0, "title": "role from a header", "why": "", "tried": [], "returned": 0,
                "requests": [{"event": "e", "ts": 1.0, "view": stored_view(http_event("GET", "/notes", sent, "", "203.0.113.9").view), "respelled": [], "answer": 9, "passed": True}]}
        self.engine.store.save_weak_spot(spot, 1.0)
        (harm,) = experience.case(self.engine, "notes")["harm"]
        self.assertEqual(harm["requests"][0]["view"]["headers"], {"x-role": "admin"})
        self.assertIn("[headers x-role: admin]", experience._harm(harm))
        self.assertNotIn("secret", json.dumps(harm))

    def test_a_header_that_may_hold_a_credential_is_named_without_its_value(self):
        view = http_event("GET", "/", {"X-Session-Token": "s3cr3t", "X-Auth": "s3cr3t", "X-Shop-Key": "s3cr3t", "X-Keyboard": "qwerty", "X-Role": "admin"}, "", "203.0.113.9").view
        self.assertEqual(unusual_headers(view), {"x-session-token": "<redacted>", "x-auth": "<redacted>", "x-shop-key": "<redacted>", "x-keyboard": "qwerty", "x-role": "admin"})

    def test_a_page_has_a_limited_number_of_ordinary_requests(self):
        for n in range(60):
            lifecycle.keep(self.engine, "server", "GET /loans/show?id=%d" % n, source="operator")
        self.assertEqual(len(experience.ordinary(self.engine)), experience.EACH)


class Study(unittest.TestCase):
    def test_a_guide_that_misses_less_takes_over_and_is_tried_on_every_case(self):
        writer = Writer([LONG + "\nrefuse all\nrefuse global"])
        book = experience.study(team(writer), experience.blank(), service("a", "/loans/export", ["all", "global"]))
        self.assertTrue(book["history"][0]["adopted"])
        self.assertEqual((book["history"][0]["before"]["left"], book["history"][0]["after"]["left"]), (1.0, 0.0))
        writer.guides = [LONG + "\nrefuse every", LONG + "\nrefuse all\nrefuse global\nrefuse every"]
        after = experience.study(team(writer), book, service("b", "/visits/export", ["every"]))
        tried = after["history"][1]["tried"]
        # The first rewrite learned the new case and forgot the old one.
        self.assertEqual([round(t["left"], 2) for t in tried], [0.5, 0.0])
        self.assertIn("refuse global", after["guide"])
        self.assertEqual(after["generation"], 2)

    def test_a_guide_that_refuses_ordinary_use_is_not_taken(self):
        writer = Writer([LONG + "\nrefuse (all|own|team)"] * 2)
        book = experience.study(team(writer), experience.blank(), service("a", "/loans/export", ["all"]))
        self.assertFalse(book["history"][0]["adopted"])
        self.assertEqual(book["guide"], prompts.GUIDE_SEED)

    def test_rules_that_refuse_what_the_writer_saw_never_start(self):
        rules = experience.usable([found("/loans/export", "^reach="), found("/loans/export", "^reach=all$")], service("a", "/loans/export", ["all"])["ordinary"])
        self.assertEqual(len(rules), 1)

    def test_the_writer_never_sees_the_attack_on_the_service_it_is_tried_on(self):
        writer = Writer()
        experience.sit(team(writer), "guide", service("a", "/loans/export", ["everything-there-is"]))
        self.assertNotIn("everything-there-is", writer.asked[0][1])

    def test_an_answer_that_cannot_be_read_is_asked_for_once_more(self):
        class Broken(Writer):
            def complete(self, system, prompt, **kw):
                return super().complete(system, prompt, **kw) if "could not be read" in prompt else 'broken {"rules": [ {"rule": "\\w"'
        rules, _ = experience.write(team(Broken()), "\nrefuse all\n", service("a", "/loans/export", ["all"])["ordinary"])
        self.assertEqual(len(rules), 1)
        with self.assertRaises(ProviderError):
            experience.write(team(Empty()), "guide", service("a", "/loans/export", ["all"])["ordinary"])


class Empty(Scripted):
    def __init__(self):
        super().__init__("empty", [])

    def complete(self, system, prompt, **kw):
        return "I have nothing to say."


class Foresight(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        for n in range(8):
            lifecycle.keep(self.engine, "server", "GET /loans/export?reach=%s&page=%d" % (("own", "team")[n % 2], n), source="operator")

    def test_rules_observe_first_and_the_reviewer_reads_what_they_are_for(self):
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all\nrefuse own"})
        defender = Defender(self.engine, roster=team(Writer()))
        out = experience.foresee(defender)
        self.assertEqual([r["accepted"] for r in out["rules"]], [True, False])      # reach=own has to keep working
        (record,) = self.engine.store.antibodies(states=("observing",))
        self.assertEqual((record["origin"], record["evidence"]), ("survey", []))
        self.assertFalse(self.engine.evaluate(http_event("GET", "/loans/export?reach=all", {}, "", "203.0.113.9")).blocked)
        told = defender._ahead(record)
        self.assertIn("Nobody has read the code here", told)
        self.assertIn("a wide range hands out what belongs to others", told)

    def held(self, *replies):
        """A foreseen rule that the reviewer holds back, and what the author of the rewrite is told to answer."""
        second = Scripted("second", [{"requests": []}, {"agree": False, "why": "it refuses /loans/export?reach=allotment"}, *replies])
        writer = Writer()
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all.*"})
        defender = Defender(self.engine, roster=team(writer, second))
        experience.foresee(defender)
        self.clock.now += self.engine.config["learning"]["observe_seconds"] + 1
        return defender, writer, second

    def test_a_held_rule_is_rewritten_from_the_objection_before_any_attack(self):
        defender, writer, second = self.held({"agree": True, "why": "narrow enough"})
        better = found("/loans/export", "^reach=all$")
        writer.complete = lambda system, prompt, **kw: json.dumps({"rule": better["rule"], "must_allow": ["GET /loans/export?reach=allotment"]})
        done = defender._handle("cycle", {})
        (new,) = done["refined"]
        states = {a["id"]: a["state"] for a in self.engine.store.antibodies()}
        # What was sent while the first version observed is on record, so the second one need not wait for another day.
        self.assertEqual((done["promoted"], states.pop(new), list(states.values())), ([new], "active", ["retired"]))
        self.assertIn("a wide range hands out", second.calls[-1]["prompt"])         # it still says what the rule is for
        self.engine.reload()
        self.assertTrue(self.engine.evaluate(http_event("GET", "/loans/export?reach=all", {}, "", "203.0.113.9")).blocked)
        self.assertFalse(self.engine.evaluate(http_event("GET", "/loans/export?reach=allotment", {}, "", "203.0.113.9")).blocked)

    def in_force(self, *reviews):
        """A foreseen rule that took effect although it refuses what people do on other days."""
        writer = Writer()
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all.*"})
        defender = Defender(self.engine, roster=team(writer, Scripted("second", [{"requests": []}, {"agree": True, "why": "fine"}, *reviews])))
        experience.foresee(defender)
        self.clock.now += self.engine.config["learning"]["observe_seconds"] + 1
        (old,) = defender._handle("cycle", {})["promoted"]
        self.engine.store._run("UPDATE antibodies SET rule=json_set(rule, '$.scope', 'untrusted') WHERE id=?", (old,))
        self.engine.reload()
        return defender, writer, old

    def regulars(self, defender, *people):
        for n in people:
            who = "192.0.2.%d" % n
            for _ in range(40):
                self.engine.feedback(self.engine.evaluate(http_event("GET", "/loans/list", {}, "", who)).event_id, status=200)
                self.clock.now += 60
            self.assertFalse(self.engine.evaluate(http_event("GET", "/loans/export?reach=allotment", {}, "", who)).blocked)

    def test_a_rule_in_force_that_regulars_keep_running_into_is_written_again(self):
        defender, writer, old = self.in_force({"agree": True, "why": "narrow enough"})
        better, asked = found("/loans/export", "^reach=all$"), []
        writer.complete = lambda system, prompt, **kw: asked.append(prompt) or json.dumps({"rule": better["rule"], "must_allow": []})
        self.regulars(defender, 41)
        self.assertEqual(defender._handle("cycle", {})["corrected"], [])        # one person may be an intruder with patience
        self.regulars(defender, 42)
        newcomer = lambda reach: self.engine.evaluate(http_event("GET", "/loans/export?reach=" + reach, {}, "", "203.0.113.%d" % len(reach))).blocked
        self.assertTrue(newcomer("allotment"))
        (new,) = defender._handle("cycle", {})["corrected"]
        self.assertIn("2 people with a clean history", asked[0])
        self.assertIn("reach=allotment", asked[0])
        self.assertEqual([self.engine.store.antibody(i)["state"] for i in (old, new)], ["retired", "active"])
        self.engine.reload()
        self.assertEqual((newcomer("allotment"), newcomer("all")), (False, True))

    def test_a_correction_that_changes_nothing_or_that_nobody_agrees_to_leaves_the_rule_in_force(self):
        for answer, review in ((found("/loans/export", "^reach=allo")["rule"], []), (None, []), (found("/loans/export", "^reach=all$")["rule"], [{"agree": False, "why": "no"}] * 4)):
            defender, writer, old = self.in_force(*review)
            writer.complete = lambda system, prompt, **kw: json.dumps({"rule": answer, "must_allow": []})
            self.regulars(defender, 41, 42)
            defender._handle("cycle", {})
            self.assertEqual(self.engine.store.antibody(old)["state"], "active")
            self.assertEqual(defender._handle("cycle", {})["corrected"], [])    # the same requests are no reason to ask again
            self.setUp()

    def test_a_regular_who_does_the_same_narrows_a_foreseen_rule_and_five_end_it(self):
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all"})
        defender = Defender(self.engine, roster=team(Writer(), Scripted("second", [{"requests": []}, {"agree": True, "why": "worth it"}])))
        experience.foresee(defender)
        (record,) = self.engine.store.antibodies(states=("observing",))
        self.assertTrue(record["rule"]["_foreseen"])
        self.engine.dispute(record["id"], "ip:192.0.2.1")
        self.clock.now += self.engine.config["learning"]["observe_seconds"] + 1
        self.assertEqual(defender._handle("cycle", {})["promoted"], [record["id"]])
        self.assertEqual(self.engine.store.antibody(record["id"])["rule"]["scope"], "untrusted")
        other = lifecycle.propose(self.engine, found("/visits/export", "^reach=all$")["rule"], origin="survey", evidence=[], preventive=True, foreseen=True)
        for n in range(5):
            self.engine.dispute(other["id"], "ip:192.0.2.%d" % n)
        self.assertEqual(defender._handle("cycle", {})["rejected"], [other["id"]])

    def test_a_rule_can_tell_a_value_that_only_reads_like_an_ordinary_one(self):
        rule = {"id": "op-1", "title": "stage in another spelling", "surface": "server", "action": "deny", "origin": "operator", "danger": 50, "match": {"all": [
            {"field": "route", "op": "eq", "value": "/loans/export"}, {"field": "args", "op": "has", "value": "reach=all"},
            {"field": "respelled", "op": "has", "value": "stage"}]}}
        done = lifecycle.propose(self.engine, rule, origin="defender", evidence=[], preventive=True)
        self.assertTrue(done["accepted"], done["reason"])
        from dynamic_immunity.rules import Rule
        from dynamic_immunity.immune.verify import _view, example_view
        rule = Rule.from_dict(rule)
        for target, refused in (("/loans/export?reach=all&stage=Open", True), ("/loans/export?reach=all&stage=open%20", True), ("/loans/export?reach=all&stage=open", False)):
            event = http_event("GET", target, {}, "", "203.0.113.9")
            self.engine.evaluate(event)
            self.assertEqual(rule.matches(event.view), refused, target)
            self.assertEqual(rule.matches(example_view("server", "GET " + target)[1]), refused, target)
        self.assertEqual(_view(json.dumps({"view": {"route": "/x"}, "respelled": ["stage"]}))["_respelled"], ["stage"])

    def test_a_second_model_speaks_for_strange_but_harmless_requests(self):
        strange = ["GET /loans/export?reach=own&note=second%20floor", "GET /elsewhere?x=1", 7]
        second = Scripted("second", [{"requests": strange}])
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all"})
        writer = Writer()
        writer.complete = lambda system, prompt, **kw: json.dumps({"rules": [found("/loans/export", "^note=.* "), found("/loans/export", "^reach=all$")]})
        out = experience.foresee(Defender(self.engine, roster=team(writer, second)))
        self.assertEqual((out["strange"], [r["accepted"] for r in out["rules"]]), (1, [False, True]))
        self.assertEqual(second.calls[0]["system"], prompts.ODD_SYSTEM)
        # Nobody sent it, so it does not make anything ordinary.
        self.assertNotIn("second floor", json.dumps(experience.ordinary(self.engine)))

    def test_without_ordinary_requests_nothing_is_asked(self):
        engine, _ = make_engine()
        self.assertIn("no ordinary request", experience.foresee(Defender(engine, roster=team(Writer())))["error"])


class Files(unittest.TestCase):
    def run_cli(self, home, *args):
        out, asked = io.StringIO(), cli.build_parser().parse_args(["--home", str(home), "experience", *args])
        try:
            with contextlib.redirect_stdout(out):
                code = asked.func(asked)
        finally:
            while cli._OPENED:          # as main() does. Windows deletes no file that is still open
                cli._OPENED.pop().store.close()
        return code, out.getvalue()

    def test_a_case_and_a_playbook_travel_as_files(self):
        engine, _ = make_engine()
        lifecycle.keep(engine, "server", "GET /loans/export?reach=own", source="operator")
        with tempfile.TemporaryDirectory() as tmp:
            case, book = Path(tmp) / "case.json", Path(tmp) / "book.json"
            self.assertEqual(self.run_cli(engine.home, "case", str(case), "--name", "loans")[0], 0)
            self.assertEqual(experience.load(case, "case")["service"], "loans")
            self.assertEqual(self.run_cli(engine.home, "use", str(case))[0], 1)        # a case is no playbook
            experience.save(book, {**experience.blank(), "guide": "look at exports", "generation": 3})
            self.assertEqual(self.run_cli(engine.home, "use", str(book))[0], 0)
            self.assertIn("generation 3", self.run_cli(engine.home)[1])


if __name__ == "__main__":
    unittest.main()
