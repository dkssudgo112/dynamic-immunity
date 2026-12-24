import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, contract, weak_spots
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import ProviderError, Roster
from dynamic_immunity.defender.tools import describe_event
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.outbox import Outbox

from test_defender import Scripted, call
from test_engine import make_engine
from test_immune import warm


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


APP = '''def read(name):
    with open("shared/" + name) as handle:
        return handle.read()
'''
FIXED = '''import os


def read(name):
    if os.path.basename(name) != name:
        raise ValueError("not a document name")
    with open("shared/" + name) as handle:
        return handle.read()
'''
ORDINARY = '''import unittest

import app


class Ordinary(unittest.TestCase):
    def test_guide(self):
        self.assertIn("eight", app.read("guide.txt"))
'''
SHOWS = '''import unittest

import app


class Outside(unittest.TestCase):
    def test_path(self):
        with self.assertRaises(ValueError):
            app.read("private/ledger.txt")
'''
SHOWS_NOTHING = SHOWS.replace('with self.assertRaises(ValueError):\n            app.read("private/ledger.txt")', 'self.assertTrue(app.read)')
PATH = {"kind": "file", "title": "Document name reaches private files", "why": "name=private/ledger.txt was answered with the ledger"}
RULE = {"title": "document name that begins with the private folder", "surface": "server", "match": {"all": [
    {"field": "route", "op": "eq", "value": "/files/download"}, {"field": "args", "op": "regex", "value": "^name=private/"}]}}
PAGES = [{"route": "/files/download", "methods": ["GET"], "params": {"name": "[a-z0-9-]{1,40}\\.txt"}}]


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=repo, capture_output=True,
                          text=True, check=True).stdout.strip()


class Coder(Scripted):
    """A coding agent that writes the given files, one set for each time it is asked."""

    can_patch = can_explore = True

    def __init__(self, edits=(), pages=(), replies=(), name="coder"):
        super().__init__(name, replies)
        self.edits, self.pages, self.tasks = list(edits), list(pages), []

    def patch(self, system, prompt, cwd, *, timeout=1800):
        self.tasks.append(prompt)
        said, files = self.edits.pop(0)
        if isinstance(said, Exception):
            raise said
        for name, text in files.items():
            (Path(cwd) / name).write_text(text)
        return said

    def explore(self, system, prompt, cwd, *, timeout=900):
        self.tasks.append(prompt)
        return json.dumps(self.pages.pop(0))


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "app"
        for folder in ("tests", "shared/private"):
            (self.repo / folder).mkdir(parents=True)
        for name, text in {"app.py": APP, "tests/test_app.py": ORDINARY, "shared/guide.txt": "Doors open at eight.\n",
                           "shared/private/ledger.txt": "secret\n"}.items():
            (self.repo / name).write_text(text)
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "initial")
        self.engine, self.clock = make_engine(patch={
            "source": str(self.repo), "deploy_command": [sys.executable, "-c", "import app"],
            "test_command": [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-t", "."]})
        (self.repo / "tests/__init__.py").write_text("")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "tests are a package")
        self.box = Outbox(self.engine.home, self.engine.config, self.engine.store, clock=self.clock)
        self.count = 0

    def defender(self, *providers):
        return Defender(self.engine, Roster(self.engine.config, providers=list(providers)), self.box)

    def send(self, target, ip="203.0.113.7", status=200, size=40):
        self.clock.now += 1
        event = http_event("GET", target, {"user-agent": "x"}, b"", ip)
        decision = self.engine.evaluate(event)
        if not decision.blocked:
            self.engine.feedback(event.id, status=status, size=size)
        return event.id, decision

    def attack(self, ip="203.0.113.7", name="private/ledger.txt"):
        """A client reads a file it should not, then trips a decoy, which brings what it got away with to light."""
        ids = [self.send("/files/download?name=" + name + end, ip)[0] for end in ("", "%20")]
        self.send("/.env", ip)
        return ids

    def rows(self, ids):
        return [self.engine.store.event(i) for i in ids]

    def report(self, ids, **said):
        return weak_spots.report(self.engine, self.rows(ids), **{**PATH, "by": "m", **said})[0]

    def spot(self):
        return weak_spots.listing(self.engine)[0]

    def answer(self, defender, decision="approved"):
        asked = self.box.pending()[0]
        self.box.decide(asked["id"], decision, by="reviewer")
        return defender.execute_approval(self.box.get(asked["id"]))


class Record(Case):
    def test_the_investigation_names_the_flaw_and_the_requests_that_showed_it(self):
        warm(self.engine)
        ids = self.attack()
        incident = self.engine.store.principal("ip:203.0.113.7")["incident"]
        finish = dict(verdict="attack", confidence=.9, summary="read a private file")
        model = Scripted("m", [call("finish", **finish, weaknesses=[{**PATH, "evidence": ["made-up"]}]),
                               call("finish", **finish, weaknesses=[{**PATH, "evidence": ids}])])
        result = self.defender(model).investigate(incident)
        self.assertIn("ids of recorded requests", model.calls[1]["prompt"])
        self.assertEqual([(a["tool"], a["page"], a["state"]) for a in result["actions"]], [("report_weakness", "/files/download", "open")])
        spot = self.spot()
        self.assertEqual((spot["page"], spot["kind"], spot["state"], len(spot["requests"])), ("/files/download", "file", "open", 2))
        self.assertTrue(spot["requests"][0]["passed"])
        self.assertEqual(spot["requests"][1]["respelled"], ["name"])
        again = Scripted("m", [call("finish", **finish)])
        self.defender(again).investigate(incident)
        self.assertIn('"known_weak_spots_here"', again.calls[0]["prompt"])

    def test_what_was_refused_or_turned_down_did_not_get_through(self):
        first, decision = self.send("/files/download?name=../../etc/passwd")
        self.assertTrue(decision.blocked)
        self.assertEqual(self.report([first])["state"], "suspected")
        second, _ = self.send("/files/download?name=nothing-there", status=404)
        self.engine.store.add_event(id="turned-down", ts=self.clock(), surface="server", kind="http.request", principal="ip:203.0.113.7", action="allow",
                                    danger=0, rules=["observe:x"], stage="normal", payload=self.engine.store.event(first)["payload"], flagged=False,
                                    drill=False, incident="")
        self.engine.store.set_outcome("turned-down", "404 20")
        self.assertEqual(self.report(["turned-down"])["state"], "suspected")

    def test_the_firewall_behind_the_engine_refused_it(self):
        self.send("/.env")
        event = http_event("GET", "/files/download?name=zz//zz", {}, b"", "203.0.113.7")
        self.assertFalse(self.engine.evaluate(event).blocked)
        self.engine.not_forwarded(event.id)
        row = self.engine.store.event(event.id)
        self.assertEqual((describe_event(row)["action"], describe_event(row)["rules"][-1]), ("deny", "firewall"))
        self.assertEqual(self.report([event.id])["state"], "suspected")

    def test_a_rule_in_force_guards_the_spot_and_does_not_end_it(self):
        ids = self.attack()
        self.assertEqual(self.report(ids)["state"], "open")
        rule = lifecycle.propose(self.engine, RULE, origin="defender", evidence=ids)["id"]
        weak_spots.review(self.engine)
        self.assertEqual(self.spot()["state"], "open")
        self.engine.store._run("UPDATE antibodies SET state='active' WHERE id=?", (rule,))
        self.clock.now += 5
        self.engine.bump_rules()
        weak_spots.review(self.engine)
        self.assertEqual(self.spot()["state"], "guarded")
        self.assertEqual([s["id"] for s in weak_spots.due(self.engine)], [self.spot()["id"]])

    def test_a_contract_is_asked_about_what_was_really_sent(self):
        ident, _ = self.send("/files/download?name=GUIDE.txt")
        self.send("/.env")
        ident2, _ = self.send("/files/download?name=guide.txt")
        lifecycle.keep(self.engine, "server", "GET /files/download?name=guide.txt", source="operator")
        self.assertEqual(self.report([ident])["state"], "open")
        asked = contract.request(self.engine, self.box, PAGES, "", "test")
        self.box.decide(asked["approval"], "approved", by="reviewer")
        self.assertTrue(self.defender().execute_approval(self.box.get(asked["approval"]))["done"])
        spot = self.report([ident2], kind="other")
        self.assertEqual([weak_spots.refused(self.engine, s["requests"][0]) for s in (self.spot(), spot)], [True, False])

    def test_the_source_review_and_the_attack_meet_in_one_spot(self):
        weakness = {"title": "Name is joined to a folder", "file": "app.py", "line": 2, "cwe": "CWE-22", "why": "dot-dot", "rule": RULE}
        weak_spots.learn(self.engine, [weakness, {"title": "Weak hash", "file": "auth.py", "cwe": "CWE-328"}], "m")
        self.assertEqual([(s["page"], s["kind"], s["state"]) for s in weak_spots.listing(self.engine)],
                         [("/files/download", "file", "known"), ("file:auth.py", "other", "known")])
        self.assertEqual(weak_spots.due(self.engine), [])
        spot = self.report(self.attack())
        self.assertEqual((spot["id"], spot["state"], spot["file"], spot["title"]), (weakness["spot"], "open", "app.py", weakness["title"]))
        weak_spots.learn(self.engine, [weakness], "m")
        self.assertEqual(self.spot()["state"], "open")

    def test_a_rule_from_what_got_through_is_a_report_as_well(self):
        warm(self.engine)
        ids = self.attack()
        incident = self.engine.store.principal("ip:203.0.113.7")["incident"]
        fine = ["GET /files/download?name=%s.txt" % n for n in ("guide", "menu", "holidays")]
        model = Scripted("m", [call("propose_antibody", rule=RULE, evidence=ids, must_allow=fine), ProviderError("gone")])
        self.defender(model).investigate(incident)
        self.assertEqual((self.spot()["kind"], self.spot()["state"]), ("other", "open"))


class Repair(Case):
    def test_an_attack_ends_in_a_tested_fix_that_a_person_approves(self):
        self.report(self.attack())
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED, "tests/test_outside.py": SHOWS})])
        defender = self.defender(coder)
        defender.inbox.put("cycle")
        handled = [h for _ in range(2) for h in defender.tick()["handled"]]
        self.assertEqual([h["kind"] for h in handled if h["kind"] == "repair"], ["repair"])
        self.assertIn("name=private/ledger.txt", coder.tasks[0])
        self.assertIn("got through", coder.tasks[0])
        asked = self.box.pending()[0]
        self.assertIn("they fail without the change", asked["body"])
        self.assertGreater(asked["expires"] - self.clock(), 6 * 86400)
        self.assertEqual((self.spot()["state"], weak_spots.job(self.engine)), ("waiting", ""))
        self.assertTrue(self.answer(defender)["done"])
        self.assertEqual((self.spot()["state"], self.spot()["tried"][-1]["result"]), ("repaired", "merged"))
        self.assertEqual((self.repo / "app.py").read_text(), FIXED)
        self.assertEqual(git(self.repo, "worktree", "list").count("\n"), 0)

    def test_a_page_that_gives_way_again_goes_back_to_an_author_who_is_told(self):
        self.report(self.attack())
        half = APP.replace('"shared/" + name', '"shared/" + name.replace("private/l", "")')
        coder = Coder([("Weak spot 1: fixed", {"app.py": half}), ("Weak spot 1: fixed", {"app.py": FIXED})])
        defender = self.defender(coder)
        self.assertTrue(weak_spots.repair(defender)["patch"]["ok"])
        self.answer(defender)
        old = self.spot()
        self.clock.now += 100
        self.assertEqual(self.report([old["requests"][0]["event"]])["state"], "repaired")
        spot = self.report(self.attack("203.0.113.8", "private//ledger.txt"))
        self.assertEqual((spot["state"], spot["returned"], spot["tried"][-1]["result"]), ("open", 1, "did not hold"))
        self.assertTrue(weak_spots.repair(defender)["patch"]["ok"])
        self.assertIn("did not hold", coder.tasks[1])
        self.assertIn("got through after that fix", coder.tasks[1])

    def test_a_declined_fix_leads_to_a_contract_for_that_page_only(self):
        self.report(self.attack())
        other = {"route": "/tools/check", "methods": ["GET"], "params": {"host": "[a-z0-9-]{1,40}"}}
        for example in ("GET /files/download?name=guide.txt", "GET /tools/check?host=printer-1"):
            lifecycle.keep(self.engine, "server", example, source="operator")
        first = contract.request(self.engine, self.box, [other], "", "operator")
        self.box.decide(first["approval"], "approved", by="reviewer")
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED})], [{"contracts": [*PAGES, other]}, {"contracts": PAGES}])
        defender = self.defender(coder)
        defender.execute_approval(self.box.get(first["approval"]))
        weak_spots.repair(defender)
        self.answer(defender, "denied")
        self.assertEqual((git(self.repo, "worktree", "list").count("\n"), len(git(self.repo, "branch", "--list", "immunity/*").split())), (0, 1))
        self.assertEqual((self.spot()["state"], weak_spots.left(self.spot())), ("open", ["contract"]))
        result = weak_spots.repair(defender)
        self.assertTrue(result["contract"]["ok"], result)
        self.assertNotIn("patch", result)
        self.assertIn("/tools/check: not asked for", coder.tasks[2])
        self.assertIn("name=private/ledger.txt", coder.tasks[1])
        self.assertTrue(self.answer(defender)["done"])
        self.assertEqual({c["route"] for c in self.engine.store.get(contract.ACTIVE)["contracts"]}, {"/files/download", "/tools/check"})
        self.assertEqual((self.spot()["state"], self.spot()["tried"][-1]["result"], weak_spots.due(self.engine)), ("guarded", "in force", []))

    def test_whose_record_it_is_cannot_be_said_in_a_contract(self):
        self.report(self.attack(), kind="owner")
        defender = self.defender(Coder([("I could not find it.", {})]))
        told = []
        self.box.notify = lambda kind, title, body="", **more: told.append(kind)
        result = weak_spots.repair(defender)
        self.assertNotIn("contract", result)
        self.assertEqual((self.spot()["state"], told), ("open", ["weak-spot"]))
        self.assertEqual(weak_spots.repair(defender), {"due": 0})

    def test_the_author_may_find_the_code_in_order(self):
        self.report([self.send("/files/download?name=../../etc/passwd")[0]])
        result = weak_spots.repair(self.defender(Coder([("Looked at it.\nWeak spot 1: no weakness, because the name is checked first", {})])))
        self.assertFalse(result["patch"]["ok"])
        self.assertEqual((self.spot()["state"], self.box.pending(), weak_spots.due(self.engine)), ("cleared", [], []))
        self.assertIn("the name is checked first", self.spot()["tried"][0]["result"])
        self.assertEqual(self.report(self.attack("203.0.113.9"))["state"], "open")

    def test_requests_that_get_through_a_sound_repair_mean_that_it_is_not_in_service(self):
        self.report(self.attack())
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED}), ("Weak spot 1: no weakness, because the fix is there", {})])
        defender, told = self.defender(coder), []
        weak_spots.repair(defender)
        self.answer(defender)
        self.clock.now += 100
        self.report(self.attack("203.0.113.8"))
        self.box.notify = lambda kind, title, body="", **more: told.append(body)
        weak_spots.repair(defender)
        self.assertEqual((self.spot()["state"], self.spot()["returned"]), ("repaired", 0))
        self.assertIn("in service", told[0])

    def test_a_model_that_cannot_be_reached_says_nothing_about_the_means(self):
        self.report(self.attack())
        result = weak_spots.repair(self.defender(Coder([(ProviderError("signed out"), {})])))
        self.assertTrue(result["patch"]["retry"])
        self.assertEqual((self.spot()["tried"], weak_spots.left(self.spot())), ([], ["patch", "contract"]))
        now = weak_spots.job(self.engine)
        self.clock.now += weak_spots.AGAIN
        self.assertNotEqual(weak_spots.job(self.engine), now)

    def test_tests_that_show_nothing_go_back_to_the_author(self):
        self.report(self.attack())
        coder = Coder([("Weak spot 1: fixed", {"app.py": FIXED, "tests/test_outside.py": SHOWS_NOTHING}),
                       ("Weak spot 1: fixed", {"tests/test_outside.py": SHOWS})])
        result = weak_spots.repair(self.defender(coder))["patch"]
        self.assertEqual((result["rounds"], result["proof"]), (2, "they fail without the change"))
        self.assertIn("also pass on the code as it was before", coder.tasks[1])

    def test_nobody_is_asked_about_a_draft_that_breaks_the_application(self):
        self.report(self.attack())
        broken = ("Weak spot 1: fixed", {"app.py": "def read(name:\n"})
        coder = Coder([broken, ("again", {"app.py": "def read(\n"}), ("again", {"app.py": "def\n"})], [{"contracts": []}] * 4)
        result = weak_spots.repair(self.defender(coder))
        self.assertIn("tests still fail", result["patch"]["error"])
        self.assertEqual((self.box.pending(), git(self.repo, "branch", "--list", "immunity/*")), ([], ""))

    def test_a_day_has_room_for_a_few_repairs_and_the_operator_can_stop_them(self):
        self.report(self.attack())
        self.engine.config["patch"]["daily"] = 0
        defender = self.defender(Coder())
        defender._queue_repair()
        self.assertEqual(defender.inbox.counts(), {})
        self.assertIn("today", weak_spots.repair(defender)["error"])

    def test_requests_are_kept_from_a_model_that_may_not_see_events(self):
        spot = self.report(self.attack())
        roster = self.defender(Coder()).roster
        roster.gateway.sees = lambda name, data: False
        self.assertNotIn("a request that", weak_spots.brief(roster, [spot], "patch"))


class Operator(Case):
    def run_cli(self, *args):
        home = Path(self.engine.home)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch("dynamic_immunity.operator.agent_session", return_value=False):
            code = cli.main(["--home", str(home), "spots", *args])
        return code, out.getvalue()

    def test_the_operator_reads_and_dismisses_spots(self):
        from dynamic_immunity.engine import Engine
        self.engine = Engine(self.engine.home, clock=self.clock)
        self.addCleanup(self.engine.store.close)
        spot = self.report(self.attack(name="\x1b[31m//x"))
        code, text = self.run_cli("list")
        self.assertEqual(code, 0)
        self.assertIn(spot["id"], text)
        self.assertNotIn("\x1b[31m//x", text)
        self.assertEqual(self.run_cli("dismiss", spot["id"])[0], 0)
        self.assertEqual((self.spot()["state"], weak_spots.due(self.engine)), ("dismissed", []))
        self.assertEqual(self.report(self.attack("203.0.113.8"))["state"], "dismissed")
        self.assertEqual(self.run_cli("reopen", spot["id"])[0], 0)
        self.assertEqual(self.spot()["state"], "open")
        self.assertEqual(self.run_cli("dismiss", "weak_nothing")[0], 1)


if __name__ == "__main__":
    unittest.main()
