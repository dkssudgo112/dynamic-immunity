import json
import os
import threading
import unittest
from unittest.mock import patch

from dynamic_immunity import experience, fleet, lessons
from dynamic_immunity.defender import prompts
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import ProviderError
from dynamic_immunity.events import http_event
from dynamic_immunity.outbox import Outbox

from test_engine import make_engine
from test_experience import LONG, Writer, service, team, view

DAY, SECRET = 86400, "s" * 40


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


class Guard:
    """One service with its guard and its worker. The clock is the test's."""

    def __init__(self, name, hub="", page="/loans/export", guides=(), **extra):
        self.engine, self.clock = make_engine(experience={"auto": True, "hub": hub, "service": name, **extra})
        self.page, self.writer = page, Writer(guides)
        self.box = Outbox(self.engine.home, self.engine.config, self.engine.store, clock=self.clock)
        self.defender = Defender(self.engine, roster=team(self.writer), outbox=self.box)

    def work(self, hours=0):
        self.clock.now += hours * 3600
        self.defender.inbox.put("experience")
        return next(h for h in self.defender.tick()["handled"] if h["kind"] == "experience")

    def ordinary_day(self):
        for minute in range(0, 480, 4):
            who = "192.0.2.%d" % (minute % 3 + 1)
            event = http_event("GET", "%s?reach=%s&page=%d" % (self.page, ("own", "team")[minute % 8 // 4], minute), {}, "", who)
            self.engine.evaluate(event)
            self.engine.feedback(event.id, status=200, size=100)
            self.clock.now += 240

    def attacked(self, *reach):
        spot = {"id": "weak_%s" % reach[0], "page": self.page, "kind": "combination", "state": "open", "created": self.clock.now, "title": "wide export", "why": "all rows",
                "tried": [], "returned": 0, "requests": [{"event": r, "ts": self.clock.now, "view": view("GET", "%s?reach=%s" % (self.page, r)), "respelled": [], "answer": 900,
                                                         "passed": True} for r in reach]}
        self.engine.store.save_weak_spot(spot, self.clock.now)

    def stops(self, reach):
        self.engine.reload()
        return self.engine.evaluate(http_event("GET", "%s?reach=%s" % (self.page, reach), {}, "", "203.0.113.9")).blocked


class ByItself(unittest.TestCase):
    def setUp(self):
        self.teacher = Guard("teacher", guides=[LONG + "\nrefuse all\nrefuse global"])
        with patch.dict(os.environ, {lessons.TOKEN_ENV: SECRET}):
            self.server = fleet.make_server(self.teacher.engine, ("127.0.0.1", 0), lessons.token(self.teacher.engine), hub=lessons.Teacher(self.teacher.engine))
        threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.hub = "http://127.0.0.1:%d" % self.server.server_port
        env = patch.dict(os.environ, {lessons.TOKEN_ENV: SECRET})
        env.start()
        self.addCleanup(env.stop)

    def test_an_attack_on_one_service_protects_another_and_nobody_types_a_command(self):
        a, b = Guard("a", self.hub), Guard("b", self.hub, page="/visits/export")
        b.ordinary_day()
        b.work(24)
        first = b.engine.store.antibodies()
        a.ordinary_day()
        a.attacked("all", "global")
        self.assertNotIn("case", a.work(5)["result"])           # still at work on it
        self.assertEqual(a.work(24)["result"]["case"], 1)
        self.assertEqual(self.teacher.engine.store.get(lessons.QUEUE)[0]["service"], "a")
        lesson = self.teacher.work()["aside"]["lesson"]
        self.assertEqual((lesson["service"], lesson["adopted"], lesson["after"]["left"]), ("a", True, 0.0))
        self.assertEqual(self.teacher.engine.store.get(lessons.QUEUE), [])
        done = b.work(24)
        self.assertTrue(done["result"]["guide"])
        self.assertEqual([r["accepted"] for r in done["aside"]["foresight"]["rules"]], [True, True])
        self.assertEqual(first, [])
        self.assertFalse(b.stops("all"))                        # they observe first
        b.clock.now += DAY + 1
        b.defender.inbox.put("cycle")
        b.defender.tick()
        self.assertTrue(b.stops("all"))
        self.assertFalse(b.stops("team"))
        # B got the guide and nothing of A's requests.
        self.assertEqual(b.engine.store.get(experience.PLAYBOOK)["cases"], [])
        self.assertNotIn("/loans", json.dumps(b.engine.store.get(experience.PLAYBOOK)))
        self.assertNotIn("case", b.work(24)["result"])          # and has nothing to tell itself

    def test_a_case_goes_out_as_soon_as_the_last_investigation_ends(self):
        a = Guard("a", self.hub)
        a.ordinary_day()
        a.attacked("global")
        a.clock.now += 30 * 3600
        a.engine.evaluate(http_event("GET", "/loans/export?reach=1%27%20union%20select%20a,b%20from%20c--", {}, "", "203.0.113.9"))
        (incident,) = a.engine.store.incidents(limit=5, pending=True)
        self.assertNotIn("case", a.work()["result"])          # somebody else is being looked into
        self.assertFalse(self.teacher.engine.store.get(lessons.QUEUE))

        def investigate(_):
            a.engine.store._run("UPDATE incidents SET reviewed_events = events WHERE id = ?", (incident["id"],))
            return {"verdict": "benign", "actions": []}
        with patch.object(a.defender, "investigate", investigate):
            a.defender.inbox.put("incident", {"incident": incident["id"]})
            handled = a.defender.tick()["handled"]
        self.assertEqual((handled[0]["kind"], handled[-1]["kind"]), ("incident", "experience"))
        self.assertEqual([c["service"] for c in self.teacher.engine.store.get(lessons.QUEUE)], ["a"])

    def test_a_case_waits_while_the_teacher_is_away(self):
        a = Guard("a", "http://127.0.0.1:1")
        a.ordinary_day()
        a.attacked("all")
        self.assertIn("error", a.work(30)["result"])
        self.assertTrue(a.engine.store.get(lessons.STATE)["case"])
        a.engine.config["experience"]["hub"] = self.hub
        self.assertNotIn("error", a.work(1)["result"])
        self.assertIsNone(a.engine.store.get(lessons.STATE)["case"])
        self.assertEqual(len(self.teacher.engine.store.get(lessons.QUEUE)), 1)

    def test_whoever_does_not_know_the_secret_gets_and_leaves_nothing(self):
        send = fleet.http_sender(self.hub, "x" * 40, "a")
        with self.assertRaises(ValueError):
            send(json.dumps({"node": "a", "have": "", "case": service("a", "/x", ["all"])}).encode())
        self.assertIsNone(self.teacher.engine.store.get(lessons.QUEUE))


class Worker(unittest.TestCase):
    def test_it_is_off_unless_the_operator_turns_it_on(self):
        a = Guard("a")
        a.engine.config["experience"]["auto"] = False
        a.ordinary_day()
        self.assertIn("skipped", a.work(24)["result"])
        self.assertEqual(a.writer.asked, [])
        self.assertNotIn("experience", Defender(a.engine, roster=team(Writer())).settings["timers"])

    def test_a_new_service_prepares_itself_after_its_first_day_and_not_before(self):
        a = Guard("a", guides=())
        a.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": LONG + "\nrefuse all"})
        self.assertNotIn("started", a.work()["result"])
        a.ordinary_day()
        self.assertNotIn("started", a.work(2)["result"])
        self.assertEqual(len(a.work(20)["aside"]["foresight"]["rules"]), 1)
        self.assertNotIn("started", a.work(1)["result"])                        # once is enough
        a.page = "/visits/export"
        a.ordinary_day()
        self.assertNotIn("started", a.work(24)["result"])
        self.assertIn("foresight", a.work(24 * 7)["aside"])                     # a new page, a week later

    def test_a_guard_without_a_teacher_learns_from_its_own_attack(self):
        a = Guard("a", guides=[LONG + "\nrefuse all"])
        a.ordinary_day()
        a.work(24)
        a.attacked("all")
        done = a.work(26)
        self.assertEqual((done["result"]["case"], done["aside"]["lesson"]["adopted"]), (1, True))

    def test_a_day_has_a_limited_number_of_lessons(self):
        teacher = Guard("t", guides=[LONG + "\nrefuse all"] * 9, lessons_per_day=1)
        for name in ("a", "b"):
            lessons.enqueue(teacher.engine, service(name, "/loans/export", ["all"]))
        self.assertEqual(teacher.work()["aside"]["lesson"]["service"], "a")
        self.assertNotIn("started", teacher.work(1)["result"])
        self.assertEqual(teacher.work(24)["aside"]["lesson"]["service"], "b")

    def test_a_model_that_is_away_is_not_asked_again_at_once_and_the_case_stays(self):
        teacher = Guard("t")
        lessons.enqueue(teacher.engine, service("a", "/loans/export", ["all"]))
        teacher.writer.complete = lambda *a, **k: (_ for _ in ()).throw(ProviderError("provider unavailable"))
        self.assertIn("error", teacher.work()["aside"])
        self.assertNotIn("started", teacher.work(.5)["result"])
        self.assertEqual(len(teacher.engine.store.get(lessons.QUEUE)), 1)
        teacher.defender.roster.providers[0].complete = Writer([LONG + "\nrefuse all"]).complete
        teacher.defender.roster._resting = {}
        self.assertIn("started", teacher.work(2)["result"])


class Cases(unittest.TestCase):
    def test_only_what_a_case_may_hold_is_taken_from_another_machine(self):
        one = service("a", "/loans/export", ["all"])
        one["harm"][0]["requests"][0]["view"].update(ip="203.0.113.9", ua="Mozilla")
        one["harm"].append({"page": "/x", "kind": "nonsense", "requests": [{"view": {"route": "no page"}}, "text", {"view": 7}]})
        one["rules"] = [{"title": "fine", "match": {"field": "route", "op": "eq", "value": "/x"}},
                        {"title": "hangs", "match": {"field": "args", "op": "regex", "value": "(.|[ ])*x"}}]
        taken = lessons.accept(one)
        self.assertEqual((len(taken["harm"]), [r["title"] for r in taken["rules"]]), (1, ["fine"]))
        self.assertNotIn("203.0.113.9", json.dumps(taken))
        self.assertFalse({"ip", "ua"} & set(taken["harm"][0]["requests"][0]["view"]))
        for bad in (None, [], {}, {"service": "a"}, {**one, "service": 7}, {**one, "harm": []}, {**one, "ordinary": "x"}, {**one, "harm": [{"requests": [{"view": {"route": "/x" * 20000}}]}]}):
            self.assertIsNone(lessons.accept(bad))
        self.assertFalse(lessons.Teacher(make_engine()[0]).handle("a", {"case": {"service": "a"}})["ok"])

    def test_a_service_that_was_attacked_again_has_one_case(self):
        writer = Writer([LONG + "\nrefuse all", LONG + "\nrefuse all\nrefuse every"])
        book = experience.study(team(writer), experience.blank(), service("a", "/loans/export", ["all"]))
        book = experience.study(team(writer), book, service("a", "/loans/export", ["all", "every"]))
        self.assertEqual((len(book["cases"]), len(book["sat"]), len(book["cases"][0]["harm"][0]["requests"])), (1, 1, 2))
        self.assertEqual(book["generation"], 2)


if __name__ == "__main__":
    unittest.main()
