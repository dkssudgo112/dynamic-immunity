"""The same work is done once, by one worker. Similar work that is not the same is done."""
import json
import threading
import unittest
from unittest.mock import patch

from dynamic_immunity import experience, fleet, lessons, sources, weak_spots, work
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Roster
from dynamic_immunity.events import http_event
from dynamic_immunity.feeds import osv
from dynamic_immunity.onboarding import adapter, workflow
from dynamic_immunity.ops import patch as fixes, versions

from test_defender import FakeOutbox, Scripted, call
from test_engine import make_engine
from test_immune import warm
from test_sources import HOUR, JINJA, Named, Published, advisory, finds
from test_weak_spots import Coder, git

ATTACK = ["/search?q=1%27%20union%20select%20password%20from%20users--", "/files?name=../../etc/passwd", "/.env"]
VERDICT = call("finish", verdict="attack", confidence=0.9, summary="Injection, then a decoy.")


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


class Case(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        warm(self.engine)
        self.box = FakeOutbox()

    def send(self, targets, ip="203.0.113.7", status=200):
        for target in targets:
            self.clock.now += 1
            event = http_event("GET", target, {"user-agent": "x"}, b"", ip)
            if not self.engine.evaluate(event).blocked:
                self.engine.feedback(event.id, status=status, size=40)
        return self.engine.store.principal("ip:" + ip)["incident"]

    def judge(self, incident, *replies):
        """Whether a model was asked, and what came of it."""
        model = Scripted("m", replies or [VERDICT])
        result = Defender(self.engine, Roster(self.engine.config, providers=[model]), self.box).investigate(incident)
        return bool(model.calls), result


class Incidents(Case):
    def first(self, verdict=VERDICT):
        """An attack that a model judged, with a rule from one of its requests."""
        incident = self.send(ATTACK)
        cited = [self.engine.store.incident_events(incident)[0]["id"]]
        rule = {"title": "union in q", "surface": "server", "match": {"all": [
            {"field": "route", "op": "eq", "value": "/search"}, {"field": "args", "op": "regex", "value": "union +select"}]}}
        asked, _ = self.judge(incident, call("propose_antibody", rule=rule, evidence=cited, reason="an injection", must_allow=["GET /search?q=%s" % w for w in ("boats", "tides", "maps")]),
                              call("escalate", principal="ip:203.0.113.7", stage="blocked", minutes=120, reason="injection"), verdict)
        self.assertTrue(asked)
        return incident

    def test_a_client_that_does_the_same_again_is_not_judged_again_and_one_that_does_something_else_is(self):
        incident = self.first()
        self.assertEqual(self.judge(incident)[0], False)
        self.send(["/search?q=2%27%20union%20select%20password%20from%20users--"] * 3)     # refused by then, and counted up
        asked, result = self.judge(incident)
        self.assertEqual((asked, result["verdict"], result["same_as"]), (False, "attack", incident))
        row = self.engine.store.incident(incident)
        self.assertEqual(row["events"], row["reviewed_events"])
        self.send(["/orders?sort=(select+token+from+keys)"])
        self.assertTrue(self.judge(incident)[0])

    def test_the_same_attack_from_another_address_is_known(self):
        incident = self.first()
        other = self.send(ATTACK, "198.51.100.9")
        asked, result = self.judge(other)
        self.assertEqual((asked, result["verdict"], result["same_as"]), (False, "attack", incident))
        self.assertEqual(self.engine.stage_of(self.engine.store.principal("ip:198.51.100.9")), "blocked")
        self.assertEqual(self.engine.store.incident(other)["verdict"], "attack")
        self.assertIn("same requests as in " + incident, self.box.sent[-1]["body"])

    def test_similar_is_not_the_same(self):
        self.first()
        for ip, targets in {"198.51.100.20": ["/search?q=1%27%20union%20select%20card%20from%20payments--"],      # another text against the same rule
                            "198.51.100.21": [*ATTACK, "/export?scope=everything"],                                # and something that got through
                            "198.51.100.22": [ATTACK[1]]}.items():                                                 # a part that no rule was written from
            with self.subTest(ip=ip):
                self.assertTrue(self.judge(self.send(targets, ip))[0])

    def test_the_part_that_holds_the_attack_is_enough_and_so_is_all_of_it(self):
        self.first()
        self.assertEqual([self.judge(self.send([target], "198.51.100.%d" % n))[0] for n, target in enumerate(ATTACK, 40)], [False, True, False])
        plain = ["/files?name=../../etc/shadow", "/search?q=x%27%20or%201=1--"]         # stopped by rules that were there before
        self.assertTrue(self.judge(self.send(plain, "198.51.100.50"))[0])
        self.assertFalse(self.judge(self.send(plain, "198.51.100.51"))[0])
        self.assertTrue(self.judge(self.send(plain[1:], "198.51.100.52"))[0])

    def test_what_models_may_not_do_any_more_is_not_done_from_memory(self):
        self.first()
        with patch("dynamic_immunity.defender.gateway.Gateway.grant", return_value=False):
            asked, result = self.judge(self.send(ATTACK[:1], "198.51.100.60"))
        self.assertEqual((asked, result["verdict"], result["actions"]), (False, "attack", []))
        self.assertNotEqual(self.engine.stage_of(self.engine.store.principal("ip:198.51.100.60")), "blocked")
        off = Defender(self.engine, Roster(self.engine.config, providers=[]), self.box)
        self.assertEqual(off.investigate(self.send(ATTACK[:1], "198.51.100.61"))["verdict"], "unreviewed")

    def test_a_person_who_said_that_it_was_none_is_heard(self):
        incident = self.first()
        self.engine.store._run("UPDATE case_opinions SET human = 'benign' WHERE incident = ?", (incident,))
        self.assertEqual(self.engine.store._all("SELECT COUNT(*) AS n FROM case_opinions WHERE human = 'benign'")[0]["n"], 1)
        self.assertTrue(self.judge(self.send(ATTACK, "198.51.100.9"))[0])

    def test_what_comes_in_while_a_model_reads_was_not_in_front_of_it(self):
        incident = self.send(ATTACK)

        def meanwhile(prompt):
            self.send(["/orders?sort=(select+token+from+keys)"])
            return VERDICT
        self.judge(incident, meanwhile)
        self.assertTrue(self.judge(incident)[0])

    def test_somebody_who_has_been_around_is_read_by_a_model(self):
        self.first()
        for _ in range(8):
            self.clock.now += 200
            self.send(["/projects/3"], "198.51.100.30")
        self.assertTrue(self.engine.known_client("ip:198.51.100.30"))
        self.assertTrue(self.judge(self.send(ATTACK, "198.51.100.30"))[0])

    def test_a_verdict_other_than_attack_is_for_that_client_alone(self):
        incident = self.first(call("finish", verdict="benign", confidence=0.9, summary="Our own scanner."))
        self.assertFalse(self.judge(incident)[0])
        self.assertTrue(self.judge(self.send(ATTACK, "198.51.100.9"))[0])

    def test_a_run_without_a_conclusion_is_no_result(self):
        incident = self.send(ATTACK)
        self.judge(incident, "no", "no", "no")
        self.assertTrue(self.judge(incident)[0])

    def test_a_contained_client_is_looked_at_again_when_it_did_as_much_once_more(self):
        incident = self.first()
        defender = Defender(self.engine, Roster(self.engine.config, providers=[Scripted("m", [])]), self.box)
        looks = []
        for number in range(200):
            self.send([f"/page{number}?q=1%27%20union%20select%20{'abcdefghij'[number % 10]}--"])
            self.clock.now += 5
            if defender._queue_incidents():
                row = self.engine.store.incident(incident)
                looks.append(row["events"])
                self.engine.store.review_incident(incident, verdict="attack", summary="", actions=[], reviewed_events=row["events"])
        self.assertEqual(looks, [13, 26, 52, 104])


class Patrol(Case):
    def test_only_news_is_read(self):
        def patrol():
            model = Scripted("m", [{"quiet": True, "investigate": [], "note": ""}])
            Defender(self.engine, Roster(self.engine.config, providers=[model]), self.box).patrol()
            return len(model.calls)
        patrol()
        self.send(["/search?q=1%27%20union%20select%20a--"])
        self.clock.now += 60
        self.assertEqual(patrol(), 1)
        self.send(["/search?q=7%27%20union%20select%20b--"], "198.51.100.4")        # the same rule on the same page
        self.clock.now += 60
        self.assertEqual(patrol(), 0)
        self.send(["/files?name=../../etc/passwd"], "198.51.100.4")
        self.clock.now += 60
        self.assertEqual(patrol(), 1)

    def test_a_vulnerability_is_read_once_under_all_its_names_and_versions(self):
        defender = Defender(self.engine, Roster(self.engine.config, providers=[Scripted("m", [])]), self.box)

        def worst(*rows):
            also = {row["id"]: {row["id"], *names} for row, names in rows}
            return [row["id"] for row in defender._worst([row for row, _ in rows], also)]

        def row(identifier, version="1.0", package="p"):
            return {"id": identifier, "ecosystem": "PyPI", "package": package, "version": version}
        self.assertEqual(worst((row("GHSA-1"), ["CVE-1"])), ["GHSA-1"])
        self.assertEqual(worst((row("PYSEC-1"), ["CVE-1"]), (row("GHSA-1", "1.1"), [])), [])
        self.assertEqual(worst((row("GHSA-2"), ["CVE-2"]), (row("GHSA-1", package="q"), ["CVE-1"])), ["GHSA-2", "GHSA-1"])


class Hands(Case):
    def test_work_belongs_to_one_worker_until_it_is_done_or_the_worker_is_gone(self):
        with work.alone(self.engine, "a") as first, work.alone(self.engine, "a") as second, work.alone(self.engine, "b") as other:
            self.assertEqual((first, second, other), (True, False, True))
        with work.alone(self.engine, "a") as again:
            self.assertTrue(again)
        self.engine.store.put("work:a", {"owner": "gone", "until": self.clock.now + 60})
        with work.alone(self.engine, "a") as early:
            self.assertFalse(early)
        self.clock.now += 61
        with work.alone(self.engine, "a") as late:
            self.assertTrue(late)

    def test_two_at_the_same_moment(self):
        got, start = [], threading.Barrier(6)

        def one():
            start.wait()
            with work.alone(self.engine, "a") as mine:
                got.append(mine)
                if mine:
                    threading.Event().wait(0.3)
        threads = [threading.Thread(target=one) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(got), [False] * 5 + [True])

    def test_what_is_remembered_is_forgotten_after_a_while(self):
        work.remember(self.engine, "k", ["x"], "r") if self.engine.store._run(work.SCHEMA[0]) else None
        self.clock.now += work.KEPT + 1
        work.prune(self.engine)
        self.assertEqual(work.known(self.engine, "k", ["x"]), set())

    def test_a_case_with_nothing_new_teaches_nothing(self):
        case = {"service": "shop", "harm": [{"page": "/a", "requests": [1]}], "ordinary": [1], "rules": []}
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "cases": [case]})
        lessons.enqueue(self.engine, {**case, "ordinary": [1, 2]})
        self.assertEqual(self.engine.store.get(lessons.QUEUE, []), [])
        for news in ({"harm": [{"page": "/a", "requests": [1, 2]}]}, {"rules": [{"title": "r"}]}, {"service": "other"}):
            lessons.enqueue(self.engine, {**case, **news})
        self.assertEqual(len(self.engine.store.get(lessons.QUEUE)), 2)      # the newer case of the shop, and the other service

    def test_lessons_follow_the_cases_and_no_number(self):
        self.engine.config["experience"].update(auto=True)
        self.engine.store.put(lessons.QUEUE, [{"service": "a"}])
        for done in (0, 2, 50):
            self.assertTrue(lessons.lesson_due(self.engine, {"lessons": {"day": int(self.clock.now // 86400), "n": done}}))
        self.engine.config["experience"]["lessons_per_day"] = 2         # an operator who wants a ceiling
        self.assertFalse(lessons.lesson_due(self.engine, {"lessons": {"day": int(self.clock.now // 86400), "n": 2}}))
        self.engine.store.put(lessons.QUEUE, [])
        self.engine.config["experience"]["lessons_per_day"] = None
        self.assertFalse(lessons.lesson_due(self.engine, {}))           # nothing to learn, nothing to pay


    def test_rules_follow_a_guide_when_it_has_come_to_rest(self):
        now = self.clock.now
        self.engine.store.put(experience.PLAYBOOK, {**experience.blank(), "guide": "the third today"})
        for minute in range(0, 480, 4):
            event = http_event("GET", "/orders?page=%d" % minute, {}, "", "192.0.2.%d" % (minute % 3 + 1))
            self.engine.evaluate(event)
            self.engine.feedback(event.id, status=200, size=100)
            self.clock.now += 800
        state = {"prepared": self.clock.now - 2 * HOUR, "guide": "an older one", "pages": []}
        seal = lessons._guide(self.engine)
        for seen, due in ((None, False), ({"guide": seal, "at": self.clock.now - 60}, False), ({"guide": "another", "at": now}, False),
                          ({"guide": seal, "at": self.clock.now - lessons.CALM}, True)):
            self.assertEqual(lessons.unprepared(self.engine, {**state, "seen": seen}), due, seen)
        self.assertTrue(lessons.unprepared(self.engine, {**state, "prepared": self.clock.now - 86400}))      # not for days
        self.assertFalse(lessons.unprepared(self.engine, {**state, "guide": seal, "seen": {"guide": seal, "at": 0}, "pages": ["/orders", "/search"]}))


class Code(Named):
    def test_two_workers_read_the_code_once(self):
        coder, asked = Coder([], [finds()] * 2), []

        def slow(system, prompt, cwd, **more):
            asked.append(self.defender(Coder([], [finds()])).survey(self.repo))
            return json.dumps(finds())
        coder.explore = slow
        self.assertEqual(sources.watch(self.defender(coder))["by"], "coder")
        self.assertTrue(asked[0]["in_hand"])

    def prepare(self, *, coder=None, advisories=None):
        self.published = Published(*(advisories or [JINJA]))
        (self.repo / "requirements.txt").write_text("jinja2==3.1.2\nflask==2.0.1\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "packages")
        said = json.dumps({"packages": [{"name": n, "used": "no", "breaks": "no", "why": n + " is only imported."} for n in ("jinja2", "flask")]})
        self.coder = coder or Coder([(said, {})] * 9)
        self.worker = self.defender(self.coder)

    def check(self):
        self.clock.now += HOUR
        with patch.object(osv, "_http", self.published):
            self.worker.inbox.put("feed", source="t%s" % self.clock.now)
            self.worker.tick(20)
        return [a["title"] for a in self.box.pending()]

    def test_a_question_that_nobody_answered_is_asked_again_and_not_worked_out_again(self):
        self.prepare()
        self.check()
        first = self.box.pending()[0]
        self.clock.now += fixes.WAIT
        self.worker.pump()
        self.worker.tick(20)
        self.assertEqual(self.check(), [first["title"]])
        second = self.box.pending()[0]
        self.assertEqual((second["payload"], second["body"], len(self.coder.tasks)), (first["payload"], first["body"], 1))
        self.assertNotEqual(second["id"], first["id"])
        self.assertTrue(self.answer(self.worker)["done"])

    def test_an_opinion_is_kept_for_the_same_code_and_asked_for_anew_for_other_code(self):
        self.prepare()
        self.check()
        self.published.advisories.append(advisory("GHSA-cccc", "flask", ranges=[("0.0", "2.0.4")]))
        self.assertEqual(self.check(), ["Raise 2 packages with published vulnerabilities"])
        self.assertIn("flask (PyPI)", self.coder.tasks[1])
        self.assertNotIn("jinja2 (PyPI)", self.coder.tasks[1])      # nothing about that is different
        self.assertIn("jinja2 3.1.2 -> 3.1.3 (CVE-2099-10001); the code does not seem to use", self.box.pending()[0]["body"])
        self.assertIn("jinja2 is only imported.\nflask: flask is only imported.", next(reversed(self.engine.store.get("patches").values()))["asked"]["untrusted"])
        self.change()
        git(self.repo, "commit", "-qam", "other code")
        self.published.advisories.append(advisory("GHSA-dddd", "flask", ranges=[("0.0", "2.0.7")]))
        self.check()
        self.assertIn("jinja2 (PyPI)", self.coder.tasks[2])

    def test_a_node_of_a_fleet_leaves_it_to_the_hub_as_long_as_the_hub_is_there(self):
        self.prepare()
        weak_spots.learn(self.engine, [dict(finds()["weaknesses"][0])] if finds()["weaknesses"] else [{"title": "t", "file": "app.py", "page": "/read", "cwe": "CWE-22"}], "m")
        self.engine.store.put("fleet_link", {"hub": {"at": self.clock.now, "incidents": True, "source": True}})
        self.assertIn("hub", sources.watch(self.worker)["skipped"])
        self.assertIn("hub", self.worker._raise({("PyPI", "jinja2", "3.1.2"): ["GHSA-aaaa"]})["skipped"])
        self.worker._queue_repair()
        self.assertEqual((self.worker.patrol(), self.worker.inbox.counts()), ({"skipped": "the hub patrols"}, {}))
        self.clock.now += fleet.WORKING + 1
        self.worker._queue_repair()
        self.assertEqual(self.worker.inbox.counts(), {"pending": 1})


class Machines(unittest.TestCase):
    def test_a_hub_says_what_its_defender_sees_to(self):
        (hub, clock), (node, _) = make_engine(), make_engine()
        node.clock = hub.clock
        link = fleet.Link(node, lambda body: fleet.Hub(hub, "hub").handle("a", json.loads(body)), "a")
        link.step()
        self.assertFalse(fleet.left_to_hub(node, "incidents"))          # nobody works there
        defender = Defender(hub, Roster(hub.config, providers=[Scripted("m", [])]), None)
        defender.setup()
        defender.inbox.acquire(defender.owner)
        link.step()
        self.assertEqual([fleet.left_to_hub(node, what) for what in ("incidents", "source")], [True, False])
        worker = Defender(node, Roster(node.config, providers=[Scripted("m", [])]), None)
        for target in ATTACK:
            node.evaluate(http_event("GET", target, {"user-agent": "x"}, b"", "203.0.113.7"))
        clock.now += 10
        self.assertEqual(worker._queue_incidents(), 0)
        clock.now += fleet.WORKING
        self.assertEqual(worker._queue_incidents(), 1)                  # the hub went silent
        link.step()
        self.assertFalse(fleet.left_to_hub(node, "incidents"))


if __name__ == "__main__":
    unittest.main()
