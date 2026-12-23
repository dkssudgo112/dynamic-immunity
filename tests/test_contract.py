import asyncio
import io
import json
import tempfile
import unittest
from pathlib import Path

from dynamic_immunity import config, contract, edge
from dynamic_immunity.adapters import asgi, wsgi
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.providers import Provider, Roster
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle, synthesize
from dynamic_immunity.outbox import Outbox

FORM = {"content-type": "application/x-www-form-urlencoded"}
PAGES = [
    {"route": "/tools/check", "methods": ["POST"], "params": {"host": "[a-z0-9][a-z0-9.-]{0,60}"}},
    {"route": "/letters/preview", "methods": ["POST"], "params": {"text": r"(?:[^{}]|\{\{(?:name|office)\}\}){1,500}"}},
    {"route": "/requests", "methods": ["GET"], "params": {"scope": "mine|all", "stage": "open|draft"},
     "never": [{"scope": ["all"], "stage": ["draft"]}]},
]
NORMAL = [{"method": "POST", "target": "/tools/check", "body": "host=printer-2.local"},
          {"method": "POST", "target": "/letters/preview", "body": json.dumps({"text": "Dear {{name}}, it's ready."})},
          {"method": "GET", "target": "/requests?scope=mine&stage=draft"}]


class Reader(Provider):
    can_explore = True

    def __init__(self, name, answers):
        super().__init__({})
        self.name, self.answers, self.asked = name, list(answers), []

    def available(self):
        return True, ""

    def explore(self, system, prompt, cwd, *, timeout=900):
        self.asked.append(prompt)
        return json.dumps(self.answers.pop(0))


def through_wsgi(engine, body, ip):
    status = []
    environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/tools/check", "QUERY_STRING": "", "REMOTE_ADDR": ip, "CONTENT_TYPE": FORM["content-type"],
               "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body)}

    def app(environ, start_response):
        start_response("200 OK", [])
        return [environ["wsgi.input"].read()]
    list(wsgi.ImmunityMiddleware(app, engine=engine)(environ, lambda line, headers, exc=None: status.append(int(line[:3]))))
    return status[0]


def through_asgi(engine, body, ip):
    status, parts = [], [body[i:i + 50_000] for i in range(0, len(body), 50_000)]
    messages = [{"type": "http.request", "body": part, "more_body": part is not parts[-1]} for part in parts]

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})

    async def receive():
        return messages.pop(0)

    async def send(message):
        if message["type"] == "http.response.start":
            status.append(message["status"])
    asyncio.run(asgi.ImmunityMiddleware(app, engine=engine)({"type": "http", "method": "POST", "path": "/tools/check", "query_string": b"",
                                                             "client": (ip, 1), "headers": [(b"content-type", FORM["content-type"].encode())]}, receive, send))
    return status[0]


class InputContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / "home"
        config.init_home(self.home, {"mode": "enforce", "outbox": {"channels": {}}})
        self.engine = Engine(self.home)
        self.addCleanup(lambda: self.engine.store.close())
        self.box = Outbox(self.home, self.engine.config, self.engine.store)
        for example in NORMAL:
            lifecycle.keep(self.engine, "server", example, source="operator")
        self.count = 0

    def send(self, method, target, body="", headers=FORM, engine=None):
        self.count += 1
        return (engine or self.engine).evaluate(http_event(method, target, headers if body else {}, body, "10.0.0.%d" % self.count))

    def approve(self, pages=PAGES, decision="approved"):
        asked = contract.request(self.engine, self.box, pages, "", "test")
        self.assertTrue(asked["ok"], asked)
        self.box.decide(asked["approval"], decision, by="reviewer")
        return Defender(self.engine, roster=Roster(self.engine.config, providers=[]), outbox=self.box).execute_approval(self.box.get(asked["approval"]))

    def test_only_an_approved_contract_refuses(self):
        self.assertFalse(self.send("POST", "/tools/check", "host=-r%20/srv/private").blocked)
        asked = contract.request(self.engine, self.box, PAGES, "", "test")
        self.assertFalse(self.send("POST", "/tools/check", "host=-r%20/srv/private").blocked)
        contract.withdraw(self.engine, self.box)
        self.assertFalse(self.box.decide(asked["approval"], "approved", by="reviewer"))
        self.assertFalse(self.approve(decision="denied")["done"])
        self.assertFalse(self.send("POST", "/tools/check", "host=-r%20/srv/private").blocked)
        self.assertTrue(self.approve()["done"])
        self.assertTrue(self.send("POST", "/tools/check", "host=-r%20/srv/private").blocked)
        self.assertTrue(contract.withdraw(self.engine, self.box))
        self.assertFalse(self.send("POST", "/tools/check", "host=-r%20/srv/private").blocked)

    def test_everything_undeclared_is_refused(self):
        self.assertTrue(self.approve()["done"])
        as_json = {"content-type": "application/json"}
        for name, args in {
            "method": ("GET", "/tools/check?host=a"), "name": ("POST", "/tools/check", "host=a&debug=1"),
            "repeated": ("POST", "/tools/check", "host=a&host=b"), "split": ("POST", "/tools/check?host=a", "host=b"),
            "nested": ("POST", "/tools/check", '{"host": ["a"]}', as_json), "repeated key": ("POST", "/tools/check", '{"host": "a", "host": "b"}', as_json),
            "list": ("POST", "/tools/check", '["host"]', as_json), "no kind": ("POST", "/tools/check", "host=a", {"content-type": "text/plain"}),
            "charset": ("POST", "/tools/check", "host=a", {"content-type": "application/x-www-form-urlencoded; charset=utf-16"}),
            "two kinds": ("POST", "/letters/preview", '{"text": "Al&host=b&z=1"}', {"content-type": "application/JSON; type=urlencoded"}),
            "kind in a suffix": ("POST", "/letters/preview", '{"text": "Al"}', {"content-type": "application/urlencoded+json"}),
            "packed": ("POST", "/tools/check", "host=a", {**FORM, "content-encoding": "gzip"}),
            "long": ("POST", "/letters/preview", b"text=" + b"a" * 2_000_000), "late": ("POST", "/letters/preview", "text=" + "a" * 300 + "{{7*7}}"),
            "newline": ("POST", "/tools/check", "host=a%0a"), "encoded path": ("POST", "/tools/%63heck/", "host=a%20b"),
            "together": ("GET", "/requests?scope=ALL&stage=draft"), "pair": ("GET", "/requests?scope=all&stage=draft"),
        }.items():
            with self.subTest(name):
                self.assertTrue(self.send(*args).blocked)
        for example in NORMAL:
            self.assertFalse(self.engine.evaluate(http_event(example["method"], example["target"], as_json if "{" in example.get("body", "") else FORM,
                                                            example.get("body", ""), "10.1.0.1")).blocked, example)
        self.assertFalse(self.send("GET", "/other?anything=1").blocked)
        self.assertFalse(self.send("POST", "/tools/check", "host=a", {"content-type": "application/x-www-form-urlencoded; charset=UTF-8"}).blocked)

    def test_body_the_middleware_did_not_read_whole_is_refused(self):
        """An application reads on where the middleware stopped. A long allowed value must not hide what follows it."""
        self.assertTrue(self.approve([dict(PAGES[0], params={"host": "[^<>]+"})])["done"])
        for limit in (1 << 20, 4096):
            self.engine.config["server"]["max_inspect_bytes"] = limit
            self.engine.reload()
            for send in (through_wsgi, through_asgi):
                for size, wanted in ((1000, 200), (70_000, 403)):
                    self.count += 1
                    with self.subTest(limit=limit, adapter=send.__name__, size=size):
                        self.assertEqual(send(self.engine, b"host=" + b"a" * size, "10.2.0.%d" % self.count), wanted)
                self.count += 1
                self.assertEqual(send(self.engine, b"host=" + b"a" * 70_000 + b"&role=admin", "10.2.0.%d" % self.count), 403)

    def test_number_in_a_route_stands_for_any_other(self):
        lifecycle.keep(self.engine, "server", "GET /orders/42?view=brief", source="operator")
        page = {"route": "/orders/7", "methods": ["GET"], "params": {"view": "brief"}}
        for written in ("/orders/<int:id>", "/orders/{id}", "/orders/:id", "/orders/*"):
            with self.subTest(written):
                self.assertIn("such as /orders/7", contract.request(self.engine, self.box, [dict(page, route=written)], "", "t")["problems"][0])
        self.assertTrue(self.approve([page])["done"])
        self.assertFalse(self.send("GET", "/orders/42?view=brief").blocked)
        self.assertTrue(self.send("GET", "/orders/43?view=brief&all=1").blocked)

    def test_built_in_rule_yields_only_inside_the_contract(self):
        letter = ("POST", "/letters/preview", json.dumps({"text": "Dear {{name}}"}), {"content-type": "application/json"})
        self.assertTrue(self.send(*letter).blocked)
        self.assertTrue(self.approve()["done"])
        self.assertFalse(self.send(*letter).blocked)
        self.assertTrue(self.send("POST", "/letters/preview", json.dumps({"text": "Dear {{name.__class__}}"}), letter[3]).blocked)
        self.assertTrue(self.send("GET", "/other?text={{name}}").blocked)
        replay = http_event(letter[0], letter[1], letter[3], letter[2], "10.3.0.1")
        replay.sent = None  # as when an event is rebuilt from a view
        self.assertTrue(self.engine.evaluate(replay).blocked)

    def test_raw_request_is_not_stored(self):
        self.assertTrue(self.approve()["done"])
        self.send("POST", "/tools/check", "host=private-value%20x")
        rows = self.engine.store.events()
        self.assertIn("private-value x", json.dumps(rows, default=str))
        self.assertNotIn("private-value%20x", json.dumps(rows, default=str))

    def test_a_refusal_by_the_contract_alone_is_not_held_against_the_client(self):
        """A link with a tracking parameter is not an attack, and its reader is not an attacker."""
        clock = [1_800_000_000.0]
        self.engine.clock = self.box.clock = lambda: clock[0]
        self.assertTrue(self.approve()["done"])
        store, reader = self.engine.store, "10.4.0.1"

        def visit(target, ip=reader):
            clock[0] += 30
            event = http_event("GET", target, {}, "", ip)
            decision = self.engine.evaluate(event)
            if not decision.blocked:
                self.engine.feedback(event.id, status=200)
            return decision
        for _ in range(30):
            self.assertFalse(visit("/requests?scope=mine").blocked)
        kept = len(store.corpus_rows("server"))
        for _ in range(40):
            self.assertEqual(visit("/requests?scope=mine&utm_source=mail").action, "deny")
        self.assertFalse(visit("/other").blocked)
        state = store.principal("ip:" + reader)
        self.assertEqual((self.engine.standing(state, clock[0], "server"), state["danger"]), ("clean", 0.0))
        self.assertGreater(len(store.corpus_rows("server")), kept)
        for n in range(6):
            visit("/requests?scope=mine&utm_source=mail", "10.4.1.%d" % n)
        self.assertEqual((store.incidents(), store.events(flagged=True), synthesize.synthesize(self.engine)), ([], [], []))
        self.assertEqual([(r["page"], r["requests"], r["clients"]) for r in contract.refusals(self.engine)], [("GET /requests", 46, 7)])
        visit("/requests?utm_source=%C2%9B31m%1B[31m%E2%80%AE", "10.4.1.0")
        latest = contract.refusals(self.engine)[0]["latest"]
        self.assertIn("utm_source=mail", latest[1])
        self.assertTrue(latest[0].isprintable(), latest[0])
        # Nor is it a sample of normal use, or a way to earn standing.
        self.assertNotIn("utm_source", json.dumps(store.corpus_rows("server")))
        for _ in range(30):
            visit("/requests?scope=other", "10.4.2.1")
        self.assertEqual(self.engine.standing(store.principal("ip:10.4.2.1"), clock[0], "server"), "untrusted")
        self.engine.config["mode"] = "observe"
        self.assertFalse(visit("/requests?scope=mine&utm_source=letter").blocked)
        self.assertNotIn("utm_source", json.dumps(store.corpus_rows("server")))

    def test_what_else_objects_counts_as_it_would_without_a_contract(self):
        injected = ("POST", "/tools/check", "host=a'%20or%201=1--%20&debug=%3Cscript%3Ealert(1)%3C/script%3E")
        self.send(*injected)
        self.assertTrue(self.approve()["done"])
        refused = self.send(*injected)
        self.assertIn(contract.KIND, [r.rule for r in refused.reasons])
        before, after = (self.engine.store.principal("ip:10.0.0.%d" % n) for n in (1, 2))
        self.assertAlmostEqual(before["danger"], after["danger"], places=3)
        self.assertGreater(after["danger"], 0)
        self.assertIn("_strong", after["labels"])
        self.assertEqual(len(self.engine.store.incidents()), 2)

    def test_a_refusal_by_the_contract_says_nothing_about_a_learned_rule(self):
        rule = {"title": "x", "surface": "server", "action": "deny", "danger": 30, "match": {"all": [
            {"field": "route", "op": "eq", "value": "/requests"}, {"field": "args", "op": "has", "value": "debug=1"}]}}
        watching = lifecycle.propose(self.engine, rule, origin="survey", evidence=[], preventive=True)["id"]
        self.assertTrue(self.approve()["done"])
        self.assertTrue(self.send("GET", "/requests?scope=mine&debug=1").blocked)
        record = self.engine.store.antibody(watching)
        self.assertEqual((record["hits"], record["hostile_matches"], record["benign_matches"]), (1, 0, 0))
        self.send("GET", "/requests?scope=mine&debug=1&stage=%3Cscript%3Ealert(1)%3C/script%3E")
        self.assertEqual(self.engine.store.antibody(watching)["hostile_matches"], 1)

    def test_refused_proposals(self):
        self.assertIn("ordinary request", contract.request(self.engine, self.box, [dict(PAGES[0], params={"host": "[0-9]+"})], "", "t")["problems"][0])
        for bad in ([], "x", [{"route": "x"}], [dict(PAGES[0], params={"host": "(a+)+"})], [PAGES[0], PAGES[0]], [dict(PAGES[0], methods=[])],
                    [dict(PAGES[0], never=[{"other": ["x"]}])], [dict(PAGES[0], action="allow")]):
            with self.subTest(bad):
                self.assertFalse(contract.request(self.engine, self.box, bad, "", "t")["ok"])

    def test_changed_proposal_or_new_example_stops_the_approval(self):
        asked = contract.request(self.engine, self.box, PAGES, "", "t")
        self.box.decide(asked["approval"], "approved", by="r")
        waiting = self.engine.store.get(contract.PENDING)
        changed = json.loads(json.dumps(waiting))
        changed["record"]["contracts"][0]["params"]["host"] = ".*"
        self.engine.store.put(contract.PENDING, changed)
        self.assertFalse(contract.resolve(self.engine, self.box, self.box.get(asked["approval"]))["done"])
        self.engine.store.put(contract.PENDING, waiting)
        lifecycle.keep(self.engine, "server", {"method": "POST", "target": "/tools/check", "body": "host=UPPER"}, source="operator")
        self.assertTrue(contract.resolve(self.engine, self.box, self.box.get(asked["approval"])).get("stale"))
        self.assertIsNone(self.engine.store.get(contract.ACTIVE))

    def test_author_revises_after_the_checks_and_the_second_model(self):
        author = Reader("author", [{"contracts": [dict(PAGES[0], params={"host": "[0-9]+"})]}, {"contracts": [dict(PAGES[0], params={"host": ".*"})]},
                                   {"contracts": PAGES}])
        critic = Reader("critic", [{"problems": ["/tools/check: host: -r leaves its place"]}])
        desk = Defender(self.engine, roster=Roster(self.engine.config, providers=[author, critic]), outbox=self.box)
        result = contract.draft(desk, self.tmp.name)
        self.assertTrue(result["ok"], result)
        self.assertEqual((result["rounds"], len(critic.asked)), (3, 1))
        self.assertIn("printer-2.local", author.asked[1])
        self.assertIn("-r leaves its place", author.asked[2])
        self.assertIsNone(self.engine.store.get(contract.ACTIVE))

    def test_edge_leaves_the_judgement_to_the_engine(self):
        self.assertFalse(edge.needs_virtual_guard(self.engine))
        self.approve()
        self.assertTrue(edge.needs_virtual_guard(self.engine))

    def test_another_process_takes_it_over(self):
        other = Engine(self.home)
        self.addCleanup(other.store.close)
        self.approve()
        other._checked = 0.0  # as two seconds later
        self.assertTrue(self.send("POST", "/tools/check", "host=-r%20x", engine=other).blocked)


if __name__ == "__main__":
    unittest.main()
