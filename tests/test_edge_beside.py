"""What rules see beside the view of a request, in the edge as in the engine: the parameters that were sent in another spelling, and
what a JSON body says beyond ``args``."""
import base64
import json
import random
import subprocess
import unittest
from urllib.parse import quote

from dynamic_immunity import edge, rules
from dynamic_immunity.events import beside, http_event

from edge_shim import BINARY
from test_engine import make_engine

TYPED = {"Host": "shop.example", "User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}
SPELLED = ("x;c''at /s''rv/./k", "<URL:file:///srv//x>", "url:http://0//a", "a//b/./c", "$@x${IFS}y", "two\nlines", " a\r\n", "x%0Ay", "x&#10;y", "O'Brien \"x\"", "c:\\dir", "<", "<>", ":///x", "/././/")
WORDS = ("role", "Role", "ids[]", "ids[3]", "a\\u0062", "", " x ", "q", "\u00c9t\u00e9", "token", "\ud800", "k" * 140)
PLAIN = SPELLED + ("admin", "ADMIN", "", " a  b ", "%2e%2e/", "\u0130", "\ud83d\ude00", "\udc00x", "z" * 230, 0, -0.0, 1.5, 1e22, 1e-7, 10**30, float("inf"), float("nan"), True, False, None)


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


def value(rng, depth=0):
    roll = rng.random()
    if roll < .45 or depth > 8:
        return rng.choice(PLAIN)
    count = rng.choice((0, 1, 1, 2, 3, 60 if depth < 2 else 2))
    return [value(rng, depth + 1) for _ in range(count)] if roll < .75 else {rng.choice(WORDS) + str(n % 3 or ""): value(rng, depth + 1) for n in range(count)}


def bodies(rng, count):
    for n in range(count):
        text = json.dumps({rng.choice(WORDS): value(rng) for _ in range(rng.choice((1, 2, 3, 220 if n % 50 == 0 else 1)))}, ensure_ascii=rng.random() < .5)
        text = rng.choice(("", "", "", " ", "\r\n", "\ufeff", "\t\n ", "x")) + text + rng.choice(("", "", "", " \n", ",", "}"))
        if rng.random() < .1:
            text = text[:rng.randrange(len(text) + 1)]
        if rng.random() < .1:
            text = text.replace(":", ": ", 1).replace("{", '{"role": 1, ', 1)       # the same name twice
        yield text.encode("utf-8", "replace")
    for deep in (5, 6, 7, 8, 9, 40, 900, 30000):
        yield b'{"a": ' + b"[" * deep + b'"x"' + b"]" * deep + b"}"
    yield b'{"n": [' + b"9" * 4300 + b"]}"
    yield b'{"n": [' + b"9" * 4301 + b"]}"


@unittest.skipUnless(BINARY.is_file(), "the edge is not built: cd edge && cargo build --release")
class Beside(unittest.TestCase):
    def ask(self, command, lines):
        done = subprocess.run([str(BINARY), command], input="".join(line + "\n" for line in lines).encode(), capture_output=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        return [json.loads(line) for line in done.stdout.decode("utf-8").split("\n")[:-1]]

    def test_both_readers_find_the_same_wrapped_values(self):
        made = list(bodies(random.Random(20261229), 4000))
        answers = self.ask("view", [json.dumps({"method": "POST", "target": "/x?q=A&r=a", "ip": "203.0.113.7", "headers": list(TYPED.items()),
                                                "body_b64": base64.b64encode(body).decode()}) for body in made])
        found = 0
        for body, answer in zip(made, answers):
            if b"[" * 900 in body:      # an older Python gives up here, and the edge does not
                continue
            event = http_event("POST", "/x?q=A&r=a", TYPED, body, "203.0.113.7")
            self.assertEqual((answer["more"], answer["respelled"], answer["view"].get("lines")), (beside(event)["_more"], event.respelled, event.view.get("lines")), body[:300])
            found += bool(answer["more"])
        self.assertGreater(found, 1000)

    def test_both_readers_take_values_apart_alike(self):
        rng = random.Random(7)
        pieces = SPELLED + ("a", " ", "/", ".", "..", "\u00e9", "%27", "%2F", "%5C", "%0a", "%0d", "'", '"', "$", "{", "}", "<", ">", "url:", ":", "\u2028")
        made = ["/x?" + "&".join("%s=%s" % (rng.choice("abc"), quote("".join(rng.choice(pieces) for _ in range(rng.randrange(1, 7))), safe="%/:$'")) for _ in range(rng.randrange(1, 4))) for _ in range(4000)]
        answers = self.ask("view", [json.dumps({"method": "GET", "target": target, "ip": "203.0.113.7", "headers": [["Host", "a"]]}) for target in made])
        found = lines = 0
        for target, answer in zip(made, answers):
            event = http_event("GET", target, {"Host": "a"}, b"", "203.0.113.7")
            self.assertEqual((answer["more"], answer["view"]), (beside(event)["_more"], event.view), target)
            found, lines = found + bool(answer["more"]), lines + ("lines" in event.view)
        self.assertGreater(min(found, lines), 800)

    def test_a_rule_about_them_gives_the_same_answer(self):
        tests = [{"field": "respelled", "op": "has", "value": "role"}, {"field": "respelled", "op": "exists", "value": True}, {"field": "args", "op": "has", "value": "role=admin"},
                 {"not": {"field": "args", "op": "has_any", "value": ["role=staff", "q=a"]}}, {"field": "args", "op": "regex", "value": "^role=adm"}, {"field": "_more", "op": "has", "value": "role=admin"},
                 {"all": [{"field": "route", "op": "eq", "value": "/x"}, {"field": "respelled", "op": "has_any", "value": ["q", "role"]}]}]
        views = []
        for body in (b'{"role": "admin"}', b'{"role": ["admin"]}', b'\n{"role": "admin"}', b'{"role": "Admin"}', b'{"role": {"a": "staff"}, "q": "a"}', b"", b"role=ADMIN"):
            for target in ("/x", "/x?q=A", "/x?q=a", "/x?role=admin"):
                event = http_event("POST", target, TYPED, body, "203.0.113.7")
                views.append({**event.view, **beside(event)})
        answers = self.ask("match", [json.dumps({"match": tree, "views": views}) for tree in tests])
        for tree, answer in zip(tests, answers):
            self.assertEqual(answer["results"], [rules._eval(tree, view) for view in views], tree)
        self.assertEqual([any(answer["results"]) for answer in answers], [True] * len(tests))

    def test_the_pre_filter_leaves_a_rule_about_the_spelling_to_the_engine(self):
        engine, _ = make_engine()
        engine.store.save_antibody({"id": "ab_spelled", "state": "active", "origin": "defender", "surface": "server", "signature": "", "created": 0, "updated": 0, "expires": 0,
                                    "observe_started": 0, "hits": 0, "hostile_matches": 0, "benign_matches": 0, "evidence": {}, "note": "",
                                    "rule": {"id": "ab_spelled", "title": "t", "surface": "server", "action": "deny", "danger": 20, "match": {"all": [
                                        {"field": "route", "op": "eq", "value": "/loans"}, {"field": "respelled", "op": "has", "value": "stage"}]}}})
        for name, test in (("lines", {"field": "lines", "op": "has", "value": "name"}), ("plain", {"field": "args", "op": "eq", "value": "file=/srv/x"})):
            engine.store.save_antibody({"id": "ab_" + name, "state": "active", "origin": "defender", "surface": "server", "signature": "", "created": 0, "updated": 0, "expires": 0,
                                        "observe_started": 0, "hits": 0, "hostile_matches": 0, "benign_matches": 0, "evidence": {}, "note": "",
                                        "rule": {"id": "ab_" + name, "title": "t", "surface": "server", "action": "deny", "danger": 20, "match": {"all": [{"field": "route", "op": "eq", "value": "/" + name}, test]}}})
        engine.bump_rules()
        policy = engine.home / "policy.json"
        edge.write(edge.snapshot(engine), policy)
        lines = [json.dumps({"method": "GET", "target": target, "headers": [["Host", "a"], ["User-Agent", "Mozilla/5.0"]], "ip": "203.0.113.7"}) for target in ("/loans?stage=OPEN", "/loans?stage=open", "/other", "/lines?name=a", "/plain?file=/./srv/./x", "/plain?file=/srv/y")]
        done = subprocess.run([str(BINARY), "explain", "--policy", str(policy)], input="\n".join(lines).encode() + b"\n", capture_output=True, timeout=60)
        answers = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual([a["decision"] for a in answers], ["ask", "ask", "pass", "ask", "ask", "pass"], done.stderr)


if __name__ == "__main__":
    unittest.main()
