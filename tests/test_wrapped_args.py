import json
import unittest

from dynamic_immunity.events import beside, http_event, more_args, plainly, stored_view
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.immune.verify import _view, example_view
from dynamic_immunity.rules import Rule, _eval

from test_engine import make_engine


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


RULE = {"id": "ab-1", "title": "role from the client", "surface": "server", "action": "deny", "origin": "operator", "danger": 80, "match": {"all": [
    {"field": "route", "op": "eq", "value": "/profile/save"}, {"field": "args", "op": "regex", "value": "^role=admin"}]}}
SAME = ('{"role": "admin"}', '\n{"role": "admin"}', ' \t\r\n {"role"\t:\n"Admin"}', '\ufeff{"role": "admin"}', '{"role": ["admin"]}', '{"role": {"a": ["ADMIN"]}}', '{"name": "Al", "role": [["x"], "admin "]}')


class Wrapped(unittest.TestCase):
    def test_a_rule_sees_a_value_however_the_body_wraps_it(self):
        engine, _ = make_engine()
        rule = Rule.from_dict(RULE)
        done = lifecycle.propose(engine, RULE, origin="defender", evidence=[], preventive=True)
        self.assertTrue(done["accepted"], done["reason"])
        for body in SAME:
            event = http_event("POST", "/profile/save", {"content-type": "application/json"}, body, "203.0.113.9")
            engine.evaluate(event)
            self.assertTrue(rule.matches(event.view), body)
            self.assertTrue(_eval(RULE["match"], event.view), body)
            self.assertTrue(rule.matches(example_view("server", {"method": "POST", "target": "/profile/save", "body": body})[1]), body)
        for body in ('{"role": ["staff"]}', '{"note": ["role=admin"]}', '{"member": {"role": "admin"}}', "[1, 2]", "role", '{"role": '):
            event = http_event("POST", "/profile/save", {"content-type": "application/json"}, body, "203.0.113.9")
            self.assertFalse(rule.matches({**event.view, **beside(event)}), body)

    def test_a_body_with_two_types_is_read_both_ways(self):
        rule = Rule.from_dict(RULE)
        for kind in ("application/x-www-form-urlencoded+json", "application/x-www-form-urlencoded", "application/json; x=urlencoded"):
            for body in ('{"role": "admin"}', '{"nickname": "Al", "role": "Admin"}', "role=admin", '{"a=1&role=admin"}'):
                event = http_event("POST", "/profile/save", {"content-type": kind}, body, "203.0.113.9")
                self.assertTrue(rule.matches(event.view), (kind, body))
            event = http_event("POST", "/profile/save", {"content-type": kind}, '{"role": "staff"}', "203.0.113.9")
            self.assertFalse(rule.matches(event.view), kind)

    def test_a_recorded_request_is_read_the_same_way_and_nothing_more_is_stored(self):
        engine, _ = make_engine()
        event = http_event("POST", "/profile/save", {"content-type": "application/json"}, SAME[4], "203.0.113.9")
        engine.evaluate(event)
        from dynamic_immunity.events import stored_view
        stored = stored_view(event.view)
        self.assertNotIn("_more", stored)
        self.assertTrue(Rule.from_dict(RULE).matches(_view(json.dumps({"view": stored}))))

    def test_a_huge_or_deep_body_costs_little(self):
        self.assertLessEqual(len(more_args(json.dumps({"a%d" % n: [n] * 9 for n in range(3000)}))), 200)
        self.assertEqual(more_args('{"a": ' + "[" * 50000), [])


class WhatAProgramReads(unittest.TestCase):
    def test_a_value_as_a_shell_and_a_reader_of_addresses_take_it(self):
        for sent, read in (("x;c''at /s''rv/./pri\"va\"te/k\\ey", "x;cat /srv/private/key"), ("<url:file:///srv//x>", "file:///srv/x"), ("url:http://0:9100/", "http://0.0.0.0:9100/"),
                           ("http://news.example//a", "http://news.example/a"), ("x;cat${ifs}/etc/passwd", "x;cat /etc/passwd"), ("two words", "two words"), ("<", "<"), ("", "")):
            self.assertEqual(plainly(sent), read)

    def test_a_host_that_is_written_in_numbers(self):
        for host in ("0177.0.0.1", "0177.1", "127.1", "0x7f.0.0.1", "0x7f000001", "2130706433", "017700000001", "[::1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "::ffff:0x7f.1", "127.0.0.1."):
            self.assertEqual(plainly("http://%s:9100/x" % host), "http://127.0.0.1:9100/x", host)
        self.assertEqual(plainly("http://news.example@0177.1/?a=/x"), "http://news.example@127.0.0.1/?a=/x")
        for same in ("http://127.0.0.1/", "http://10.1.2.3/a", "http://news.example/1", "http://1.2.3.4.5/", "http://256.0.0.1/", "http://08.1/", "http://4294967296/", "http://[fe80::1]/", "http://a.1/", "id=0177.1"):
            self.assertEqual(plainly(same), same)
        rule = {"field": "args", "op": "regex", "value": "^url=https?://127[.]"}
        event = http_event("POST", "/links/preview", {"content-type": "application/json"}, '{"url": "http://0177.0.0.1:9100/"}', "203.0.113.9")
        self.assertTrue(Rule.from_dict({**RULE, "match": rule}).matches({**event.view, **beside(event)}))

    def test_rules_see_it_beside_what_was_sent(self):
        rule = {"field": "args", "op": "regex", "value": "^slope=.*; ?cat /srv"}
        for body, hit in ((b'{"slope": "x;c\'\'at /s\'\'rv/k"}', True), (b'{"slope": ["x;c\'\'at /s\'\'rv/k"]}', True), (b'{"slope": "x cat /srv/k"}', False)):
            event = http_event("POST", "/groom", {"Content-Type": "application/json"}, body, "203.0.113.7")
            self.assertEqual(_eval(rule, {**event.view, **beside(event)}), hit, body)
            self.assertFalse([k for k in stored_view(event.view) if k.startswith("_")])

    def test_line_breaks_are_named_and_kept(self):
        event = http_event("POST", "/c?q=a%0Ab&r=c%0A&s=d%250Ae", {"Content-Type": "application/x-www-form-urlencoded"}, b"name=x%0D%0Acat+/k&note=one", "203.0.113.7")
        self.assertEqual(event.view["lines"], ["name", "q", "s"])
        self.assertEqual(stored_view(event.view)["lines"], ["name", "q", "s"])
        self.assertTrue(_eval({"field": "lines", "op": "has", "value": "name"}, event.view))
        self.assertNotIn("lines", http_event("GET", "/c?q=one", {}, b"", "203.0.113.7").view)


if __name__ == "__main__":
    unittest.main()
