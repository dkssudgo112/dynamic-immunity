import json
import unittest

from dynamic_immunity.events import beside, http_event, more_args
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


if __name__ == "__main__":
    unittest.main()
