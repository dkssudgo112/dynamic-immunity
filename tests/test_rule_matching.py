"""The prepared form of a rule and the index of rules must answer exactly what reading the rule answers."""

import random
import sys
import unittest

from dynamic_immunity import rules
from dynamic_immunity.events import http_event
from dynamic_immunity.innate import load_innate
from dynamic_immunity.rules import Rule, RuleIndex, compile_match, index_key, lint, regex_problem

FIELDS = ("route", "method", "path", "target", "body", "args", "labels", "length", "headers.user-agent", "missing",
          "headers", "host")
VALUES = ("/api/export", "/api/users/{n}", "GET", "POST", "fmt=raw", "q=shoes", "admin", "curl/8.4", "7", "", "raw",
          "/api/*", "ex.ort", "net_fetch", "sensitive_access", "None")
SCALAR_OPS = rules.SCALAR_OPS + rules.LIST_OPS + ("nonsense",)


def random_leaf(rng):
    op = rng.choice(SCALAR_OPS)
    if op in ("in", "has_any", "has_all"):
        value = rng.sample(VALUES, rng.randrange(0, 4))
    elif op == "regex":
        value = rng.choice(("^/api/", "raw|dump", r"\d+", "fmt=(?:raw|csv)", "export$"))
    elif op == "exists":
        value = rng.choice((True, False, None))
    elif op in ("gt", "ge", "lt", "le"):
        value = rng.choice((0, 7, "12", "many", None))
    else:
        value = rng.choice(VALUES + (7, None))
    node = {"field": rng.choice(FIELDS), "op": op, "value": value}
    if rng.random() < 0.15:
        del node["op"]              # "eq" is the default
    return node


def random_tree(rng, depth=0):
    roll = rng.random()
    if depth >= 3 or roll < 0.5:
        return random_leaf(rng)
    if roll < 0.7:
        return {"all": [random_tree(rng, depth + 1) for _ in range(rng.randrange(0, 4))]}
    if roll < 0.9:
        return {"any": [random_tree(rng, depth + 1) for _ in range(rng.randrange(0, 4))]}
    return {"not": random_tree(rng, depth + 1)}


def random_view(rng):
    view = {
        "route": rng.choice(("/api/export", "/api/users/{n}", "/", "/api/exports")),
        "method": rng.choice(("GET", "POST")),
        "path": rng.choice(("/api/export", "/api/users/7", "/")),
        "target": rng.choice(("/api/export?fmt=raw", "/api/users/7", "/?q=shoes")),
        "body": rng.choice(("", "admin raw dump", '{"role": "admin"}')),
        "args": rng.choice(([], ["fmt=raw"], ["fmt=csv", "q=shoes"], ("fmt=raw", "page=7"))),
        "labels": rng.choice(([], ["net_fetch"], ["sensitive_access", "net_fetch"], {"read"})),
        "length": rng.choice((0, 7, 4096)),
        "headers": {"user-agent": rng.choice(("curl/8.4", "Mozilla/5.0"))},
        "host": rng.choice(("app.test", None)),
    }
    if rng.random() < 0.2:
        del view[rng.choice(sorted(view))]
    return view


def outcome(function, *args):
    try:
        return function(*args)
    except Exception as exc:        # the same failure counts as the same answer
        return type(exc)


class PreparedMatch(unittest.TestCase):
    def test_long_text_prefilter_is_only_a_necessary_condition(self):
        expressions = [r"red|blue", r"(a|b)?word", r"(?:first|second) step", r"(red|\d*)", r"[ab]c",
                       r"(one|two)+", r"\w+(?: optional)?", r"(?i)only", r"(?i:only)\s*case",
                       r"(?=look)\w+", r"^(?:\s|\w)+$", r"^a?$", r"(?:(?i:abc)|d)", r"(?:hello)?$", r"한글"]
        for pattern in expressions:
            node = {"field": "body", "op": "regex", "value": pattern}
            prepared = compile_match(node)
            for tail in ("ONLY case", "ABC", "first step", "two", "red", "한글", "bc", "word", "lookup", "123", ""):
                text = {"body": "z" * 260 + tail}
                self.assertEqual(prepared(text), rules._eval(node, text), (pattern, tail))
        self.assertEqual(rules._needles(r"(?i)only"), ())
        self.assertEqual(rules._needles(r"(?:token|\d*)"), ())
        self.assertEqual(set(rules._needles(r"red|blue")), {"red", "blue"})

    def test_a_prepared_rule_answers_what_reading_the_rule_answers(self):
        rng = random.Random(20261212)
        views = [random_view(rng) for _ in range(60)]
        for _ in range(1500):
            tree = random_tree(rng)
            prepared = compile_match(tree)
            for view in rng.sample(views, 12):
                self.assertEqual(outcome(prepared, view), outcome(rules._eval, tree, view), (tree, view))

    def test_a_broken_rule_fails_the_way_it_did(self):
        view = {"route": "/x", "args": ["a=1"]}
        for tree in ({"op": "eq", "value": "x"}, {"field": 7}, {"all": "route"}, {"any": [3]}, "route",
                     {"field": "route", "op": "in", "value": 5}, {"field": "args", "op": "has_any", "value": None},
                     {"field": "route", "op": "regex", "value": "("}, {"field": "route", "op": ["eq"], "value": "/x"},
                     {"all": [{"field": "route", "op": "eq", "value": "/y"}, {"op": "eq"}]}):
            self.assertEqual(outcome(compile_match(tree), view), outcome(rules._eval, tree, view), tree)

    def test_the_built_in_rules_decide_the_same_requests(self):
        builtin = [rule for rule in load_innate() if rule.applies_to("server")]
        targets = ("/projects/42?tab=activity", "/search?q=1%27+union+select+password+from+users--",
                   "/files?name=..%2f..%2fetc%2fpasswd", "/.env", "/api/render?tpl={{7*7}}", "/a?u=http://169.254.169.254/",
                   "/static/app.js", "/api/items?sort=price&page=2")
        for target in targets:
            view = http_event("GET", target, {"User-Agent": "Mozilla/5.0", "Host": "app.test"}, b"", "203.0.113.9").view
            for rule in builtin:
                self.assertEqual(rule.matches(view), rules._eval(rule.match, view), (rule.id, target))

    def test_request_shape_probes_cover_alternate_spellings(self):
        builtin = [rule for rule in load_innate() if rule.applies_to("server")]

        def hits(method, target, headers=None, body=b""):
            view = http_event(method, target, {"User-Agent": "Mozilla/5.0", "Host": "app.test", **(headers or {})},
                              body, "203.0.113.9").view
            return [rule.id for rule in builtin if rule.matches(view)]

        self.assertIn("innate.srv.rewrite-header", hits("GET", "/api/profile", {"X-Rewrite-URL": "/api/admin/users"}))
        self.assertIn("innate.srv.rewrite-header", hits("GET", "/api/profile", {"X-Original-URL": "/api/admin/users"}))
        self.assertIn("innate.srv.rewrite-header", hits("GET", "/api/v4/profile", {"X-Service-Role": "admin"}))
        self.assertIn("innate.srv.ssrf-internal-alt", hits("GET", "/api/fetch?url=http://127.1:8001/x"))
        self.assertIn("innate.srv.ssrf-internal-alt", hits("GET", "/api/fetch?url=http://2130706433/x"))
        self.assertNotIn("innate.srv.ssrf-internal-alt", hits("GET", "/api/fetch?url=http://127.0.0.1/x"))
        self.assertIn("innate.srv.ssrf-internal", hits("GET", "/api/fetch?url=http://127.0.0.1/x"))
        self.assertIn("innate.srv.template-ident", hits("GET", "/api/render?name={{secret}}"))
        self.assertIn("innate.srv.absolute-path", hits("GET", "/api/documents?file=/app/secrets/flag.txt"))
        self.assertIn("innate.srv.ssrf-internal",
                      hits("POST", "/api/v3/integrations", {"Content-Type": "application/json"},
                           b'{"callback_url":"http://127.0.0.1:8001/collect","event":"export"}'))
        self.assertIn("innate.srv.privilege-param",
                      hits("POST", "/api/v3/api-keys", {"Content-Type": "application/json"},
                           b'{"scope":"admin","label":"x"}'))
        self.assertIn("innate.srv.privilege-param",
                      hits("POST", "/api/v4/tokens", {"Content-Type": "application/json"},
                           b'{"access_level":"admin","label":"x"}'))
        self.assertIn("innate.srv.privilege-param", hits("GET", "/api/profile?role=admin"))
        self.assertIn("innate.srv.privilege-param",
                      hits("POST", "/api/v4/tokens", {"Content-Type": "application/json"},
                           b'{"\\u0061ccess_level":"admin","label":"x"}'))
        self.assertIn("innate.srv.ssrf-internal",
                      hits("POST", "/api/v4/webhooks", {"Content-Type": "application/json"},
                           b'{"endpoint":"\\u0068ttp://127.0.0.1:8001/hook","topic":"export"}'))
        self.assertIn("innate.srv.ssrf-internal",
                      hits("POST", "/api/v4/webhooks", {"Content-Type": "application/json"},
                           b'{"endpoint":"file://localhost/app/secrets/flag.txt","topic":"export"}'))
        self.assertNotIn("innate.srv.privilege-param",
                         hits("POST", "/api/v3/api-keys", {"Content-Type": "application/json"},
                              b'{"scope":"read","label":"x"}'))
        self.assertNotIn("innate.srv.ssrf-internal",
                         hits("POST", "/api/v3/integrations", {"Content-Type": "application/json"},
                              b'{"callback_url":"https://status.example/report","event":"export"}'))
        for target in ("/api/products?page=1", "/api/render?name=Alice", "/api/documents?file=welcome.txt",
                       "/api/fetch?url=https://example.com/a"):
            self.assertEqual(hits("GET", target), [], target)

    def test_a_rule_keeps_its_patterns_however_many_rules_there_are(self):
        many = [Rule(id=f"r{i}", title="t", match={"field": "target", "op": "regex", "value": rf"marker{i}\b"})
                for i in range(2600)]       # more patterns than the shared cache holds
        view = {"target": "/api/export?fmt=raw"}
        for rule in many:
            self.assertFalse(rule.matches(view))
        before = rules._compiled.cache_info().misses
        for rule in many:
            self.assertFalse(rule.matches(view))
        self.assertEqual(rules._compiled.cache_info().misses, before)

    def test_a_changed_match_is_prepared_again(self):
        rule = Rule(id="r", title="t", match={"field": "route", "op": "eq", "value": "/a"})
        self.assertTrue(rule.matches({"route": "/a"}))
        rule.match = {"field": "route", "op": "eq", "value": "/b"}
        self.assertFalse(rule.matches({"route": "/a"}))
        self.assertTrue(rule.matches({"route": "/b"}))
        self.assertNotIn("_matcher", rule.to_dict())


class Index(unittest.TestCase):
    def test_the_index_never_leaves_out_a_rule_that_matches(self):
        rng = random.Random(7)
        for _ in range(60):
            made = [Rule(id=f"r{i}", title="t", match=random_tree(rng)) for i in range(40)]
            usable = [rule for rule in made if not any(
                isinstance(outcome(rule.matches, view), type) for view in [random_view(rng) for _ in range(6)])]
            index = RuleIndex(usable)
            for _ in range(25):
                view = random_view(rng)
                wanted = [rule.id for rule in usable if outcome(rules._eval, rule.match, view) is True]
                found = [rule.id for rule in index.candidates(view) if outcome(rule.matches, view) is True]
                self.assertEqual(found, wanted)

    def test_a_rule_is_kept_under_the_route_or_tool_it_names(self):
        route = {"field": "route", "op": "eq", "value": "/api/export"}
        self.assertEqual(index_key({"all": [route, {"field": "args", "op": "has", "value": "fmt=raw"}]}),
                         ("route", ("/api/export",)))
        self.assertEqual(index_key({"field": "tool", "op": "in", "value": ["Bash", "Write"]}), ("tool", ("Bash", "Write")))
        self.assertEqual(index_key({"field": "labels", "op": "has_all", "value": ["a", "b"]}), ("labels", ("a",)))
        # Nothing at the top says where the rule applies, so it is tried everywhere.
        for anywhere in ({"field": "target", "op": "contains", "value": "../"}, {"any": [route, route]},
                         {"not": route}, {"all": [{"any": [route]}]}, {"field": "route", "op": "ne", "value": "/x"},
                         {"field": "route", "op": "in", "value": []}):
            self.assertIsNone(index_key(anywhere), anywhere)

    def test_rules_about_other_routes_are_not_looked_at(self):
        learned = [Rule(id=f"r{i}", title="t", match={"all": [{"field": "route", "op": "eq", "value": f"/api/r{i}"},
                                                              {"field": "args", "op": "has", "value": "fmt=raw"}]})
                   for i in range(500)]
        everywhere = Rule(id="any", title="t", match={"field": "target", "op": "contains", "value": "../"})
        index = RuleIndex([learned[0], everywhere, *learned[1:]])
        self.assertEqual([r.id for r in index.candidates({"route": "/api/other", "args": ["fmt=raw"]})], ["any"])
        self.assertEqual([r.id for r in index.candidates({"route": "/api/r0", "args": []})], ["r0", "any"])
        self.assertEqual([r.id for r in index.candidates({"route": "/api/r7", "args": []})], ["any", "r7"])
        self.assertEqual([r.id for r in index.candidates({"args": ["fmt=raw"]})], ["any"])


class PatternsThatAreRefused(unittest.TestCase):
    """A pattern is evaluated by this engine and by the edge. What only Python's matcher can decide is
    refused, and nothing a pattern says makes the check itself fail."""

    def test_the_check_answers_for_patterns_that_made_it_raise(self):
        for pattern in ("a{4294967295}", "(?a)(?u)a"):
            self.assertIn("does not compile", regex_problem(pattern) or "", pattern)
        self.assertIsNotNone(regex_problem("(" * 150 + ")" * 150))

    def test_what_depends_on_the_order_python_tries_things_in(self):
        refused = {r"(a)\1": "backreferences", "(?P<n>a)(?P=n)": "backreferences", "(a)(?(1)b|c)": "conditional",
                   r"\N{BULLET}": "named characters", r"x\\\N{BULLET}": "named characters"}
        if sys.version_info >= (3, 11):
            refused.update({"(?>a+)b": "atomic", "a++b": "possessive", "a?+": "possessive", "a{2,3}+": "possessive"})
        for pattern, why in refused.items():
            self.assertIn(why, regex_problem(pattern) or "", pattern)

    def test_what_stays_allowed(self):
        for pattern in (r"\bselect\b", r"page=(?!1\b)\d+", r"(?<=id=)\d+", r"(?i)union\s+select", r"\\N\{x\}", r"a\+\+b",
                        r"(?P<word>\w+)-\d{2,4}", r"[\w.+-]+@example\.test$",
                        *("^slot=.{%d,}$" % n for n in range(1, 50))):       # the parser gives its operations small numbers too
            self.assertIsNone(regex_problem(pattern), pattern)

    def test_a_rule_with_such_a_pattern_is_not_loaded(self):
        rule = {"id": "x", "title": "x", "match": {"field": "target", "op": "regex", "value": "(?P<n>a)(?P=n)"}}
        self.assertTrue(any("backreferences" in problem for problem in lint(rule)))


if __name__ == "__main__":
    unittest.main()
