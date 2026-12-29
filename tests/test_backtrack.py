import re
import signal
import threading
import unittest

from dynamic_immunity import backtrack
from dynamic_immunity.rules import _sre_parser, lint, regex_problem

FOREVER = ("(.|[ ])*x", "(a|a)*x", "(a|ab|b)*x", "(ab?|b)*x", "(a?b?a?)*x", r"(\s*\w)*x", "((a|b)c?|c)*x", "(a|[^b])*x", "(?:[a-z]|[a-z][0-9]?)+$", "^x=(([a-z])+.)+$",
           r"(.|\n|x)*y", "(?:(?:b|b))*d$", "(a|a){20,}x", "(?:(?:.|[ ])*?y)?z")
FINE = (r"[\s\S]*x", "(ab|cd)*x", "(a|b)*x", "(?:%[0-9a-f]{2}|[a-z])*x", r"(\.\./)+", "([0-9]+[.]){0,3}x", "^(own|team)$", "(?:(?!foo).)*bar", "^name=([^&]|&&)*x",
        "([^{]|[{](?![{]))*x", "[a-z0-9][a-z0-9._-]*$", "(a|ab)*x", "^stage=(?!open$)")


class Backtrack(unittest.TestCase):
    def test_expressions_that_can_take_forever_are_refused(self):
        for pattern in FOREVER:
            self.assertIsNotNone(regex_problem(pattern), pattern)

    def test_ordinary_expressions_are_not(self):
        for pattern in FINE:
            self.assertIsNone(regex_problem(pattern), pattern)

    def test_the_rule_that_stopped_a_guard_over_an_ordinary_letter(self):
        value = r"^body=(.|[ ])*[{][{][ -]*(config|settings)"
        rule = {"id": "ab-1", "title": "template objects in a letter", "surface": "server", "origin": "survey", "match": {"all": [
            {"field": "route", "op": "eq", "value": "/letters/compose"}, {"field": "args", "op": "regex", "value": value}]}}
        self.assertTrue(any("more than one way" in problem for problem in lint(rule)))
        rule["match"]["all"][1]["value"] = value.replace("(.|[ ])*", r"[\s\S]*")
        self.assertEqual(lint(rule), [])

    def test_a_part_that_is_too_long_to_tell_is_refused(self):
        self.assertIn("too long", backtrack.problem(_sre_parser.parse("(?:" + "ab" * 100 + ")*x")))

    @unittest.skipUnless(hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread(), "needs a timer")
    def test_what_is_accepted_ends(self):
        def late(*args):
            raise TimeoutError

        before = signal.signal(signal.SIGALRM, late)
        try:
            for pattern in FINE:
                for text in ("a" * 60, "ab" * 30, "a " * 30, "{" * 60, "0." * 30):
                    signal.setitimer(signal.ITIMER_REAL, 5)
                    re.search(pattern, text)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, before)


if __name__ == "__main__":
    unittest.main()
