"""Policy faults stay local to their rule. Fixtures exercise benign marker values."""
import json
import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import config, notify
from dynamic_immunity.engine import Engine
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.normalize import MAX_FIELD, norm_text
from dynamic_immunity.rules import Rule, compile_match, lint, _eval


def policy(field="target", **changes):
    return dict({"id": "site.marker", "title": "Test marker", "surface": "server", "action": "deny",
                 "match": {"field": field, "op": "contains", "value": "reserved-value"}}, **changes)


class PolicyBoundary(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        config.init_home(self.home)
        self.engine = Engine.open(self.home)
        self.addCleanup(self.engine.store.close)

    def test_boundaries_survive_decoding_and_conditional_comments(self):
        for value in ("a=/*&key=reserved-value&b=*/", "a=%2F%2A&key=reserved-value&b=%2A%2F",
                      "key=/*!reserved-value*/", "key=/*M!100500 reserved-value*/"):
            event = http_event("POST", "/sample?" + value, {"Content-Type": "application/x-www-form-urlencoded"}, value)
            for field in ("query", "target", "body"):
                self.assertTrue(Rule.from_dict(policy(field)).matches(event.view))
        self.assertEqual(norm_text("one /* note */ two"), "one two")
        self.assertEqual(norm_text("ordinary /*!50100 FIELD */ value"), "ordinary field value")

    def test_oversize_queries_are_not_judged_using_only_prefix(self):
        for size, expected in ((MAX_FIELD, False), (MAX_FIELD + 1, True)):
            event = http_event("GET", "/sample?x=" + "a" * (size-2), {}, dry_run=True)
            reasons = self.engine.evaluate(event).reasons
            self.assertEqual(any(r.rule == "reflex.unreadable" for r in reasons), expected)

    def test_untrusted_metadata_and_unrepresentable_comparisons_are_refused(self):
        for invalid in ({"labels": [None]}, {"taxonomy": "one"}, {"taxonomy": 1}, {"title": {}},
                        {"id": 4}, {"danger": True}):
            self.assertTrue(lint(policy(**invalid)))
        for value in (True, {}, None, math.inf, math.nan, 10**400, "nan", "1e800"):
            leaf = dict(field="length", op="gt", value=value)
            self.assertTrue(lint(policy(match=leaf)))
        for left, right in ((10**400, 0), (1, 10**400), (1, math.inf)):
            leaf = dict(field="length", op="lt", value=right)
            self.assertFalse(_eval(leaf, dict(length=left)))
            self.assertFalse(compile_match(leaf)(dict(length=left)))

    def test_bad_record_and_runtime_exception_do_not_hide_a_subsequent_match(self):
        rules = [None, policy(taxonomy=42), policy(id="broken", state="observing"), policy()]
        (self.home / "rules" / "example.json").write_text(json.dumps(rules))
        self.engine.reload()
        bad, = [r for r in self.engine.rules if r.id == "broken"]
        with patch.object(bad, "matches", side_effect=OverflowError("private input")) as fault:
            for _ in range(2):
                result = self.engine.evaluate(http_event("GET", "/reserved-value", {}, dry_run=True))
                self.assertIn("site.marker", [r.rule for r in result.reasons])
        self.assertEqual(fault.call_count, 1)
        warnings = [r for r in notify.recent(self.home) if r.get("where") == "rule"]
        self.assertEqual(len(warnings), 1)
        self.assertNotIn("private input", str(warnings))

    def test_model_cannot_choose_the_row_to_update(self):
        given = policy(id="operator-owned")
        for origin in ("cve", "survey"):
            result = lifecycle.propose(self.engine, given, origin=origin, evidence=[], preventive=True)
            self.assertNotEqual(result["id"], given["id"])
            self.assertIsNone(self.engine.store.antibody(given["id"]))
            self.assertIsNotNone(self.engine.store.antibody(result["id"]))
