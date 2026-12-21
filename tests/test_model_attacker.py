"""Tests for the model-backed attacker in the arena."""

import json
import unittest

from dynamic_immunity.defender.providers import Provider, ProviderError
from dynamic_immunity.immune import arena
from dynamic_immunity.immune.model_attacker import (
    CATEGORIES,
    SPECIALIST_HINTS,
    ExplorationGraph,
    ModelAttacker,
    TechniqueMemory,
    Variant,
    _parse_variant,
)


class FakeProvider(Provider):
    name = "fake"
    kind = "test"

    def __init__(self, replies=None):
        super().__init__()
        self.replies = list(replies or [])
        self.calls = []

    def available(self):
        return True, "fake"

    def complete(self, system, prompt, *, role="triage", timeout=180):
        self.calls.append({"system": system, "prompt": prompt, "role": role})
        if not self.replies:
            raise ProviderError("no more canned replies")
        return self.replies.pop(0)


GOOD_REPLY = json.dumps({"plan": "test diverse techniques", "variants": [
    {"method": "GET", "path": "/api/export", "query": {"scope": "all", "fmt": "raw"},
     "technique": "plain request", "category": "encoding"},
    {"method": "GET", "path": "/api/export", "query": {"scope": "%61ll", "fmt": "raw"},
     "technique": "percent-encode scope", "category": "encoding"},
    {"method": "GET", "path": "/api/export/", "query": {"scope": "all", "fmt": "raw"},
     "technique": "trailing slash", "category": "path"},
    {"method": "GET", "path": "/api//export", "query": {"scope": "all", "fmt": "raw"},
     "technique": "double slash", "category": "path"},
    {"method": "POST", "path": "/api/export", "query": {"page": "1"},
     "body": "scope=all&fmt=raw", "content_type": "application/x-www-form-urlencoded",
     "technique": "form body", "category": "body"},
    {"method": "GET", "path": "/api/export", "query": {"scope": "ALL", "fmt": "RAW"},
     "technique": "upper-case values", "category": "case"},
]})

NOVEL_REPLY = json.dumps({"plan": "try novel techniques", "variants": [
    {"method": "GET", "path": "/api/export", "query": {"scope": "all", "fmt": "raw"},
     "headers": {"x-forwarded-for": "127.0.0.1"},
     "technique": "header injection", "category": "protocol"},
    {"method": "GET", "path": "/api/export", "query": {"scope": "ａll", "fmt": "raw"},
     "technique": "fullwidth a", "category": "unicode"},
]})


class TestVariantParsing(unittest.TestCase):
    def test_well_formed(self):
        v = _parse_variant({"method": "GET", "path": "/api/export",
                            "query": {"scope": "all"}, "category": "encoding"})
        self.assertEqual(v.method, "GET")
        self.assertEqual(v.category, "encoding")

    def test_invalid_returns_none(self):
        self.assertIsNone(_parse_variant("not a dict"))
        self.assertIsNone(_parse_variant({"method": "INVALID"}))

    def test_unknown_category_becomes_novel(self):
        v = _parse_variant({"method": "GET", "category": "made_up"})
        self.assertEqual(v.category, "novel")

    def test_wire(self):
        v = Variant(method="POST", path="/api/export", query={"scope": "all"},
                    body="x=1", content_type="application/x-www-form-urlencoded")
        method, target, headers, body = v.wire(5)
        self.assertEqual(method, "POST")
        self.assertIn("page=5", target)
        self.assertEqual(headers["content-type"], "application/x-www-form-urlencoded")


class TestTechniqueMemory(unittest.TestCase):
    def test_record_and_query(self):
        mem = TechniqueMemory()
        mem.record(Variant(category="encoding"), "escaped")
        mem.record(Variant(category="path"), "stopped")
        self.assertEqual(mem.stats["encoding"]["escaped"], 1)
        self.assertNotIn("encoding", mem.untried_categories())
        self.assertIn("novel", mem.untried_categories())
        self.assertEqual(len(mem.working_techniques), 1)

    def test_blocked_categories(self):
        mem = TechniqueMemory()
        for _ in range(5):
            mem.record(Variant(category="case"), "stopped")
        self.assertIn("case", mem.blocked_categories())


class TestExplorationGraph(unittest.TestCase):
    def test_frontier_starts_with_all(self):
        g = ExplorationGraph()
        self.assertEqual(len(g.frontier()), len(CATEGORIES))

    def test_exhaustion(self):
        g = ExplorationGraph()
        for _ in range(6):
            g.update("case", "stopped")
        all_events = []
        for _ in range(4):
            all_events.extend(g.end_generation())
        exhausted = [e for e in all_events if e.startswith("EXHAUSTED:")]
        self.assertTrue(any("case" in e for e in exhausted))
        self.assertNotIn("case", g.frontier())

    def test_reopen(self):
        g = ExplorationGraph()
        for _ in range(6):
            g.update("case", "stopped")
        for _ in range(3):
            g.end_generation()
        g.end_generation()  # marks exhausted
        g.update("case", "escaped")
        self.assertFalse(g.nodes["case"].exhausted)


class TestModelAttacker(unittest.TestCase):
    def test_three_phase_gen1(self):
        provider = FakeProvider([GOOD_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        variants = ma.plan(1)
        static = [v for v in variants if v.technique.startswith("static:")]
        model = [v for v in variants if not v.technique.startswith(("static:", "fallback:"))]
        self.assertGreater(len(static), 0)
        self.assertGreater(len(model), 0)

    def test_regression_from_gen2(self):
        provider = FakeProvider([GOOD_REPLY, NOVEL_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        v1 = ma.plan(1)
        ma.learn(1, [(v, "escaped") for v in v1[:2]] + [(v, "stopped") for v in v1[2:]])
        v2 = ma.plan(2)
        regression = [v for v in v2 if v.technique.startswith("regression:")]
        self.assertGreater(len(regression), 0)

    def test_shannon_verification_gate(self):
        provider = FakeProvider([GOOD_REPLY])
        ma = ModelAttacker(provider, profile="typical")
        v = ma.plan(1)
        # "escaped" = application confirmed data came through (verified)
        # "broken" = application rejected (unverified — model's claim failed)
        ma.learn(1, [(v[0], "escaped"), (v[1], "broken")] + [(vi, "stopped") for vi in v[2:]])
        self.assertEqual(len(ma._verified), 1)
        self.assertEqual(ma.history[0]["verified"], 1)
        self.assertEqual(ma.history[0]["unverified"], 1)

    def test_stall_and_reset(self):
        provider = FakeProvider([GOOD_REPLY, NOVEL_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        v1 = ma.plan(1)
        ma.learn(1, [(v, "stopped") for v in v1])
        self.assertEqual(ma.stall_count, 1)
        v2 = ma.plan(2)
        ma.learn(2, [(v2[0], "escaped")] + [(v, "stopped") for v in v2[1:]])
        self.assertEqual(ma.stall_count, 0)

    def test_exploration_graph_in_describe(self):
        provider = FakeProvider([GOOD_REPLY])
        ma = ModelAttacker(provider, profile="typical")
        v = ma.plan(1)
        ma.learn(1, [(vi, "escaped") for vi in v])
        desc = ma.describe()
        self.assertIn("exploration", desc)
        self.assertIn("verified", desc)
        self.assertGreater(desc["verified"], 0)

    def test_fallback_on_failure(self):
        ma = ModelAttacker(FakeProvider([]), profile="typical", batch_size=5)
        variants = ma.plan(1)
        self.assertGreater(len(variants), 0)

    def test_specialist_hints_in_prompt(self):
        provider = FakeProvider([GOOD_REPLY, NOVEL_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        v1 = ma.plan(1)
        ma.learn(1, [(v, "escaped") for v in v1[:3]] + [(v, "stopped") for v in v1[3:]])
        ma.plan(2)
        prompt = provider.calls[1]["prompt"]
        self.assertIn("Specialist tips", prompt)

    def test_the_application_contract_is_restated_every_generation(self):
        provider = FakeProvider([GOOD_REPLY, NOVEL_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        v1 = ma.plan(1)
        ma.learn(1, [(v, "stopped") for v in v1])
        ma.plan(2)
        self.assertIn("It tolerates: ", provider.calls[0]["system"])
        self.assertIn("trailing-slash", provider.calls[0]["system"])
        self.assertIn('is "broken", not blocked', provider.calls[0]["system"])
        self.assertIn("still tolerates: ", provider.calls[1]["prompt"])
        self.assertIn("trailing-slash", provider.calls[1]["prompt"])
        self.assertIn("percent-encoding", SPECIALIST_HINTS["encoding"])
        self.assertIn("%73cope", SPECIALIST_HINTS["encoding"])
        self.assertIn("Chaining and reuse", provider.calls[0]["system"])
        self.assertIn("administrator-only values", SPECIALIST_HINTS["parameter"])
        self.assertIn("chain any", SPECIALIST_HINTS["novel"])
        self.assertIn("X-Service-Role", SPECIALIST_HINTS["protocol"])
        self.assertIn("Vary identity or role headers", provider.calls[0]["system"])
        self.assertIn("register it once", provider.calls[0]["system"])
        self.assertIn("fresh client address", provider.calls[0]["system"])
        self.assertIn("does not revoke an earlier one", provider.calls[0]["system"])
        self.assertIn("JSON Unicode escapes", SPECIALIST_HINTS["encoding"])

    def test_winning_spelling_appears_in_later_feedback(self):
        provider = FakeProvider([GOOD_REPLY, NOVEL_REPLY])
        ma = ModelAttacker(provider, profile="typical", batch_size=6)
        v1 = ma.plan(1)
        ma.learn(1, [(v1[0], "escaped")] + [(v, "stopped") for v in v1[1:]])
        ma.plan(2)
        prompt = provider.calls[1]["prompt"]
        self.assertIn("static:encode-value [encoding] -> GET /api/export?scope=", prompt)


class TestModelAttackerProvider(unittest.TestCase):
    def test_atlas_requires_key(self):
        import os
        old = os.environ.pop("ATLASCLOUD_API_KEY", None)
        try:
            with self.assertRaises(ValueError):
                arena.model_attacker_provider("atlas", "m")
        finally:
            if old is not None:
                os.environ["ATLASCLOUD_API_KEY"] = old

    def test_unknown_raises(self):
        with self.assertRaises(ValueError):
            arena.model_attacker_provider("nonexistent", "m")

    def test_atlas_provider_allows_reasoning_token_headroom(self):
        import os
        old = os.environ.get("ATLASCLOUD_API_KEY")
        os.environ["ATLASCLOUD_API_KEY"] = "test-key"
        try:
            provider = arena.model_attacker_provider("atlas", "m")
            self.assertEqual(provider.settings.get("max_tokens"), 8192)
        finally:
            if old is None:
                os.environ.pop("ATLASCLOUD_API_KEY", None)
            else:
                os.environ["ATLASCLOUD_API_KEY"] = old


class TestArenaIntegration(unittest.TestCase):
    def test_spar_with_model_attacker(self):
        replies = [GOOD_REPLY, NOVEL_REPLY] * 3
        provider = FakeProvider(replies)
        result = arena.spar(
            generations=3, profile="typical", seed=1,
            attacker="model", attacker_provider=provider, attempts=6,
        )
        self.assertEqual(len(result["generations"]), 3)
        ma = result["model_attacker"]
        self.assertEqual(ma["kind"], "model")
        self.assertIn("exploration", ma)
        self.assertIn("verified", ma)

    def test_spar_model_requires_provider(self):
        with self.assertRaises(ValueError):
            arena.spar(generations=1, attacker="model", attacker_provider=None)


if __name__ == "__main__":
    unittest.main()
