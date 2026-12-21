"""Defensive regression, incident binding and feedback checks."""
import json
import unittest
from unittest.mock import patch

from dynamic_immunity.demo.response import pin
from dynamic_immunity.immune import lifecycle
from dynamic_immunity.ops import virtual_patch as virtual
from dynamic_immunity.outbox.review import overview
from test_virtual_patch import Fixture, KEY


class Safeguards(Fixture, unittest.TestCase):
    def test_edge_cannot_skip_the_local_approval_store(self):
        from dynamic_immunity import edge
        self.start()
        policy = edge.snapshot(self.engine)
        self.assertTrue(policy["refer_all"])
        self.assertNotIn("engine", policy)
        self.assertIsNone(edge.binary(self.engine))
        self.start(target="database.read")
        self.assertIn("engine", edge.snapshot(self.engine))

    def test_a_broader_rule_cannot_replace_a_failed_narrower_rule(self):
        from dynamic_immunity.control.model import digest
        from dynamic_immunity.immune.virtual_rules import failed_scope
        narrow = dict(method="get", path_clean="/api/export", args="scope=all")
        self.assertIn(digest(dict(path_clean="/api/export", args="scope=all")), failed_scope(narrow))

    def test_independent_review_must_cover_normal_use_of_this_resource(self):
        self.start()
        self.replace_panel("validation", lambda p: p["cases"][2]["fields"].update(path_clean="/elsewhere"))
        row = self.prepare()
        self.assertEqual(row["state"], "rejected")
        self.assertEqual(row["record"]["checks"]["validation"]["same_resource"], 0)
        self.assertFalse(self.box.pending())

    def test_existing_operator_exception_stops_a_candidate_and_new_exception_rolls_back(self):
        self.start()
        example = "GET /api/export?scope=all"
        lifecycle.keep(self.engine, "server", example, source="operator")
        row = self.prepare()
        self.assertTrue(row["record"]["checks"]["normal_conflict"])
        self.assertFalse(self.box.pending())
        self.start()
        self.activate()
        lifecycle.keep(self.engine, "server", example, source="operator")
        self.assertEqual(self.monitor()["state"], "false_positive")
        self.assertFalse(self.request().blocked)

    def test_normalized_argument_and_service_pin(self):
        self.start()
        self.activate()
        self.assertTrue(self.request("%61ll").blocked)
        self.assertFalse(self.request("small").blocked)
        self.engine.config["virtual_service"] = "wrong-service"
        self.assertFalse(self.request().blocked)

    def test_failed_selector_excluded_from_new_proposal(self):
        self.start()
        self.activate()
        self.assertEqual(self.health(false_positives=1)["state"], "false_positive")
        previous = self.status()["record"]["proposal"]["selector"]
        self.assertNotIn("method", previous)
        self.replace_panel("validation", lambda p: p["cases"][0].update(subject="new-check"))
        next_record = self.prepare()
        self.assertEqual(next_record["state"], "awaiting_approval")
        self.assertEqual(next_record["record"]["proposal"]["selector"], dict(previous, method="get"))
        self.assertEqual(next_record["history"][-1]["state"], "false_positive")

    def test_no_authority_from_mismatched_panel_or_unsupported_fields(self):
        for mutate in (lambda p: p["binding"].update(service="different"),
                       lambda p: p["cases"][0]["fields"].update(command="inactive"),
                       lambda p: p["cases"][0].update(expect="unknown")):
            self.start()
            self.replace_panel("training", mutate)
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.box.pending())

    def test_observation_never_expands_when_independent_health_is_missing(self):
        self.start()
        pending = self.prepare()
        context = overview(self.box, self.box.get(pending["approval"]))
        self.assertIn("독립 검사", context)
        self.assertNotIn("scope=all", context)
        self.assertEqual(self.vote(pending)["state"], "pilot")
        self.assertEqual(self.health(samples=0)["probes"], 0)
        self.now += virtual.HEARTBEAT
        self.assertEqual(self.monitor()["state"], "health_timeout")

    def test_unrelated_or_withdrawn_advisory_stays_unqualified(self):
        self.start()
        self.update_file("advisory.json", withdrawn=True)
        doc = self.read("config.json")
        doc["updates"]["orders"]["response"]["record"] = pin(self.home / "advisory.json")
        self.write("config.json", doc)
        self.engine.store.close()
        self.open()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.box.pending())

    def test_no_original_survey_read_for_runtime_feed(self):
        self.start()
        from dynamic_immunity.defender.loop import Defender
        from dynamic_immunity.defender.providers import Roster
        from dynamic_immunity.demo import StandIn
        self.engine.store.put("self_profile", dict(stack="private-stack", routes=["secret-route"]))
        model = StandIn([dict(applies=False)])
        worker = Defender(self.engine, Roster({}, env={}, providers=[model]), self.box)
        with patch.object(model, "complete", wraps=model.complete) as complete:
            worker.vaccinate(dict(id="CVE-2099-90001", package="example"))
        prompt = json.loads(complete.call_args.args[1])
        self.assertEqual(prompt["system_profile"], dict(stack="unknown", routes=[]))
