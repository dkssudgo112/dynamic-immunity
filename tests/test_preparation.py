"""Opt-in activation before listening, without bypassing the ordinary learning lifecycle."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401
from test_evolution import contract

from dynamic_immunity import cli
from dynamic_immunity.immune import evolution, prepare


class Preparation(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine(learning={"contracts": [contract()], "observe_seconds": 75})
        self.addCleanup(self.engine.store.close)
        mock = patch.object(prepare, "Roster")
        self.roster = mock.start().return_value
        self.roster.providers = []
        self.addCleanup(mock.stop)

    def run_check(self, wait=0, **kwargs):
        def sleep(seconds):
            self.clock.now += seconds
        return prepare.run(self.engine, wait=wait, pause=sleep, monotonic=self.clock, **kwargs)

    def test_waits_for_full_observation_then_reuses_verified_rules(self):
        partial = self.run_check(74)
        self.assertEqual(partial["stage"], "observing")
        self.assertEqual(partial["checks"]["restricted_failed"], 3)
        self.assertEqual(self.engine.store.antibodies(states=("active",)), [])
        complete = self.run_check(1)
        self.assertEqual(complete["stage"], "ready")
        self.assertEqual(complete["checks"], {"normal": 3, "restricted": 3, "normal_failed": 0, "restricted_failed": 0})
        self.assertEqual(complete["promoted"], 1)
        self.assertEqual(self.run_check()["rounds"], 0)
        self.assertFalse(self.engine.store.events())
        self.assertFalse(self.engine.store.principals())
        self.assertFalse(self.engine.store.corpus())

    def test_check_only_and_missing_examples_do_not_train(self):
        self.assertEqual(self.run_check(check_only=True)["stage"], "incomplete")
        self.engine.config["learning"]["contracts"] = []
        self.assertEqual(self.run_check()["stage"], "contracts_required")
        self.assertFalse(self.engine.store.antibodies())
        self.assertIsNone(self.engine.store.get("evolution"))

    def test_disabled_modes_do_not_report_readiness(self):
        self.engine.config["learning"]["enabled"] = False
        self.assertEqual(self.run_check()["stage"], "learning_disabled")
        self.engine.config["mode"] = "observe"
        self.assertEqual(self.run_check()["stage"], "not_enforcing")
        self.assertFalse(self.engine.store.antibodies())

    def test_review_required_never_promotes_or_calls_a_provider(self):
        self.roster.providers = [Mock(), Mock()]
        self.assertEqual(self.run_check(110)["stage"], "review_required")
        self.assertFalse(self.engine.store.antibodies(states=("active",)))
        self.assertTrue(all(not provider.mock_calls for provider in self.roster.providers))

    def test_surface_isolation(self):
        self.engine.config["learning"]["contracts"].append({
            "surface": "agent", "allow": [{"tool": "Read", "input": {"file_path": f"./docs/a{i}"}} for i in range(3)],
            "deny": [{"tool": "Read", "input": {"file_path": f"./private{i}/.env"}} for i in range(3)]})
        self.assertEqual(self.run_check(80)["stage"], "ready")
        self.assertTrue(all(r["surface"] == "server" for r in self.engine.store.antibodies()))
        self.assertEqual(self.run_check(surface="agent")["stage"], "observing")
        self.clock.now += 120
        self.assertEqual(self.run_check(0)["stage"], "ready")
        self.assertEqual(len(self.engine.store.antibodies(states=("observing",))), 1)

    def test_changed_config_and_normal_conflict_block_activation(self):
        self.assertEqual(self.run_check(80, pinned=Mock(side_effect=[True, False]))["stage"], "configuration_changed")
        with patch.object(evolution, "_replay", return_value={"normal_failed": 1, "restricted_failed": 0}):
            self.assertEqual(self.run_check(60)["stage"], "normal_conflict")
        self.assertFalse(self.engine.store.antibodies())

    def test_authorizer_cannot_claim_body_sensitive_examples(self):
        self.engine.config["learning"]["contracts"][0]["deny"][0] = {
            "method": "GET", "target": "/reports?format=raw&scope=global&batch=0", "body": "example"}
        self.assertEqual(self.run_check(60, headers_only=True)["stage"], "body_unavailable")

    def test_cli_does_not_open_a_listener_or_call_the_upstream_until_ready(self):
        for args in (["authz"], ["proxy", "--upstream", "http://127.0.0.1:1"]):
            with redirect_stdout(io.StringIO()) as capture, patch("dynamic_immunity.cli._start_background") as start, \
                    patch("dynamic_immunity.adapters.http_proxy.learn_self") as probe, \
                    patch("dynamic_immunity.adapters.authz.make_server") as listen:
                code = cli.main(["--home", str(self.engine.home), *args, "--prepare", "0", "--engine", "python"])
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(capture.getvalue())["stage"], "observing")
                start.assert_not_called()
                probe.assert_not_called()
                listen.assert_not_called()

    def test_unchanged_partial_coverage_cannot_pass_when_learning_stalls(self):
        with patch.object(evolution, "run", return_value={"proposed": []}):
            result = self.run_check(1000)
        self.assertEqual(result["stage"], "incomplete")
        self.assertEqual(result["rounds"], 6)
