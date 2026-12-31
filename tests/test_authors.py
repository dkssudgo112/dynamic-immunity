"""The CLI path uses the same bounded candidate checks as the API path. No live model calls."""
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_engine import make_engine, tearDownModule  # noqa: F401

from dynamic_immunity import cli
from dynamic_immunity.control import model
from dynamic_immunity.defender import authors, providers
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.demo.onboarding import SPEC, paired, panel, product_spec
from dynamic_immunity.immune import hyper
from dynamic_immunity.onboarding import adapter, trial, wizard, workflow


class Authors(unittest.TestCase):
    def setUp(self):
        self.engine, self.clock = make_engine()
        self.addCleanup(self.engine.store.close)
        self.code = adapter.fit(SPEC, panel("dev"))[0]["code"]
        self.answer = json.dumps({"code": self.code})

    def route(self, **kw):
        return workflow.writer(kw, self.engine.store, self.clock(), self.engine.config["defender"])

    def test_installed_clients_are_never_selected_implicitly(self):
        self.assertIsNone(self.route())
        self.assertIsNone(self.route(provider="local"))
        for bad in ({"provider": "shell"}, {"provider": "defender"}, {"provider": "auto"},
                    {"provider": "agy", "fallback": ["agy"]}, {"provider": "gemini", "calls_per_day": 0},
                    {"provider": "claude", "spec": {"reviewer": "claude"}}):
            with self.subTest(value=bad), self.assertRaises(model.Refused):
                self.route(**bad)

    def test_no_implicit_subscription_or_session_credential_for_claude(self):
        env = {"CLAUDE_CODE_OAUTH_TOKEN": "subscription", "ANTHROPIC_AUTH_TOKEN": "session"}
        self.assertFalse(providers.ClaudeCli(env=env).available()[0])
        self.assertFalse(providers.AnthropicApi(env=env).available()[0])
        with patch.object(subprocess, "run") as invoke:
            with self.assertRaises(providers.ProviderError):
                providers.ClaudeCli(env=env).complete("example", "{}")
            invoke.assert_not_called()

    def test_explicit_defender_role_does_not_expand_fallback(self):
        self.engine.config["defender"]["roles"] = {"adapter": ["codex", "agy"]}
        with patch.object(providers.CliProvider, "available", return_value=(True, "fake")):
            self.assertEqual([p.name for p in self.route(provider="defender").providers], ["codex", "agy"])

    def test_model_error_closes_the_response_before_fallback(self):
        from urllib.error import HTTPError

        error = HTTPError("https://model.invalid", 503, "unavailable", {}, io.BytesIO(b"private"))
        with patch("urllib.request.urlopen", side_effect=error):
            with self.assertRaisesRegex(providers.ProviderError, "HTTP 503"):
                providers.OpenAICompatible(env={})._post("https://model.invalid", {}, {}, 1)
        self.assertTrue(error.closed)

    def test_defender_cli_does_not_inherit_site_authority(self):
        env = {"PATH": "bin", "DI_IDENTITY": "private", "DI_RECEIPT_TEST": "private",
               "DI_FLEET_SOURCE": "private", "IMMUNITY_FLEET_TOKEN": "private", "APP_GUARD_KEY": "private"}
        config = {"agent": {"control_client": {"key_env": "APP_GUARD_KEY"}}, "defender": {"providers": []}}
        roster = providers.Roster(config, env)
        with patch.object(subprocess, "run", return_value=Mock(returncode=0, stdout="ok")) as run:
            providers.CliProvider(env=roster.env)._run(["model"], "job", Path.cwd(), 10)
        self.assertEqual(run.call_args.kwargs["env"], {"PATH": "bin"})
        self.assertIn("APP_GUARD_KEY", env)

    def test_cli_scratch_flags_environment_and_output_protocols(self):
        fake = {"PATH": "bin", "HOME": "/operator", "UNRELATED_SECRET": "private",
                "DI_PANEL_KEY": "private", "ANTHROPIC_API_KEY": "private", "OPENAI_API_KEY": "private",
                "CLAUDE_CODE_OAUTH_TOKEN": "private", "DI_PRODUCT_REFRESH": "private",
                "IMMUNITY_CLAUDE_CLI_API_KEY": "explicit-test-only"}
        for name, options in {"codex": ["--ignore-user-config", "read-only", "--ephemeral", "shell_tool"],
                              "claude": ["--bare", "--tools", "", "--strict-mcp-config", "--no-session-persistence"],
                              "agy": ["--mode", "plan", "--sandbox", "--disable-slash-commands"],
                              "gemini": ["--approval-mode", "plan", "--extensions", "none"]}.items():
            with self.subTest(name=name):
                provider = authors.isolated(providers.REGISTRY[name]({"model": "custom"}, fake))
                seen = []
                def run(argv, *, seen=seen, options=options, name=name, **kw):
                    seen.append(kw["cwd"])
                    self.assertEqual(list(Path(kw["cwd"]).iterdir()), [])
                    self.assertFalse(any(value == "private" for value in kw["env"].values()))
                    self.assertEqual(kw["env"].get("ANTHROPIC_API_KEY"), "explicit-test-only" if name == "claude" else None)
                    self.assertIn("custom", argv)
                    self.assertTrue(set(options) <= set(argv))
                    result = self.answer
                    if name == "codex":
                        Path(argv[argv.index("-o")+1]).write_text(result)
                    if name == "claude":
                        result = json.dumps({"result": result})
                    if name == "gemini":
                        result = json.dumps({"response": result})
                    return subprocess.CompletedProcess(argv, 0, result, "")
                with patch.object(subprocess, "run", side_effect=run):
                    self.assertEqual(provider.complete("generate", "{}", role="adapter"), self.answer)
                self.assertFalse(Path(seen[0]).exists())

    def test_legacy_client_never_runs_in_a_weaker_mode(self):
        client = authors.isolated(providers.GeminiCli())
        with patch.object(providers.CliProvider, "available", return_value=(True, "gemini")), \
                patch.object(authors, "_compatible", return_value=False), \
                patch.object(client, "complete") as call:
            route = authors.Route([client], Mock())
            with self.assertRaises(providers.ProviderError):
                route.complete("generate", "{}")
            self.assertEqual(route.attempts, [])
            call.assert_not_called()

    def test_failure_falls_back_counts_attempts_and_keeps_actual_author(self):
        for bad in (providers.ProviderError("intentionally hidden"), '{"code":"invalid"}'):
            with self.subTest(bad=bad):
                self.clock.now += 86400
                with patch.object(providers.CliProvider, "available", return_value=(True, "fake")), \
                        patch.object(authors, "ready", return_value=True), \
                        patch.object(providers.AgyCli, "complete", side_effect=[bad]), \
                        patch.object(providers.CodexCli, "complete", return_value="```json\n" + self.answer + "\n```"):
                    route = self.route(provider="agy", fallback=["codex"], calls_per_day=2)
                    mapping, calls = adapter.fit(SPEC, panel("d"), route)
                    self.assertEqual((calls, mapping["author"], route.attempts), (2, "codex", ["agy", "codex"]))
                    with self.assertRaisesRegex(model.Refused, "budget"):
                        route.complete("synthetic", "{}")

    def test_blind_second_decoder_has_no_first_solution_or_labels(self):
        primary, peer = Mock(), Mock()
        primary.name, peer.name = "codex", "claude"
        primary.complete.return_value = peer.complete.return_value = self.answer
        spec = dict(SPEC, reviewer="claude")
        result, count = trial.inspect_candidate(spec, panel("test"), provider=primary, reviewer=peer)
        self.assertEqual(count, 2)
        self.assertEqual(primary.complete.call_args.args, peer.complete.call_args.args)
        for text in ("def adapt", "member-test", "approved", "incident", "codex"):
            self.assertNotIn(text, peer.complete.call_args.args[1])
        mapping = result["policy"]["mapping"]
        self.assertEqual(mapping["review"]["author"], "claude")
        mapping["review"]["author"] = "codex"
        with self.assertRaises(model.Refused):
            adapter.validate(mapping, result["policy"])
        with self.assertRaises(model.Refused):
            trial.inspect_candidate(spec, panel("test"), provider=primary)

    def test_author_disagreement_on_an_unseen_combination_abstains(self):
        mapping = adapter.fit(SPEC, panel("a"))[0]
        mapping["review"] = {"code": "def adapt(fields): return [0]", "author": "codex"}
        with self.assertRaises(model.Refused):
            adapter.decode(mapping, sorted(SPEC["targets"]), panel("b")[0]["event"])

    def test_scheduled_research_can_use_an_explicit_cli_without_patch_rights(self):
        self.engine.config["defender"]["roles"] = {"research": ["codex"]}
        provider = providers.CodexCli()
        source = hyper.bootstrap()["champion"]
        with patch.object(authors, "ready", return_value=True), \
                patch.object(providers.CodexCli, "complete", return_value=json.dumps(source)) as complete, \
                patch.object(providers.CodexCli, "patch") as editor:
            worker = Defender(self.engine, providers.Roster(self.engine.config, providers=[provider]))
            report = worker.invent()
            self.assertEqual(report["provider"], "codex")
            self.assertEqual(report["attempts"], ["codex", "codex"])
            self.assertEqual(complete.call_count, 2)
            editor.assert_not_called()
            self.assertNotIn(str(self.engine.home), str(complete.call_args_list))

    def test_probe_requires_measured_success(self):
        with patch.object(authors, "inventory", return_value=[]), \
                patch.object(providers.CliProvider, "available", return_value=(True, "fake")), \
                patch.object(authors, "ready", return_value=True), \
                patch.object(providers.CodexCli, "complete", side_effect=["{}", self.answer]) as ask:
            self.assertEqual(wizard.providers(self.engine)["model_calls"], 0)
            ask.assert_not_called()
            self.assertEqual(wizard.providers(self.engine, "codex")["state"], "check_failed")
            self.assertEqual(wizard.providers(self.engine, "codex")["state"], "verified")
            self.assertEqual(wizard.providers(self.engine, "codex")["state"], "check_failed")
            self.assertEqual(ask.call_count, 3)


class Wizard(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.out = self.root / "private"

    def command(self, *args, expected=0):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = cli.main(["--home", str(self.root / "ops"), "onboard", *map(str, args)])
            self.assertEqual(rc, expected, out.getvalue())
            return json.loads(out.getvalue())

    def test_no_overwrite_and_no_network_by_default(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "do-not-leak"}), \
                patch.object(providers.OpenAICompatible, "complete") as api:
            first = self.command("wizard", self.out, "--example", "--non-interactive")
            self.assertFalse(first["active"])
            self.assertEqual(self.command("list"), [])
            self.assertEqual(self.command("wizard", self.out, "--example", "--non-interactive",
                                          expected=2)["stage"], "review_required")
            self.assertNotIn("do-not-leak", (self.out / "designer.json").read_text())
            self.assertEqual(self.command("register", self.out / "designer.json")["stage"], "candidate")
            api.assert_not_called()

    def test_openapi_inference_from_pairs(self):
        spec = product_spec()
        for filename, data in (("training", paired("examples")), ("api", spec["openapi"])):
            (self.root / f"{filename}.json").write_text(json.dumps(data))
        result = self.command("wizard", self.out, "--tenant", "org", "--system", "example", "--non-interactive",
                              "--training", self.root / "training.json", "--openapi", self.root / "api.json",
                              "--register")
        self.assertEqual(result["stage"], "registered")
        self.assertEqual(result["trial"]["projections"], {"exportReport": "local"})
        self.assertEqual(result["mode"], "observe")
        self.assertTrue((self.out / "sdk/product.py").is_file())
        self.assertEqual(json.loads((self.out / "spec.json").read_bytes())["integration"], spec["integration"])

    def test_plugin_wizard_generated_example_is_observation_only(self):
        report = self.command("wizard", self.out, "--example", "--plugin", "sample-vault", "--non-interactive",
                              "--register")
        self.assertEqual(report["mode"], "observe")
        self.assertEqual(report["kit"]["plugin"], "sample-vault")
        installed = self.command("plugin-install", self.out / "plugin.json", self.root / "registry",
                                 "--sha256", report["plugin"]["sha256"])
        self.assertFalse(installed["active"])
        self.assertIn("handle_exportBatch", (self.out / "sdk/product.py").read_text())

    def test_failed_first_run_cannot_spend_on_a_timer(self):
        with patch.object(providers.CliProvider, "available", return_value=(False, "missing")):
            result = self.command("wizard", self.out, "--example", "--provider", "agy", "--non-interactive",
                                  "--register", expected=2)
            self.assertFalse(result["scheduled"])
            self.assertEqual(self.command("list"), [])

    def test_interactive_cancel_does_not_write_a_registration(self):
        std = io.StringIO("local\n\nno\n")
        with patch.object(std, "isatty", return_value=True), patch("sys.stdin", std), \
                patch("sys.stderr", new_callable=io.StringIO), patch.object(authors, "inventory", return_value=[]):
            self.command("wizard", self.out, "--example", expected=2)
        self.assertFalse(self.out.exists())

    def test_guided_summary_shows_holdout_and_activation_boundary(self):
        std, output = io.StringIO("local\n\nyes\nyes\n"), io.StringIO()
        with patch.object(std, "isatty", return_value=True), patch.object(output, "isatty", return_value=True), \
                patch("sys.stdin", std), patch("sys.stdout", output), patch("sys.stderr", new_callable=io.StringIO), \
                patch.object(authors, "inventory", return_value=[]):
            rc = cli.main(["--home", str(self.root / "ops"), "onboard", "wizard", str(self.out), "--example"])
        self.assertEqual(rc, 0)
        self.assertIn("held-out cases passed", output.getvalue())
        self.assertIn("No live policy activated", output.getvalue())
        self.assertNotIn("member-example", output.getvalue())
