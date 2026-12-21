"""Connect real isolated listeners and check the difference between starting and judging."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config
from dynamic_immunity.adapters import authz, http_proxy
from dynamic_immunity.defender import catalog, setup, transport
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.events import http_event
from dynamic_immunity.ops import protect
from test_adapters import QuietServer, Upstream, request, settle, start
from test_evolution import contract


class Connect(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "site"

    def call(self, *args):
        out, err = StringIO(), StringIO()
        out.buffer = BytesIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--home", str(self.home), *args])
        self.err = err.getvalue()
        self.out = out.getvalue() + out.buffer.getvalue().decode()
        return code

    def init(self, **kw):
        config.init_home(self.home, dict(defender=dict(providers=[]), **kw))

    def status(self):
        self.assertEqual(self.call("status", "--json"), 0)
        return json.loads(self.out)

    def serve(self, cls, probe, *args):
        original = cls.serve_forever

        def exercise(server):
            thread = threading.Thread(target=original, args=(server, 0.03), daemon=True)
            thread.start()
            try:
                probe(server)
            finally:
                server.shutdown()
                thread.join(5)
        with patch.object(cls, "serve_forever", exercise):
            self.assertEqual(self.call("protect", "--port", "0", *args), 0, self.err)

    def test_new_site_binds_locally_and_records_only_actual_decisions(self):
        def probe(server):
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertTrue(settle(lambda: server.engine.store.get("defender_worker")))
            self.assertEqual(request(server.server_port, "GET", "/immunity/health")[0], 200)
            event = http_event("GET", "/example", {}, client_ip="test")
            event.dry_run = True
            server.engine.evaluate(event)
            self.assertIsNone(server.engine.last_decision)
            headers = {"X-Forwarded-Uri": "/example", "X-Forwarded-Method": "GET",
                       "X-Forwarded-For": "127.0.0.1"}
            self.assertEqual(request(server.server_port, "GET", "/check", headers=headers)[0], 204)
            self.assertIsNotNone(server.engine.last_decision)

        with patch.object(transport, "request", side_effect=AssertionError):
            self.serve(authz.AuthzServer, probe, "--authz", "traefik")
        self.assertIn("first enforced decision", self.err)
        self.assertEqual(config.load(self.home)["defender"]["providers"], [])
        report = self.status()
        self.assertEqual(set(report["engine"]["protect_last_decision"]), {"authz"})
        self.assertEqual(report["defender"]["worker"]["lease"], "idle")
        self.assertEqual(report["defender"]["gateway"]["calls"], 0)

    def test_prior_policy_and_normal_use_survive_connection(self):
        self.init()
        rule = dict(id="local.private", title="Internal area", surface="server", action="deny",
                    match={"field": "path_clean", "op": "eq", "value": "/internal"})
        (self.home / "rules" / "internal.json").write_text(json.dumps(rule))
        origin = QuietServer(("127.0.0.1", 0), Upstream)
        self.addCleanup(origin.server_close)
        port = start(origin)
        self.addCleanup(origin.shutdown)

        def probe(server):
            self.assertIsNone(server.engine.last_decision)
            Upstream.seen.clear()
            self.assertEqual(request(server.server_port, "GET", "/normal")[0], 200)
            self.assertEqual(request(server.server_port, "GET", "/internal")[0], 403)
            self.assertEqual([row[1] for row in Upstream.seen], ["/normal"])
        self.serve(http_proxy.GuardServer, probe, "--upstream", f"http://127.0.0.1:{port}")
        self.assertIn("proxy", self.status()["engine"]["protect_last_decision"])

    def test_observe_and_unmet_examples_do_not_turn_into_blocking(self):
        self.init(mode="observe")
        with patch.object(authz, "make_server") as open_listener:
            self.assertEqual(self.call("protect", "--authz", "envoy"), 2)
            self.assertEqual(config.load(self.home)["mode"], "observe")
            self.init(mode="enforce", learning=dict(contracts=[contract()]))
            self.assertEqual(self.call("protect", "--authz", "envoy"), 2)
            self.assertIn("incomplete", self.err)
            open_listener.assert_not_called()
        self.assertEqual(self.status()["engine"]["protect_last_decision"], {})

    def test_mcp_clean_environment_and_no_stdout_diagnostics(self):
        script = ("import os, sys; assert 'EXAMPLE_SITE_SECRET' not in os.environ; "
                  "assert sys.argv[1:] == ['--', 'test']; "
                  "print('{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}')")
        with patch.dict(os.environ, EXAMPLE_SITE_SECRET="demo"), patch("sys.stdin", StringIO("")):
            result = self.call("protect", "--mcp", "example", "--", sys.executable, "-c", script, "--", "test")
        self.assertEqual(result, 0, self.err)
        self.assertEqual(json.loads(self.out)["method"], "notifications/tools/list_changed")
        self.assertIn("MCP stdio", self.err)

    def test_no_auto_discovery_from_checkout_and_no_implicit_network(self):
        with patch.dict(os.environ, {config.HOME_ENV: str(self.home)}), \
                patch.object(config, "find_home", side_effect=AssertionError), \
                patch.object(setup, "run", side_effect=AssertionError), \
                patch("sys.stdin", StringIO("")), redirect_stderr(StringIO()):
            self.assertEqual(cli.main(["protect", "--ai", "--authz", "nginx"]), 2)
        self.assertEqual(config.load(self.home)["defender"]["providers"], [])
        self.assertEqual(self.call("protect", "--upstream", "http://localhost:8080"), 2)
        self.assertEqual(self.call("protect", "--upstream", "http://user@example.invalid"), 2)
        self.assertEqual(self.call("protect", "--mcp", "example", "--ai"), 2)

    def test_first_explicit_setup_once_then_reuse_routes_without_a_probe(self):
        def choose(args):
            profile = dict(provider="ollama", model="example", auth=["none"], allow=["events", "research"],
                           url=catalog.PRESETS["ollama"].url)
            policy = dict(mode="local", routes=dict(triage=["site"], research=["site"]),
                          profiles=dict(site=profile), limits={})
            config.init_home(Path(args.home), dict(defender=dict(gateway=policy)))
            return 0
        self.init()
        with patch.object(setup, "run", side_effect=choose) as wizard, patch("sys.stdin.isatty", return_value=True), \
                patch.object(Defender, "serve") as run, patch.object(transport, "request", side_effect=AssertionError):
            for _ in range(2):
                self.assertEqual(self.call("protect", "--worker", "--ai"), 0, self.err)
                self.assertIn("triage", self.err)
                self.assertIn("research", self.err)
                self.assertIn("Worker only", self.err)
            wizard.assert_called_once()
            self.assertEqual(run.call_count, 2)

    def test_disabled_workers_and_agent_sessions_remain_disabled(self):
        self.init()
        config.init_home(self.home, dict(defender=dict(enabled=False)))
        with patch.object(Defender, "serve", side_effect=AssertionError):
            self.assertEqual(self.call("protect", "--worker"), 2)
            with patch.dict(os.environ, CLAUDECODE="1"):
                self.assertEqual(self.call("protect", "--worker"), 2)
                self.assertIn("operator session", self.err)

    def test_missing_model_credential_keeps_local_enforcement_without_substitution(self):
        self.init()
        profile = dict(provider="ollama", model="example", auth=["env:DI_MISSING_TEST_PROFILE"],
                       allow=["events"], url=catalog.PRESETS["ollama"].url)
        gateway = dict(mode="local", routes=dict(triage=["site"]), profiles=dict(site=profile), limits={})
        config.init_home(self.home, dict(defender=dict(gateway=gateway)))
        with patch.object(transport, "request", side_effect=AssertionError), \
                patch.object(setup, "run", side_effect=AssertionError):
            self.serve(authz.AuthzServer, lambda s: self.assertEqual(s.engine.config["mode"], "enforce"),
                       "--authz", "nginx", "--ai")
        self.assertIn("AI was requested", self.err)
