"""Behavioral contracts for the install wizard, credential rotation and all AI egress policies."""
import io
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from dynamic_immunity import cli, config
from dynamic_immunity.defender import authors, catalog, credentials, setup, transport
from dynamic_immunity.defender.gateway import select, validate
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.defender.meter import Meter
from dynamic_immunity.defender.providers import ProviderError, Roster
from dynamic_immunity.defender.tools import Toolbox
from dynamic_immunity.demo.onboarding import SPEC, panel
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import adapter
from dynamic_immunity.ops import patch as fixes


@contextmanager
def endpoint():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append((self.path, None))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"tiny"},{"id":"tiny"},{"id":"invalid name"}]}')

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = body["messages"][-1]["content"]
            seen.append((self.path, text))
            if self.path.startswith("/redirect"):
                self.send_response(307)
                self.send_header("Location", "/other")
                self.end_headers()
                return
            if self.headers.get("Authorization") == "Bearer "+os.environ.get("BAD_KEY", "invalid"):
                self.send_response(429)
                self.end_headers()
                self.wfile.write(b"private provider error")
                return
            self.send_response(200)
            self.end_headers()
            if self.path.startswith("/wrong"):
                text = "wrong challenge"
            self.wfile.write(json.dumps({"choices": [{"message": {"content": text}}],
                                         "usage": {"prompt_tokens": 12, "completion_tokens": 7}}).encode())

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", seen
        finally:
            server.shutdown()
            worker.join(2)


def profile(provider="custom", url="http://127.0.0.1:8000/v1", auth=None, **extra):
    return {"provider": provider, "url": url, "auth": auth or ["none"], "model": "tiny",
            "allow": list(set(catalog.ROLES.values())), "actions": [], **extra}


def settings(**profiles):
    return {"mode": "routed", "profiles": profiles, "limits": {},
            "routes": {role: list(profiles) for role in catalog.ROLES if role != "patch"}}


class PatchReview(unittest.TestCase):
    def test_drafted_fix_goes_only_to_a_profile_that_may_see_source(self):
        with endpoint() as (base, seen), tempfile.TemporaryDirectory() as tmp:
            for allow, routes, asked in ((["events"], {"review": ["auditor"]}, 0),
                                         (["events", "source"], {"review": ["auditor"], "survey": ["auditor"]}, 1)):
                home = Path(tmp) / str(asked)
                gateway = dict(settings(auditor=profile(url=base + "/v1", allow=allow)), routes=routes)
                config.init_home(home, {"defender": {"gateway": gateway}})
                engine = Engine.open(home)
                try:
                    fixes._second_look(Roster(engine.config, store=engine.store), "coder", "private source", Path(tmp), "base", "commit")
                finally:
                    engine.store.close()  # Windows cannot remove an open database
                self.assertEqual(sum("private source" in text for _, text in seen), asked)


class Installer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "observer"
        self.key = secrets.token_urlsafe(32)
        env = patch.dict(os.environ, GOOD_KEY=self.key, BAD_KEY=secrets.token_hex(24))
        env.start()
        self.addCleanup(env.stop)

    def command(self, *args, code=0):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            status = cli.main(["--home", str(self.home), *map(str, args)])
        self.assertNotIn(self.key, out.getvalue()+err.getvalue())
        self.assertEqual(status, code, (out.getvalue()+err.getvalue())[:380])
        return out.getvalue()

    def ai(self, *args, **options):
        return json.loads(self.command("ai", *args, **options))

    def add(self, base, *extra, name="main", code=0):
        return self.ai("add", name, "--provider", "custom", "--url", base+"/v1", "--model", "tiny",
                       "--roles", "investigate,adapter", *extra, code=code)

    def store(self):
        engine = Engine.open(self.home)
        self.addCleanup(engine.store.close)
        return engine

    def test_offline_discovery_and_first_init(self):
        with patch("subprocess.run", side_effect=AssertionError), patch.object(transport, "request") as network:
            data = self.ai("catalog")
            self.assertEqual(data["model_calls"], 0)
            self.assertEqual(len(data["providers"]), len(catalog.PRESETS))
            self.assertGreaterEqual(len(data["providers"]), 40)
            self.assertFalse(self.home.exists())
            self.command("init", "--no-ai")
            self.assertEqual(self.ai("status")["mode"], "off")
            self.assertFalse(Roster({"defender": {"providers": []}}))
            network.assert_not_called()

    def test_init_wizard_is_one_real_roundtrip_with_roles_and_no_key_echo(self):
        with endpoint() as (url, seen):
            answers = ["local", "custom", "work", url+"/v1", "env:GOOD_KEY", "tiny", "triage,review",
                       "", "notify", "2.5", "0.1", "0.2", "yes", "yes"]
            with patch.object(setup, "_ask", side_effect=answers), patch("sys.stdin.isatty", return_value=True):
                self.command("init", "--ai")
            self.assertEqual(len(seen), 1)
            self.assertTrue(seen[0][1].startswith("DI-"))
            state = self.ai("status")
            self.assertEqual(state["routes"], {"triage": ["work"], "review": ["work"]})
            self.assertEqual(state["providers"][0]["state"], "verified")
            self.assertEqual((state["providers"][0]["limits"], "daily_calls" in state["limits"]), ({"daily_usd": 2.5}, False))
            self.assertEqual(self.ai("models", "work")["models"], ["tiny"])
            self.assertEqual(len(seen), 2)
            self.assertNotIn(self.key, (self.home/"config.json").read_text())

    @unittest.skipUnless(os.name == "posix", "POSIX private key storage")
    def test_failed_probe_keeps_old_profile_and_removes_uncommitted_key(self):
        with endpoint() as (url, seen):
            self.add(url, "--probe")
            saved = (self.home/"config.json").read_bytes()
            with patch("sys.stdin", io.StringIO(self.key+"\n")):
                result = self.add(url+"/wrong", "--key-stdin", "--probe", name="broken", code=2)
            self.assertFalse(result["saved"])
            self.assertEqual((self.home/"config.json").read_bytes(), saved)
            self.assertEqual(len(seen), 2)
            self.assertFalse([p for p in (self.home/"ai-keys").glob("*") if p.name != ".gitignore"])
            self.assertEqual(self.ai("test", "main")["state"], "verified")

    def test_denies_redirects_and_missing_authority_before_transmission(self):
        with endpoint() as (url, seen):
            self.add(url+"/redirect", "--key-env", "GOOD_KEY", "--probe", code=2)
            self.assertEqual(len(seen), 1)
            self.add(url, "--mode", "local", "--allow", "examples", "--probe", code=2)
            self.add(url, "--mode", "local", "--probe")
            self.ai("route", "patch", "main", code=2)
            self.ai("route", "research", "main", code=2)
            engine = self.store()
            roster = Roster(engine.config, store=engine.store)
            with self.assertRaises(ProviderError):
                roster.ask("research", "system", "should-never-send")
            self.assertIsNone(roster.patcher())
            self.assertIsNone(roster.explorer())
            self.ai("off")
            with self.assertRaises(ProviderError):
                roster.ask("investigate", "system", "after-shutdown")
            self.ai("test", "main", code=2)
            self.assertFalse(Roster(config.load(self.home)))
            self.assertEqual(len(seen), 2)

    def test_ordered_keys_cooldown_rotation_and_accounting_across_process_open(self):
        with endpoint() as (url, seen):
            self.add(url, "--auth", "env:BAD_KEY", "--auth", "env:GOOD_KEY",
                     "--input-per-million", "1", "--output-per-million", "3", "--max-output-tokens", "128")
            self.ai("policy", "--daily-calls", "3", "--daily-usd", "1")
            engine = self.store()
            for _ in range(2):
                roster = Roster(engine.config, store=engine.store)
                self.assertEqual(roster.ask("investigate", "hello", "private-sample").text, "private-sample")
            self.assertEqual(len(seen), 3)
            self.assertEqual(self.ai("status")["providers"][0]["key_health"][0]["state"], "rate")
            with self.assertRaises(ProviderError):
                roster.ask("investigate", "hello", "private-sample")
            usage = self.ai("usage")
            self.assertEqual(usage["calls"], 3)
            self.assertEqual(usage["denied"], {"daily_calls": 1})
            self.assertEqual(usage["estimated_calls"], 1)
            self.assertEqual(len(seen), 3)
            self.assertGreater(usage["cost_usd"], 0)
            self.assertEqual(sum(g["output"] for g in usage["groups"] if g["state"] == "ok"), 14)
            self.assertEqual(self.ai("auth", "main", "--key-env", "GOOD_KEY")["state"], "saved")
            audit = (self.home/"immunity.db.ai").read_bytes()
            for item in (self.key, os.environ["BAD_KEY"], "private-sample", "private provider error"):
                self.assertNotIn(item.encode(), audit)

    def test_cost_token_and_input_limits_precede_io(self):
        with endpoint() as (url, seen):
            self.add(url)
            self.ai("policy", "--daily-usd", "1")
            self.ai("test", "main", code=2)
            self.ai("edit", "main", "--flat-usd", "2")
            self.ai("test", "main", code=2)
            self.ai("policy", "--clear", "daily_usd", "--daily-tokens", "2")
            self.ai("test", "main", code=2)
            self.ai("policy", "--clear", "daily_tokens", "--max-input-bytes", "1")
            self.ai("test", "main", code=2)
            self.assertFalse(seen)
            self.assertEqual(set(self.ai("usage")["denied"]),
                             {"price_required", "daily_usd", "daily_tokens", "input_size"})

    def test_no_network_for_ungranted_roles_or_unlisted_fallback(self):
        with endpoint() as (url, seen):
            self.add(url+"/wrong", "--key-env", "MISSING_PROFILE_KEY")
            self.add(url, name="second")
            self.ai("route", "investigate", "main")
            engine = self.store()
            defender = Defender(engine)
            with self.assertRaises(ProviderError):
                defender.roster.ask("investigate", "sys", "input")
            self.assertFalse(seen)
            self.assertIn("skipped", defender.invent(manual=True))
            self.ai("edit", "second", "--roles", "investigate,adapter,review", "--actions", "notify")
            roster = Roster(config.load(self.home), store=engine.store)
            self.assertEqual(roster.ask("investigate", "sys", "question").provider, "second")
            self.assertIsNone(roster.second_opinion("sys", "question", exclude="second"))
            self.assertEqual(len(seen), 1)
            tools = Toolbox(engine, grants=roster.gateway.grant)
            tools.author = "second"
            for tool in ("escalate", "propose_antibody", "raise_fever", "add_decoy"):
                self.assertIn("permission", tools.call(tool, {})["error"])
            self.assertTrue(roster.gateway.grant("second", "notify"))

    def test_parallel_reservations_never_overspend(self):
        self.add("http://127.0.0.1:15999")
        engine = self.store()
        def reserve(i):
            meter = Meter(engine.store)
            try:
                return meter.reserve("main", "investigate", (10, 20), 3000, {"daily_usd": .015}, {})
            except ProviderError as exc:
                self.assertEqual(str(exc), "AI gateway refused: daily_usd")
                return None
        with ThreadPoolExecutor(8) as pool:
            tickets = list(pool.map(reserve, range(36)))
        usage = self.ai("usage")
        self.assertEqual(len(set(tickets)-{None}), 5)
        self.assertEqual(usage["calls"], 5)
        self.assertEqual(usage["denied"], {"daily_usd": 31})
        self.assertEqual(usage["cost_usd"], .015)

    def test_review_workers_share_a_memory_ledger_without_losing_refusals(self):
        from dynamic_immunity.store import Store
        store = Store(":memory:")
        self.addCleanup(store.close)
        shared = Meter(store)

        def request(i):
            ledger = shared if i % 2 else Meter(store)
            try:
                return ledger.reserve("reviewer", "review", (10, 20), 3000, {"daily_usd": .015}, {})
            except ProviderError as exc:
                self.assertEqual(str(exc), "AI gateway refused: daily_usd")
                return None

        with ThreadPoolExecutor(8) as pool:
            tickets = list(pool.map(request, range(100)))
        self.assertEqual(len([v for v in tickets if v is not None]), 5)
        usage = Meter(store).usage()
        self.assertEqual(usage["calls"], 5)
        self.assertEqual(usage["denied"], {"daily_usd": 95})
        self.assertEqual(usage["cost_usd"], .015)
        self.assertFalse(Meter().usage()["calls"])

    @unittest.skipUnless(os.name == "posix", "POSIX permission checks")
    def test_private_files_dotenv_stdin_and_rotation(self):
        with endpoint() as (url, _):
            envfile = self.home.parent/"variables"
            envfile.write_text("UNRELATED=$(ignored)\nexport CONFIDENTIAL='"+self.key+"'\n")
            ref = "dotenv:CONFIDENTIAL:"+str(envfile)
            envfile.chmod(0o600)
            self.assertEqual(credentials.resolve(ref, {}), self.key)
            self.add(url, "--auth", ref, "--probe")
            envfile.chmod(0o644)
            with self.assertRaises(ProviderError):
                credentials.resolve(ref, {})
            with patch("sys.stdin", io.StringIO(self.key+"\n")):
                self.ai("auth", "main", "--key-stdin", "--probe")
            saved = config.load(self.home)["defender"]["gateway"]["profiles"]["main"]
            path = Path(saved["auth"][0][5:])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(self.key, (self.home/"config.json").read_text())
            self.assertEqual(self.ai("status")["providers"][0]["auth"], ["file"])
            self.ai("remove", "main")
            self.assertTrue(path.exists())

    def test_adapter_uses_profile_model_and_shared_budget_without_external_fallback(self):
        with endpoint() as (url, seen):
            self.add(url, "--mode", "local")
            self.ai("policy", "--daily-calls", "1")
            engine = self.store()
            cfg = engine.config["defender"]
            route = authors.adapter_route({"provider": "defender"}, engine.store, engine.clock(), cfg)
            self.assertEqual(route.complete("test", "hello", role="adapter"), "hello")
            self.assertEqual(route.name, "main")
            with self.assertRaises(ValueError):
                authors.adapter_route({"provider": "openai"}, engine.store, engine.clock(), cfg)
            with self.assertRaises(ValueError):
                authors.adapter_route({"provider": "main", "model": "other"}, engine.store, engine.clock(), cfg)
            self.ai("test", "main", code=2)
            self.assertEqual(len(seen), 1)

    def test_poisoned_remote_or_credentials_cannot_be_attached_to_a_local_profile(self):
        for url in ("http://other.example.org", "http://localhost:1234", "https://user:secret@example.org",
                    "https://example.org/v1?auth=a", "http://127.0.0.1@elsewhere", "https://example.org/v1#token"):
            with self.subTest(url=url), self.assertRaises(ProviderError):
                catalog.endpoint(url)
        with self.assertRaises(ProviderError):
            validate(settings(private=profile("openai", "https://other.example.org/v1", ["env:GOOD_KEY"])))
        self.ai("add", "cloud", "--provider", "openai", "--model", "tiny", "--key-env", "GOOD_KEY", "--mode", "local")
        self.ai("add", "native", "--provider", "codex", "--roles", "research")
        with patch("subprocess.run", side_effect=AssertionError), patch.object(transport, "request") as send:
            self.ai("test", "all", code=2)
            self.assertFalse(send.called)
            self.assertEqual(self.ai("usage")["calls"], 0)


    def test_wizard_lists_only_requested_models_and_verifies_the_selection(self):
        with endpoint() as (url, seen):
            answers = ["local", "custom", "work", url+"/v1", "none", "?", "2", "", "none",
                       "", "yes", "1", "yes"]
            with patch.object(setup, "_ask", side_effect=answers), patch("sys.stdin.isatty", return_value=True):
                self.command("init", "--ai")
            self.assertEqual([row[0] for row in seen], ["/v1/models", "/v1/chat/completions"])
            self.assertEqual(self.ai("status")["providers"][0]["model"], "tiny")
            self.assertEqual(self.ai("status")["routes"], {"research": ["work"]})

    def test_aliases_for_the_same_model_cannot_supply_independent_reviews(self):
        with endpoint() as (url, seen):
            self.add(url)
            self.ai("add", "peer", "--provider", "custom", "--url", url+"/v1", "--model", "tiny",
                    "--roles", "review,adapter_review")
            engine = self.store()
            roster = Roster(engine.config, store=engine.store)
            self.assertIsNone(roster.second_opinion("sys", "input", exclude="main"))
            with self.assertRaises(ValueError):
                authors.adapter_route({"provider": "defender", "spec": {"reviewer": "peer"}},
                                      engine.store, engine.clock(), engine.config["defender"])
            self.assertFalse(seen)

    def test_no_route_escalation_into_reading_editing_or_real_incidents(self):
        with endpoint() as (url, seen):
            self.ai("add", "judge", "--provider", "custom", "--url", url+"/v1", "--model", "tiny",
                    "--roles", "normal_check,arena,demo")
            engine = self.store()
            defender = Defender(engine)
            self.assertFalse(defender.roster.usable("investigate"))
            self.assertFalse(defender.roster.usable("advisory"))
            self.assertFalse(defender.roster.for_role("survey"))
            self.assertFalse(defender.vaccinate({"id": "synthetic"})["model"])
            normal = select(engine.config["defender"], engine.store, "normal_check")
            self.assertEqual(normal.complete("test", "catalog"), "catalog")
            simulation = Roster(engine.config, store=engine.store, scope="demo")
            self.assertEqual(simulation.ask("investigate", "sys", "demo").text, "demo")
            with self.assertRaises(ProviderError):
                select(engine.config["defender"], engine.store, "review", name="judge")
            with self.assertRaises(ProviderError):
                select(engine.config["defender"], engine.store, "normal_check", name="judge", model="other")
            with self.assertRaises(ProviderError):
                simulation.providers[0].explore("sys", "private files", self.home)
            self.assertEqual(len(seen), 2)
            self.assertEqual({v["role"] for v in self.ai("usage")["groups"]}, {"normal_check", "demo"})

    def test_status_and_dashboard_are_aggregate_only(self):
        from dynamic_immunity.dashboard.server import Api
        with endpoint() as (url, _):
            self.add(url, "--key-env", "GOOD_KEY", "--probe")
            api = Api(self.store())
            overview = api.overview()
            self.assertEqual(overview["defender"]["gateway"]["unpriced_calls"], 1)
            self.assertEqual(overview["defender"]["connected"], 1)
            metrics = api.metrics()
            self.assertIn("immunity_ai_daily_calls 1", metrics)
            for value in (self.key, url, "GOOD_KEY"):
                self.assertNotIn(value, str(overview)+metrics)

    def test_research_and_projection_use_the_same_policy_and_budget(self):
        from dynamic_immunity.immune import hyper
        self.add("http://127.0.0.1:1245", name="one")
        self.ai("edit", "one", "--roles", "adapter,research", "--allow", "research,examples")
        self.ai("policy", "--daily-calls", "3")
        engine = self.store()
        rows = panel("authorized")
        code = adapter.fit(SPEC, rows)[0]["code"]
        logged = []
        def invoke(cfg, ref, secret, system, prompt, maximum, timeout):
            logged.append(prompt)
            payload = json.loads(prompt)
            result = hyper.bootstrap()["champion"] if "researcher" in payload else {"code": code}
            return json.dumps(result), (5, 5)
        with patch.object(transport, "invoke", side_effect=invoke):
            self.assertEqual(Defender(engine).invent()["provider"], "one")
            route = authors.adapter_route({"provider": "defender"}, engine.store, engine.clock(), engine.config["defender"])
            result, _ = adapter.fit(SPEC, rows, provider=route)
            self.assertEqual(result["author"], "one")
            adapter.validate(result, {"targets": list(SPEC["targets"])})
            with self.assertRaises(ProviderError):
                route.complete("test", "input", role="adapter")
        self.assertEqual(len(logged), 3)
        self.assertNotIn("member-authorized", str(logged))
        self.assertEqual(self.ai("usage")["calls"], 3)

    def test_manual_ai_disable_includes_legacy_adapters_and_automation(self):
        engine_home = config.init_home(self.home, {"defender": {"providers": []}})
        engine = self.store()
        self.assertFalse(Roster(engine_home))
        with self.assertRaises(ValueError):
            authors.adapter_route({"provider": "openai"}, engine.store, engine.clock(), engine_home["defender"])
        with patch.object(transport, "invoke", side_effect=AssertionError):
            self.command("onboard", "providers", "--probe", "openai", code=2)

    def test_cloud_and_cli_permissions_are_enforced_for_patch_and_survey(self):
        self.ai("add", "writer", "--provider", "codex", "--roles", "survey", "--allow", "source,workspace")
        engine = self.store()
        with patch("shutil.which", return_value="codex"), \
                patch("dynamic_immunity.defender.providers.CodexCli.explore", return_value="{}") as read, \
                patch("dynamic_immunity.defender.providers.CodexCli.patch", return_value="draft") as edit:
            first = Roster(engine.config, store=engine.store)
            self.assertIsNone(first.patcher())
            self.assertEqual(first.explorer().explore("system", "read", self.home), "{}")
            with self.assertRaises(ProviderError):
                first.explorer().patch("system", "write", self.home)
            edit.assert_not_called()
            self.ai("route", "patch", "writer")
            second = Roster(config.load(self.home), store=engine.store)
            self.assertEqual(second.patcher().patch("system", "write", self.home), "draft")
            self.assertEqual((read.call_count, edit.call_count), (1, 1))
            self.assertEqual(self.ai("usage")["calls"], 2)

    def test_survey_excludes_private_material_and_uses_only_approved_source(self):
        root = self.home.parent
        (root/"app.py").write_text("application source here")
        (root/".env").write_text("SECRET="+self.key)
        (root/"signer.pem").write_text(self.key)
        self.add("http://127.0.0.1:9200")
        self.ai("edit", "main", "--roles", "survey", "--allow", "source")
        (self.home/"internal.data").write_text(self.key)
        engine = self.store()
        defender = Defender(engine)
        with patch.object(transport, "invoke", return_value=('{"stack":"test"}', (11, 2))) as send:
            result = defender.survey(root)
            self.assertEqual(result["by"], "main")
            self.assertIn("application source here", send.call_args.args[4])
            self.assertNotIn(self.key, send.call_args.args[4])
            self.assertEqual(self.ai("usage")["groups"][0]["role"], "survey")

    def test_approved_fallback_only_and_independent_profile_limits(self):
        with endpoint() as (url, seen):
            self.add(url, "--key-env", "BAD_KEY")
            self.add(url, "--daily-calls", "1", name="second")
            self.add(url, name="spare")
            self.ai("route", "investigate", "main", "second")
            engine = self.store()
            roster = Roster(engine.config, store=engine.store)
            self.assertEqual(roster.ask("investigate", "sys", "data").provider, "second")
            with self.assertRaises(ProviderError):
                roster.ask("investigate", "sys", "data")
            self.assertEqual(len(seen), 2)
            self.assertEqual({g["profile"] for g in self.ai("usage")["groups"]}, {"main", "second"})

    def test_adapter_review_and_model_list_require_the_expected_contract(self):
        self.add("http://127.0.0.1:9200", name="primary")
        self.ai("add", "peer", "--provider", "custom", "--model", "second", "--url", "http://127.0.0.1:9300/v1",
                "--roles", "adapter_review")
        engine = self.store()
        cfg = engine.config["defender"]
        spec = dict(SPEC, reviewer="peer")
        with patch.object(transport, "invoke", return_value=("success", (11, 3))):
            reviewer = authors.adapter_route({"provider": "defender", "spec": spec}, engine.store, engine.clock(),
                                             cfg, reviewer="peer")
            self.assertEqual(reviewer.complete("test", "data", role="adapter"), "success")
            self.assertEqual(self.ai("usage")["groups"][0]["role"], "adapter_review")
            with self.assertRaises(ValueError):
                authors.adapter_route({"provider": "peer"}, engine.store, engine.clock(), cfg)
            with self.assertRaises(ProviderError):
                Roster(engine.config, store=engine.store).providers[0].complete("sys", "data", role="models")


class Protocols(unittest.TestCase):
    def test_api_contract_for_every_preset(self):
        fixtures = {
            "chat": ("/chat/completions", {"choices": [{"message": {"content": "yes"}}],
                                           "usage": {"prompt_tokens": 11, "completion_tokens": 9}}),
            "messages": ("/messages", {"content": [{"type": "text", "text": "yes"}],
                                       "usage": {"input_tokens": 11, "output_tokens": 9}}),
            "gemini": ("/models/tiny:generateContent", {
                "candidates": [{"content": {"parts": [{"text": "private", "thought": True}, {"text": "yes"}]}}],
                "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 3, "totalTokenCount": 20}}),
            "ollama": ("/api/chat", {"message": {"content": "yes"}, "prompt_eval_count": 11, "eval_count": 9}),
            "responses": ("/responses", {"output": [{"type": "message", "content": [
                {"type": "output_text", "text": "yes"}]}], "usage": {"input_tokens": 11, "output_tokens": 9}}),
        }
        fixtures["vertex"], fixtures["azure"] = fixtures["gemini"], fixtures["chat"]
        for name, preset in catalog.PRESETS.items():
            if preset.protocol in ("cli", "bedrock"):
                continue
            with self.subTest(provider=name):
                cfg = profile(name, preset.url or "https://approved.example.org/v1", ["env:TEST_KEY"])
                validate(settings(primary=cfg))
                path, data = fixtures[preset.protocol]
                with patch.object(transport, "request", return_value=data) as send:
                    result = transport.invoke(cfg, "env:TEST_KEY", "dummy-key", "system", "hello", 97, 10)
                self.assertEqual(result, ("yes", (11, 9)))
                base, requested, headers, payload, timeout = send.call_args.args
                self.assertEqual((base, requested, timeout), (cfg["url"], path, 10))
                self.assertIn("dummy-key", str(headers))
                self.assertNotIn("dummy-key", str(payload))
                self.assertIn("97", str(payload))
                self.assertIn("hello", str(payload))
                if preset.protocol == "responses":
                    self.assertFalse(payload["store"])
                elif preset.protocol == "azure":
                    self.assertEqual(headers, {"api-key": "dummy-key"})

    def test_bedrock_uses_a_named_aws_profile_and_collects_usage(self):
        sdk, options = Mock(), Mock()
        api = sdk.Session.return_value.client.return_value
        api.converse.return_value = {"output": {"message": {"content": [{"text": "verified"}]}},
                                     "usage": {"inputTokens": 8, "outputTokens": 5}}
        cfg = profile("bedrock", "", ["aws:lab"], region="us-east-1")
        validate(settings(primary=cfg))
        with patch.dict(sys.modules, {"boto3": sdk, "botocore": Mock(), "botocore.config": options}):
            self.assertEqual(transport.invoke(cfg, "aws:lab", "", "system", "user", 200, 12), ("verified", (8, 5)))
        sdk.Session.assert_called_once_with(profile_name="lab", region_name="us-east-1")
        self.assertEqual(api.converse.call_args.kwargs["inferenceConfig"]["maxTokens"], 200)

    def test_keyring_is_scoped_and_errors_are_redacted(self):
        keyring = Mock()
        keyring.get_password.return_value = "temporary"
        with patch.object(credentials, "_keyring", return_value=keyring):
            created = credentials.save(None, "temporary", "keyring")
            self.assertTrue(created.startswith("keyring:"))
            keyring.set_password.assert_called_once_with("dynamic-immunity", created[8:], "temporary")
            credentials.discard(created)
            keyring.delete_password.assert_called_once_with("dynamic-immunity", created[8:])
            self.assertEqual(credentials.resolve("keyring:work", {}), "temporary")
            keyring.get_password.assert_called_once_with("dynamic-immunity", "work")
            keyring.get_password.side_effect = RuntimeError("do not expose")
            with self.assertRaises(ProviderError) as error:
                credentials.resolve("keyring:work", {})
            self.assertNotIn("do not expose", str(error.exception))
