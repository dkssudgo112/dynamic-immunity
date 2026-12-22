"""Local, labelled business requests only. No model, network provider or real site."""
from contextlib import closing, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from dynamic_immunity import cli, config, waf, waf_install, waf_policy as policy
from dynamic_immunity.adapters import http_proxy
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.outbox import Outbox
from test_adapters import QuietServer, Upstream, request, start

ORIGIN = "http://127.0.0.1:8200"
PIN = "b" * 64


class Worker:
    """Only our fixture's read-only calendar refuses edits."""

    def __init__(self, path):
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.rules = []

    def judge(self, method, target, version, headers, body):
        return method == "PATCH"

    def batch(self, items):
        self.rules = [[111] for item in items]
        return [self.judge(*args) for args in items]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Calendar(Upstream):
    do_PATCH = Upstream._serve


def panel(path):
    headers = {"host": "calendar.example.org", "accept": "text/html", "user-agent": "Browser"}
    path.write_text("".join(json.dumps(dict(method=method, target="/calendar", headers=headers,
                                             label=label)) + "\n"
                            for method, label in (("GET", "normal"), ("PATCH", "restricted"))))


class Release(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "site"
        config.init_home(self.home, {"waf": {"mode": "off"}, "defender": {"providers": []}})
        self.e = Engine.open(self.home)
        self.addCleanup(self.e.store.close)
        self.box = Outbox(self.home, self.e.config, self.e.store)
        self.input = self.home / "panel.jsonl"
        panel(self.input)
        directory = self.home / "waf"
        directory.mkdir()
        (directory / "current.json").write_text("{}")
        self.pin = Mock(return_value=(directory / PIN, PIN))
        for p in (patch.object(waf_install, "installed", self.pin), patch.object(waf, "Worker", Worker)):
            p.start()
            self.addCleanup(p.stop)

    def validate(self, **kwargs):
        return policy.validate(self.e, self.box, self.input, ORIGIN, **kwargs)["approval"]

    def approve(self, identifier):
        self.assertTrue(self.box.decide(identifier, "approved", by="test operator"))
        return self.box.get(identifier)

    def grant(self, **kwargs):
        saved = self.approve(self.validate(**kwargs))
        self.assertTrue(Defender(self.e, outbox=self.box).execute_approval(saved)["done"])
        return policy.select(self.e, ORIGIN)

    def test_approval_scope_replay_and_rollback(self):
        self.assertIsNone(policy.select(self.e, ORIGIN))
        identifier = self.validate()
        self.assertFalse(policy.resolve(self.e, self.box,
                                        dict(self.box.get(identifier), decision="approved"))["done"])
        with self.assertRaises(ValueError):
            policy.select(self.e, ORIGIN, "enforce")
        saved = self.approve(identifier)
        self.assertFalse(policy.resolve(self.e, self.box, dict(saved, payload={}))["done"])
        self.assertTrue(policy.resolve(self.e, self.box, saved)["done"])
        with closing(Engine.open(self.home).store) as store:
            self.assertEqual(store.get(policy.KEY)["mode"], "enforce")
        self.assertEqual(policy.select(self.e, ORIGIN)["mode"], "enforce")
        self.assertIsNone(policy.select(self.e, ORIGIN, "off"))
        self.assertEqual(policy.select(self.e, ORIGIN, "observe")["mode"], "observe")
        with self.assertRaises(ValueError):
            policy.select(self.e, ORIGIN + "1")
        self.e.config["mode"] = "observe"
        self.assertEqual(policy.select(self.e, ORIGIN)["mode"], "observe")
        with self.assertRaises(ValueError):
            policy.select(self.e, ORIGIN, "enforce")
        self.e.config["mode"] = "enforce"
        self.pin.return_value = self.home / "other", "c"*64
        with self.assertRaises(ValueError):
            policy.select(self.e, ORIGIN)
        policy.set_mode(self.e, self.box, "off")
        self.assertFalse(policy.resolve(self.e, self.box, saved)["done"])
        self.assertIsNone(policy.select(self.e, ORIGIN))

    def test_changed_evidence_rejection_and_stale_grant(self):
        identifier = self.validate()
        saved = self.approve(identifier)
        self.e.store.add_keep("server", "PATCH /calendar", "operator")
        self.assertFalse(policy.resolve(self.e, self.box, saved)["done"])
        with self.assertRaisesRegex(ValueError, "protected workflow"):
            self.validate()
        self.assertIsNone(policy.select(self.e, ORIGIN))

    def test_denied_or_expired_requests_and_changed_settings_cannot_activate(self):
        denied = self.validate()
        self.assertTrue(self.box.decide(denied, "denied", by="operator"))
        self.assertFalse(policy.resolve(self.e, self.box, self.box.get(denied))["done"])
        expired = self.approve(self.validate())
        with patch.object(self.e, "clock", return_value=expired["expires"] + 1):
            self.assertFalse(policy.resolve(self.e, self.box, expired)["done"])
        old = self.approve(self.validate())
        config.init_home(self.home, {"server": {"max_inspect_bytes": 1024}})
        self.assertTrue(policy.resolve(self.e, self.box, old)["stale"])
        self.assertIsNone(policy.select(self.e, ORIGIN))

    def test_bad_controls_never_create_grant(self):
        rows = self.input.read_text().splitlines()
        bad = json.loads(rows[1])
        bad["label"] = "normal"
        for content in (rows[:1], [*rows, json.dumps(bad)], [*rows, '{"method":"GET","target":"/"}']):
            self.input.write_text("\n".join(content))
            with self.assertRaises(ValueError):
                self.validate()
        self.assertEqual(self.box.pending(), [])

    def test_rollback_invalidates_queued_approval(self):
        saved = self.approve(self.validate())
        policy.set_mode(self.e, self.box, "observe")
        self.assertFalse(policy.resolve(self.e, self.box, saved)["done"])
        self.assertEqual(policy.select(self.e, ORIGIN)["mode"], "observe")

    def test_new_web_defaults_do_not_change_existing_sites_or_nonweb_calls(self):
        with patch("dynamic_immunity.config.__file__", str(self.home / "config.py")):
            (self.home / "_web").mkdir()
            self.assertEqual(config.init_home(self.home / "new")["waf"]["mode"], "observe")
            self.assertEqual(config.init_home(self.home)["waf"]["mode"], "off")
        self.pin.assert_not_called()
        args = cli.build_parser().parse_args(["proxy", "--upstream", ORIGIN, "--waf-shadow"])
        self.assertEqual(args.waf_mode, "observe")
        args = cli.build_parser().parse_args(["protect", "--upstream", ORIGIN, "--waf", "off"])
        self.assertEqual(args.waf_mode, "off")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--home", str(self.home), "protect", "--authz", "nginx",
                                       "--waf", "enforce"]), 2)

    def test_cli_workflow_preserves_status_and_compares_without_live_enforcement(self):
        def command(*args):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(["--home", str(self.home), "waf", *args]), 0)
            return json.loads(output.getvalue())
        proof = command("validate", str(self.input), "--upstream", ORIGIN)
        self.assertFalse(command("status")["enforcement"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--home", str(self.home), "approvals", "approve", proof["approval"]]), 0)
        self.assertTrue(command("status")["enforcement"])
        self.assertFalse(command("compare", str(self.input))["enforcement"])
        self.assertTrue(command("mode", "off")["restart_required"])
        self.assertFalse(command("status")["enforcement"])

    def test_shadow_and_veto_preserve_di_state_and_disagreement_is_not_a_label(self):
        grant = self.grant()
        server = QuietServer(("127.0.0.1", 0), Calendar)
        origin = f"http://127.0.0.1:{start(server)}"
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Calendar.seen = []
        for mode, status in (("observe", 200), ("enforce", 403)):
            with closing(waf.Shadow(self.home, dict(grant, mode=mode))) as gate:
                proxy = http_proxy.make_server(self.e, ("127.0.0.1", 0), origin, waf_shadow=gate)
                port = start(proxy)
                try:
                    self.assertEqual(request(port, "PATCH", "/calendar", headers={"X-Test": "private"})[0], status)
                    gate.pending.join()
                    if mode == "enforce":
                        self.assertFalse(self.e._pending)
                        self.assertEqual(len(Calendar.seen), 1)
                        self.assertEqual(len(self.e.store.corpus("server")), 1)
                        self.assertEqual(self.e.store.principal("ip:127.0.0.1")["danger"], 0)
                        self.assertEqual(self.e.store.count_events(), 0)
                        self.e.escalate("ip:127.0.0.1", stage="blocked", seconds=300)
                        self.assertEqual(request(port, "GET", "/calendar")[0], 403)
                        self.assertEqual(len(Calendar.seen), 1)
                finally:
                    proxy.shutdown()
                    proxy.server_close()
        report = policy.status(self.e)["last_session"]
        self.assertEqual(report["counts"]["waf_denied"], 1)
        self.assertEqual(report["unlabelled"]["waf_only"], 1)
        self.assertEqual(report["unlabelled"]["immunity_only"], 1)
        self.assertEqual(policy.experience(self.e), {})
        recent = report["disagreements"]
        self.assertEqual(recent[0]["rules"], [111])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("calendar", json.dumps(report))
        policy.review(self.e, recent[0]["id"], "restricted")
        with self.assertRaises(ValueError):
            policy.review(self.e, recent[0]["id"], "normal")
        policy.review(self.e, recent[1]["id"], "unknown")
        self.assertEqual(policy.experience(self.e), {"di_miss": 1})
        from dynamic_immunity.immune import hyper
        from test_hyper import Author
        author = Author()
        hyper.generation({}, author, registry=self.e)
        feedback = author.calls[0]["feedback"]["operator_reviewed_http_disagreements"]
        self.assertEqual(feedback, {"di_miss": 1})
        self.assertNotIn(recent[0]["id"], json.dumps(author.calls))
        self.assertNotIn("/calendar", json.dumps(author.calls))
        policy.review(self.e, recent[1]["id"], "normal")
        self.assertEqual(policy.experience(self.e), {"di_miss": 1, "di_false_positive": 1})

    def test_di_decoy_is_preserved_when_both_engines_deny(self):
        with closing(waf.Shadow(self.home, self.grant())) as gate:
            gate.worker.batch = lambda batch: [True] * len(batch)
            app = QuietServer(("127.0.0.1", 0), Calendar)
            self.addCleanup(app.server_close)
            origin = f"http://127.0.0.1:{start(app)}"
            self.addCleanup(app.shutdown)
            Calendar.seen.clear()
            proxy = http_proxy.make_server(self.e, ("127.0.0.1", 0), origin, waf_shadow=gate)
            self.addCleanup(proxy.server_close)
            port = start(proxy)
            self.addCleanup(proxy.shutdown)
            status, _, _ = request(port, "GET", sorted(self.e._decoy_paths)[0])
            gate.pending.join()
            self.assertEqual(status, 200)
            self.assertFalse(Calendar.seen)
            self.assertEqual(gate.results.report()["unknown"]["both"], 1)
            self.assertEqual(gate.counts["waf_denied"], 0)

    def test_timeouts_and_inspection_gaps_are_never_mistaken_for_permission(self):
        grant = self.grant(timeout_ms=20, on_error="deny")
        with closing(waf.Shadow(self.home, grant)) as gate:
            args = ("GET", "/calendar", "HTTP/1.1", {})
            self.assertEqual(gate.submit(*args, b"x"*65537, False), 503)
            self.assertEqual(gate.submit(*args, b"", None), None)
            self.assertEqual(gate.submit("PATCH", *args[1:], b"", None), 403)
            gate.worker.batch = Mock(side_effect=OSError)
            self.assertEqual(gate.submit(*args, b"", False), 503)
            release = threading.Event()
            gate.worker.batch = lambda batch: (release.wait(2) and [True]*len(batch))
            try:
                self.assertEqual(gate.submit(*args, b"", False), 503)
                self.assertEqual(gate.counts["timeouts"], 1)
            finally:
                release.set()
                gate.pending.join()
            gate.worker.batch = lambda batch: [False]*len(batch)
            self.assertIsNone(gate.submit(*args, b"", False))
            self.assertEqual(gate.counts["failure_denied"], 3)
        with closing(waf.Shadow(self.home, self.grant())) as gate:
            gate.worker.proc.poll.return_value = 1
            self.assertIsNone(gate.submit(*args, b"", False))
            self.assertEqual(gate.counts["di_fallback"], 1)
