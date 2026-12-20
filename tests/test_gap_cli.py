"""Exercise the actual parser, author permissions and file handoff offline."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config
from dynamic_immunity.defender import transport
from test_ai_gateway import profile


class Commands(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.home = self.root / "home"
        self.demo = self.root / "example"
        self.train, self.check, self.drift, self.incoming = [
            self.demo / k for k in ("train", "check", "drift", "incoming")]
        self.candidate = self.root / "rule.json"
        self.assertEqual(self.call("demo", self.demo)["model_calls"], 0)

    def call(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = cli.main(["--home", str(self.home), "gaps", *map(str, args)])
        self.assertEqual(status, code, (out.getvalue(), err.getvalue()))
        if status == 2:
            self.assertFalse(out.getvalue())
            return err.getvalue()
        return json.loads(out.getvalue())

    def test_demo_to_review_queue_without_an_engine_or_network(self):
        with patch.object(transport, "invoke", side_effect=AssertionError):
            self.assertEqual(self.call("audit", self.train)["confirmed_misses"], 3)
            draft = self.call("propose", self.train, "--local", "--out", self.candidate)
            self.assertEqual(draft["candidate"], json.loads(self.candidate.read_text()))
            if os.name == "posix":
                self.assertFalse(self.candidate.stat().st_mode & 0o077)
            html = self.root / "report.html"
            result = self.call("verify", self.train, self.check, "--candidate", self.candidate, "--html", html)
            self.assertEqual(result["assessment"]["added_hits"], 3)
            view = html.read_text(encoding="utf-8")
            self.assertIn("담당자 검토 대기", view)
            self.assertIn(result["candidate"], view)
            self.assertNotIn("<script", view)
            target = self.root / "queue.jsonl"
            report = self.call("shadow", self.train, self.check, self.incoming,
                               "--candidate", self.candidate, "--out", target)
            self.assertFalse(report["enforcement"])
            alerts = [json.loads(x) for x in target.read_text().splitlines()]
            self.assertEqual(len(alerts), 3)
            for alert in alerts:
                self.assertTrue(alert["advisory"])
                self.assertNotIn("actor", alert)
                self.assertEqual(alert["candidate"], result["candidate"])
            self.assertFalse(self.home.exists())

    def test_bad_control_is_a_visible_failure_and_never_queues(self):
        self.call("propose", self.train, "--local", "--out", self.candidate)
        html = self.root / "hold.html"
        result = self.call("verify", self.train, self.drift, "--candidate", self.candidate, "--html", html, code=1)
        self.assertIn("new_false_positives", result["assessment"]["reasons"])
        self.assertIn("기각", html.read_text(encoding="utf-8"))
        target = self.root / "queue.jsonl"
        self.call("shadow", self.train, self.drift, self.incoming,
                  "--candidate", self.candidate, "--out", target, code=2)
        self.assertFalse(target.exists())

    def test_no_fallback_or_overwrite_and_no_implicit_home(self):
        self.call("propose", self.train, "--ai", "--out", self.candidate, code=2)
        self.assertFalse(self.candidate.exists())
        self.assertFalse(self.home.exists())
        self.candidate.write_bytes(b"do not replace")
        self.call("propose", self.train, "--local", "--out", self.candidate, code=2)
        self.assertEqual(self.candidate.read_bytes(), b"do not replace")
        self.call("demo", self.demo, code=2)

    def configure(self):
        route = {"mode": "routed", "profiles": {"analyst": profile(allow=["research"])},
                 "limits": {"daily_calls": 1}, "routes": {"research": ["analyst"]}}
        config.init_home(self.home, {"mode": "observe", "defender": {"providers": [], "gateway": route},
                                     "learning": {"research_calls_per_day": 1}})

    def test_metered_prompt_research_only_and_never_sent_on_verify(self):
        self.configure()
        reply = dict(after=["iam.risk", "host.process"], within=200, when="web.sensitive")
        with patch.object(transport, "invoke", return_value=(json.dumps(reply), (14, 9))) as send:
            draft = self.call("propose", self.train, "--ai", "--out", self.candidate)
            self.assertEqual(draft["candidate"]["author"], "analyst")
            self.assertEqual(draft["candidate"]["rule"], reply)
            self.call("verify", self.train, self.check, "--candidate", self.candidate)
            self.call("propose", self.train, "--ai", "--out", self.root / "extra", code=2)
            send.assert_called_once()
            self.assertNotIn("scope", send.call_args.args[4])

    def test_model_output_is_never_a_command_and_errors_stay_private(self):
        self.configure()
        with patch.object(transport, "invoke", return_value=('{"command":"private-sensitive-example"}', (8, 3))):
            err = self.call("propose", self.train, "--ai", "--out", self.candidate, code=2)
            self.assertNotIn("private-sensitive-example", err)
            self.assertFalse(self.candidate.exists())
