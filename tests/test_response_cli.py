"""Offline sample from an urgent notice to the normal human approval route."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli
from dynamic_immunity.demo import response as demo
from dynamic_immunity.ops import staging
from test_response import Home


class Commands(Home, unittest.TestCase):
    def call(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = cli.main(["--home", str(self.home), *map(str, args)])
        self.assertEqual(status, code, (out.getvalue(), err.getvalue()))
        if code == 2:
            return err.getvalue()
        return json.loads(out.getvalue().removeprefix("Recorded.\n"))

    def test_news_to_full_venv_upgrade_and_existing_cli_approval(self):
        bulletin = self.home / "news.txt"
        original = (self.home / "active.whl").read_bytes()
        with patch("urllib.request.urlopen", side_effect=AssertionError):
            row, = self.call("respond", "prepare", "orders", "--news", bulletin)["results"]
            self.assertEqual(row["state"], "awaiting_approval")
            self.assertEqual(row["qualification"]["mode"], "offline_venv")
            self.assertEqual(row["qualification"]["steps"][-1], "independent_test")
            self.assertEqual((self.home / "active.whl").read_bytes(), original)
            self.call("approvals", "approve", row["approval"], "--by", "simulation")
            report = self.home / "report.html"
            result = self.call("respond", "status", "orders", "--html", report)
            text = report.read_text(encoding="utf-8")
            self.assertIn("배포 확인", text)
            self.assertIn("CWE-1104", text)
            self.assertNotIn(str(self.home), text)
            self.assertNotIn("<script", text)
            self.call("respond", "status", "orders", "--html", report, code=2)
            self.assertEqual(result["state"], "deployed")
            self.assertTrue(result["outcome"]["verified"])
            self.assertEqual((self.home / "active.whl").read_bytes(),
                             Path(self.spec["candidate"]["file"]).read_bytes())

    def test_dependency_failure_blocks_real_staged_package(self):
        file = demo.wheel(self.home, "1.0.1", requires="Requires-Dist: di-missing-dependency==9.9.9\n")
        self.spec["candidate"].update(demo.pin(file))
        self.save()
        result, = self.call("respond", "prepare", "orders", code=1)["results"]
        self.assertEqual(result["state"], "qualification_failed")
        self.assertEqual(result["reason"], "dependency_check failed")
        self.assertFalse(self.box.pending())

    def test_no_ids_cannot_expand_to_every_update(self):
        bulletin = self.home / "news.txt"
        bulletin.write_text("nothing actionable")
        with patch.object(staging, "qualify", side_effect=AssertionError):
            message = self.call("respond", "prepare", "--news", bulletin, code=2)
        self.assertIn("advisory IDs", message)

    def test_demo_no_clobber_no_real_home(self):
        with TemporaryDirectory() as tmp:
            other = Path(tmp) / "other"
            result = self.call("respond", "demo", other, "--fail-health")
            self.assertTrue(result["forced_health_failure"])
            self.call("respond", "demo", other, code=2)
            self.assertTrue((other / "simulate-failure").exists())
            self.assertFalse((self.home / "simulate-failure").exists())
