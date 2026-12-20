"""Offline CLI handoff through the normal approval worker and local store."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity import cli


class Commands(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "example"

    def call(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch("urllib.request.urlopen", side_effect=AssertionError):
            status = cli.main(["--home", str(self.home), *map(str, args)])
        self.assertEqual(status, code, (out.getvalue(), err.getvalue()))
        if code == 2:
            return err.getvalue()
        return json.loads(out.getvalue().removeprefix("Recorded.\n"))

    def test_two_immediate_approval_commands(self):
        self.call("adapt", "demo", self.home, "--mode", "runtime")
        self.assertFalse((self.home / "project").exists())
        for extra in (3, 2):
            pending = self.call("adapt", "learn", "reports")
            self.assertEqual(self.call("adapt", "scan", "reports")["alerts"], 0)
            self.call("approvals", "approve", pending["approval"], "--by", "synthetic-admin")
            self.assertEqual(self.call("adapt", "scan", "reports")["alerts"], extra)
        result = self.call("adapt", "status", "reports")
        self.assertEqual(len(result["alerts"]), 5)
        self.assertNotIn(str(self.home), str(result))
        self.call("adapt", "withdraw", "reports")
        self.assertEqual(self.call("adapt", "scan", "reports")["state"], "inactive")

    def test_pin_prints_a_private_fragment_without_changing_the_plan(self):
        self.call("adapt", "demo", self.home, "--mode", "source")
        before = (self.home / "config.json").read_bytes()
        args = ("adapt", "pin", "--root", self.home / "project", "--map", "database.bulk=reports.py")
        pin = self.call(*args, "--claude", self.home / "claudecode-results.json")
        self.assertEqual(pin["source"], json.loads(before)["defense_reviews"]["reports"]["source"])
        self.assertEqual(before, (self.home / "config.json").read_bytes())
        self.assertIn("no survey", self.call(*args, "--survey", code=2))
        pending = self.call("adapt", "learn", "reports")
        self.call("approvals", "deny", pending["approval"], "--by", "synthetic-admin")
        self.assertEqual(self.call("adapt", "status", "reports")["last"]["state"], "denied")

    def test_cli_does_not_echo_model_text_or_missing_path(self):
        self.call("adapt", "demo", self.home, "--mode", "source")
        (self.home / "claudecode-results.json").unlink()
        text = self.call("adapt", "learn", "reports", code=2)
        self.assertNotIn(str(self.home), text)
        self.assertNotIn("claudecode-results", text)
