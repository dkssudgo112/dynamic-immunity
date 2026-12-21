"""Operator commands are parsed only. No command proposed by a fixture ever runs."""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dynamic_immunity import cli, config
from dynamic_immunity.adapters import claude_code
from dynamic_immunity.innate.classify import classify_command
from dynamic_immunity.operator import allows


class HookPolicy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.project = Path(tmp.name).resolve() / "test project"
        self.home = self.project / ".immunity"
        config.init_home(self.home)
        self.child = self.project / "nested"
        self.child.mkdir()

    def decision(self, home):
        payload = dict(hook_event_name="PreToolUse", session_id="local", cwd=str(self.child), tool_name="Read",
                       tool_input={"file_path": "README.md"})
        output = io.StringIO()
        result = claude_code.main(home=home, stdin=io.StringIO(json.dumps(payload)), stdout=output)
        self.assertEqual(result, 0)
        return json.loads(output.getvalue())["hookSpecificOutput"]["permissionDecision"] if output.getvalue() else None

    def test_no_discovery_and_no_implicit_policy_switch(self):
        with patch.dict(os.environ, IMMUNITY_HOME=str(self.home)):
            self.assertIsNone(self.decision(None))
        shadow = self.child / ".immunity"
        config.init_home(shadow, dict(mode="observe"))
        self.assertEqual(self.decision(self.home), "ask")
        self.assertFalse((shadow / "immunity.db").exists())
        with patch.dict(os.environ, IMMUNITY_HOME=""):
            with patch.object(Path, "home", return_value=self.project.parent):
                self.assertEqual(self.decision(None), "ask")

    def test_pin_is_used_and_unreadable_configuration_asks(self):
        with patch.object(claude_code, "main", return_value=0) as main:
            self.assertEqual(cli.main(["--home", str(self.home), "hook"]), 0)
            main.assert_called_once_with(home=str(self.home))
        (self.home / "config.json").write_text("{")
        self.assertEqual(self.decision(self.home), "ask")
        with patch.object(claude_code.Engine, "open", side_effect=SystemExit(2)):
            self.assertEqual(self.decision(self.home), "ask")

    def test_old_install_is_updated_without_duplicating_or_replacing_other_hooks(self):
        settings = self.project / "settings.json"
        claude_code.install(settings, "immunity hook")
        pinned = claude_code.hook_command(self.home)
        for _ in range(2):
            claude_code.install(settings, pinned)
        for groups in json.loads(settings.read_text())["hooks"].values():
            group, = groups
            item, = group["hooks"]
            self.assertEqual(item["command"], pinned)
            self.assertIn("--home", pinned)
            self.assertIn(str(self.home), pinned)

    def test_parse_effective_command_and_check_redirection_independently(self):
        def guarded(text):
            labels = set()
            classify_command(text, labels, set())
            return "guard_tamper" in labels

        for line in ("env immunity init", "sh -c 'immunity init'", "cat manual > .immunity/example",
                     "touch .imm*ty/example", "touch .immun'ity'/example"):
            self.assertTrue(guarded(line), line)
        for line in ("immunity status", "immunity antibody list", "immunity mcp pins", "cat manual > copy"):
            self.assertFalse(guarded(line), line)
        self.assertFalse(allows(["approvals", "--by", "show", "approve", "sample"]))
        self.assertFalse(allows(["--home", "list", "release", "sample"]))
        self.assertTrue(allows(["--home", str(self.home), "approvals", "show", "sample"]))

    def test_agent_dispatch_stops_before_access_to_the_store(self):
        with patch.dict(os.environ, CLAUDECODE="1"), patch.object(cli, "_engine", side_effect=AssertionError), \
                redirect_stderr(io.StringIO()):
            for args in (["release", "sample"], ["antibody", "retire", "sample"],
                         ["approvals", "approve", "sample"], ["init"]):
                self.assertEqual(cli.main(["--home", str(self.home), *args]), 2)
