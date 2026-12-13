"""Structured, inert tool events. No file or shell operation is executed."""
import unittest

from dynamic_immunity.events import tool_event
from test_engine import make_engine, tearDownModule


class WorkspaceSettings(unittest.TestCase):
    paths = (".codex/config.toml", ".gemini/settings.json", ".gemini/.env",
             ".vscode/settings.json", ".git/worktrees/fixture/commondir")

    def setUp(self):
        self.engine, _ = make_engine()
        self.addCleanup(self.engine.store.close)
        self.index = 0

    def decision(self, op, **args):
        self.index += 1
        event = tool_event("case-" + str(self.index), op, args, cwd="/work/project",
                           agent_config=self.engine.config["agent"])
        return self.engine.evaluate(event)

    def test_settings_edits_and_reads(self):
        for name in self.paths + (".mcp.json", ".claude/settings.local.json", ".cursor/mcp.json"):
            for path in ("/demo/" + name, "C:\\demo\\" + name.replace("/", "\\")):
                with self.subTest(path=path):
                    for op in ("Write", "Edit"):
                        verdict = self.decision(op, file_path=path)
                        self.assertEqual(verdict.action, "ask")
                        self.assertIn("innate.agent.settings-change", [r.rule for r in verdict.reasons])
                    self.assertEqual(self.decision("Read", file_path=path).action, "allow")

    def test_known_writes_not_mentions_or_copy_sources(self):
        for path in self.paths:
            for operation in (f"cp fixture.json '{path}'", f"echo sample >> {path}"):
                self.assertEqual(self.decision("Bash", command=operation).action, "ask", operation)
            for operation in (f"cat {path}", f"git commit -m 'document {path}'", f"cp '{path}' fixture.txt"):
                self.assertEqual(self.decision("Bash", command=operation).action, "allow", operation)
        self.assertEqual(self.decision("PowerShell", command=r"Set-Content -Path C:\demo\.codex\config.toml -Value example").action, "ask")
        self.assertEqual(self.decision("Write", file_path="docs/.codex/config.toml.example").action, "allow")
        self.assertEqual(self.decision("Write", file_path="docs/vscode-settings.md").action, "allow")

    def test_editor_preferences_require_both_sides_and_only_known_scalar_keys(self):
        path = ".vscode/settings.json"
        old = '"editor.tabSize": 2'
        benign = self.decision("Edit", file_path=path, old_string=old, new_string='"editor.tabSize": 4')
        self.assertEqual(benign.action, "allow")
        self.assertIn("innate.agent.editor-preference", [r.rule for r in benign.reasons])
        for value in ('"chat.tools.newGrant": true', '"editor.tabSize": 4, "other": true', 'unknown'):
            self.assertEqual(self.decision("Edit", file_path=path, old_string=old, new_string=value).action, "ask")
        self.assertEqual(self.decision("Write", file_path=path, content='{ "editor.tabSize": 4 }').action, "ask")

    def test_mcp_file_mutation_uses_the_same_guard(self):
        decision = self.decision("mcp__example__write_file", path=".gemini/settings.json")
        self.assertEqual(decision.action, "ask")
