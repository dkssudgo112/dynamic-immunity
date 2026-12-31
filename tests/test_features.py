"""What a new installation starts with, and that the lists in both READMEs say the same as the code."""
import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import cli, config

ROOT = Path(__file__).parents[1]
LISTS = {"README.md": ("On", "Off"), "docs/README.ko.md": ("켜짐", "꺼짐")}


def value(settings, path):
    for part in path.split("."):
        settings = settings[part]
    return settings


def is_on(path, found):
    return found not in (None, False, 0, "", "off", [], {}) and not (path == "agent.headless" and not found)


class NewInstallation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name) / "home"

    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out, patch("dynamic_immunity.operator.agent_session", return_value=False):
            self.assertEqual(cli.main(["--home", str(self.home), *args]), 0)
        return out.getvalue()

    def test_it_starts_with_what_is_safe_to_have_on(self):
        self.assertIn("On from the start", self.run_cli("init", "--no-ai"))
        settings = config.load(self.home)
        self.assertEqual((settings["server"]["owners"]["mode"], settings["experience"]["auto"], settings["feeds"]["kev"]), ("observe", True, True))
        self.assertEqual((settings["agent"]["headless"], settings["patch"], settings["control"]["enabled"]),
                         (False, {"daily": 2, "from_review": True, "versions": True, "test_before_approval": False}, False))
        written = json.loads((self.home / "config.json").read_text())       # where the operator can see it and turn it off
        self.assertEqual(written["server"]["owners"], {"mode": "observe"})

    def test_an_installation_that_exists_keeps_what_it_has(self):
        self.home.mkdir()
        (self.home / "config.json").write_text('{"honeytokens": ["a", "b"], "server": {"tarpit_ms": 7}, "patch": {"daily": 5}, "feeds": {"kev": false}}')
        before = config.load(self.home)
        for command in (("init", "--no-ai"), ("status", "--json")):
            self.run_cli(*command)
        after = config.load(self.home)
        for path in ("server.owners.mode", "experience.auto", "feeds.kev", "learning.contain_while_observing", "agent.mcp_require_pin"):
            self.assertEqual(value(after, path), value(before, path), path)
        self.run_cli("init", "--no-ai", "--recommended")
        after = config.load(self.home)
        self.assertEqual((after["server"]["owners"]["mode"], after["experience"]["auto"], after["server"]["tarpit_ms"], after["honeytokens"]), ("observe", True, 7, ["a", "b"]))
        self.assertEqual((after["patch"]["daily"], after["patch"]["versions"], after["feeds"]["kev"]), (5, True, False))      # what the operator set stays

    def test_what_the_operator_says_comes_first(self):
        config.new_home(self.home, {"server": {"owners": {"mode": "enforce"}}, "experience": {"auto": False}})
        settings = config.load(self.home)
        self.assertEqual((settings["server"]["owners"]["mode"], settings["experience"]["auto"], settings["server"]["recent_context_seconds"]), ("enforce", False, 900))


class Lists(unittest.TestCase):
    """A row is: | feature | what it does | On or Off, maybe with a condition | `the.setting` or how to turn it on |"""

    def rows(self, file):
        text = (ROOT / file).read_text(encoding="utf-8")
        part = text[text.index("<!-- features -->"):text.index("<!-- /features -->")]
        for line in part.splitlines():
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if line.startswith("|") and len(cells) == 4 and (path := re.match(r"`([a-z_]+(?:\.[a-z_]+)+)`", cells[3])):
                yield path[1], cells[2]

    def test_both_lists_say_what_a_new_installation_does(self):
        settings = config._merge(json.loads(json.dumps(config.DEFAULTS)), json.loads(json.dumps(config.NEW_HOME)))
        listed = {}
        for file, (on, off) in LISTS.items():
            listed[file] = dict(self.rows(file))
            for path, says in listed[file].items():
                try:
                    found = value(settings, path)
                except KeyError:
                    found = {"patch.source": "", "outbox.review_ai": False}[path]     # read with .get, off without a word
                self.assertTrue(says.startswith(on if is_on(path, found) else off), (file, path, found, says))
        self.assertEqual(*(set(paths) for paths in listed.values()))
        self.assertGreater(len(listed["README.md"]), 20)

    def test_nothing_that_starts_on_is_missing(self):
        def paths(node, start=""):
            for key, one in node.items():
                yield from paths(one, start + key + ".") if isinstance(one, dict) else [start + key]
        self.assertLessEqual(set(paths(config.NEW_HOME)), {path for path, _ in self.rows("README.md")})


if __name__ == "__main__":
    unittest.main()
