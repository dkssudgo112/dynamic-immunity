"""Keep the project handoff short enough to read at every restart."""

import unittest
from pathlib import Path


class GoalDocument(unittest.TestCase):
    def test_handoff_size(self):
        text = (Path(__file__).resolve().parents[1] / "GOAL.md").read_text(encoding="utf-8")
        self.assertTrue(text.strip())
        self.assertLessEqual(len(text.splitlines()), 24)
        self.assertLessEqual(len(text), 1200)
