"""Keep the project handoff short enough to read at every restart."""

import hashlib
import unittest
from pathlib import Path


class GoalDocument(unittest.TestCase):
    # Only an explicit change of the user's objective should move this pin.
    # Day-to-day evidence belongs in PROGRESS.md.
    def test_research_results_cannot_replace_the_objective(self):
        goal = (Path(__file__).resolve().parents[1] / "GOAL.md").read_text(encoding="utf-8")
        self.assertEqual(
            hashlib.sha256(goal.encode()).hexdigest(),
            "3640af9e2dcdfc3d20e8cba63d9adcbe73255afc1002dd72607876149fde1075",
        )

    def test_first_commit_is_the_start_of_each_review(self):
        root = Path(__file__).resolve().parents[1]
        goal = (root / "GOAL.md").read_text(encoding="utf-8")
        instructions = (root / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("dfa8289..HEAD", instructions)
        self.assertIn("--reverse --first-parent", instructions)
        self.assertIn("dfa8289", goal)
        self.assertIn("8bd588b", goal)
        self.assertIn("PROGRESS.md", goal)

    def test_handoff_size(self):
        for name in ("GOAL.md", "PROGRESS.md"):
            with self.subTest(name=name):
                text = (Path(__file__).resolve().parents[1] / name).read_text(encoding="utf-8")
                self.assertTrue(text.strip())
                self.assertLessEqual(len(text.splitlines()), 24)
                self.assertLessEqual(len(text), 1200)
