"""The scored records cannot supply feedback or select rules."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from test_rehearsal import ROOT, rows, STEP


class ReplayStudyTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(folder), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import rehearsal_replay
        import rehearsal_study
        self.r, self.s = rehearsal_replay, rehearsal_study
        self.domains = [([SimpleNamespace(cases=rows())], [SimpleNamespace(cases=rows(100))]), ([], [])]

    def test_live_calls_require_a_choice_and_skip_uninformative_domain(self):
        with patch.object(self.s, "baseline", return_value=(ROOT, [])):
            self.assertEqual(self.s.run([([], [])] * 2, lambda *_: self.fail())["calls"], 0)
            seen = {}

            def author(tag, i, text):
                seen[tag] = json.loads(text)
                return dict(request=digest(text), usage=dict(calls=1), output=STEP)

            result = self.s.run(self.domains, author)
        self.assertEqual(result["calls"], 7)
        self.assertFalse(result["inputs"][1]["active"])
        self.assertIsNone(seen["2b"]["history"][0]["revised"][0]["errors"])
        self.assertEqual(seen["2s"]["history"][0]["revised"][0]["errors"], [0, 0, 0])
        for step in result["steps"]:
            self.assertFalse(step["results"][1]["revised"]["attempted"])
            self.assertEqual(step["results"][0]["fixed"], step["results"][0]["same_parent"])

    def test_invalid_proposal_closes_the_pair(self):
        def author(tag, i, text):
            bad = dict(STEP, features=[37, 37])
            return dict(request=digest(text), usage=dict(calls=1), output=bad if tag == "2s" else STEP)

        with patch.object(self.s, "baseline", return_value=(ROOT, [])):
            result = self.s.run(self.domains, author)
        self.assertEqual((result["calls"], len(result["steps"])), (3, 1))

    def test_frozen_evidence_does_not_count_unreachable_or_previously_alerted_cases(self):
        trial = self.r.frozen()["trial"]
        self.assertEqual(trial["calls"], 7)
        data = self.r.load(self.r.RESULTS / "rehearsal-transfer.json")
        self.assertEqual(data["seal"], self.r.SEAL)
        self.assertEqual(trial["inputs"][0]["anchors"], 6)
        self.assertFalse(trial["inputs"][1]["active"])
        kyoto = data["transfer"]["kyoto"]
        for name, group in kyoto.items():
            steps, reports = group["steps"], group["results"]
            self.assertEqual(len(steps), 4)
            self.assertEqual(group["diagnostic"]["reachable_upper_bound"], 0)
            for step in steps:
                route = step["paths"]
                self.assertEqual(route["fixed"], route["revised"])
                self.assertEqual(route["same_parent"], route["revised"])
                revised = reports[route["revised"]]
                self.assertEqual(revised["separated"], 0)
                for k in ("lost", "new_normal", "new_unknown", "lost_actors", "later"):
                    self.assertEqual(revised["change"][k], 0)
            self.assertEqual(revised["change"]["gain"], 17 if name == "later" else 1)
        self.assertEqual(kyoto["later"]["separated"], 65)
        self.assertEqual(kyoto["reserved"]["remaining"][1], 0)

    def test_saved_responses_are_bound_to_the_exact_prompt(self):
        with patch.object(self.s, "baseline", return_value=(ROOT, [])), self.assertRaises(ValueError):
            self.s.run(self.domains, lambda *a: dict(request="wrong", usage=dict(calls=1), output=STEP))
