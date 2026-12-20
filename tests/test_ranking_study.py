"""Frozen counterfactuals, independent controls and retrospective bounds."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.control.refinement import Repair, seed
from dynamic_immunity.immune.episode_order import OrderPolicy
from test_refinement import EXT, REJECTED, ROOT, STEP, cases


class RankingStudyTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import ranking_replay
        import ranking_study
        self.study = ranking_study
        self.replay = ranking_replay

    def test_next_period_data_is_unavailable_at_selection_and_hidden_in_blind_arm(self):
        s = self.study
        prior = dict(trial=dict(seed=REJECTED, steps=[dict(methods=dict(revised=STEP))] * 4))
        requests = {}

        def author(tag, n, message):
            requests[tag] = json.loads(message)
            return dict(request=digest(message), usage=dict(calls=1), output=dict(weights=s.STRATEGIES["mixed"]))

        with patch.object(s, "preceding", return_value=prior), patch.object(
                s, "baseline", return_value=(ROOT, EXT)):
            with self.assertRaisesRegex(ValueError, "no distinct decisions"):
                s.run([[]] * 4, author)
            self.assertFalse(requests)
            # The larger group differs on an old feature. Only the other
            # group is mixed, so at least two priorities make distinct choices.
            rows = cases("a")
            for i in (0, 1):
                v = list(rows[i].values)
                v[2] = 1
                rows[i] = replace(rows[i], values=tuple(v))
            rows.append(replace(rows[0], actor=6, line=6))
            simulated = s.train([rows] * 4, author)
            self.assertEqual(simulated["calls"], 7)
            self.assertEqual(requests["1s"]["history"], [])
            self.assertIsNone(requests["2b"]["history"][0]["examples"]["own"]["later"])
            self.assertEqual(requests["2s"]["history"][0]["examples"]["own"]["later"], [2, 2, 0, 0])
            lab = Repair(OrderPolicy(ROOT, EXT), seed(REJECTED), [cases("a")])
            choices = s.examples(lab, (), STEP["observations"])
            self.assertNotIn("later", s.prompt(1, lab, [], choices))
            self.assertIsNone(s.feedback(lab, choices, False)["volume"]["later"])
            self.assertEqual(s.feedback(lab, choices, True)["volume"]["later"][0], 2)
        actual = self.replay.frozen()["trial"]
        self.assertEqual(actual["calls"], 7)
        self.assertEqual(actual["steps"][0]["feedback"], {})
        for step in actual["steps"][1:]:
            for item in step["feedback"]["blind"].values():
                self.assertIsNone(item["later"])
            self.assertIsNotNone(step["feedback"]["seen"]["own"]["later"])
            self.assertEqual(step["methods"]["same_parent"], step["methods"]["fixed"])
            self.assertEqual(step["methods"]["revised"]["observations"], step["methods"]["fixed"]["observations"])

    def test_control_never_learns_from_a_false_positive_despite_higher_volume(self):
        table = {"mixed": dict(later=[100, 91, 1, 0]), "volume": dict(later=[6, 3, 0, 0]),
                 "stable": dict(later=[100, 90, 0, 1])}
        self.assertEqual(self.study.automatic(table), "volume")
        self.assertEqual(self.study.automatic({}), "mixed")

    def test_rank_saturation_and_transfer_bound(self):
        r = self.replay
        study = r.frozen()
        result = r.load(r.RESULTS / "ranking-transfer.json")
        self.assertEqual(result["seal"], study["seal"])
        self.assertEqual([x["capped"]["outcomes"] for x in result["audit"]], [6, 1, 2, 14])
        self.assertEqual([x["exact"]["ties"] for x in result["audit"]], [1] * 4)
        for domain, partitions in result["transfer"].items():
            limits = result["ceiling"][domain]
            for name, test in partitions.items():
                for stage, cap in zip(test["steps"], limits, strict=True):
                    self.assertEqual(stage["paths"]["fixed"], stage["paths"]["revised"])
                    for index in stage["paths"].values():
                        change = test["results"][index]["change"]
                        self.assertFalse(change["lost"] or change["lost_actors"] or change["later"])
                        self.assertLessEqual(test["results"][index]["separated"], cap[name]["possible_mixed"])
        last = result["ceiling"]["separate"][-1]["later"]
        self.assertEqual((last["targets"], last["possible_mixed"], last["clean_mixed"]), (25, 25, 9))
        self.assertEqual(result["ceiling"]["regression"][-1]["later"]["clean_mixed"], 15)
        self.assertEqual(result["ceiling"]["system"][-1]["later"]["possible"], [0, 0, 0])
