"""Independent inputs, delayed assessment and counterfactual checks."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest


class StudyTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import hourly_replay
        import hourly_study
        self.r, self.s = hourly_replay, hourly_study

    def test_full_hour_delay_and_unselected_grades(self):
        rows = [(0, 1, 1, 1, 1), (1, 2, 1, 1, 2), (3900, 1, 1, 1, 0), (3901, 1, 1, 1, 1), (7200, 1, 1, 1, 0)]
        self.assertFalse(self.s.Recording("a", rows, train=True).blocks)
        rows.append((7201, 1, 1, 1, 0))
        record = self.s.Recording("a", rows, train=True)
        self.assertEqual(len(record.blocks), 1)
        result = self.s.evaluate([record], [])
        self.assertEqual(result.counts["unknown"], 1)
        self.assertEqual(result.counts["warning_tp"], 1)
        self.assertEqual(result.counts["warning_fp"], 0)
        self.assertEqual(result.alerts, {("a", 4)})
        other = self.s.Recording("a", [(t, a, b, c, 0) for t, a, b, c, _ in rows], train=True)
        self.assertEqual(self.s.evaluate([other], []).picks, result.picks)
        self.assertFalse(self.s.evaluate([other], []).alerts)

    def test_every_hour_has_a_locked_early_review_and_a_common_budget(self):
        rows = [(0, 1, 1, 1, 1), (1, 1, 1, 1, 0), (2, 2, 1, 1, 1), (7300, 1, 1, 1, 1)]
        record = self.s.Recording("s", rows)
        anchor = self.s.evaluate([record], "anchor")
        self.assertEqual(anchor.counts["reviews"], 2)
        for path in ("sample", "rotation", [], [dict(gate=[-1]*6, weights=[4]*20, threshold=1, until=1)]):
            result = self.s.evaluate([record], path)
            self.assertEqual(result.counts["reviews"], 3)
            self.assertTrue(anchor.picks.items() <= result.picks.items())

    def test_disallow_displacement_even_if_net_positive(self):
        prior, candidate = self.s.Outcome(), self.s.Outcome()
        prior.hits.add(("a", 1))
        candidate.hits.update([("a", 2), ("a", 3)])
        prior.warning_hits.add(("a", 6))
        candidate.first["a", 1] = 3600
        metrics, losses = self.s.compare(candidate, prior)
        self.assertGreater(metrics[0], 0)
        self.assertEqual(losses, [0, 1, 0, 1, 0, 0, 0, 0])

    def test_next_method_and_abstention(self):
        dev = [self.s.Recording("local", [(0, "private_source", 1, 2, 1), (12, "other", 2, 1, 0)])]
        prompts = {}

        def author(tag, before, prompt):
            self.assertNotIn("private_source", prompt)
            prompts[tag] = json.loads(prompt)
            obj = dict(left=self.s.rule([2]*20, 4, 0), right=self.s.rule([3]*20, 5, 2),
                       split=[1, 1] if tag == "3r" else [4, 5], order=[2]*14, focus="fast")
            return dict(request=digest(prompt), output=obj, usage=dict(calls=1))

        result = self.s.run(dev, author)
        self.assertEqual(prompts["2r"]["method"]["split"], [4, 5])
        self.assertEqual(prompts["2f"]["method"]["split"], [0, 1])
        self.assertEqual(prompts["2f"]["profiles"], prompts["2r"]["profiles"])
        step = result["steps"][2]
        self.assertFalse(step["accepted"])
        self.assertEqual(step["parents"]["fixed"], step["chosen"]["fixed"])
        self.assertEqual(result["calls"], 7)

    def test_sealed_results_and_time_partition_effect(self):
        data = self.r.frozen()
        outputs = self.r.load(self.r.RESULTS / "hourly-transfer.json")
        self.assertEqual(data["seal"], outputs["seal"])
        trial = data["trial"]
        for step in trial["steps"][1:]:
            self.assertTrue(step["accepted"])
            for name in ("fixed", "nonai", "revised"):
                if step["chosen"][name] != step["parents"][name]:
                    selected, = [row for row in step["audit"][name] if row[0] == step["chosen"][name]]
                    self.assertFalse(any(selected[2]))
        final = trial["steps"][-1]["chosen"]
        self.assertNotEqual(final["revised"], final["fixed"])
        self.assertEqual(final["fixed_split"], final["fixed"])
        self.assertEqual(final["fixed_order"], final["revised"])
        for name in ("payments", "regression"):
            group = outputs[name]["results"]
            for k, item in group.items():
                counts = item["counts"]
                self.assertEqual(sum(counts[m] for m in ("normal", "incidents", "unknown")), counts["reviews"])
                self.assertEqual(item["vs_anchor"]["warning_loss"], 0)
                self.assertEqual(item["vs_anchor"]["lost_lines"], 0)
                if k != "anchor":
                    self.assertEqual(counts["reviews"], group["multi"]["counts"]["reviews"])
        self.assertEqual(outputs["hikari"], "missing_event_timestamps")
