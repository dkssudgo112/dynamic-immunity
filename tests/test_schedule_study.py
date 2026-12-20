"""Check the aggregate-only study, offline author protocol and loss accounting."""
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.schedule import MULTISCALE


class ScheduleStudyTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import schedule_replay
        import schedule_sources
        import schedule_study

        self.replay, self.sources, self.study = schedule_replay, schedule_sources, schedule_study

    def test_complete_and_delayed_observations(self):
        rows = [(0, 1, 2, 1, 0), (1, 1, 2, 1, 1), (301, 1, 2, 1, 1), (3900, 2, 2, 3, 2)]
        self.assertEqual(self.study.recording("a", rows, train=True).items, [])
        rows.append((3901, 2, 2, 1, 2))
        dev = self.study.recording("a", rows, train=True)
        self.assertEqual(len(dev.items), 1)
        full = self.study.Study([self.study.recording("b", rows)])
        result = full.evaluate([0] * 16)
        self.assertEqual(result.counts["subjects"], 1)
        self.assertEqual(result.counts["first_window"], 0)
        self.assertEqual(result.counts["seconds"], 599)
        self.assertEqual(result.counts["unknown"], 1)
        self.assertEqual(result.counts["normal"], 1)
        self.assertEqual(result.counts["before_end"], 0)
        self.assertEqual(full.evaluate("native").counts["reviews"], 0)
        self.assertEqual(result.changes(result)["lost_lines"], 0)

    def test_losing_a_subject_despite_preserving_the_total(self):
        old = self.study.Result({1: 1, 2: 1}, {1, 2}, {}, {}, {})
        new = self.study.Result({2: 2, 3: 1}, {2, 3}, {}, {}, {})
        self.assertEqual(new.changes(old), dict(gained=1, lost=1, earlier=0, later=1, lost_lines=1, new_lines=1))

    def test_failure_abstains_and_prior_method_applies_one_round_later(self):
        dev = self.study.Study([self.study.recording("one", [(0, "private_value", 2, 1, 1)])])
        messages = {}
        def author(tag, before, prompt):
            self.assertNotIn("private_value", prompt)
            messages[tag] = json.loads(prompt)
            obj = dict(left=list(MULTISCALE), right=[1] * 16, order=[1] * 14, lesson="duplicate")
            if tag == "3r":
                obj["order"][0] = True
            return dict(request=digest(prompt), usage=dict(calls=1), output=obj)
        trial = self.study.run(dev, author)
        self.assertEqual(messages["2f"]["lesson"], "missed_first")
        self.assertEqual(messages["2r"]["lesson"], "duplicate")
        self.assertEqual(messages["2r"]["history"], messages["2f"]["history"])
        step = trial["steps"][2]
        self.assertFalse(step["accepted"])
        self.assertTrue(all(step["chosen"][k] == v for k, v in step["parents"].items()))
        self.assertEqual(trial["calls"], 7)

    def test_industrial_clock_and_unknown_grade(self):
        header = "Timestamp,Flow Duration,Src IP,Dst IP,Dst Port,Label\n"
        for hour, expected in (("12:00:00 AM", 1), ("12:00:00 PM", 43201), ("01:00:00 PM", 46801)):
            row = f"01/01/1970 {hour},1999999,a,b,3,NORMAL\n"
            event, = self.sources.industry(StringIO(header + row))
            self.assertEqual(event, (expected, "a", "b", 3, 0))
            with self.assertRaises(ValueError):
                list(self.sources.industry(StringIO(header + row.replace("NORMAL", "OTHER"))))

    def test_frozen_comparisons_and_guards(self):
        r = self.replay
        self.assertEqual(r.capacity({"a": [1, 2], "b": [1], "c": [2, 3], "d": [1]}), 3)
        self.assertEqual(r.capacity({}), 0)
        trial = r.read(r.RESULTS / "schedule-study.json")
        r.verify(trial)
        data = r.read(r.RESULTS / "schedule-transfer.json")
        self.assertEqual(r.paths(trial["trial"]), data["paths"])
        self.assertEqual(data["seal"], trial["seal"])
        self.assertEqual(data["paths"]["first"], data["paths"]["revised4"])
        for name, dataset in data["assessments"].items():
            self.assertEqual(dataset["events"], sum(dataset["labels"]))
            for budget in ("all_slots", "old_budget"):
                group = dataset[budget]["results"]
                limit = dataset[budget]["bounds"]["matching_upper_bound"]
                self.assertLessEqual(group["1s1"]["counts"]["subjects"], limit)
                self.assertLessEqual(limit, dataset[budget]["bounds"]["possible_subjects"])
                for code, row in group.items():
                    counts = row["counts"]
                    if code != "native" or budget == "old_budget":
                        self.assertEqual(counts["reviews"], group["multi"]["counts"]["reviews"])
                    self.assertEqual(counts["reviews"], sum(counts[x] for x in ("normal", "incidents", "unknown")))
                    self.assertLessEqual(counts["subjects"], counts["opportunities"])
            if name == "regression":
                old = dataset["old_budget"]["results"]
                self.assertEqual(old["native"]["counts"]["reviews"], 63)
                self.assertEqual(old["native"]["counts"]["incidents"], 3)
                self.assertEqual(old["1s1"]["vs_native"]["lost"], 2)
        trial["trial"]["rules"]["multi"][0] += 1
        with self.assertRaises(ValueError):
            r.verify(trial)
