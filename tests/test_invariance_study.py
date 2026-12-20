"""Separate held-out decisions from adaptive context selection and hindsight."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from test_invariance import EXT, ROOT, batch


class ContextStudyTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(folder), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import invariance_replay
        import invariance_study
        self.r, self.s = invariance_replay, invariance_study
        self.domains = [([SimpleNamespace(cases=batch("a"))], [SimpleNamespace(cases=batch("b"))]), ([], [])]

    def test_no_distinct_future_decisions_no_call(self):
        with patch.object(self.s, "baseline", return_value=(ROOT, EXT)):
            result = self.s.run(self.domains, lambda *_: self.fail("a single outcome cannot compare two choices"))
            self.assertEqual(result["calls"], 0)

    def test_blind_response_cannot_read_error_fields_and_bad_pair_stops(self):
        requests = {}

        def reply(tag, calls, value):
            requests[tag] = json.loads(value)
            output = dict(A=[37, 38], B=[37], drop=[16, 32, 48], minimum=2, rank="contrasts")
            if tag == "3s":
                output["minimum"] = False
            return dict(request=digest(value), usage=dict(calls=1), output=output)

        from dataclasses import replace
        for phase in self.domains[0]:
            data = phase[0].cases
            for row in data[:2]:
                v = list(row.values)
                v[37], v[38], v[39] = 0, 1, 1
                data.append(replace(row, values=tuple(v), actor=10 + row.actor, line=row.line + 5))
            v = list(data[2].values)
            v[38] = 0
            data[2] = replace(data[2], values=tuple(v))
        with patch.object(self.s, "baseline", return_value=(ROOT, EXT)), patch.object(self.s, "PROBES", [[37, 38]]):
            result = self.s.run(self.domains, reply)
        self.assertEqual((result["calls"], len(result["steps"])), (5, 2))
        self.assertIsNone(requests["2b"]["history"][0]["revised"][0]["errors"])
        self.assertIn("mixed_missed", requests["2s"]["history"][0]["revised"][0]["errors"])
        self.assertNotIn("confirmation", json.dumps(requests))

    def test_shared_observation_changes_no_other_fixed_parameter(self):
        first = dict(A=[33], B=[52], minimum=3, rank="actors", drop=[48, 52, 255])
        current = dict(A=[40], B=[37], minimum=2, rank="volume", drop=[12, 20, 30])
        got = self.s.arms(first, current, current, "A", ([45], [16, 32, 48]))
        self.assertEqual(got["same_parent"], got["fixed"])
        self.assertEqual(got["fixed"]["detail"], got["revised"]["detail"])
        for key in ("minimum", "drop", "rank"):
            self.assertEqual(got["fixed"][key], first[key])
            self.assertEqual(got["revised"][key], current[key])

    def test_frozen_trial_exposes_negative_results(self):
        b = self.r.frozen()
        data = self.r.load(self.r.RESULTS / "invariance-transfer.json")
        self.assertEqual(b["seal"], data["seal"])
        self.assertEqual((b["trial"]["space"], b["trial"]["calls"]), ([6, 2], 7))
        self.assertEqual(data["attribution"]["regression"]["targets"], 65)
        self.assertEqual(data["attribution"]["regression"]["clean"], 1)
        for name, groups in data["transfer"].items():
            for subset, group in groups.items():
                for step in group["steps"]:
                    result = group["results"][step["paths"]["revised"]]
                    delta = result["change"]
                    self.assertFalse(delta["lost"] or delta["later"] or delta["lost_actors"])
                if name == "card":
                    self.assertEqual(group["opportunities"], 0)
                if name == "regression" and subset == "later":
                    self.assertEqual((result["separated"], delta["new_normal"]), (21, 1))
                if name == "kyoto":
                    self.assertEqual((delta["gain"], result["separated"]), (56 if subset == "later" else 11, 0))
