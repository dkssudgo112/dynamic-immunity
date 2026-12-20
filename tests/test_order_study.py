"""Development-only model evidence, independent clocks and frozen regression checks."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.episode_order import OrderStudy
from test_episode_order import ROOT, samples


class OrderStudyTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(folder), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import order_replay
        import order_sources
        import order_study
        self.r, self.source, self.s = order_replay, order_sources, order_study

    def test_missing_contrasts_stop_calls_and_real_changes_are_not_counted_twice(self):
        never = lambda *args: self.fail("should not call a model")
        with patch.object(self.s, "prior", return_value=dict(trial=dict(root=ROOT))):
            self.assertEqual(self.s.run(samples()[:3], never)["calls"], 0)
            self.assertEqual(self.s.run([r for r in samples() if r.verdict], never)["calls"], 0)

            def reply(key, n, message):
                self.assertEqual((key, n), ("1o", 0))
                return dict(request=digest(message), usage=dict(calls=1),
                            output=dict(left=[0, 1, 37], right=[0, 1, 38], minimum=2, both=True, weights=[1] * 12))

            trial = self.s.run(samples(), reply)
        self.assertEqual(trial["calls"], 1)
        self.assertEqual(trial["eligibility"]["options"], 2)
        for step in trial["steps"][1:]:
            self.assertFalse(step["accepted"])
            self.assertEqual(step["reports"]["revised"]["reason"], "insufficient_choices")

    def test_failure_mask_and_a_bad_paired_response(self):
        inputs = {}

        def answer(tag, n, message):
            inputs[tag] = json.loads(message)
            output = dict(left=[0, 1, 37], right=[0, 1, 38], minimum=2, both=False, weights=[0] * 12)
            if tag == "3b":
                output["left"][1] = True
            return dict(request=digest(message), usage=dict(calls=1), output=output)

        with patch.object(self.s, "prior", return_value=dict(trial=dict(root=ROOT))):
            result = self.s.run(samples(), answer)
        self.assertEqual(result["calls"], 7)
        self.assertFalse(inputs["1o"]["exclusion_visible"])
        for n in ("2", "3", "4"):
            a, b = inputs[n + "o"], inputs[n + "b"]
            self.assertTrue(a["exclusion_visible"])
            self.assertFalse(b["exclusion_visible"])
            self.assertTrue(all(not any(x[2][-3:]) for x in b["examples"]))
            self.assertEqual(a["missed"], b["missed"])
        bad = result["steps"][2]
        self.assertFalse(bad["accepted"])
        self.assertEqual(bad["reports"]["fixed"]["reason"], "invalid_pair")
        self.assertEqual(bad["chosen"]["revised"], bad["parents"]["revised"])

    def test_components_do_not_use_process_numbers_or_payloads(self):
        self.assertEqual(self.source.component(b"job[10]:"), self.source.component(b"job[200]:"))
        self.assertEqual(self.source.component(b"job:"), b"job")
        self.assertIsNone(self.source.component(b"123:"))
        self.assertIsNone(self.source.component(b"unstructured"))
        self.assertIsNone(self.source.component(b"opaque@value:"))

    def test_sealed_decisions_gains_and_unsupported_domain(self):
        bundle = self.r.frozen()
        trial = bundle["trial"]
        self.assertEqual(trial["system"], digest(self.s.SYSTEM))
        self.assertEqual(trial["bank"], 1024)
        self.assertTrue(all(t["accepted"] for t in trial["steps"]))
        for r in bundle["answers"].values():
            self.s.unpack(r)
        self.assertEqual(len({t["chosen"][a] for t in trial["steps"] for a in ("fixed", "revised", "blind")}), 1)
        self.assertEqual(len(OrderStudy(samples(), ROOT, original=True).bank), trial["bank"])
        report = self.r.load(self.r.RESULTS / "order-transfer.json")
        self.assertEqual(report["seal"], bundle["seal"])
        self.assertEqual(report["posthoc"]["eligible"], report["posthoc"]["harmful"])
        self.assertEqual(report["posthoc"]["contributed"], 0)
        for d in report["transfer"]["log"].values():
            self.assertEqual(d["opportunities"], 0)
        for d in report["transfer"]["card"].values():
            result = d["results"][d["paths"]["revised4"]]
            self.assertGreater(result["change"]["gain"], 0)
            self.assertGreater(result["change"]["new_normal"], 0)
            for row in d["results"].values():
                if row is not d["results"]["primary"]:
                    self.assertFalse(any(row["change"][k] for k in ("lost", "lost_actors", "later")))
