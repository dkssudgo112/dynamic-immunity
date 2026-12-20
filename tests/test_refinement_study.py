"""A narrower alarm is judged separately from the choice to admit it."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.control.refinement import seed, validate
from test_refinement import EXT, REJECTED, ROOT, STEP, cases


class RefinementStudyTests(unittest.TestCase):
    def setUp(self):
        folder = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(folder), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import refinement_replay
        import refinement_study
        import refinement_sources
        self.r, self.s, self.source = refinement_replay, refinement_study, refinement_sources
        self.groups = [[SimpleNamespace(cases=cases(k))] for k in "abcd"]

    def test_receipt_preserves_scalar_score_without_bypassing_review(self):
        raw = dict(STEP, observations=list(reversed(STEP["observations"])), rank="def rank(counts):\n return counts[0]")
        before = json.dumps(raw)
        cleaned = self.s.normalize(raw)
        self.assertEqual(json.dumps(raw), before)
        self.assertEqual(cleaned["observations"], STEP["observations"])
        f = validate(cleaned, seed(REJECTED))
        self.assertEqual(f.run([17] * 12).value, [17])
        for code in ("def rank(counts):\n return sum(counts)", "def rank(counts):\n return [1, 2]"):
            with self.assertRaises(ValueError):
                validate(self.s.normalize(dict(raw, rank=code)), seed(REJECTED))

    def test_receipts_share_only_first_call_and_errors_are_masked(self):
        prompts = {}

        def author(tag, n, text):
            prompts[tag] = json.loads(text)
            return dict(request=digest(text), usage=dict(calls=1), output=STEP)

        with patch.object(self.s, "baseline", return_value=(ROOT, EXT)), patch.object(
                self.s, "original", return_value=seed(REJECTED)):
            result = self.s.run(self.groups, author)
        self.assertEqual(len(prompts), 7)
        self.assertNotIn("2s", prompts["1s"])
        self.assertIsNone(prompts["2b"]["update"]["revised"]["failures"])
        self.assertEqual(prompts["2s"]["update"]["revised"]["failures"]["missed"], 2)
        self.assertEqual([s["paths"]["fixed"] for s in result["steps"]],
                         [s["paths"]["revised"] for s in result["steps"]])
        self.assertEqual(result["calls"], 7)

    def test_without_evidence_do_not_pay_or_select(self):
        with patch.object(self.s, "baseline", return_value=(ROOT, EXT)), patch.object(
                self.s, "original", return_value=seed(REJECTED)):
            result = self.s.run([[]] * 4, lambda *args: self.fail("unexpected call"))
        self.assertEqual(result["calls"], 0)
        self.assertFalse(result["steps"])
        self.assertIsNone(self.s.local_seed([]))

    def test_batched_input_matches_small_single_clock(self):
        events = [(i * 37, i % 4, i % 7, None if i % 3 else i % 5, int(i % 5 != 0)) for i in range(700)]
        expected = self.source.collect("kyoto3", events, False, witness=self.source.OrderWitness)
        actual = self.source.batched("kyoto3", iter(events), self.source.Counter(r[0] for r in events))
        self.assertEqual(expected, actual)

    def test_full_source_commitments_and_no_reselection(self):
        frozen = self.r.frozen()
        trial = frozen["trial"]
        transfer = self.r.load(self.r.RESULTS / "refinement-transfer.json")
        self.assertEqual(transfer["seal"], frozen["seal"])
        self.assertEqual((len(trial["steps"]), trial["calls"]), (4, 7))
        start = trial["steps"][0]["paths"]["revised"]["summary"]
        self.assertEqual((start["grades"], start["indistinguishable"]), ([734, 3, 0], 36))
        self.assertEqual(trial["steps"][-1]["paths"]["revised"]["summary"]["retained"], 1924)
        for name, groups in transfer["transfer"].items():
            for key, sample in groups.items():
                for step in sample["steps"]:
                    row = sample["results"][step["paths"]["revised"]]
                    self.assertEqual(step["paths"]["fixed"], step["paths"]["revised"])
                    for field in ("lost", "lost_actors", "later"):
                        self.assertFalse(row["change"][field])
                if name == "regression" and key == "later":
                    self.assertEqual((row["separated"], row["change"]["new_normal"]), (15, 1))
                if name == "separate":
                    self.assertEqual(sample["candidate"][1], 0)
                if name == "system":
                    self.assertEqual(step["paths"]["revised"], "base")
