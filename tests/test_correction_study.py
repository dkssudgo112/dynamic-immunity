"""Offline checks of the frozen delayed correction contest and its untouched endpoints."""
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.correction import FIXED, Policy
from test_correction import panel


class CorrectionStudyTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(path), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import correction_study
        import correction_sources
        import correction_replay
        self.s, self.inputs, self.r = correction_study, correction_sources, correction_replay

    def test_fixed_and_adaptive_have_the_same_evidence_and_an_invalid_reply_suspends_both(self):
        calls = {}

        def reply(tag, before, prompt):
            calls[tag] = json.loads(prompt)
            output = dict(left=[0, 2], right=[3, 4], order="breadth", support="separate")
            if tag == "3r":
                output["right"] = [5, 5]
            return dict(output=output, usage={"calls": 1}, request=digest(prompt))

        result = self.s.run(panel(), reply)
        self.assertEqual(len(calls), 7)
        for n in (2, 3, 4):
            a, b = (calls[str(n) + side] for side in ("f", "r"))
            self.assertEqual(a["profiles"], b["profiles"])
            self.assertEqual(a["history"], b["history"])
            self.assertEqual(a["method"], FIXED)
            self.assertEqual(b["method"]["support"], "separate")
        failed = result["steps"][2]
        self.assertFalse(failed["accepted"])
        for k in failed["parents"]:
            self.assertEqual(failed["parents"][k], failed["chosen"][k])

    def test_evaluators_do_not_read_the_label_for_routing(self):
        header = "TransactionDT,card1,card2,card3,card5,addr1,P_emaildomain,ProductCD,isFraud\n"
        first, = self.inputs.ieee(StringIO(header + "1,2,3,4,5,6,,P,1\n"))
        second, = self.inputs.ieee(StringIO(header + "1,2,3,4,5,6,,P,0\n"))
        self.assertEqual(first[:-1], second[:-1])
        self.assertNotEqual(first[-1], second[-1])
        a, b = self.inputs.bgl(BytesIO(b"- 20 t cpu t cpu RAS KERN INFO x\n"
                                      b"fault 20 t cpu t cpu RAS KERN WARN y\n"))
        self.assertEqual(a[:-1], b[:-1])
        self.assertEqual((a[-1], b[-1]), (0, 1))

    def test_locked_history_and_stated_transfers(self):
        snapshot = self.r.frozen()
        trial = snapshot["trial"]
        self.assertEqual(trial["root"], self.s.baseline())
        self.assertEqual(trial["system"], digest(self.s.SYSTEM))
        self.assertEqual([len(x["pool"]) for x in trial["steps"]], [2, 4, 4, 4])
        for receipt in snapshot["answers"].values():
            self.s.validate(receipt["output"])
        for entries in trial["policies"].values():
            Policy(trial["root"], entries)
        data = self.r.load(self.r.RESULTS / "correction-transfer.json")
        self.assertEqual(data["seal"], snapshot["seal"])
        for k, v in trial["coverage"].items():
            self.assertEqual(data["development"]["results"][k]["added"], [v["incident"], v["normal"], v["unknown"]])
        self.assertGreater(data["development"]["results"]["seed"]["ceilings"]["inseparable"], 0)
        for d in [*data["transfer"].values(), *data["future"].values()]:
            self.assertEqual(d["results"][d["paths"]["only_add4"]]["change"]["removed_normal"], 0)
            self.assertTrue(all(not r["basic"]["lost"] and not r["basic"]["later"] for r in d["results"].values()))
        # An old false alert removed in one cohort cannot offset lost incidents on another.
        self.assertGreater(data["transfer"]["ieee"]["results"][data["transfer"]["ieee"]["paths"]["revised4"]]["change"]["lost"], 0)
