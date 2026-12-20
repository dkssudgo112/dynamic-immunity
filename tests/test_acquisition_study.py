"""Offline acquisition controls, causal sampling and external replay contracts."""
from io import StringIO
from itertools import product
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from test_acquisition import RULE


def history():
    entries = []
    for n in range(8):
        first = [[3*n + 1, 2, 0], n*3600 + 300, 3, 0, None]
        one = [[3*n + 2, 2, 1], n*3600 + 3600, 4, 1, None]
        two = [[3*n + 3, 2, 0], n*3600 + 3600, 5, 0, None]
        entries.append([n*3600, first, [one, two], 2])
    return dict(key="sample", rounds=entries, end=10*3600, events=24, boundary=14400)


class AcquisitionStudyTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(path), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import acquisition_study
        import acquisition_sources
        import acquisition_replay
        self.s, self.inputs, self.r = acquisition_study, acquisition_sources, acquisition_replay

    def test_posthoc_counts_each_future_line_at_most_once(self):
        for mask in range(512):
            edges = {i: {j for j in range(3) if mask & (1 << (i * 3 + j))} for i in range(3)}
            expected = max(len(set(p) - {None}) for p in product(*(v | {None} for v in edges.values())))
            self.assertEqual(self.r._cardinality(edges), expected)
        a = history()
        for _, _, options, _ in a["rounds"]:
            options[0][3] = 0
            options[1][3:] = [1, [31, 50000, 1]]
        a["rounds"][0][2][0][3] = 1
        b = self.r.ceiling(a, {"alerts": {}})
        self.assertEqual((b["tied"], b["protected_risk"], b["new_alert_possible"], b["distinct_alerts"]),
                         (8, 1, 7, 1))
        self.assertEqual(self.r.ceiling(a, {"alerts": {("sample", 31): [50000, 1]}})["distinct_alerts"], 0)

    def test_unselected_grades_and_unconfirmed_end_do_not_enter_training(self):
        a, b = history(), history()
        for _, _, offers, _ in b["rounds"]:
            offers[1][3] = 1
        self.assertEqual(self.s.paired([a], RULE), self.s.paired([b], RULE))
        a["end"] = 7200
        self.assertEqual(len(self.s.paired([a], RULE, training=True)["picked"]), 1)
        self.assertFalse(self.s.preflight([a])["eligible"])
        result = self.s.run([[a], [b]], lambda *_: self.fail("insufficient contrast must stop requests"))
        self.assertEqual(result["calls"], 0)

    def test_feedback_mask_and_both_sides_of_an_invalid_pair(self):
        calls = {}

        def reply(tag, n, prompt):
            calls[tag] = json.loads(prompt)
            obj = {k: v for k, v in RULE.items() if k != "format"}
            if tag == "3b":
                obj["minimum"] = 0
            return dict(request=digest(prompt), usage=dict(calls=1), output=obj)

        r = self.s.run([[history()], [history()]], reply)
        self.assertEqual(r["calls"], 5)
        self.assertEqual(calls["2s"]["domains"], calls["2b"]["domains"])
        self.assertTrue(calls["2s"]["history"][0]["revised"][0]["errors"])
        self.assertIsNone(calls["2b"]["history"][0]["revised"][0]["errors"])
        for step in r["steps"][2:]:
            self.assertFalse(step["accepted"])
            self.assertEqual(step["parents"], step["chosen"])

    def test_transfer_reader_and_score_do_not_route_by_truth(self):
        header = ("Timestamp,From Bank,Account,To Bank,Account,Amount Received,Receiving Currency,"
                  "Amount Paid,Payment Currency,Payment Format,Is Laundering\n")
        row = "2022/09/02 01:55,11,a,44,b,1,T,1,T,item,"
        a, b = self.inputs.transfers(StringIO(header + row + "0\n" + row + "1\n"))
        self.assertEqual(a[:-1], b[:-1])
        self.assertNotEqual(a[-1], b[-1])
        with self.assertRaises(ValueError):
            list(self.inputs.transfers(StringIO(header + row + "2\n")))

    def test_measured_paths_chronology_and_displaced_risks(self):
        bundle = self.r.frozen()
        trial = bundle["trial"]
        self.assertEqual(len(trial["steps"]), 4)
        self.assertEqual(trial["system"], digest(self.s.SYSTEM))
        for step in trial["steps"]:
            fixed = trial["policies"][step["chosen"]["fixed"]]
            revised = trial["policies"][step["chosen"]["revised"]]
            first = trial["policies"][trial["steps"][0]["chosen"]["revised"]]
            for field in ("projection", "detail", "days", "minimum"):
                self.assertEqual(fixed[field], first[field])
            for field in ("weights", "margin"):
                self.assertEqual(fixed[field], revised[field])
        data = self.r.load(self.r.RESULTS / "acquisition-transfer.json")
        self.assertEqual(data["seal"], bundle["seal"])
        for domain in data["transfer"].values():
            all_results = domain["all"]["results"]
            for path, result in all_results.items():
                self.assertEqual(all_results["base"]["reviews"], result["reviews"])
                self.assertEqual(all_results["base"]["protected"], result["protected"])
                parts = [domain[k]["results"][path] for k in ("early", "later", "separate")]
                self.assertEqual(result["reviews"], sum(r["reviews"] for r in parts))
                self.assertEqual(sum(result["grades"]), result["reviews"])
                self.assertEqual(result["followup"]["rows"], sum(result["followup"]["grades"]))
        final = trial["steps"][-1]["chosen"]["revised"]
        network = data["transfer"]["kyoto"]["all"]["results"][final]["change"]
        self.assertGreater(network["primary_gain"], network["primary_lost"])
        self.assertGreater(network["primary_lost"], 0)
        self.assertGreater(network["new_normal"], 0)
        self.assertEqual(data["transfer"]["aml"]["all"]["results"][final]["change"]["changed"], 0)
