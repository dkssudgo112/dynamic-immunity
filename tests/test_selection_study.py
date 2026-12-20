"""Reproducible pairs, frozen decisions and routing without outcome leakage."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.correction import Policy
from test_selection import BANK, ROOT, examples, method


class SelectionStudyTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for change in (patch.object(sys, "path", [str(path), *sys.path]), patch.dict(sys.modules)):
            change.start()
            self.addCleanup(change.stop)
        import selection_replay
        import selection_sources
        import selection_study
        self.r, self.inputs, self.s = selection_replay, selection_sources, selection_study

    def test_paid_calls_stop_when_no_distinct_choices_remain(self):
        requests = []

        def reply(tag, before, prompt):
            requests.append(tag)
            return dict(request=digest(prompt), usage=dict(calls=1), output=dict(method(), votes=[0]))

        with patch.object(self.s, "proposals", return_value=(ROOT, BANK)):
            trial = self.s.run(examples(), reply)
        self.assertEqual(requests, ["1s"])
        self.assertEqual(trial["calls"], 1)
        self.assertEqual(trial["steps"][-1]["audit"]["fixed"]["reason"], "insufficient_choices")

    def test_hidden_history_and_bad_pair_never_advance_one_side_alone(self):
        requests = {}

        def reply(tag, before, prompt):
            requests[tag] = json.loads(prompt)
            output = dict(method(10), votes=[0, 0] if tag == "3b" else [0])
            output["weights"] = [0] * 16
            return dict(request=digest(prompt), usage=dict(calls=1), output=output)

        with patch.object(self.s, "proposals", return_value=(ROOT, BANK)):
            trial = self.s.run(examples(), reply)
        self.assertEqual(trial["calls"], 7)
        for g in range(2, 5):
            seen, blind = (requests[str(g) + arm] for arm in ("s", "b"))
            self.assertEqual(seen["visible_length"], (12, 15, 16)[g - 2])
            self.assertEqual(blind["visible_length"], 11)
            self.assertTrue(all(v[11:] == [0] * 5 for _, v, _ in blind["menu"]))
        self.assertFalse(trial["steps"][2]["accepted"])
        for k, name in trial["steps"][2]["parents"].items():
            self.assertEqual(trial["steps"][2]["chosen"][k], name)

    def test_ties_do_not_read_grades_and_missing_host_rows_are_counted(self):
        raw = ("120.125", None, "a", "b", 1, "event")
        self.assertEqual(self.inputs.compact((*raw, "False"))[:-1], self.inputs.compact((*raw, "True"))[:-1])
        self.assertIsNone(self.inputs.compact((*raw, "Duplicate")))
        self.assertEqual(self.inputs.compact((*raw, "other"))[-1], 2)
        with self.assertRaises(ValueError):
            self.inputs.compact(("nan", *raw[1:], "True"))
        with TemporaryDirectory() as folder:
            path = Path(folder) / "test.csv"
            path.write_text("syslog-ts,syslog-src_ip_zeek,syslog-dest_ip_zeek,syslog-facility,syslog-uid,label_binary\n"
                            ",,,,,False\n100,a,b,x,id,False\n100,a,b,x,id,True\n120,a,b,x,id2,Duplicate\n")
            info = dict(name=path.name, bytes=path.stat().st_size, sha256=self.inputs.sha256(path.read_bytes()).hexdigest())
            with patch.object(self.inputs, "load", return_value=dict(host=[info])):
                groups, stats = self.inputs.transfer(Path(folder), "host")
            self.assertEqual(stats, dict(rows=4, duplicates=1, conflicts=2, missing_host=[1, 0, 0], grades=[0, 0, 2]))
            self.assertEqual(sum(g.events for g in groups), 2)

    def test_sealed_comparisons_keep_all_primary_warnings_and_diagnose_zero_transfer(self):
        bundle = self.r.frozen()
        trial = bundle["trial"]
        self.assertEqual(trial["system"], digest(self.s.SYSTEM))
        self.assertEqual(set(bundle["answers"]), {"1s", "2s", "2b", "3s", "3b", "4s", "4b"})
        for receipt in bundle["answers"].values():
            self.s.unpack(receipt, set(range(trial["summary"]["conditions"])))
        for edits in trial["policies"].values():
            Policy(trial["root"], edits)
        data = self.r.load(self.r.RESULTS / "selection-transfer.json")
        self.assertEqual(data["seal"], bundle["seal"])
        for k, v in trial["coverage"].items():
            self.assertEqual(data["development"]["results"][k]["added"], [v["incident"], v["normal"], v["unknown"]])
        step = trial["steps"][2]["chosen"]
        self.assertEqual(step["fixed_order"], step["same_parent"])
        self.assertNotEqual(step["fixed_order"], step["revised"])
        for name, report in data["transfer"].items():
            info = data["inputs"][name]
            self.assertEqual(info["rows"], report["events"] + info["duplicates"] + sum(info["missing_host"]))
            self.assertEqual(report["grades"][1:], [0, 0])
            for result in report["results"].values():
                self.assertEqual(result["added"], [0] * 3)
                self.assertEqual(result["basic"]["lost"] + result["basic"]["later"], 0)
        self.assertEqual([data["posthoc"][k]["options"] for k in ("host", "network")], [1, 0])
        self.assertGreater(data["posthoc"]["ieee"]["host_overlap"][1], 0)
        for name in ("host", "network"):
            self.assertEqual(data["posthoc"][name]["jointly_safe_active"], 0)
        self.assertTrue(all(x["output"]["minimum"] > data["posthoc"]["host"]["replications"]
                            for x in bundle["answers"].values()))
