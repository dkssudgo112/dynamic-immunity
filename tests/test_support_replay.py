"""Schema, timestamp and source integrity checks for the offline comparison."""
from io import BytesIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


class SupportReplay(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for context in [patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)]:
            context.start()
            self.addCleanup(context.stop)
        import support_sources as inputs
        import support_replay as verify

        self.inputs, self.verify = inputs, verify
        self.header = ",".join(inputs.COLUMNS).encode() + b"\n"

    def test_project_connection_rows_with_exact_end_time(self):
        data = (b"1.000001,s,d,2,tcp,0.999999,1,1,8,4,0,conn\n"
                b"-,,,,,,,,,,,dns\n"
                b"2.3,c,d,42,udp,,2,0,129,0,,conn\n")
        records = list(self.inputs.sfc_rows(BytesIO(self.header + data)))
        self.assertEqual(records, [(2, "s", "d", 2, "tcp", 2, 12, 8, 999, 0),
                                   (2, "c", "d", 42, "udp", 2, 129, 129, 0, 2)])

    def test_ambiguous_or_malformed_connection_fails(self):
        for bad in [b"1,s,d,3,tcp,1,2,1,1,1,9,conn\n", b"2,s,d,2,tcp,-1,1,1,2,1,0,conn\n",
                    b"1,s,d,2,udp,0.1,2.1,0,0,0,1,conn\n", b"1,s\n"]:
            with self.assertRaises(ValueError):
                list(self.inputs.sfc_rows(BytesIO(self.header + bad)))

    def test_day_boundary_starts_a_new_history_and_preserves_tie_order(self):
        rows = [(86399, 0), (86400, 1), (86400, 2), (260000, 3)]
        self.assertEqual([(k, list(g)) for k, g in self.inputs.daily(iter(rows))],
                         [("sfc1", rows[:1]), ("sfc2", rows[1:3]), ("sfc4", rows[3:])])

    def test_only_direct_aliases_to_complete_reports(self):
        self.assertRaises(ValueError, self.verify.expand, {"arms": {"left": "right", "right": "left"}})
        self.assertRaises(ValueError, self.verify.expand, {"arms": {"left": "unknown"}})
        arms = self.verify.expand({"arms": {"one": {"alerts": 2}, "two": "one"}})["arms"]
        self.assertEqual(arms["one"], arms["two"])

    def test_public_trial_is_bound_to_the_same_choices_as_both_cohorts(self):
        trial = self.verify.load(self.verify.STUDY)
        scores = self.verify.load(self.verify.TRANSFER)
        self.assertEqual(self.verify.digest(trial["seal"]), scores["seal"])
        self.assertEqual(self.verify.digest(trial["trial"]), trial["seal"]["study"])
        self.assertEqual(len(scores["earlier"]), 27)
        self.assertEqual(sum(r["flows"] for r in scores["records"].values()), 26531022)
        for source in ("earlier", "records"):
            for record in scores[source].values():
                result = self.verify.expand(record)
                self.assertTrue(set(trial["seal"]["policies"]).issubset(result["arms"]))
                for side in ("fixed", "blind", "revised", "nonai"):
                    self.assertEqual(result["arms"][side], result["arms"][side + "4"])
                    self.assertEqual(result["arms"][side]["alerts"], sum(result["arms"][side]["events"]))
                    for n in range(2, 5):
                        pair = side + str(n) + "-" + side + str(n - 1)
                        self.assertEqual(result["contrasts"][pair][1], [0, 0, 0])
