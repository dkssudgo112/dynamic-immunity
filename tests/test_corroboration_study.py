"""Guard the evidence unit, chronology, source split and locked real model choices."""
from io import StringIO
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.corroboration import (
    Contrasts, Example, FIXED, Study, fit, mask, project,
)


def example(source, actor, i, late, value=1, y=1):
    return Example(source, i, actor, i * 3600, 0, (value, 0, 1, 1) + (0,) * 16, y, late)


class SupportTests(unittest.TestCase):
    def test_must_have_distinct_actors_both_periods_and_uncovered_views(self):
        a, b = example("a", 1, 1, False), example("b", 1, 2, True)
        for cases in ([a], [a, example("a", 1, 2, True)], [a, example("b", 1, 3, False)]):
            self.assertEqual(fit(cases, [0], "all", set())[0], [])
        self.assertEqual(fit([a, b], [0], "all", set())[:2], ([1], 2))
        cells, _, _ = fit([a, b], [0], "all", {(1, 0), (1, 1)})
        self.assertFalse(cells)
        for y in (0, 2):
            c = example("c", 2, 3, True, y=y)
            self.assertEqual(fit([a, b, c], [0], "all", set())[0], [])

    def test_masked_negatives_keep_their_veto(self):
        rows = [example("a", 1, 1, False), example("a", 2, 2, True), example("b", 1, 3, False, 0, 0)]
        self.assertEqual(project(mask(rows[0].values), [2, 3, 4, 12]), 4)
        self.assertEqual(fit(rows, [2, 4], "all", set())[0], [])
        self.assertEqual(fit(rows, [0, 2, 4], "observed", set())[0], [3])

    def test_temporal_regression_blocks_an_otherwise_safe_cell(self):
        rows = [example("a", 1, 1, False), example("a", 2, 2, False), example("a", 3, 3, True, 1, 0),
                example("b", 1, 4, False, 0), example("b", 2, 5, True, 0)]
        chosen, report = Study(rows).select("base", {"r": [0, 1]}, FIXED)
        self.assertEqual(chosen, "base")
        self.assertEqual(report[0]["cells"], [0])
        self.assertEqual(report[0]["future_errors"], 1)
        self.assertFalse(report[0]["eligible"])

    def test_conflicts_only_count_groups_with_both_known_grades(self):
        d = Contrasts()
        for key, y in [(1, 1), (1, 0), (1, 0), (2, 2), (2, 1), (3, 1)]:
            d.add(key, y)
        self.assertEqual(d.report(), dict(groups=3, mixed=1, incidents=1, normals=2, unknown=1))


class CorroborationReplayTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import corroboration_replay
        import corroboration_sources
        import corroboration_study
        self.r, self.s, self.study = corroboration_replay, corroboration_sources, corroboration_study

    def test_only_unprotected_events_can_trigger_additions(self):
        rows = [(1, "a", "p", None, 1), (3900, "a", "p", None, 0), (3901, "a", "p", None, 1),
                (3902, "a", "p", None, 0), (3903, "a", "p", None, 1)]
        one = self.s.collect("a", rows)
        self.assertEqual(one.warnings, {3: 1})
        self.assertEqual([row.line for row in one.cases], [4])
        self.assertEqual(one.cases[0].values[4], 1)
        two = self.s.collect("a", [(*r[:4], 1) if j == 3 else r for j, r in enumerate(rows)])
        self.assertEqual(one.cases[0].values, two.cases[0].values)
        self.assertEqual(one.picks, two.picks)
        self.assertEqual(one.warnings, two.warnings)
        self.assertEqual(self.s.collect("a", rows + [(7502, "b", "p", None, 0)], True).pending, 1)

    def test_fixed_and_revised_see_the_same_past_and_failure_pauses_both(self):
        rows = [example("private_key", 1, 1, False), example("b", 1, 2, True)]
        requests = {}

        def author(tag, before, prompt):
            self.assertNotIn("private_key", prompt)
            import json
            requests[tag] = json.loads(prompt)
            obj = dict(left=[0, 1], right=[3, 4], order=[0]*15, support="history", focus="no_prior")
            if tag == "3r":
                obj["left"] = [0, 0]
            return dict(request=digest(prompt), output=obj, usage=dict(calls=1))

        trial = self.study.run(rows, author)
        self.assertEqual(requests["2f"]["history"], requests["2r"]["history"])
        self.assertEqual(requests["2f"]["profiles"], requests["2r"]["profiles"])
        self.assertEqual(requests["2r"]["method"]["support"], "history")
        self.assertEqual(requests["2f"]["method"]["support"], "all")
        self.assertFalse(trial["steps"][2]["accepted"])
        for key in ("fixed", "revised", "nonai"):
            self.assertEqual(trial["steps"][2]["chosen"][key], trial["steps"][2]["parents"][key])

    def test_conversions_exclude_grades_from_time_and_identity(self):
        columns = "SourceIP,DestinationIP,SourcePort,DestinationPort,TimeStamp,Duration,DoH\n"
        row = "from,to,4,2,1970-01-01 00:00:02,1.999999,{}\n"
        a, = self.s.dns(StringIO(columns + row.format("True")), 1)
        b, = self.s.dns(StringIO(columns + row.format("False")), 0)
        self.assertEqual(a[:-1], b[:-1])
        self.assertEqual(a[0], 3)
        event, = self.s.simulated(StringIO("TX_FRAUD,CUSTOMER_ID,TERMINAL_ID,TX_DATETIME\n1,1,2,1970-01-01 00:00:05\n"))
        self.assertEqual(event, (5, 1, 2, None, 1))

    def test_sealed_growth_protects_parent_and_exposes_false_alerts(self):
        u = self.r.frozen()
        d = self.r.load(self.r.RESULTS / "corroboration-transfer.json")
        self.assertEqual(d["seal"], u["seal"])
        trial = u["trial"]
        self.assertTrue(all(step["accepted"] for step in trial["steps"]))
        for key in ("fixed", "revised", "nonai"):
            prior = []
            for step in trial["steps"]:
                stage = trial["policies"][step["chosen"][key]]
                self.assertEqual(stage[:len(prior)], prior)
                prior = stage
        sim, dns = d["transfer"]["sim"], d["transfer"]["dns"]
        self.assertEqual(dns["opportunity_grades"], [517, 0, 0])
        final = sim["results"][sim["paths"]["revised4"]]
        self.assertEqual(final["added"], [6, 8, 0])
        self.assertEqual(final["full"]["normals"], 7)
        self.assertEqual(final["rules"]["normals"], 8)
        for section in (d["development"], d["webids"], sim, dns, *d["regression"].values()):
            for item in section["results"].values():
                self.assertFalse(item["vs_original"]["lost"] or item["vs_original"]["later"])
                self.assertEqual(item["warnings"], [i+j for i,j in zip(
                    section["results"]["base"]["warnings"], item["added"], strict=True)])
