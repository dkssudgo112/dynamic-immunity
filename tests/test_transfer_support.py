"""Withholding a whole recording: loss of evidence and new false alerts are different."""
import random
import unittest

from dynamic_immunity.immune.event_review import Policy, Study
from dynamic_immunity.immune.program import Invalid
from dynamic_immunity.immune.transfer_support import SupportStudy

SIGNAL = "def observe(counts):\n    return [counts[30]]"


def case(group, actor, value=1, y=1, confirmed=False):
    x = [0] * 38
    x[3] = int(confirmed)
    x[30] = value
    return group, actor, y, tuple(x)


class TransferSupport(unittest.TestCase):
    def test_missing_source_is_not_a_false_positive_or_a_retained_hit(self):
        rows = [case(i, 1) for i in range(3)]
        model, pos, reports = SupportStudy(rows).select([SIGNAL], [])
        self.assertEqual(pos, 0)
        vals = reports[0]["values"]
        self.assertEqual(vals["short_sources"], 3)
        self.assertFalse(any(vals[k] for k in ("short_both", "short_records", "retained_without_capture",
                                               "false_without_capture", "near_normal")))
        self.assertTrue(Policy(model)(rows[0][-1]))
        self.assertEqual(SupportStudy(rows[:2]).select([SIGNAL], [])[0], [])

    def test_counterfactual_without_enough_records_and_without_either(self):
        rows = [case(0, i) for i in range(3)] + [case(1, 1)]
        _, _, reports = SupportStudy(rows).select([SIGNAL], [])
        vals = reports[0]["values"]
        self.assertEqual((vals["short_records"], vals["short_both"]), (1, 3))
        self.assertEqual(vals["gain"], 4)
        rows = [case(i, 0) for i in range(4)]
        summary = SupportStudy(rows).select([SIGNAL], [])[2][0]["values"]
        self.assertEqual(summary["retained_without_capture"], 4)

    def test_real_normal_alert_vetoes_even_a_high_rank(self):
        rows = [case(i, 0) for i in range(4)] + [case(i, 0, 2) for i in range(3)] + [case(3, 0, 2, 0)]
        self.assertEqual(Study(rows).select([SIGNAL], [])[1], 0)
        model, pos, reports = SupportStudy(rows).select([SIGNAL], [], "def rank(counts):\n    return [999]")
        self.assertEqual((model, pos), ([], None))
        self.assertEqual(reports[0]["values"]["false_without_capture"], 1)
        self.assertFalse(reports[0]["eligible"])

    def test_near_miss_repeated_owner_and_outside_normal_veto(self):
        rows = [case(0, 1)] * 8 + [case(1, 1), case(2, 1, y=0)]
        report = lambda: SupportStudy(rows).select([SIGNAL], [])[2][0]["values"]
        self.assertEqual(report()["near_normal"], 1)
        self.assertEqual(report()["false_without_capture"], 0)
        rows.append(case(3, 9, y=0))
        self.assertEqual(report()["near_normal"], 0)
        rows[:] = [case(0, 1, 0), case(1, 1, 0), case(2, 1, 0, 0)]
        self.assertEqual(report()["near_normal"], 0)

    def test_old_decisions_do_not_enter_increments(self):
        cases = [case(i, 1, confirmed=True) for i in range(3)]
        reports = SupportStudy(cases).select([SIGNAL], [])[2]
        self.assertEqual(reports[0]["values"]["prior_coverage"], 3)
        self.assertEqual(reports[0]["values"]["short_sources"], 0)
        self.assertEqual(reports[0]["values"]["gain"], 0)
        self.assertRaises(Invalid, SupportStudy(cases).select, [SIGNAL], [],
                          "def rank(counts):\n    return [counts[16]]")

    def test_match_explicit_refits_with_mixed_sources_and_prior_votes(self):
        rng = random.Random(87)
        for _ in range(90):
            rows = [case(rng.randrange(8), rng.randrange(3), rng.randrange(10), rng.randrange(4) != 0,
                         rng.randrange(6) == 0) for _ in range(60)]
            rows = [(g, a, int(y), x) for g, a, y, x in rows]
            old = Study(rows).select([SIGNAL], [])[2][0]["values"]
            new = SupportStudy(rows).select([SIGNAL], [])[2][0]["values"]
            self.assertEqual(old, {k: new[k] for k in old})
            self.assertEqual(new["gain"], sum(new[k] for k in ("short_sources", "short_records",
                                                                "short_both", "retained_without_capture")))
