"""A covered incident cannot justify an independent extension to another case."""
import random
import unittest

from dynamic_immunity.immune.event_review import Policy
from dynamic_immunity.immune.incremental_support import IncrementalStudy
from dynamic_immunity.immune.transfer_support import SupportStudy

SIGNAL = "def observe(counts):\n    return [counts[30]]"
PARENT = "def observe(counts):\n    return [counts[31]]"
PRIOR = [{"code": PARENT, "cells": [7]}]


def row(record, subject, value=1, label=1, *, history=0, previous=0):
    x = [0] * 38
    x[3], x[30], x[31] = history, value, previous
    return record, subject, label, tuple(x)


class IndependentGains(unittest.TestCase):
    def test_three_new_hits_on_two_sources_need_a_third_source(self):
        samples = [row(0, 0, history=1)] * 144 + [row(1, 1), row(2, 2), row(2, 2)]
        self.assertEqual(SupportStudy(samples).select([SIGNAL], [])[1], 0)
        policy, index, reports = IncrementalStudy(samples).select([SIGNAL], [])
        self.assertEqual((policy, index), ([], None))
        metrics = reports[0]["values"]
        self.assertEqual(metrics["prior_dependent_gain"], 3)
        self.assertEqual(metrics["prior_dependent_cells"], 1)
        self.assertEqual(metrics["one_source_short"], 3)
        self.assertEqual(metrics["minimum_sources"], 0)
        self.assertEqual(metrics["gain"], 0)
        self.assertTrue(Policy(policy)(samples[0][-1]))

    def test_discard_only_dependent_cells_and_keep_the_parent(self):
        cases = [row(0, 0, previous=7), row(0, 1), row(1, 1)]
        cases += [row(g, 0, 2) for g in range(3)] + [row(9, 4, 2, history=1)]
        original = [r.copy() for r in PRIOR]
        policy, index, reports = IncrementalStudy(cases).select([SIGNAL], PRIOR)
        self.assertEqual(index, 0)
        self.assertEqual(PRIOR, original)
        self.assertEqual(policy, [*original, dict(code=SIGNAL, cells=[2])])
        v = reports[0]["values"]
        self.assertEqual((v["prior_dependent_gain"], v["minimum_sources"], v["prior_coverage"]), (2, 3, 1))
        self.assertEqual(v["short_sources"], 3)
        self.assertEqual(v["retained_without_capture"], 0)
        self.assertEqual([Policy(policy)(r[-1]) for r in cases], [True, False, False, True, True, True, True])

    def test_even_parent_covered_normal_blocks_the_cell(self):
        cases = [row(g, 1) for g in range(4)] + [row(5, 1, label=0, previous=7)]
        policy, index, reports = IncrementalStudy(cases).select([SIGNAL], PRIOR)
        self.assertIsNone(index)
        self.assertEqual(policy, PRIOR)
        self.assertEqual(reports[0]["values"]["cells"], 0)

    def test_original_false_veto_survives_refitting_on_residuals(self):
        cases = [row(g, 1) for g in range(4)] + [row(g, 2, 2) for g in range(3)] + [row(6, 1, 2, 0)]
        cases += [row(1, 2, 2, history=1)]
        policy, index, reports = IncrementalStudy(cases).select([SIGNAL], [])
        self.assertIsNone(index)
        self.assertEqual(reports[0]["values"]["false_without_capture"], 1)
        self.assertFalse(policy)

    def test_recompute_the_residual_after_each_choice(self):
        cases = [row(g, 3, previous=7) for g in range(3)] + [row(3, 0), row(4, 0)]
        study = IncrementalStudy(cases)
        policy, choice, _ = study.select([PARENT], [])
        self.assertEqual(choice, 0)
        self.assertEqual(study.select([SIGNAL], [])[1], 0)
        result, choice, reports = study.select([SIGNAL], policy)
        self.assertIsNone(choice)
        self.assertEqual(result, policy)
        self.assertEqual(reports[0]["values"]["prior_dependent_gain"], 2)

    def test_matches_explicit_deletion_of_covered_positives(self):
        randomizer = random.Random(88)
        previous = Policy(PRIOR)
        for _ in range(70):
            cases = [row(randomizer.randrange(6), randomizer.randrange(4), randomizer.randrange(8),
                         int(randomizer.random() > .24), history=int(randomizer.random() < .18),
                         previous=7 if randomizer.random() < .26 else 0) for j in range(80)]
            subset = [r for r in cases if not (r[2] and previous(r[-1]))]
            old, pos, reports = SupportStudy(subset).select([SIGNAL], PRIOR)
            new, chosen, current = IncrementalStudy(cases).select([SIGNAL], PRIOR)
            self.assertEqual((new, chosen), (old, pos))
            v, w = reports[0]["values"], current[0]["values"]
            for k in ("gain", "retained_without_capture", "false_without_capture", "short_sources",
                      "short_records", "short_both", "near_normal", "cells"):
                self.assertEqual(v[k], w[k])
            original = SupportStudy(cases).select([SIGNAL], PRIOR)[2][0]["values"]
            self.assertEqual(w["gain"] + w["prior_dependent_gain"], original["gain"])
            self.assertEqual(w["cells"] + w["prior_dependent_cells"], original["cells"])
