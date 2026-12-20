"""Select supported encodings of adjudicated triggers without leaking case identities."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.immune import event_review as er
from dynamic_immunity.immune.program import Invalid


def example(i, incident, reply, *, trace=None, subject=None):
    return (i % 3 if trace is None else trace, i if subject is None else subject,
            incident, (0,) * 33 + (reply,) + (0,) * 4)


def cases():
    return [example(i, 1, 1) for i in range(12)] + [example(i, 0, 0) for i in range(13, 25)]


RESPONSE = "def observe(counts):\n    return [counts[33]]"
UNDEFINED = "def observe(counts):\n    return [int_unused]"


class EventSelection(unittest.TestCase):
    def test_distinct_sources_and_another_capture_are_required(self):
        for one in ([example(i, 1, 1, trace=1) for i in range(8)],
                    [example(i, 1, 1, trace=i % 2, subject=3) for i in range(12)],
                    cases() + [example(70, 0, 1)]):
            chain, winner, reports = er.Study(one).select([RESPONSE], [])
            self.assertEqual(chain, [])
            self.assertIsNone(winner)
            self.assertFalse(reports[0]["eligible"])

    def test_leave_one_capture_out_removes_its_veto_as_well_as_its_support(self):
        examples = cases() + [example(30, 0, 1, trace=8)]
        _, _, reports = er.Study(examples).select([RESPONSE], [])
        self.assertEqual(reports[0]["values"]["false_without_capture"], 1)
        self.assertEqual(reports[0]["values"]["gain"], 0)
        _, _, reports = er.Study(cases()).select([RESPONSE], [])
        self.assertEqual(reports[0]["values"]["retained_without_capture"], 12)

    def test_gains_are_monotone_and_duplicate_decisions_are_distinguished_from_new_search(self):
        data = cases()
        study = er.Study(data)
        chain, winner, reports = study.select([RESPONSE, RESPONSE.replace("[33]", "[33] > 0")], [])
        self.assertEqual(winner, 0)
        self.assertEqual(reports[1]["same_decisions_as"], 0)
        self.assertEqual(reports[0]["values"]["new_sources"], 12)
        self.assertEqual(chain, [{"code": RESPONSE, "cells": [1]}])
        new, selected, _ = study.select([RESPONSE], chain)
        self.assertIsNone(selected)
        self.assertEqual(new, chain)
        use = er.Policy(json.loads(json.dumps(chain)))
        self.assertEqual([int(use(x)) for _, _, _, x in data], [r[2] for r in data])
        _, pick, _ = study.select([RESPONSE], [], "def rank(counts):\n    return [0]")
        self.assertIsNone(pick)

    def test_no_raw_ids_labels_or_execution_and_one_bounded_output(self):
        for code in (UNDEFINED, RESPONSE.replace("[33]", "[38]"), RESPONSE.replace("[33]", "[1], 2"),
                     "def observe(counts):\n    return [open(1)]", "# bad\n" + RESPONSE):
            self.assertRaises(Invalid, er.compile_signal, code)
        for cells in ([], [0], [1, True], [256], [1, 1], [2, 1], None):
            self.assertRaises(Invalid, er.Policy, [dict(code=RESPONSE, cells=cells)])
        self.assertRaises(Invalid, er.Policy, [dict(code=RESPONSE, cells=[1], owner="no")])
        self.assertRaises(Invalid, er.Policy, [dict(code=RESPONSE, cells=[1])] * 5)
        self.assertRaises(Invalid, er.Study, [example(0, None, 1)])
        self.assertRaises(Invalid, er.Study(cases()).select, [RESPONSE, RESPONSE], [])
        self.assertRaises(Invalid, er.Study(cases()).select, [RESPONSE], [], "def rank(counts):\n    return [counts[12]]")

    def test_first_keeps_prior_exact_vote_but_mixed_votes_do_not_authorize(self):
        baseline = er.Policy([])
        x = (0,) * 38
        self.assertFalse(baseline(x))
        self.assertTrue(baseline((0, 1, 0, 1, *x[4:])))
        self.assertFalse(baseline((0, 1, 0, 0, *x[4:])))
        self.assertFalse(baseline((1, 1, 1, 1, *x[4:])))

    def test_external_reader_sorts_ties_stably_across_runs_and_parses_short_durations(self):
        from io import BytesIO
        from tempfile import TemporaryDirectory
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        with patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules):
            import event_transfer as source

            with TemporaryDirectory() as work:
                data = [[3, 0], [2, 0], [1, 0], [2, 1], [3, 1], [2, 2]]
                self.assertEqual(list(source.ordered(iter(data), work, size=2)), sorted(data))
            header = b"LastTime,SrcAddr,DstAddr,Dport,Proto,TotPkts,TotBytes,SrcBytes,Dur,BinaryLabel,DstPkts\n"
            rows = b"00:03:44,a,b,0x0010,tcp,2,24,10,1.1e-5,0,1\n00:03:45,a,c,16.0,udp,1,5,5,0.003,1,0\n"
            one, two = source.scenarios(BytesIO(header + rows))
            self.assertEqual(one, (224, "a", "b", 16, "tcp", 2, 24, 10, 0, 0))
            self.assertEqual(two, (225, "a", "c", 16, "udp", 1, 5, 5, 3, 1))
