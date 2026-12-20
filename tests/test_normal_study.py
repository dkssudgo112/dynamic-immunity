"""Separation of normal timing, eligibility, selection and the independent observer."""
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from dynamic_immunity.control.model import digest
from dynamic_immunity.immune.corroboration import Example
from dynamic_immunity.immune.normal_history import FIELDS, NormalStudy, NormalWitness, supports


def sample(line, label=1, previous=False, peer=False):
    bits = (0, 6, 16 if previous else 14, 22, 29 if peer else 24)
    return Example(str(line), line, line, 1000, 50, tuple(int(j in bits) for j in range(32)),
                   label, line % 2 == 0)


class HistoryChoiceTests(unittest.TestCase):
    def test_confirmed_and_accelerated_can_select_different_examples(self):
        lab = NormalStudy([sample(1), sample(2), sample(3, previous=True, peer=True),
                           sample(4, previous=True, peer=True)])
        paths = []
        for method in ("accelerated", "confirmed"):
            path, reports = lab.select("base", {"x": [0, 16, 22]}, dict(order=None, support=method))
            self.assertTrue(reports[0]["eligible"])
            paths.append(lab.decisions[path][0])
        self.assertEqual({i for i, _ in paths[0]}, {0, 1})
        self.assertEqual({i for i, _ in paths[1]}, {2, 3})
        self.assertFalse(supports("observed", sample(2).values, True))
        self.assertTrue(supports("masked_shift", sample(2).values, True))

    def test_normal_and_unknown_veto_even_when_positive_filter_excludes_them(self):
        for outcome in (0, 2):
            lab = NormalStudy([sample(1), sample(2), sample(3, outcome, peer=True)])
            key, reports = lab.select("base", {"x": [0, 16, 22]}, dict(order=None, support="accelerated"))
            self.assertEqual(key, "base")
            self.assertEqual(reports[0]["cells"], [])


class NormalReplayTests(unittest.TestCase):
    def setUp(self):
        external = Path(__file__).resolve().parents[1] / "benchmarks" / "external"
        for ctx in (patch.object(sys, "path", [str(external), *sys.path]), patch.dict(sys.modules)):
            ctx.start()
            self.addCleanup(ctx.stop)
        import normal_replay
        import normal_sources
        import normal_study
        self.r, self.s, self.study = normal_replay, normal_sources, normal_study

    def test_freeze_and_projection_guards(self):
        b = self.r.frozen()
        trial = b["trial"]
        self.assertEqual(len(trial["steps"]), 4)
        self.assertEqual(trial["system"], digest(self.study.SYSTEM))
        self.assertEqual(trial["fields"], list(FIELDS))
        for name, policy in trial["policies"].items():
            self.r.compile_policy(name, policy)
        for answer in b["answers"].values():
            self.study.validate(answer["output"])
        self.assertEqual([len(step["pool"]) for step in trial["steps"]], [2, 4, 4, 4])
        self.assertEqual(b["usage"]["calls"], 7)
        self.assertEqual(b["seal"], self.r.prior.load(self.r.RESULTS / "normal-transfer.json")["seal"])

    def test_summaries_shared_and_missing_feature_proposal_holds_both(self):
        prompts = {}

        def reply(key, pos, msg):
            prompts[key] = json.loads(msg)
            response = dict(left=[0, 16, 22], right=[1, 16, 22, 27], support="departure",
                            order=[1] * 15, focus="after_hit")
            if key == "3r":
                response["left"] = [0, 1, 2]
            return dict(output=response, request=digest(msg), usage={"calls": 1})

        trial = self.study.run([sample(i) for i in range(1, 11)], reply)
        self.assertEqual(prompts["2r"]["profiles"], prompts["2f"]["profiles"])
        self.assertEqual(prompts["2r"]["history"], prompts["2f"]["history"])
        self.assertEqual(prompts["2r"]["method"]["support"], "departure")
        self.assertEqual(prompts["2f"]["method"]["support"], "all")
        dropped = trial["steps"][2]
        self.assertFalse(dropped["accepted"])
        for name in ("fixed", "revised", "nonai"):
            self.assertEqual(dropped["chosen"][name], dropped["parents"][name])

    def test_transfer_reader_only_uses_event_fields(self):
        header = "User,Card,Year,Month,Day,Time,Amount,Use Chip,Merchant Name,Is Fraud?\n"
        body = '1,x,2015,1,1,00:00,?,mode,8,No\n1,x,2016,2,29,03:05,?,mode,7,{}\n'
        args = dict(first_year=2016, last_year=2019)
        a, = self.s.transactions(StringIO(header + body.format("No")), args)
        b, = self.s.transactions(StringIO(header + body.format("Yes")), args)
        self.assertEqual(a[:-1], b[:-1])
        self.assertEqual((a[0] % 86400, a[-1], b[-1]), (11100, 0, 1))
        cells = [b"0"] * 24
        cells[0], cells[1], cells[17], cells[22] = b"1.9", b"other", b"-2", b"23:59:59"
        item, = self.s.connections(BytesIO(b"\t".join(cells)), 0, {}, {}, {})
        self.assertEqual(item, (86400, 0, 0, None, 1))
        cells[17] = b"0"
        with self.assertRaises(ValueError):
            list(self.s.connections(BytesIO(b"\t".join(cells)), 0, {}, {}, {}))

    def test_unselected_grades_cannot_change_prior_features(self):
        rows = [(t, "a", "p", None, y) for t, y in
                [(0, 0), (101, 0), (201, 0), (3601, 1), (7600, 1), (7601, 0), (7602, 1), (12000, 0)]]
        before = self.s.collect("x", rows, witness=NormalWitness)
        after = self.s.collect("x", [(*e[:4], 1) if e[0] == 7601 else e for e in rows], witness=NormalWitness)
        self.assertEqual(before.cases[0].line, 6)
        self.assertEqual(before.cases[0].values, after.cases[0].values)
        self.assertEqual(before.cases[0].values[22], 1)
        self.assertNotEqual(before.cases[0].verdict, after.cases[0].verdict)
