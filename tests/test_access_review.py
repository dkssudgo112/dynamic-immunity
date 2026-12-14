"""Strict shift boundaries, bounded analyst workload, and the ranking interpreter."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity.control import access_review as a


class Access(unittest.TestCase):
    def test_same_shift_order_cannot_create_history_or_labels(self):
        rows = [(1,11,12,3,2),(2,11,13,1,0),(1,11,13,2,0)]
        h = a.AccessHistory()
        first = h.observe(20, rows)
        self.assertEqual(first, a.AccessHistory().observe(20, reversed(rows)))
        data = dict(zip(a.FIELDS,first[1]))
        self.assertEqual(data["max_peer_accounts_on_origin"], 2)
        self.assertEqual(data["past_shifts"], 0)
        self.assertEqual(data["new_personal_routes"], 2)
        following = dict(zip(a.FIELDS,h.observe(21, [rows[0]])[1]))
        self.assertEqual(following["past_destinations"], 2)
        self.assertEqual(following["new_personal_routes"], 0)
        self.assertEqual(following["max_prior_accounts_on_origin"], 2)
        boundary = dict(zip(a.FIELDS,h.observe(42, [rows[0]])[1]))
        self.assertEqual(boundary["max_prior_accounts_on_origin"], 1)
        self.assertEqual(boundary["past_shifts"], 1)
        self.assertEqual(boundary["past_destinations"], 1)
        self.assertEqual(h.links, 2)
        self.assertEqual(h.observe(64,[rows[0]])[1][6],0)
        with self.assertRaises(ValueError):
            h.observe(64, rows)

    def test_program_and_ranks(self):
        self.assertEqual(a.scorer(a.NOVELTY)((10,)*len(a.FIELDS)), 30)
        for text in ["return [1000001]", "return [1,2]", "return [float(1)]", "return [counts[900]]",
                     "while 1:\n        pass\n    return [0]"]:
            with self.assertRaises(ValueError):
                a.scorer("def rank(counts):\n    "+text)
        scores = a.fused_scores({1:4,2:4,3:1}, {1:0,2:0,3:0})
        self.assertEqual(scores[1],scores[2])
        self.assertGreater(scores[2], scores[3])

    def test_summary_defaults_to_no_references_and_rejects_untrusted_records(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp)/"shifts"
            rows = [dict(window=w,actor=f"{n:064x}",origin="a"*64,destination="b"*64,successes=1,failures=0)
                    for w in (10,11) for n in range(20)]
            def read(data, refs=False):
                p.write_text("".join(json.dumps(r)+"\n" for r in data),encoding="utf-8")
                return a.review_file(p,12*28800,references=refs)
            r = read(rows)
            self.assertNotIn("references", str(r))
            self.assertEqual([x["selected"] for x in r["shifts"]],[0,10])
            self.assertEqual(len(read(rows, True)["shifts"][1]["references"]),10)
            for bad in (dict(actor="name"), dict(window=12), dict(failures=True), dict(label=True),dict(successes=-1)):
                with self.assertRaises(ValueError):
                    read([dict(rows[0],**bad)])
            for data in (rows[::-1], [rows[0],rows[0]], []):
                with self.assertRaises(ValueError):
                    read(data)
