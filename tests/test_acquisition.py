"""Delayed, score-tied and disjoint review evidence. No provider calls."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity import cli
from dynamic_immunity.control.acquisition import warning_changes
from dynamic_immunity.control.hourly_review import Evidence, review
from dynamic_immunity.immune.acquisition import FORMAT, Learner, Pool, Ties, signature, validate
from dynamic_immunity.immune.hourly import choose, hours
from test_flow_review import lines
from test_hourly_review import response
from test_review_schedule import event

RULE = dict(format=FORMAT, projection=[0, 1], detail=[0], minimum=1, days=1,
            weights=[0, 1] + [0] * 8, margin=0)
ROWS = [(0, 1, 1, 0), (100, 1, 1, 1), (200, 1, 1, 1), (300, 1, 2, 0)]


class AcquisitionTests(unittest.TestCase):
    def test_release_is_strict_and_expires_by_ready_time(self):
        learner = Learner(RULE)
        a, b = (2, 1, 0), (4, 1, 1)
        pool = Pool((1, 1, 0), (a, b), 2)
        learner.submit(a, 10, 10, 0)
        learner.submit(b, 20, 5000, 1)
        self.assertEqual(learner.select(pool, 3610), a)
        learner.select(pool, 5000)
        self.assertEqual(len(learner.history), 1)
        self.assertEqual(learner.select(pool, 5001), b)
        self.assertEqual(learner.select(pool, 3610 + 86400), b)
        self.assertEqual(learner.select(pool, 5001 + 86400), a)
        self.assertFalse(learner.totals or learner.details)
        with self.assertRaises(ValueError):
            learner.advance(100)
        with self.assertRaises(ValueError):
            learner.submit(b, 100, 99, 1)

    def test_anchor_and_peak_unchanged_when_later_observations_differ(self):
        cap = Ties()
        hour, = hours(ROWS, capture=cap.observe)
        p = cap.finish(hour.anchor, choose(hour, []))
        self.assertEqual(p, Pool((1, 36969, 0), ((2, 32833, 1), (4, 37937, 1536)), 2))
        self.assertEqual(hour.anchor, (1, 300))
        self.assertEqual(choose(hour, []), (2, 3600))
        last = Learner(dict(RULE, weights=[0] * 9 + [1]))
        self.assertEqual(last.select(p, 3600)[0], 4)
        # Equal margin means no displacement, even for a different feature vector.
        strict = Learner(dict(RULE, weights=[0] * 9 + [1], margin=100))
        self.assertEqual(strict.select(p, 3600)[0], 2)

    def test_tied_seconds_do_not_supply_fictitious_predecessors(self):
        capture = Ties()
        capture.observe(1, (10, "x", 1, 2), 3, True)
        capture.observe(2, (20, "x", 3, 7), 0, False)
        capture.observe(3, (20, "x", 1, 2), 0, False)
        self.assertEqual([e[2] for e in capture.top.values()], [0, 7])
        missing = signature((30, "x", 4, None), (20, 1, None), (10, 4, None), None)
        self.assertEqual([bool(missing & (1 << bit)) for bit in (1, 2, 4, 6, 11)],
                         [False, False, False, False, True])

    def test_equal_totals_do_not_erase_a_new_false_alarm_or_delayed_first_hit(self):
        left, right = Evidence(), Evidence()
        left.add(3, 1, "normal", observed=10)
        right.add(4, 2, "normal", observed=10)
        left.add(6, 3, "incident", observed=200)
        right.add(5, 3, "incident", observed=100)
        change = warning_changes(left, right)
        self.assertEqual((change["new_normal"], change["removed_normal"], change["later"]), (1, 1, 1))

    def test_rejects_unbounded_or_opaque_policies(self):
        for change in (dict(projection=[1, 0]), dict(projection=[0, 2, 2]), dict(detail=[True]),
                       dict(detail=[12]), dict(days=31), dict(minimum=False), dict(weights=[0] * 11),
                       dict(margin=-1), dict(weights=[-17] * 10), dict(action="anything")):
            with self.assertRaises(ValueError):
                validate(dict(RULE, **change))


class ControllerTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.policy = lines(self.home / "policy", dict(RULE, weights=[0] * 9 + [1]))
        self.events = [event(t, actor=str(a) * 64, peer=str(p) * 64, action=str(v + 3) * 64)
                       for t, a, p, v in ROWS]
        self.path = lines(self.home / "data", *self.events)

    def test_cli_and_legacy_tickets_do_not_cross_schedules(self):
        flags = ["review-schedule", str(self.path), "--hourly", "--policy", str(self.policy),
                 "--compare", "multiscale", "--show-references"]
        with redirect_stdout(StringIO()) as blob:
            self.assertEqual(cli.main(flags), 0)
        result = json.loads(blob.getvalue())
        a, b = result["references"]
        c, d = result["baseline"]["references"]
        self.assertEqual(a, c)
        self.assertEqual((b["line"], d["line"], b["issued"], d["issued"]), (4, 2, 3600, 3600))
        self.assertEqual(result["comparison"]["state"], "incomplete")
        self.assertEqual(result["acquisition"]["counts"]["changed"], 1)
        original = lines(self.home / "old", response(a["ticket"], 3600, "normal"), response(d["ticket"], 7200))
        new = lines(self.home / "new", response(a["ticket"], 3600, "normal"), response(b["ticket"], 7200, "normal"))
        answer = review(self.path, 10000, policy=self.policy, compare="multiscale", feedback=new, baseline_feedback=original)
        self.assertEqual(answer["comparison"]["state"], "confirmed_regression")
        with redirect_stderr(StringIO()):
            self.assertEqual(cli.main([*flags, "--feedback", str(original)]), 2)

    def test_late_evidence_only_changes_later_second_tickets(self):
        path = lines(self.path, *self.events, *[dict(r, closed=r["closed"] + 3600) for r in self.events],
                     *[dict(r, closed=r["closed"] + 7200) for r in self.events])
        flags = dict(policy=self.policy, references=True)
        def tickets(feedback=None):
            return [r for r in review(path, 20000, feedback=feedback, **flags)["references"] if "issued" in r]
        raw = tickets()
        ticket = next(x["ticket"] for x in raw if x["issued"] == 3600 and not x["protected"])
        known = lines(self.home / "labels", response(ticket, 7200, "normal"))
        changed = tickets(known)
        self.assertEqual([x["ticket"] for x in raw if x["protected"]], [x["ticket"] for x in changed if x["protected"]])
        prior, later = ([x["ticket"] for x in a if not x["protected"]] for a in (raw, changed))
        self.assertEqual(prior[:2], later[:2])
        self.assertNotEqual(prior[2], later[2])
        with self.assertRaises(ValueError):
            tickets(lines(known, response(ticket, 7200, "normal"), response(prior[2], 14400, "normal")))
