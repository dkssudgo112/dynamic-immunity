"""Only past, separate seconds may change ordered advisory evidence."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from dynamic_immunity import cli
from dynamic_immunity.control.corroboration import Audit, History
from dynamic_immunity.control.correction import CorrectionHistory, learn
from dynamic_immunity.control.episode_order import FORMAT, OrderHistory, capture, coverage, select, validate
from dynamic_immunity.control.hourly_review import review
from dynamic_immunity.immune.episode_order import FIELDS, OrderPolicy, OrderStudy, OrderWitness, ordered
from dynamic_immunity.immune.normal_history import NormalWitness
from test_correction import ROOT, example
from test_flow_review import lines
import test_correction


def samples():
    def row(source, line, bit, y):
        extra = tuple(int(j == bit) for j in range(32, 64))
        r = example(line, 22, y=y, late=source == "c")
        return replace(r, source=source, values=r.values + extra)
    return [row(s, i, bit, y) for s in ("a", "b", "c")
            for i, bit, y in ((1, 37, 1), (2, 38, 1), (3, None, 0))]


class OrderTests(unittest.TestCase):
    def test_snapshots_precede_the_risk_and_confirmation_is_strict(self):
        a, b = OrderWitness(), NormalWitness()
        for w in (a, b):
            w.submit(7, 2, 9, 3, "incident", 50, True)
        rows = [(10, 1), (20, 4), (20, 2), (50, 2), (51, 3), (52, 4), (52, 1)]
        seen = []
        for i, (t, peer) in enumerate(rows):
            ordered_case, old = [w.observe(t, 7, peer, 9, existing=i == 5) for w in (a, b)]
            self.assertEqual(old is None, ordered_case is None)
            if old is not None:
                self.assertEqual(replace(ordered_case, values=ordered_case.values[:32]), old)
                seen.append((t, ordered_case))
        (stamp, case), = seen
        self.assertEqual((stamp, case.ticket, case.ready), (52, "incident", 50))
        self.assertEqual(len(case.values), len(FIELDS))
        # B=1, R=2, M=2, P=3, X=1. Neither tied peer 4 may replace B or P.
        self.assertEqual(case.values[32:42], (1, 1, 0, 1, 0, 0, 0, 1, 0, 0))

    def test_missing_actions_never_establish_a_transition(self):
        v = ordered(None, (10, 1, 0), None, (100, 2, 0), (110, 1, 0), 0)
        self.assertEqual(v[:2], (0, 0))
        self.assertEqual(v[10:18], (0,) * 8)
        self.assertEqual(v[19:28:2], (0,) * 5)
        self.assertEqual(v[28:], (0,) * 4)
        self.assertEqual(v[18], 1)

    def test_later_confirmations_replace_only_their_own_anchor(self):
        w = OrderWitness()
        w.submit(2, 3, 1, 1, "older", 20, True)
        w.submit(2, 4, 1, 2, "newer", 21, True)
        w.submit(3, 7, 4, 3, "other", 20, True)
        for t, who, peer in ((10, 2, 3), (12, 2, 4), (15, 3, 7), (21, 2, 3), (22, 2, 1), (22, 3, 7)):
            self.assertIsNone(w.observe(t, who, peer, 1, existing=False))
        self.assertEqual(w.observe(23, 2, 4, 1, existing=False).ticket, "newer")
        self.assertEqual(w.observe(23, 3, 7, 1, existing=False).ticket, "other")

    def test_rules_only_add_to_parent_and_cannot_authorize_missing_evidence(self):
        policy = OrderPolicy(ROOT, [dict(features=[0, 37], cells=[2])])
        self.assertEqual(policy.match(samples()[0].values), 2)
        self.assertEqual(policy.match(example(1, 0, 22).values + (0,) * 32), 1)
        self.assertEqual(policy.match((0,) * 32 + samples()[0].values[32:]), 0)
        for bits in ([1, 2], [37, 38], [True, 37], [1, 64], [37, 1]):
            with self.assertRaises(ValueError):
                OrderPolicy(ROOT, [dict(features=bits, cells=[0])])
        with self.assertRaises(ValueError):
            OrderPolicy(ROOT, [dict(features=[1, 37], cells=[0, 1])])

    def test_equal_old_cases_distinguish_two_choices_and_opposition_vetoes_only_one(self):
        rows = samples()
        lab = OrderStudy(rows, ROOT)
        self.assertEqual(lab.capacity(), dict(options=2, reachable=6))
        self.assertEqual(OrderStudy(rows, ROOT, original=True).capacity()["options"], 0)
        self.assertEqual(coverage(lab, [r.values for r in rows])["reachable"], 6)
        self.assertEqual(lab.capacity(lab.choose((), "volume")[0])["options"], 1)
        for y in (0, 2):
            mixed = OrderStudy(rows + [replace(rows[0], source="fourth", verdict=y)], ROOT)
            self.assertEqual(mixed.capacity(), dict(options=1, reachable=3))
            option, = mixed.fit((0, 38))
            self.assertEqual(option.metrics[-1], 3)
        self.assertEqual(OrderStudy(rows[:3], ROOT).capacity()["options"], 0)

    def test_selectors_and_unsupported_rounds(self):
        history = OrderHistory()
        history.stages, history.rows = ROOT, samples()
        plan = dict(format=FORMAT, rounds=[])
        preview = select(history, validate(plan))
        self.assertEqual(preview["state"], "preflight_only")
        self.assertNotIn("policy", preview)
        step = dict(selector="volume", proposals=[], visible=True)
        out = select(history, validate(dict(plan, rounds=[step, step])))
        self.assertEqual(out["gained"], 3)
        self.assertEqual(out["rounds"][-1]["reason"], "insufficient_choices")
        self.assertEqual(len(out["policy"]["extensions"]), 1)
        self.assertEqual(out["state"], "independent_validation_required")
        for change in (dict(selector=[]), dict(visible=1), dict(proposals=[[0, 0, 37]]),
                       dict(proposals=[[0, 37]] * 3), dict(command="anything")):
            with self.assertRaises(ValueError):
                validate(dict(plan, rounds=[dict(step, **change)]))
        self.assertEqual(select(OrderHistory(), plan)["state"], "no_examples")


class OrderControllerTests(unittest.TestCase):
    def test_cli_preserves_old_schedule_and_rejects_tickets_from_other_generations(self):
        with TemporaryDirectory() as tmp:
            self.home = Path(tmp)
            self.seed = lines(self.home / "seed", dict(format="di.corroboration.v2",
                              fields=test_correction.FIELDS, missing_action=None, stages=ROOT))
            flags = ["order-capture", "--parent", str(self.seed)]
            with redirect_stdout(StringIO()) as response:
                self.assertEqual(cli.main(flags), 0)
            new = json.loads(response.getvalue())
            self.assertEqual(new, capture(self.seed))
            new_path = lines(self.home / "new", new)
            inputs = [test_correction.CorrectionControllerTests.recording(self, i * 30000, 24000, bool(i))
                      for i in range(2)]
            plan = lines(self.home / "plan", dict(format=FORMAT, rounds=[]))
            new_inputs = []
            for i, (data, known, warnings, grades) in enumerate(inputs):
                run = review(data, 180000, feedback=known, warning_feedback=warnings, references=True,
                             corroborate=new_path, baseline_corroborate=self.seed, baseline_candidate_feedback=grades)
                item, = [x for x in run["references"] if "candidate_ticket" in x]
                self.assertNotEqual(item["candidate_ticket"], item["baseline_candidate_ticket"])
                observed = run["corroboration"]["order"]
                self.assertEqual([observed[k] for k in ("confirmed", "continued", "two_seconds", "candidates")], [1] * 4)
                self.assertEqual((item["stage"], item["baseline_stage"], item["extension"]), (1, 1, 0))
                label = lines(data.parent / "new_grade", dict(ticket=item["candidate_ticket"],
                              reviewed_at=8000 + i * 30000, verdict="incident" if i else "normal"))
                new_inputs.append((data, known, warnings, label))
                with self.assertRaises(ValueError):
                    review(data, 180000, feedback=known, corroborate=new_path, candidate_feedback=grades)
            self.assertEqual(learn(new_inputs, new_path, plan, 180000)["state"], "missing_contrasts")
            with self.assertRaises(ValueError):
                learn(inputs, self.seed, plan, 180000)
            with redirect_stderr(StringIO()):
                self.assertEqual(cli.main(["order-capture", "--parent", str(new_path)]), 2)
            for learner in (CorrectionHistory(), History(timed=True)):
                with self.assertRaises(ValueError):
                    learner.attach(Audit(new_path, None, 180000, "time"))
