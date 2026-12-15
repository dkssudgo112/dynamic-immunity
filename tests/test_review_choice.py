"""A research selector never sees unselected, undelivered or future judgements."""

from collections import Counter
import unittest

from dynamic_immunity.control.observation import HORIZON
from dynamic_immunity.immune import review_choice as choice
from dynamic_immunity.immune.program import Invalid


def event(ts, who, fact="a", y=0, *, completed=None, category="one"):
    return ts, who, category, fact, y, ts if completed is None else completed


class Allocation(unittest.TestCase):
    def test_repeat_control_uses_category_verdicts_and_only_exact_pending(self):
        score = choice.ranker(choice.REPEAT)
        fields = choice.CHOICE_FIELDS

        def priority(**counts):
            return score(tuple(counts.get(k, 0) for k in fields))

        self.assertEqual(priority(category_normal=1), 513)
        self.assertEqual(priority(category_incident=1, category_normal=1), 0)
        self.assertEqual(priority(category_pending=1), 1)
        self.assertEqual(priority(category_pending=1, fact_pending=1), 513)
        self.assertEqual(priority(category_normal=1, fact_pending=1), 0)
        self.assertEqual(priority(fact_this_minute=2, fact_previous_hour=5), 8)

    def test_one_slot_per_nonempty_minute_and_stable_ties(self):
        cases = [event(0, 0), event(0, 1, "b"), event(58, 2, "b"), event(60, 3), event(600, 4)]
        source = "def rank(counts):\n    return [counts[1]]"
        result = list(choice.replay(cases, source))
        self.assertEqual([r[0][1] for r in result if r[2]], [1, 3, 4])
        self.assertTrue(all(not any(votes) for _, votes, _ in result))
        self.assertRaises(Invalid, list, choice.replay(reversed(cases), source))

    def test_eligibility_is_strictly_after_both_completion_and_minute_delay(self):
        rows = [event(12, 1, completed=5000), event(62, 2, y=1), event(3720, 3),
                event(3721, 4), event(5000, 5), event(5001, 6)]
        seen = [votes[:4] for _, votes, _ in choice.replay(rows, choice.FIRST)]
        self.assertEqual(seen[:3], [(0,) * 4] * 3)
        self.assertEqual(seen[3:5], [(0, 1, 0, 1)] * 2)
        self.assertEqual(seen[-1], (1, 1, 1, 1))

    def test_unselected_outcomes_and_future_rows_cannot_change_the_prefix(self):
        source = "def rank(counts):\n    return [counts[5]+counts[8]]"
        rows = [event(1, 1), event(2, 2, "b"), event(70, 3, "b"), event(72, 4), event(4000, 5)]
        first = [(votes, pick) for _, votes, pick in choice.replay(rows, source)]
        self.assertEqual([picked for votes, picked in first], [True, False, False, True, True])
        rows[1] = event(2, 2, "b", 1, completed=8000)
        rows[2] = event(70, 3, "b", 1)
        rows.append(event(9000, 6))
        self.assertEqual(first, [(v, p) for _, v, p in choice.replay(rows, source)][:5])
        self.assertEqual(first[-1][0][:4], (2, 0, 2, 0))

    def test_missing_verdict_still_consumes_the_slot_and_is_not_early_feedback(self):
        source = "def rank(counts):\n    return [counts[5]]"
        stages = Counter()
        rows = [event(5, 1, y=None), event(61, 2, "b"), event(62, 3), event(4000, 4)]
        result = list(choice.replay(rows, source, stages=stages))
        self.assertEqual([e[1] for e, _, pick in result if pick], [1, 3, 4])
        self.assertEqual(stages["one_pending"], 1)
        self.assertEqual(result[-1][1][:4], (1, 0, 1, 0))

    def test_prior_hour_excludes_current_minute_and_expires(self):
        source = "def rank(counts):\n    return [counts[3]]"
        rows = [event(30, 1), event(3600, 2, "b"), event(3601, 3),
                event(7260, 4, "c"), event(7265, 5)]
        picks = [e[1] for e, _, pick in choice.replay(rows, source) if pick]
        self.assertEqual(picks, [1, 3, 4])

    def test_subject_scope_expiry_and_competing_signals(self):
        rows = [event(1, 1), event(65, 1, y=1), event(130, 2, "b"),
                event(191, 3, category="other"), event(250, 1), event(251, 9),
                event(HORIZON + 500, 11)]
        out = list(choice.replay(rows, choice.FIRST, delay=0))
        self.assertEqual(out[3][1][:4], (0, 0, 0, 0))
        self.assertEqual(out[4][1][:4], (1, 0, 0, 0))
        self.assertEqual(out[5][1][:4], (1, 1, 0, 1))
        self.assertFalse(any(out[-1][1]))

    def test_no_generated_calls_or_out_of_range_priorities(self):
        for code in ("return [open(1)]", "return [1000001]", "return [counts[12]]", "return [-1]"):
            with self.assertRaises(Invalid):
                choice.ranker("def rank(counts):\n    " + code)

    def test_simulated_confirmation_needs_a_new_observation_not_another_delayed_vote(self):
        rows = [event(0, 0), event(120, 1), event(3660, 2), event(3790, 3),
                event(7399, 4), event(7440, 5), event(7441, 6)]
        original = list(choice.replay(rows, choice.REPEAT))
        checked = list(choice.replay(rows, choice.REPEAT, with_followup=True))
        self.assertEqual(original, [(e, v[:-1], picked) for e, v, picked in checked])
        self.assertEqual([v[-1] for _, v, _ in checked], [0, 0, 0, 0, 0, 0, 1])
        self.assertEqual(checked[3][1][2], 2)
        self.assertEqual(len(choice.CHOICE_FIELDS), 12)

    def test_feedback_masks_nonzero_small_counts_not_booleans(self):
        report = {"selected_by_stage": {"first": 3, "one_pending": 5}, "passed": True, "lost": 0}
        clean = choice.feedback(report)
        self.assertEqual(clean["selected_by_stage"], {"first": "below reporting minimum", "one_pending": 5})
        self.assertEqual(report["selected_by_stage"]["first"], 3)
        self.assertTrue(clean["passed"])
        self.assertEqual(clean["lost"], 0)

    def test_fewer_alerts_can_cost_the_reviewer_incident_samples(self):
        # The first event in every minute is restricted. Two clean signals
        # share the other fact. If existing counts leaked, all three methods
        # would see two clean votes from the start.
        parts, timing = [[], [], []], [[], [], []]
        for n in range(32):
            phase = n // 16 if n < 24 else 2
            cat = str(n // 8)
            for j in range(3):
                vector = (0,) * 25 + (2, 0, 2, 0, 0, 0)
                parts[phase].append((n * 3 + j, cat, "x" if not j else "b", int(j == 0), 0, vector))
                t = n * 3720 + j
                timing[phase].append([t, t])
        anchor = {"code": choice.model.ZERO, "priors": {}, "trees": [0.8]}
        base = {"code": choice.model.ZERO, "priors": {}, "trees": [-1.0], "anchor": anchor}
        review = "def observe(counts):\n    return [counts[27]>=2]"
        frequency = "def rank(counts):\n    return [counts[1]]"
        report = choice.compare(parts, timing, base, 6000, review, frequency)
        self.assertEqual({x["slots"] for x in report.values()}, {32})
        self.assertEqual(report["first"]["corroborated"], 0)
        self.assertEqual(report["proposed"]["restored"], 12)
        self.assertTrue(report["proposed"]["passed"])
        self.assertFalse(report["proposed"]["improved_over_controls"])
        self.assertEqual(report["first"]["proposal_delta"]["lost"], 0)
        self.assertEqual(report["first"]["proposal_delta"]["displaced"], 8)
        self.assertEqual(report["proposed"]["selected_by_stage"]["one_completed"], 4)
        self.assertEqual(parts[0][0][-1][27], 2)

    def test_repeated_channels_cannot_cross_categories_or_use_expired_late_reviews(self):
        rows = [event(1, 1, completed=HORIZON + 60), event(120, 2, category="other"),
                event(HORIZON + 61, 3)]
        result = list(choice.replay(rows, choice.FIRST))
        self.assertEqual(result[-1][1], (0,) * 6)
