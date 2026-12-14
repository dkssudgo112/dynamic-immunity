"""Time boundaries, self exclusion, and denominators for a first signal."""

import unittest

from dynamic_immunity.control.flow_review import FIELDS
from dynamic_immunity.control.flow_timeline import CONTEXT, FirstHit, PeerHistory, rule


def x(n):
    return (n,) * len(FIELDS)


def fields(values):
    return dict(zip(CONTEXT, values, strict=True))


class TimeTests(unittest.TestCase):
    def test_past_only_with_exact_expiry_and_inclusive_tails(self):
        state = PeerHistory()
        cold = state.extend(3, {"a": x(200), "b": x(1), "c": x(2), "d": x(3)})
        self.assertEqual(fields(cold["a"])["prior_others_bits"], 0)
        # Three peers below four. The large prior value of a is not a sample for a.
        item = fields(state.extend(4, {"a": x(4), "b": x(4), "c": x(4), "d": x(4)})["a"])
        self.assertEqual(item["past_mean_flows"], 200)
        self.assertEqual(item["upper_tail_bits_flows"], 2)
        self.assertEqual(item["lower_tail_bits_flows"], 0)
        self.assertEqual(item["since_previous"], 1)
        self.assertEqual(item["prior_others_bits"], 2)
        later = fields(state.extend(10, {"a": x(4)})["a"])
        self.assertEqual(later["upper_tail_bits_flows"], 0)
        self.assertEqual(later["lower_tail_bits_flows"], 0)
        self.assertEqual(later["past_mean_flows"], 4)
        self.assertEqual(later["since_previous"], 6)
        self.assertEqual(state.extend(17, {"b": x(2)})["b"], cold["c"])
        with self.assertRaises(ValueError):
            state.extend(17, {"a": x(2)})

    def test_score_never_executes_model_calls(self):
        allowed = rule("def rank(counts):\n    return [counts[0] + counts[36]]")
        self.assertEqual(allowed((3,) * len(CONTEXT)), 6)
        for body in (
            "return [open('file')]",
            "return [counts[999]]",
            "while 1:\n        pass",
            "return [1000001]",
            "return [-1]",
        ):
            with self.assertRaises(ValueError):
                rule("def rank(counts):\n    " + body)
        with self.assertRaises(ValueError):
            allowed((1,) * len(FIELDS))

    def test_early_alert_must_match_incident_window(self):
        seen = FirstHit()
        for event in [
            (0, "a", None, True),
            (1, "a", "incident", False),
            (2, "a", "normal", True),
            (3, "a", "incident", True),
            (3, "b", "incident", False),
            (4, "a", "incident", True),
            (5, "c", "incident", True),
            (6, "d", "incident", False),
            (10, "a", "incident", True),
            (12, "b", "incident", True),
            (14, "e", None, True),
        ]:
            seen.observe(*event)
        self.assertEqual(
            seen.report(),
            dict(
                sources=5,
                reviewed_sources=4,
                sources_with_normal_alerts=1,
                marked_sources=4,
                found_sources=3,
                missed_sources=1,
                first_window_hits=1,
                within_two_more_windows=2,
                median_delay_seconds_among_hits=600,
                episodes=5,
                episodes_at_start=2,
            ),
        )
        with self.assertRaises(ValueError):
            seen.observe(13, "z", None, False)
        self.assertIsNone(FirstHit().report()["median_delay_seconds_among_hits"])
