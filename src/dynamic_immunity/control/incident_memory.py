"""Past operator verdicts as a separate, advisory choice for new incidents."""

from __future__ import annotations

from collections import Counter

from .model import require

MINIMUM = 12
MARGIN = 200


class Confirmations:
    """Each reviewed case contributes once per detector, even after repeated alerts."""

    def __init__(self):
        self.rows = Counter()
        self.positive = Counter()

    def record(self, detectors, positive):
        require(type(positive) is bool)
        one = set(detectors)
        self.rows.update(one)
        if positive:
            self.positive.update(one)

    def estimate(self, detectors):
        # A weak or absent history is not a negative verdict.
        evidence = [
            ((self.positive[d] + 1) * 1000 // (self.rows[d] + 2), self.rows[d])
            for d in detectors
            if self.rows[d] >= MINIMUM
        ]
        return max(evidence, default=(500, 0))


def preferred(current, alternative):
    """Do not switch on a sparse history, or on a small historical difference."""
    old, n = current
    new, m = alternative
    return min(n, m) >= MINIMUM and new >= old + MARGIN
