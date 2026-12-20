"""Operator evidence for delayed, score-preserving second-review choices."""
from __future__ import annotations

from collections import Counter

from ..immune.acquisition import Learner, Ties
from ..immune.corroboration import Contrasts
from ..immune.hourly import HOUR
from .model import require


class Acquisition:
    def __init__(self, policy, *, flows=False):
        self.ties = Ties(missing=None if flows else "0" * 64)
        self.learner = Learner(policy)
        self.counts = Counter(dict.fromkeys(("ties", "distinct", "changed", "informed", "changed_with_history"), 0))
        self.old, self.refined = Contrasts(), Contrasts()

    def choose(self, hour, second):
        pool = self.ties.finish(hour.anchor, second)
        self.selected = {pool.first[0]: pool.first}
        item = self.learner.select(pool, hour.start + HOUR)
        if item is None:
            require(second is None)
            return None
        require(second is not None and second[1] == hour.start + HOUR)
        self.selected[item[0]] = item
        changed = item[0] != second[0]
        self.counts["ties"] += int(pool.tied > 1)
        self.counts["distinct"] += int(len(pool.second) > 1)
        self.counts["changed"] += int(changed)
        if len(pool.second) > 1 and self.learner.history:
            self.counts["informed"] += 1
            self.counts["changed_with_history"] += int(changed)
        return item[0], second[1]

    def submit(self, line, issued, reviewed, verdict):
        item = self.selected[line]
        y = int(verdict == "incident")
        self.learner.submit(item, issued, reviewed, y)
        self.old.add(item[1], y)
        self.refined.add(item[1:], y)

    def report(self):
        return dict(counts=dict(self.counts), original=self.old.report(), refined=self.refined.report(),
                    state="offline_only" if self.counts["distinct"] else "no_distinct_choices")


def warning_changes(current, previous):
    a, b = current.warning_time, previous.warning_time
    both = a.keys() & b.keys()
    return dict(new_normal=len(current.false - previous.false), removed_normal=len(previous.false - current.false),
                lost=len(b.keys() - a.keys()), gain=len(a.keys() - b.keys()),
                later=sum(a[k] > b[k] for k in both), earlier=sum(a[k] < b[k] for k in both))
