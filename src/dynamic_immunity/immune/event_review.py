"""Learn additional offline review signals from explicitly adjudicated events."""
from __future__ import annotations

from collections import Counter, defaultdict
from functools import lru_cache

from .program import Program, check

WIDTH = 38
MAX_STAGES = 4
METRICS = ("gain", "new_sources", "first_marked", "captures", "outside_largest", "same_shape_unseen",
           "empty_history", "distinct_sources", "cells", "retained_without_capture", "false_without_capture",
           "prior_coverage")
DEFAULT_RANK = "def rank(counts):\n    return [counts[0]]"


def compile_signal(code):
    """Only relative measurements enter the interpreter. Zero means no proposal."""
    check(type(code) is str and 0 < len(code) <= 1600 and "#" not in code)
    p = Program(code, "observe")

    @lru_cache(maxsize=4096)
    def signal(x):
        check(len(x) == WIDTH and all(type(n) is int and 0 <= n <= 255 for n in x))
        out = p.run(x, fuel=1800).value
        check(len(out) == 1)
        return out[0]

    for value in (0, 255):
        signal((value,) * WIDTH)
    return signal


def confirmed(x):
    """A matching incident is evidence only when matching reviews do not conflict."""
    check(len(x) == WIDTH)
    return x[3] > 0 and not x[2]


class Policy:
    """Read a bounded, frozen set of additions, separate from the incumbent."""

    def __init__(self, stages):
        check(type(stages) is list and len(stages) <= MAX_STAGES)
        self.steps = []
        for item in stages:
            check(type(item) is dict and set(item) == {"code", "cells"})
            cells = item["cells"]
            check(type(cells) is list and 1 <= len(cells) <= 255)
            check(all(type(k) is int and 1 <= k <= 255 for k in cells) and cells == sorted(set(cells)))
            self.steps.append((compile_signal(item["code"]), set(cells)))

    def __call__(self, x):
        return confirmed(x) or any(fn(x) in cells for fn, cells in self.steps)


def _accepted(values, cases, omitted=None):
    support = defaultdict(set)
    seen = defaultdict(set)
    veto = {0}
    for value, (capture, actor, incident, _) in zip(values, cases, strict=True):
        if capture == omitted:
            continue
        if incident:
            support[value].add((capture, actor))
            seen[value].add(capture)
        else:
            veto.add(value)
    return sorted(k for k in support if k not in veto and len(support[k]) >= 3 and len(seen[k]) >= 2)


class Study:
    """Cases are completed, selected event judgements, ordered within each capture.

    A whole-window label is never a training target. Use data only up to the
    fixed development cutoff. Fitting and selection are not deployment approval.
    """

    metrics = METRICS
    max_offers = 4

    def __init__(self, cases):
        self.cases = tuple(cases)
        self.first = set()
        self.groups = set()
        self.owners = []
        marked = set()
        for i, (capture, actor, y, x) in enumerate(self.cases):
            check(capture is not None and actor is not None and type(y) is int and y in (0, 1))
            check(type(x) is tuple and len(x) == WIDTH and all(type(n) is int and 0 <= n <= 255 for n in x))
            self.groups.add(capture)
            self.owners.append((capture, actor))
            if y and (capture, actor) not in marked:
                self.first.add(i)
                marked.add((capture, actor))
        self.base = frozenset(i for i, r in enumerate(self.cases) if confirmed(r[-1]))

    def _holdout(self, values, gain, before):
        stable = false = 0
        # A capture cannot supply its own support or its own normal veto.
        for group in self.groups:
            other = _accepted(values, self.cases, group)
            for j, (capture, _, y, _) in enumerate(self.cases):
                if capture == group and j not in before and values[j] in other:
                    stable += int(j in gain)
                    false += 1 - y
        return stable, false

    def _eligible(self, stats):
        return stats["distinct_sources"] >= 2 and stats["captures"] >= 2

    def _fit(self, values, before):
        return values, _accepted(values, self.cases), ()

    def select(self, codes, prior, rank_code=DEFAULT_RANK):
        check(1 <= len(codes) <= self.max_offers and all(type(code) is str for code in codes))
        check(len(set(codes)) == len(codes) and len(prior) < MAX_STAGES)
        check(type(rank_code) is str and len(rank_code) <= 1600 and "#" not in rank_code)
        rank = Program(rank_code, "rank")
        for n in (0, 255):
            rank.run((n,) * len(self.metrics), fuel=1800)
        previous = Policy(prior)
        before = {i for i, r in enumerate(self.cases) if previous(r[-1])}
        covered = {self.owners[i] for i in before if self.cases[i][2]}
        choices, reports, seen = [], [], {}
        for index, code in enumerate(codes):
            signal = compile_signal(code)
            values = [signal(row[-1]) for row in self.cases]
            evidence, cells, feedback = self._fit(values, before)
            hits = {i for i, v in enumerate(values) if v in cells}
            gain = hits - before
            check(all(self.cases[i][2] for i in gain))
            counts = Counter(self.cases[i][0] for i in gain)
            owners = {self.owners[i] for i in gain}
            stable, false, *details = self._holdout(evidence, gain, before)
            fresh = sum(not any(self.cases[i][-1][2:4]) for i in gain)
            cold = sum(not any(self.cases[i][-1][:4]) for i in gain)
            stats = (len(gain), len(owners - covered), len(gain & self.first), len(counts),
                     len(gain) - max(counts.values(), default=0), fresh, cold, len(owners), len(cells),
                     stable, false, len(hits & before), *details, *feedback)
            measured = dict(zip(self.metrics, stats, strict=True))
            eligible = self._eligible(measured)
            score = rank.run(tuple(min(n, 255) for n in stats), fuel=1800).value[0] if eligible else 0
            report = dict(values=measured, eligible=eligible, priority=score)
            prev = seen.setdefault(frozenset(gain), index)
            if prev != index:
                report["same_decisions_as"] = prev
            reports.append(report)
            if score:
                choices.append(((score, len(gain), len(owners)), index, dict(code=code, cells=cells)))
        if not choices:
            return list(prior), None, reports
        _, winner, rule = max(choices, key=lambda item: item[0])
        return [*prior, rule], winner, reports
