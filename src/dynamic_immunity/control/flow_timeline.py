"""Source-relative context and accounting for completed five-minute network windows.

This module does not inspect packets or load a policy from the operator. Labels are used only
in the accounting stage after every decision for that window has been made.
"""

from __future__ import annotations

from collections import Counter, deque
from functools import lru_cache

from .flow_review import FIELDS, HISTORY, MAX_HISTORY, SPAN
from .model import require
from ..immune.program import Program

# Keep a small amount of historical state per active source. Reference counts always
# exclude the current source, even if the same device accounted for most past activity.
INDICES = (0, 1, 2, 6, 7, 9, 13, 15, 22, 24, 30, 34)
KEYS = tuple(FIELDS[i] for i in INDICES)
CONTEXT = (
    *FIELDS,
    "prior_others_bits",
    "since_previous",
    *("past_mean_" + k for k in KEYS),
    *("upper_tail_bits_" + k for k in KEYS),
    *("lower_tail_bits_" + k for k in KEYS),
)


def _tables(count):
    running = 0
    result = []
    for n in count:
        result.append(running)
        running += n
    return result


class PeerHistory:
    def __init__(self):
        self.batches = deque()
        self.hist = [[0] * 256 for _ in INDICES]
        self.entries = 0
        self.last = -1

    def extend(self, window, vectors):
        require(type(window) is int and window > self.last and vectors)
        while self.batches and self.batches[0][0] < window - HISTORY:
            _, old = self.batches.popleft()
            for row in old.values():
                for h, v in zip(self.hist, row, strict=True):
                    h[v] -= 1
            self.entries -= len(old)
        require(self.entries + len(vectors) <= MAX_HISTORY)
        less = [_tables(h) for h in self.hist]
        eligible = {}
        current = {}
        for who, x in vectors.items():
            require(len(x) == len(FIELDS) and all(type(v) is int and 0 <= v <= 255 for v in x))
            values = tuple(x[i] for i in INDICES)
            current[who] = values
            past = [(w, g[who]) for w, g in self.batches if who in g]
            others = self.entries - len(past)
            means, upper, lower = [], [], []
            for i, v in enumerate(values):
                below = less[i][v]
                above = self.entries - below - self.hist[i][v]
                own = 0
                for _, row in past:
                    own += row[i]
                    below -= row[i] < v
                    above -= row[i] > v
                means.append(own // max(1, len(past)))
                upper.append(((others + 1) // (others - below + 1)).bit_length() - 1)
                lower.append(((others + 1) // (others - above + 1)).bit_length() - 1)
            gap = window - past[-1][0] if past else 0
            eligible[who] = (*x, others.bit_length(), gap, *means, *upper, *lower)
        for row in current.values():
            for h, v in zip(self.hist, row, strict=True):
                h[v] += 1
        self.entries += len(current)
        self.batches.append((window, current))
        self.last = window
        return eligible


def rule(code):
    require(type(code) is str and len(code) <= 1800 and "#" not in code)
    compiled = Program(code, "rank")

    @lru_cache(maxsize=8192)
    def score(values):
        require(len(values) == len(CONTEXT) and all(type(v) is int and 0 <= v <= 255 for v in values))
        return compiled.run(values, fuel=1600).value[0]

    for n in (0, 1, 100, 255):
        score((n,) * len(CONTEXT))
    return score


class FirstHit:
    """A source is credited only for an alert in an adjudicated incident window.

    An unobserved detection delay is a miss, never an immediate hit. The reported
    delay is between window closes, not time since the actual start of an incident.
    """

    def __init__(self):
        self.all_sources = set()
        self.reviewed = set()
        self.first = {}
        self.delays = {}
        self.false_sources = set()
        self.openings = Counter()
        self.previous = {}
        self.last = -1

    def observe(self, w, source, verdict, alert):
        require(w >= self.last and type(alert) is bool and verdict in ("normal", "incident", None))
        self.last = w
        self.all_sources.add(source)
        require(len(self.all_sources) <= MAX_HISTORY)
        if alert:
            self.reviewed.add(source)
            if verdict == "normal":
                self.false_sources.add(source)
        if verdict != "incident":
            return
        self.first.setdefault(source, w)
        if alert:
            self.delays.setdefault(source, w - self.first[source])
        if source not in self.previous or w - self.previous[source] > HISTORY:
            self.openings["episodes"] += 1
            self.openings["at_start"] += int(alert)
        self.previous[source] = w

    def report(self):
        times = sorted(self.delays.values())
        return {
            "sources": len(self.all_sources),
            "reviewed_sources": len(self.reviewed),
            "sources_with_normal_alerts": len(self.false_sources),
            "marked_sources": len(self.first),
            "found_sources": len(times),
            "missed_sources": len(self.first) - len(times),
            "first_window_hits": times.count(0),
            "within_two_more_windows": sum(v <= 2 for v in times),
            "median_delay_seconds_among_hits": (times[(len(times) - 1) // 2] + times[len(times) // 2]) * SPAN // 2
            if times
            else None,
            "episodes": self.openings["episodes"],
            "episodes_at_start": self.openings["at_start"],
        }
