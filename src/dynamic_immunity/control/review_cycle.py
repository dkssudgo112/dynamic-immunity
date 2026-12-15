"""Daily advisory selection with delayed, operator-provided feedback.

Only counts reach the scoring functions. No function knows the outcome of
its own choice. The caller closes each day and supplies earlier verdicts.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from typing import NamedTuple

from .incident_priority import compile_score
from .model import require

FEATURES = (
    "rule_n",
    "rule_positive",
    "recent_n",
    "recent_positive",
    "context_n",
    "context_positive",
    "pair_n",
    "pair_positive",
    "shape_n",
    "shape_positive",
    "site_n",
    "site_positive",
    "last_verdict",
    "days_since_verdict",
    "previous_days_seen",
    "days_since_seen",
    "prior_groups",
    "today_rule_groups",
    "today_identical_groups",
    "size_bin",
    "outlier",
    "rule_rate",
    "pair_rate",
    "context_rate",
    "shape_rate",
    "site_rate",
)
CONTROLS = (
    "blind",
    "volume",
    "outlier",
    "history",
    "laplace",
    "recent",
    "context",
    "active",
)
MISSING = 3650


class Bin(NamedTuple):
    rule: object
    context: object
    size: int
    outlier: int
    count: int
    key: str


def review_change(before, after, old_hits, new_hits):
    """Compare confirmed individual selections on the same closed review days."""
    require(before["reviews"] == after["reviews"] > 0)
    require(len(old_hits) == before["positive"] and len(new_hits) == after["positive"])
    kept = sum(key in new_hits for key in old_hits)
    return {
        "kept": kept,
        "lost": len(old_hits) - kept,
        "gain": len(new_hits) - kept,
        "extra_false": max(0, after["false_positive"] - before["false_positive"]),
        "extra_unknown": max(0, after["unknown"] - before["unknown"]),
        "lost_breadth": max(0, before["breadth"] - after["breadth"]),
    }


def improves_review(normal, delayed):
    """Eligibility for further evaluation only, never permission to deploy."""
    return all(
        change["gain"] > 0
        and not any(
            change[k] for k in ("lost", "extra_false", "extra_unknown", "lost_breadth")
        )
        for change in (normal, delayed)
    )


def rate(n, positive):
    return 1000 * (positive + 1) // (n + 2)


class Memory:
    def __init__(self):
        self.count = defaultdict(lambda: [0, 0])
        self.latest = {}
        self.recent = defaultdict(deque)
        self.exposure = defaultdict(lambda: [0, None, 0])
        self.last_day = -1
        self.received = -1

    @staticmethod
    def dimensions(b):
        return (
            ("r", b.rule),
            ("c", b.context),
            ("p", b.rule, b.context),
            ("s", b.size, b.outlier),
            ("a",),
        )

    def confirm(self, day, b, positive):
        require(type(positive) is bool and day >= self.received and day > self.last_day)
        self.received = day
        for k in self.dimensions(b):
            v = self.count[k]
            v[0] += 1
            v[1] += positive
        self.latest[b.rule] = (day, 1 + int(positive))
        self.recent[b.rule].append((day, positive))

    def vectors(self, day, bins):
        require(day > self.last_day and day >= self.received and bins)
        today = Counter()
        for b in bins:
            today[b.rule] += b.count
        result = []
        for b in bins:
            (n, y), (c, z), (p, w), (s, h), (a, g) = (
                self.count.get(k, (0, 0)) for k in self.dimensions(b)
            )
            last, label = self.latest.get(b.rule, (day - MISSING, 0))
            q = self.recent[b.rule]
            while q and q[0][0] <= day - 14:
                q.popleft()
            seen, at, total = self.exposure[b.rule]
            v = (
                n,
                y,
                len(q),
                sum(x for _, x in q),
                c,
                z,
                p,
                w,
                s,
                h,
                a,
                g,
                label,
                min(MISSING, day - last),
                seen,
                MISSING if at is None else min(MISSING, day - at),
                total,
                today[b.rule],
                b.count,
                b.size,
                b.outlier,
                rate(n, y),
                rate(p, w),
                rate(c, z),
                rate(s, h),
                rate(a, g),
            )
            result.append((b, tuple(min(1_000_000, x) for x in v)))
        for rule, number in today.items():
            ticks, _, prior = self.exposure[rule]
            self.exposure[rule] = [ticks + 1, day, prior + number]
        self.last_day = day
        return result


def joint(v):
    # Shrink context and shape estimates toward the site. A joint vote has
    # higher weight than the detector marginal for a well-observed pair.
    prior = (v[23] + v[24] + 2 * v[25]) // 4
    base = (1000 * v[1] + 3 * prior) // (v[0] + 3)
    return (1000 * v[7] + 4 * base) // (v[6] + 4)


def control(name):
    require(name in CONTROLS)
    rank = {
        "blind": lambda v: 0,
        "volume": lambda v: v[19] * 1_000_001 + v[17],
        "outlier": lambda v: v[20],
        "history": lambda v: v[21] if v[0] >= 12 else 500,
        "laplace": lambda v: v[21],
        "recent": lambda v: rate(v[2], v[3]),
        "context": joint,
        "active": joint,
    }[name]
    if name == "active":
        return rank, lambda v: 1000 * v[20] + 500 - abs(500 - v[21])
    return rank, None


def _compile(text):
    return compile_score(text, width=len(FEATURES))


def programs(source, compiler=_compile):
    require(type(source) is str and source.isascii() and 0 < len(source) <= 1800)
    parts = source.strip().split("\ndef explore(counts):")
    require(len(parts) <= 2 and parts[0].startswith("def rank(counts):"))
    rank = compiler(parts[0].strip())
    explore = compiler("def rank(counts):" + parts[1]) if len(parts) == 2 else None
    return rank, explore


def choose(vectors, limit, policy):
    require(type(limit) is int and 1 <= limit <= 1000)
    rank, explore = policy
    budget = min(limit, len({b.rule for b, _ in vectors}))
    reserve = max(1, budget // 5) if explore and budget >= 2 else 0
    selected = set()
    result = []
    for fn, n, role in (
        (rank, budget - reserve, "rank"),
        (explore, reserve, "explore"),
    ):
        if n == 0:
            continue
        best = {}
        for b, v in vectors:
            if b.rule in selected:
                continue
            score = fn(v)
            entry = (score, b.key, b, v, role)
            if b.rule not in best or entry[:2] > best[b.rule][:2]:
                best[b.rule] = entry
        for entry in sorted(best.values(), key=lambda e: e[:2], reverse=True)[:n]:
            selected.add(entry[2].rule)
            result.append(entry)
    require(len(result) == budget)
    return result
