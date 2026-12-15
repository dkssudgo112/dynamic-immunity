"""Review closed workdays locally. No model requests, external labels or policy mutations."""

from __future__ import annotations

from bisect import bisect_left
from collections import deque
from statistics import median_low

from .incident_priority import compile_score
from .model import require
from .relation_review import mix
from .relations import split

FIELDS = (
    "logins",
    "outside_logins",
    "workstations",
    "new_workstation_logins",
    "connections",
    "outside_connections",
    "media_writes",
    "outside_media_writes",
    "external_messages",
    "external_with_attachments",
    "external_kib",
    "new_web_domains",
    "login_before_connect",
    "connect_before_write",
    "outside_login_before_connect",
    "write_before_external",
)
BASE = (
    FIELDS
    + tuple("rise_" + k for k in FIELDS)
    + tuple("peer_" + k for k in FIELDS)
    + (
        "channels",
        "past_active_days",
        "last_gap",
        "past_week_active_days",
    )
)
EXTENDED = BASE + (
    "observation",
    "peer_rank",
    "previous_max",
    "previous_median",
    "week_max",
    "past_nonzero",
    "previous_value",
)
CONTROLS = ("blind", "volume", "auth", "summary", "personal", "peer", "combined")
HORIZON = 90
DATES = 30


def evaluators(source):
    a, b = split(source)
    return compile_score(a, width=len(BASE)), compile_score(b, width=len(EXTENDED))


def personal(values, rows):
    if not rows:
        return (0,) * len(FIELDS)
    n = len(rows) - 1
    out = []
    for j, value in enumerate(values):
        if value == 0:
            out.append(0)
            continue
        col = sorted(r[1][j] for r in rows)
        spread = col[3 * n // 4] - col[n // 4]
        out.append(
            min(1000, max(0, 13490 * (value - col[n // 2]) // (1349 + 1000 * spread)))
        )
    return tuple(out)


def ranks(column):
    ordered = sorted(column)
    return [1000 * bisect_left(ordered, z) // len(ordered) for z in column]


def channels(x):
    return sum(x[i] > 0 for i in (0, 4, 6, 8, 11))


def recent(observed, t, history, peer):
    all_values = [r[2] for r in history]
    return (
        observed,
        peer,
        max(all_values, default=0),
        sorted(all_values)[(len(all_values) - 1) // 2] if all_values else 0,
        max((r[2] for r in history if r[0] >= t - 7), default=0),
        sum(v > 0 for v in all_values),
        all_values[-1] if all_values else 0,
    )


def control(name, x):
    def top(a):
        return sum(sorted(a)[-3:])

    if name == "blind":
        return 0
    if name == "volume":
        return sum(a.bit_length() for a in x[:16])
    if name == "auth":
        return x[16] + x[17] + x[19]
    if name == "summary":
        return top(x[16:28])
    if name == "personal":
        return top(x[16:32])
    if name == "peer":
        return top(x[32:48])
    require(name == "combined")
    return top(
        v * (50 + p) // 1050 + p // 25 for v, p in zip(x[16:32], x[32:48], strict=True)
    )


def order(t, scores, limit=10):
    return sorted(range(len(scores)), key=lambda i: (-scores[i], mix(i, t)))[:limit]


class Allowance:
    """A shadow queue can save reviews for later this week. It cannot borrow future slots."""

    def __init__(self):
        self.last = -1
        self.credit = 0
        self.history = []

    def step(self, day, scores, *, warming=False):
        require(type(day) is int and self.last < day and scores)
        require(all(type(v) is int and 0 <= v <= 1000000 for v in scores))
        self.history = [(t, x) for t, x in self.history if t >= day - 28]
        if (day + 3) // 7 != (self.last + 3) // 7:
            self.credit = 0
        fixed = min(10, len(scores))
        same = [x for t, x in self.history if (day - t) % 7 == 0]
        tails = same if len(same) >= 2 else [x for t, x in self.history]
        if tails:
            bar = median_low(tails)
            requested = min(15, max(5, sum(v > bar for v in scores)))
        else:
            requested = 10
        available = fixed + self.credit
        take = min(available, requested, len(scores))
        self.credit = 0 if warming else min(25, available - take)
        if fixed == 10:
            self.history.append((day, sorted(scores, reverse=True)[9]))
        self.last = day
        return {
            "rows": take,
            "fixed": fixed,
            "credit": self.credit,
            "requested": requested,
        }


def supplement(left, right):
    if len(left) < 10:
        return left
    result = left[:8]
    for i in right:
        if i not in result:
            result.append(i)
            if len(result) == 10:
                break
    require(len(result) == 10)
    return result


class History:
    """Keep at most 30 active days in 90 calendar days per local alias."""

    def __init__(self):
        self.memory = {}
        self.last = -1
        self.allowance = Allowance()

    def prepare(self, t, rows):
        require(type(t) is int and self.last < t < 2**31 and rows)
        for x in rows.values():
            require(
                len(x) == len(FIELDS)
                and all(type(n) is int and 0 <= n <= 65535 for n in x)
            )
        ids = sorted(rows)
        trimmed = {}
        for key, group in self.memory.items():
            if group[-1][0] < t - HORIZON:
                continue
            while group[0][0] < t - HORIZON:
                group.popleft()
            trimmed[key] = group
        self.memory = trimmed
        peers = [ranks([rows[k][j] for k in ids]) for j in range(len(FIELDS))]
        base = []
        for i, user in enumerate(ids):
            hist = self.memory.get(user, ())
            x = tuple(rows[user])
            base.append(
                x
                + personal(x, hist)
                + tuple(q[i] for q in peers)
                + (
                    channels(x),
                    len(hist),
                    t - hist[-1][0] if hist else HORIZON + 1,
                    sum(z[0] >= t - 7 for z in hist),
                )
            )
        return ids, base

    def score(self, t, rows, program):
        ids, base = self.prepare(t, rows)
        measure, rank = program
        observed = [measure(r) for r in base]
        peer = ranks(observed)
        vectors = [
            b + recent(observed[i], t, self.memory.get(ids[i], ()), peer[i])
            for i, b in enumerate(base)
        ]
        result = [rank(v) for v in vectors]
        for i, k in enumerate(ids):
            self.memory.setdefault(k, deque(maxlen=DATES)).append(
                (t, tuple(rows[k]), observed[i])
            )
        self.last = t
        return ids, vectors, result
