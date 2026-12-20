"""Learn from delayed reviewed cases, only to distinguish tied second reviews."""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from hashlib import sha256
from heapq import heappop, heappush

from ..control.model import canonical, exact, require
from .hourly import DEFAULT, HOUR, scores
from .schedule import FIELDS

ORDER = ("same_peer", "same_action", "same_pair", "peer_return", "action_return",
         "peer_streak", "action_streak", "accelerating", "slowing", "stable_gap",
         "two_prior_seconds", "missing_action")
METRICS = ("risk", "local_risk", "difference", "conflict", "new_variant",
           "opposed", "confirmed", "novel", "burst", "changed_peer")
FORMAT = "di.hourly-acquisition.v1"


def validate(policy):
    exact(policy, ("format", "projection", "detail", "minimum", "days", "weights", "margin"))
    require(policy["format"] == FORMAT)
    for key, low, high, limit in (("projection", 2, 8, len(FIELDS)), ("detail", 1, 6, len(ORDER))):
        fields = policy[key]
        require(type(fields) is list and low <= len(fields) <= high)
        require(all(type(k) is int and 0 <= k < limit for k in fields))
        require(fields == sorted(set(fields)))
    for key, low, high in (("minimum", 1, 12), ("days", 1, 30), ("margin", 0, 3200)):
        require(type(policy[key]) is int and low <= policy[key] <= high)
    require(type(policy["weights"]) is list and len(policy["weights"]) == len(METRICS))
    require(all(type(w) is int and -16 <= w <= 16 for w in policy["weights"]))
    return policy


def signature(row, last, prior, missing):
    t, _, peer, action = row
    known = action != missing
    if last is None:
        return int(not known) << 11
    a, b, c = last
    require(a < t)
    same = peer == b
    match = known and c != missing and action == c
    repeat = streak = returns = series = faster = slower = regular = False
    if prior is not None:
        s, old_peer, old_action = prior
        require(s < a)
        repeat = not same and peer == old_peer
        streak = same and peer == old_peer
        returns = known and c != missing and not match and action == old_action
        series = match and action == old_action
        gap, previous = t - a, a - s
        faster, slower = 4 * gap <= previous, gap >= 4 * previous
        regular = abs(previous - gap) <= max(1, previous // 5)
    bits = (same, match, same and match, repeat, returns, streak, series, faster, slower, regular,
            prior is not None, not known)
    return sum(int(b) << k for k, b in enumerate(bits))


@dataclass(frozen=True)
class Pool:
    first: tuple
    second: tuple
    tied: int


class Ties:
    """Capture BEFORE the default scheduler coalesces equivalent candidates."""
    def __init__(self, missing=None):
        self.missing = missing
        self.history = {}
        self.score = scores(DEFAULT)
        self._reset()

    def _reset(self):
        self.first = None
        self.top = {}
        self.best = -1
        self.tied = 0

    def observe(self, line, row, flags, first):
        t, actor, peer, action = row
        current, last, prior = self.history.get(actor, (None, None, None))
        if current is not None and current[0] < t:
            last, prior = current, last
        self.history[actor] = (t, peer, action), last, prior
        weight = self.score(flags)
        if not first and weight < self.best:
            return
        original = flags & 65535
        order = signature(row, last, prior, self.missing)
        item = line, original, order
        if first:
            require(self.first is None)
            self.first = item
            return
        if weight > self.best:
            self.top.clear()
            self.best, self.tied = weight, 0
        self.tied += 1
        self.top.setdefault((original, order), item)

    def finish(self, anchor, second):
        require(self.first is not None and self.first[0] == anchor[0])
        require(bool(self.top) == (second is not None))
        if self.top:
            require(next(iter(self.top.values()))[0] == second[0])
        result = Pool(self.first, tuple(self.top.values()), self.tied)
        self._reset()
        return result


class Learner:
    """At most two scheduled judgements can enter a single hour's history."""
    def __init__(self, policy):
        self.policy = validate(policy)
        self.coarse = sum(1 << i for i in policy["projection"])
        self.fine = sum(1 << i for i in policy["detail"])
        self.pending = []
        self.history = deque()
        self.totals = Counter()
        self.details = Counter()
        self.chain = sha256()
        self.last = -1

    def submit(self, item, issued, reviewed, verdict):
        require(type(verdict) is int and verdict in (0, 1))
        require(reviewed >= issued)
        ready = max(issued + HOUR, reviewed)
        require(ready >= self.last)
        heappush(self.pending, (ready, item, verdict))

    def _count(self, item, y, delta):
        _, base, order = item
        coarse, fine = base & self.coarse, order & self.fine
        for table, key in ((self.totals, (coarse, y)), (self.details, (coarse, fine, y))):
            table[key] += delta
            if not table[key]:
                del table[key]

    def advance(self, at):
        require(at > self.last)
        self.last = at
        while self.pending and self.pending[0][0] < at:
            entry = heappop(self.pending)
            self.history.append(entry)
            self._count(entry[1], entry[2], 1)
            self.chain.update(canonical(entry) + b"\n")
        minimum = at - self.policy["days"] * 24 * HOUR
        while self.history and self.history[0][0] < minimum:
            _, item, verdict = self.history.popleft()
            self._count(item, verdict, -1)

    def evidence(self, item):
        _, base, order = item
        c, f = base & self.coarse, order & self.fine
        a, b = self.totals[c, 1], self.totals[c, 0]
        u, v = self.details[c, f, 1], self.details[c, f, 0]
        known = a + b >= self.policy["minimum"]
        local = u + v >= self.policy["minimum"]
        risk = 100 * (a + 1) // (a + b + 2) if known else 50
        rate = 100 * (u + 1) // (u + v + 2) if local else risk
        return (risk, rate, abs(rate - risk), 100 * int(known and a > 0 and b > 0),
                100 * int(known and not (u or v)), 100 * int(local and (a > b) != (u > v)),
                100 * int(local and u > 0 and not v), 100 * int(not (a or b)),
                100 * int(bool(base & 2)), 100 * int(not order & 1))

    def select(self, pool, at):
        self.advance(at)
        if not pool.second:
            return None
        original = pool.second[0]
        if len(pool.second) == 1:
            return original
        weights = self.policy["weights"]

        def score(item):
            return sum(a * b for a, b in zip(weights, self.evidence(item), strict=True))

        best = max(pool.second, key=score)
        if score(best) <= score(original) + self.policy["margin"]:
            return original
        return best
