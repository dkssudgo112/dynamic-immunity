"""A single supplemental opportunity after a delayed, confirmed incident.

No labels from the supplemental audit are visible here. A missing action may
disable features but can never establish a relationship on its own.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from heapq import heappop, heappush

from ..control.model import exact, require
from .hourly import HOUR, LIFE

FIELDS = (
    "same_peer", "recent_peer", "same_action", "recent_action", "missing_action",
    "within_minute", "within_five", "within_hour", "two_in_hour", "three_in_five",
    "many_peers", "one_peer", "one_action", "early", "aged", "multiple_incidents",
    "prior_hit", "prior_false", "normal_since", "regular",
)
MAX_PENDING = 500_000


@dataclass
class Episode:
    ready: int
    ticket: str
    peer: object
    action: object
    prior: bool
    recent: deque = field(default_factory=lambda: deque(maxlen=12))
    used: bool = False
    normal: bool = False


@dataclass(frozen=True)
class Opportunity:
    ticket: str
    ready: int
    values: tuple
    confirmed: int | None


class Witness:
    def __init__(self, missing=None):
        self.missing = missing
        self.pending = []
        self.active = {}
        self.feedback = {}
        self.last = -1
        self.sequence = 0
        self.batch = {}

    def submit(self, actor, peer, action, line, ticket, ready, positive, *, warning=False):
        require(type(ready) is int and ready >= self.last and type(positive) is bool)
        require(type(line) is int and line > 0 and self.sequence < MAX_PENDING)
        self.sequence += 1
        heappush(self.pending, (ready, line, self.sequence, actor, peer, action, ticket, positive, warning))

    def _advance(self, now):
        if self.last == now:
            return
        require(now > self.last)
        # A tied second contributes only its last observation to the next second.
        for actor, row in self.batch.items():
            self.active[actor].recent.append(row)
        self.batch.clear()
        self.last = now
        while self.pending and self.pending[0][0] < now:
            ready, _, _, actor, peer, action, ticket, positive, warning = heappop(self.pending)
            old = self.active.get(actor)
            if warning:
                self.feedback[actor] = ready, positive
            elif positive:
                repeat = old is not None and ready <= old.ready + LIFE
                self.active[actor] = Episode(ready, ticket, peer, action, repeat)
            elif old is not None and ready > old.ready:
                old.normal = True

    def observe(self, now, actor, peer, action, *, existing):
        self._advance(now)
        state = self.active.get(actor)
        if state is None or state.used or now > state.ready + LIFE:
            return None
        self.batch[actor] = now, peer, action
        history = state.recent
        if existing or not history:
            return None
        gap = now - history[-1][0]
        previous = history[-1][0] - history[-2][0] if len(history) >= 2 else 0
        same = peer == state.peer
        peers = {item[1] for item in history}
        actions = {item[2] for item in history}
        dense = len(history) >= 2 and now - history[-2][0] <= HOUR
        if not (same or peer in peers or gap <= 300 or dense):
            return None
        state.used = True
        verdict = self.feedback.get(actor)
        confirmed = verdict[0] if verdict and now <= verdict[0] + LIFE else None
        known = self.missing not in (action, state.action)
        bits = (
            same, peer in peers, known and action == state.action, known and action in actions, not known,
            gap <= 60, gap <= 300, gap <= HOUR, dense, len(history) >= 3 and now - history[-3][0] <= 300,
            len(peers) >= 3, len(history) >= 2 and len(peers) == 1,
            known and len(history) >= 2 and len(actions) == 1 and self.missing not in actions,
            now <= state.ready + 300, now > state.ready + HOUR, state.prior,
            confirmed is not None and verdict[1], confirmed is not None and not verdict[1], state.normal,
            previous > 0 and abs(gap - previous) <= max(1, previous // 5),
        )
        return Opportunity(state.ticket, state.ready, tuple(map(int, bits)), confirmed)


def project(values, features):
    return sum(values[j] << i for i, j in enumerate(features))


class Policy:
    """Only finite projections on named bits. No code, conditions or paths from a model."""
    fields = FIELDS

    def __init__(self, stages):
        require(type(stages) is list and len(stages) <= 12)
        self.rules = []
        for stage in stages:
            exact(stage, ("features", "cells"))
            features, cells = stage["features"], stage["cells"]
            require(type(features) is list and 1 <= len(features) <= 8)
            require(all(type(x) is int and 0 <= x < len(self.fields) for x in features))
            require(features == sorted(set(features)))
            require(type(cells) is list and 1 <= len(cells) <= 2 ** len(features))
            require(all(type(x) is int and 0 <= x < 2 ** len(features) for x in cells))
            require(cells == sorted(set(cells)))
            self.rules.append((features, set(cells)))

    def match(self, values):
        for i, (features, cells) in enumerate(self.rules, 1):
            if project(values, features) in cells:
                return i
        return 0


@dataclass(frozen=True)
class Example:
    source: str
    line: int
    actor: int | str
    observed: int
    ready: int
    values: tuple
    verdict: int
    late: bool
    before_split: bool = True


METRICS = ("actors", "masked_actors", "future", "hits", "masked_hits", "records", "outside_largest",
           "both", "new_actors", "prior_hit", "no_prior", "late", "cells", "weakest", "collisions")
FOCUS = ("missed", "no_prior", "after_hit", "masked", "overlap")
SUPPORT = ("all", "observed", "invariant", "history", "cold", "recurring_peer", "rapid")
FIXED = dict(focus="missed", support="all", order=None)


def mask(values):
    return tuple(1 if j == 4 else 0 if j in (2, 3, 12) else x for j, x in enumerate(values))


def eligible(support, values, masked):
    if support == "all":
        return True
    if support == "observed":
        return not masked
    if support == "invariant":
        return bool(values[0] or values[1] or values[8])
    if support == "history":
        return bool(values[16])
    if support == "cold":
        return not values[16]
    if support == "recurring_peer":
        return bool(values[0] or values[1])
    require(support == "rapid")
    return bool(values[6])


def fit(rows, features, method, previous, *, early=False, accepts=eligible):
    """Count a subject once, even across views. Negative vetoes include both views."""
    support = defaultdict(set)
    periods = defaultdict(set)
    veto = set()
    for i, case in enumerate(rows):
        if early and (case.late or not case.before_split):
            continue
        for m, v in enumerate((case.values, mask(case.values))):
            cell = project(v, features)
            if case.verdict != 1:
                veto.add(cell)
            elif (i, m) not in previous and accepts(method, v, m):
                support[cell].add((case.source, case.actor))
                periods[cell].add(case.late)
    keep = {k for k, actors in support.items()
            if k not in veto and len(actors) >= 2 and (early or len(periods[k]) == 2)}
    return sorted(keep), min((len(support[k]) for k in keep), default=0), len(support.keys() & veto)


def captures(rows, policy, policy_type=Policy):
    model = policy_type(policy)
    return {(i, m) for i, case in enumerate(rows) for m, v in enumerate((case.values, mask(case.values)))
            if model.match(v)}


class Study:
    policy_type = Policy
    accepts = staticmethod(eligible)

    def __init__(self, rows):
        self.rows = list(rows)
        require(len(self.rows) == len({(r.source, r.line) for r in self.rows}) > 0)
        self.paths = {"base": ([], [])}
        self.results = {}
        self.decisions = {"base": (set(), set())}

    def candidate(self, old, key, features, method):
        parent, restricted = self.paths[old]
        already, seen = self.decisions[old]
        cells, weakest, clashes = fit(self.rows, features, method, already, accepts=self.accepts)
        initial, _, _ = fit(self.rows, features, method, seen, early=True, accepts=self.accepts)
        full = parent + ([dict(features=features, cells=cells)] if cells else [])
        early = restricted + ([dict(features=features, cells=initial)] if initial else [])
        chosen, history = captures(self.rows, full, self.policy_type), captures(self.rows, early, self.policy_type)
        require(already <= chosen and seen <= history)
        gain = chosen - already
        main = {i for i, v in gain if not v}
        hidden = {i for i, v in gain if v}
        require(all(self.rows[i].verdict == 1 for i, _ in chosen))
        new_history = history - seen
        later = {i for i, _ in new_history if self.rows[i].late}
        misses = sum(self.rows[i].verdict != 1 for i in later)
        future = sum((i, 0) in new_history for i in main if self.rows[i].late)

        def actor(i):
            r = self.rows[i]
            return r.source, r.actor

        records = defaultdict(int)
        for i in main:
            records[self.rows[i].source] += 1
        actors = {actor(i) for i in main}
        prior = {actor(i) for i, m in already if not m}
        confirmed = sum(self.rows[i].values[16] for i in main)
        values = [len(actors), len({actor(i) for i in hidden}), future, len(main), len(hidden), len(records),
                  len(main) - max(records.values(), default=0), len(main & hidden), len(actors - prior),
                  confirmed, len(main) - confirmed, sum(self.rows[i].late for i in main), len(cells), weakest, clashes]
        name = f"{old}.{key}.{method}"
        self.paths[name] = full, early
        self.decisions[name] = chosen, history
        return dict(name=name, features=features, cells=cells, values=values, future_errors=misses,
                    eligible=bool(main) and misses == 0)

    def select(self, old, pool, method):
        pick = old
        best = None
        results = []
        for key, features in pool.items():
            token = old, key, method["support"]
            if token not in self.results:
                self.results[token] = self.candidate(old, key, features, method["support"])
            report = self.results[token]
            results.append(report)
            v = report["values"]
            if not report["eligible"]:
                continue
            order = method["order"]
            if order is None:
                score = tuple(v[:4])
            else:
                score = sum(x * y for x, y in zip(v, order, strict=True))
                if score <= 0:
                    continue
            if best is None or score > best:
                best, pick = score, report["name"]
        return pick, results

    def profile(self, old, focus):
        chosen = self.decisions[old][0]
        data = []
        for i, case in enumerate(self.rows):
            if focus == "overlap":
                if case.verdict != 0:
                    continue
            elif case.verdict != 1 or (i, int(focus == "masked")) in chosen:
                continue
            if focus == "after_hit" and not case.values[16] or focus == "no_prior" and case.values[16]:
                continue
            data.append(mask(case.values) if focus == "masked" else case.values)
        return [] if len(data) < 5 else [len(data), [100 * sum(col) // len(data) for col in zip(*data)]]

class Contrasts:
    """Offline-only comparison. Exact collisions cannot be separated by these bits."""
    def __init__(self):
        self.groups = defaultdict(Counter)

    def add(self, key, verdict):
        self.groups[key][verdict] += 1

    def report(self):
        mixed = [v for v in self.groups.values() if v[0] and v[1]]
        return dict(groups=len(self.groups), mixed=len(mixed), incidents=sum(v[1] for v in mixed),
                    normals=sum(v[0] for v in mixed), unknown=sum(v[2] for v in self.groups.values()))
