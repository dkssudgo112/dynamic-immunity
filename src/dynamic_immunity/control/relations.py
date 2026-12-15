"""Review account-to-endpoint relationships in closed windows, with bounded local history."""

from __future__ import annotations

import ast
from collections import Counter, deque
from itertools import groupby
from typing import NamedTuple

from .incident_priority import compile_score
from .model import require

HORIZON = 21
WINDOW = 28800
LIMIT = 2_000_000
INPUTS = (
    "observations_bits",
    "failures_bits",
    "elapsed_minutes",
    "actor_origins",
    "actor_targets",
    "actor_routes",
    "actor_new_origins",
    "actor_new_targets",
    "actor_new_triples",
    "origin_actors",
    "origin_targets",
    "origin_new_actors",
    "origin_new_routes",
    "target_actors",
    "target_origins",
    "target_new_actors",
    "past_actor_windows",
    "past_actor_origins",
    "past_actor_targets",
    "past_origin_actors",
    "past_target_actors",
    "past_route_windows",
    "past_reverse_windows",
    "past_actor_origin_windows",
    "past_actor_target_windows",
    "past_triple_windows",
    "actor_gap",
    "actor_origin_gap",
    "actor_target_gap",
    "past_origin_targets",
    "earlier_actor_routes",
    "earlier_origin_actors",
    "earlier_origin_triples",
    "earlier_incoming_to_origin",
    "earlier_same_actor_origin",
    "any_success",
)
CONTEXT = (
    "own",
    "actor_max",
    "actor_mean",
    "actor_nonzero",
    "origin_max",
    "origin_mean",
    "origin_nonzero",
    "target_max",
    "target_mean",
    "target_nonzero",
    "previous_actor_max",
    "previous_origin_max",
    "previous_target_max",
)
FIELDS = INPUTS + CONTEXT


class Link(NamedTuple):
    actor: object
    origin: object
    target: object
    first: int
    last: int
    total: int
    failed: int


def _keys(row):
    a, b, c = row[:3]
    return a, (a, b), (a, c), (b, c), (a, b, c)


def _timeline(rows):
    # Sort only by the first time of a distinct triple. Same-second peers
    # enter together after all measurements for that second have been made.
    recent = deque()
    users, origins, people, seen, received = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )

    def change(row, n):
        a, b, c = row[:3]
        users[a] += n
        origins[b] += n
        received[a, c] += n
        seen[a, b] += n
        people[b] += int(n > 0 and seen[a, b] == 1) - int(n < 0 and not seen[a, b])

    result = [None] * len(rows)
    for second, indices in groupby(
        sorted(range(len(rows)), key=lambda i: rows[i].first),
        key=lambda i: rows[i].first,
    ):
        while recent and recent[0].first < second - 3600:
            change(recent.popleft(), -1)
        group = list(indices)
        for i in group:
            a, b = rows[i][:2]
            result[i] = (users[a], people[b], origins[b], received[a, b], seen[a, b])
        for i in group:
            recent.append(rows[i])
            change(rows[i], 1)
    return result


def _counts(keys):
    return [Counter(k[i] for k in keys) for i in (0, 1)]


class History:
    """One scope. A caller must never mix aliases across scopes."""

    def __init__(self):
        self.past = deque()
        self.refs = [{} for _ in range(5)]
        self.neighbors = [(Counter(), Counter()) for _ in range(3)]
        self.size = 0
        self.last = -1

    def _degree(self, index, key, amount):
        if 1 <= index <= 3:
            for count, item in zip(self.neighbors[index - 1], key, strict=True):
                count[item] += amount
                if not count[item]:
                    del count[item]

    def vectors(self, t, rows):
        require(type(t) is int and self.last < t <= 2**40 and 0 < len(rows) <= LIMIT)
        for row in rows:
            require(isinstance(row, Link) and all(type(x) is int for x in row[3:]))
            require(
                0 <= row.first <= row.last < WINDOW
                and 0 <= row.failed <= row.total <= 2**31 - 1
                and row.total
                and (row.total > 1 or row.first == row.last)
            )
        current = [set() for _ in self.refs]
        for row in rows:
            for column, key in zip(current, _keys(row), strict=True):
                column.add(key)
        require(len(current[-1]) == len(rows))
        # Refuse an over-limit batch before modifying the previous snapshot.
        expired = sum(len(batch[-1]) for at, batch in self.past if at < t - HORIZON)
        require(self.size - expired + len(rows) <= LIMIT)
        while self.past and self.past[0][0] < t - HORIZON:
            _, old = self.past.popleft()
            self.size -= len(old[-1])
            for i, (tables, keys) in enumerate(zip(self.refs, old, strict=True)):
                for key in keys:
                    stamps = tables[key]
                    # At most 22 timestamps. Avoid a deque's allocation per unique key.
                    stamps.pop(0)
                    if not stamps:
                        del tables[key]
                        self._degree(i, key, -1)
        u, ab, ac, bc, triples = self.refs
        actor_origins, origin_users = _counts(current[1])
        actor_targets, target_users = _counts(current[2])
        origin_targets, target_origins = _counts(current[3])
        new_ab, new_b = _counts(current[1].difference(ab))
        new_ac, new_c = _counts(current[2].difference(ac))
        new_bc, _ = _counts(current[3].difference(bc))
        new_abc = Counter(k[0] for k in current[4].difference(triples))
        degree = Counter(r.actor for r in rows)
        (prior_a, prior_b), (prior_c, prior_users), (prior_routes, _) = self.neighbors
        temporal = _timeline(rows)
        out = []
        for row, clock in zip(rows, temporal, strict=True):
            a, b, c = row[:3]
            before = u.get(a, ())
            first = ab.get((a, b), ())
            second = ac.get((a, c), ())
            values = (
                row.total.bit_length(),
                row.failed.bit_length(),
                (row.last - row.first) // 60,
                actor_origins[a],
                actor_targets[a],
                degree[a],
                new_ab[a],
                new_ac[a],
                new_abc[a],
                origin_users[b],
                origin_targets[b],
                new_b[b],
                new_bc[b],
                target_users[c],
                target_origins[c],
                new_c[c],
                len(before),
                prior_a[a],
                prior_c[a],
                prior_b[b],
                prior_users[c],
                len(bc.get((b, c), ())),
                len(bc.get((c, b), ())),
                len(first),
                len(second),
                len(triples.get((a, b, c), ())),
                t - before[-1] if before else 22,
                t - first[-1] if first else 22,
                t - second[-1] if second else 22,
                prior_routes[b],
                *clock,
                int(row.total > row.failed),
            )
            require(len(values) == len(INPUTS))
            out.append(tuple(min(65535, v) for v in values))
        self.past.append((t, current))
        self.last = t
        self.size += len(rows)
        for i, (table, keys) in enumerate(zip(self.refs, current, strict=True)):
            for k in keys:
                if k not in table:
                    self._degree(i, k, 1)
                    table[k] = []
                table[k].append(t)
        return out


def split(source):
    require(
        type(source) is str
        and source.isascii()
        and 1 <= len(source) <= 1800
        and "#" not in source
    )
    pieces = source.strip().split("\ndef rank(counts):")
    require(len(pieces) == 2 and pieces[0].startswith("def observe(counts):"))
    pair = (
        pieces[0].replace("def observe(", "def rank(", 1),
        "def rank(counts):" + pieces[1],
    )
    for code in pair:
        # A straight-line subset also supports an independent bounded batch interpreter.
        node = ast.parse(code)
        require(not any(isinstance(x, (ast.If, ast.BoolOp)) for x in ast.walk(node)))
    return pair


def compile_pair(source):
    observe, rank = split(source)
    return compile_score(observe, width=len(INPUTS)), compile_score(
        rank, width=len(FIELDS)
    )


class Observer:
    def __init__(self, pair):
        self.measure, self.rank = pair
        self.prior = [{} for _ in range(3)]
        self.last = -1

    def scores(self, t, rows, values):
        require(t > self.last and len(rows) == len(values) and rows)
        observed = list(map(self.measure, values))
        stats = [{} for _ in range(3)]
        for link, v in zip(rows, observed, strict=True):
            for i, key in enumerate(link[:3]):
                state = stats[i].setdefault(key, [0, 0, 0, 0])
                state[0] = max(v, state[0])
                state[1] += v
                state[2] += int(v > 0)
                state[3] += 1
        result = []
        for row, raw, v in zip(rows, values, observed, strict=True):
            z = [v]
            for i, key in enumerate(row[:3]):
                mx, total, n, size = stats[i][key]
                z.extend((mx, total // size, min(1000000, n)))
            z.extend(
                self.prior[i].get(k, 0) if self.last == t - 1 else 0
                for i, k in enumerate(row[:3])
            )
            result.append((self.rank((*raw, *z)), tuple(z)))
        self.prior = [{k: r[0] for k, r in d.items()} for d in stats]
        self.last = t
        return result
