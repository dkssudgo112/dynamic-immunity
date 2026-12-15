"""Vectorized development calculation. Independent from the product's rolling state."""

from __future__ import annotations

import numpy as np
from flow_independent import arithmetic, check
from relations.array_score import expression, mix

from dynamic_immunity.control.relations import split
from dynamic_immunity.control.workday import BASE, EXTENDED, evaluators


def percentile(x, spans):
    out = np.empty_like(x, dtype=np.int64)
    for _, sl in spans:
        v = x[sl]
        out[sl] = np.searchsorted(np.sort(v), v) * 1000 // len(v)
    return out


def offsets(day, user):
    n = len(day)
    ordered = np.lexsort((day, user))
    prior = np.full((n, 30), n, dtype=np.int32)
    for i in range(1, 31):
        old = ordered[:-i]
        cur = ordered[i:]
        take = (user[cur] == user[old]) & (day[cur] - day[old] <= 90)
        prior[cur[take], i - 1] = old[take]
    return prior


class Panel:
    def __init__(self, rows):
        self.day = rows[:, 0].astype(np.int64)
        self.user = rows[:, 1]
        self.raw = rows[:, 2:].astype(np.int64)
        self.n = len(rows)
        cuts = np.append(np.flatnonzero(self.day[1:] != self.day[:-1]) + 1, self.n)
        self.spans = []
        self.ties = {}
        left = 0
        for right in cuts:
            t = int(self.day[left])
            point = slice(left, int(right))
            self.spans.append((t, point))
            self.ties[t] = mix(int(right - left), t)
            left = int(right)
        self.prior = offsets(self.day, self.user)
        self.size = (self.prior < self.n).sum(axis=1)
        age = self.day[:, None] - np.append(self.day, -1000)[self.prior]
        self.week = age <= 7
        self.idx = np.arange(self.n)
        self.mid = np.maximum(self.size - 1, 0) // 2
        lo = np.maximum(self.size - 1, 0) // 4
        hi = 3 * np.maximum(self.size - 1, 0) // 4
        columns = list(np.ascontiguousarray(self.raw.T))
        base = columns.copy()
        for v in columns:
            history = np.append(v.astype(np.int32), np.int32(65536))[self.prior]
            history.sort(axis=1)
            dif = v - history[self.idx, self.mid]
            spread = history[self.idx, hi] - history[self.idx, lo]
            base.append(np.clip((13490 * dif) // (1349 + 1000 * spread), 0, 1000))
        base.extend(percentile(v, self.spans) for v in columns)
        base.extend(
            [
                np.sum(self.raw[:, [0, 4, 6, 8, 11]] > 0, axis=1),
                self.size,
                np.minimum(91, age[:, 0]),
                self.week.sum(axis=1),
            ]
        )
        check(len(base) == len(BASE) and all(x.dtype == np.int64 for x in base))
        self.base = base

    def author(self, source, *, hidden=(), omit=None):
        base = list(self.base)
        zero = np.zeros(self.n, dtype=np.int64)
        if hidden:
            for j in hidden:
                check(0 <= j < 16)
                for k in (j, j + 16, j + 32):
                    base[k] = zero
            base[48] = np.sum([base[j] > 0 for j in (0, 4, 6, 8, 11)], axis=0)
        if omit == "peer":
            base[32:48] = [zero] * 16
        if omit == "history":
            base[16:32] = [zero] * 16
            base[49:52] = [zero] * 3
        measure, rank = compile_pair(source)
        observed = measure(base)
        if omit == "history":
            return rank(
                [*base, observed, percentile(observed, self.spans), *([zero] * 5)]
            )
        prior = np.append(observed, 0)[self.prior]
        earlier = prior.max(axis=1)
        nonzero = (prior > 0).sum(axis=1)
        week = np.where(self.week, prior, 0).max(axis=1)
        prev = prior[:, 0].copy()
        prior[self.prior == self.n] = 1000001
        prior.sort(axis=1)
        median = np.where(self.size > 0, prior[self.idx, self.mid], 0)
        values = [
            *base,
            observed,
            zero if omit == "peer" else percentile(observed, self.spans),
            earlier,
            median,
            week,
            nonzero,
            prev,
        ]
        check(len(values) == len(EXTENDED))
        return rank(values)

    def order(self, points):
        check(len(points) == self.n and points.dtype == np.int64)
        out = {}
        for t, sl in self.spans:
            first = sl.start
            idx = np.lexsort((self.ties[t], -points[sl]))[:10]
            out[t] = [int(i + first) for i in idx]
        return out

    def controls(self):
        def top(x):
            return np.sort(np.asarray(x), axis=0)[-3:].sum(axis=0)

        base = self.base
        bits = np.array([n.bit_length() for n in range(65536)], dtype=np.int64)
        return {
            "blind": np.zeros(self.n, dtype=np.int64),
            "volume": bits[self.raw].sum(axis=1),
            "auth": base[16] + base[17] + base[19],
            "summary": top(base[16:28]),
            "personal": top(base[16:32]),
            "peer": top(base[32:48]),
            "combined": top(
                [
                    v * (50 + p) // 1050 + p // 25
                    for v, p in zip(base[16:32], base[32:48], strict=True)
                ]
            ),
        }


def compile_pair(text):
    f, g = evaluators(text)

    def one(code, production):
        calc = expression(code)
        shadow = arithmetic(code)

        def batch(values):
            out = calc(values)
            for i in {0, len(out) - 1, *range(23, len(out), 4093)}:
                row = tuple(int(x[i]) for x in values)
                check(int(out[i]) == production(row) == shadow(row))
            return out

        return batch

    a, b = split(text)
    return one(a, f), one(b, g)
