"""Learn bounded observation functions against independent labels. No provider or storage access."""

from __future__ import annotations

import math
from collections import Counter
from functools import lru_cache

from ..control.observation import FIELDS
from .program import Program, check

ZERO = "def observe(counts):\n    return [0]"
FUEL = 1800
ROUNDS = 32
DEPTH = 3


class Sensor:
    """One fixed-width, total measurement function. No changing future rows or label access."""

    def __init__(self, code, tools=()):
        check(type(code) is str and len(code) <= 2000 and "#" not in code)
        check(len(tools) <= 4 and all(type(t) is str and len(t) <= 1600 and "#" not in t for t in tools))
        pipeline = [Program(text, "observe") for text in tools]
        program = Program(code, "observe")
        self.code = code
        widths = []
        for tool in pipeline:
            widths.append(len(tool.run([0] * (len(FIELDS) + sum(widths)), fuel=FUEL).value))

        def measure(x):
            check(len(x) == len(FIELDS) and all(type(n) is int and 0 <= n <= 255 for n in x))
            for tool, width in zip(pipeline, widths):
                extra = tool.run(x, fuel=FUEL).value
                check(len(extra) == width)
                x = (*x, *extra)
            return tuple(program.run(x, fuel=FUEL).value)

        self.measure = lru_cache(maxsize=8192)(measure)
        self.width = len(self.measure((0,) * len(FIELDS)))
        self((255,) * len(FIELDS))

    def __call__(self, vector):
        values = self.measure(vector)
        check(len(values) == self.width)
        return values


def key(cat, signal):
    return f"{cat}/{signal}"


def priors(rows):
    """Use other groups only when encoding a fit row. No target encoding on its own organization."""
    counts = Counter()
    hits = Counter()
    for group, cat, signal, y, _, _ in rows:
        for name in ("", cat, key(cat, signal)):
            for k in (name, (group, name)):
                counts[k] += 1
                hits[k] += y
    return {k: [hits[k], n] for k, n in counts.items()}


def base(table, cat, signal, group=None):
    out = []
    rate = 0.5
    for name in ("", cat, key(cat, signal)):
        hits, total = table.get(name, (0, 0))
        if group is not None:
            a, b = table.get((group, name), (0, 0))
            hits, total = hits - a, total - b
        rate = (hits + 12 * rate) / (total + 12)
        if name:
            out.extend([round(255 * rate), total.bit_length()])
    return tuple(out)


def prob(raw):
    return 1 / (1 + math.exp(-raw))


def walk(tree, x):
    while isinstance(tree, list):
        i, t, left, right = tree
        tree = left if x[i] <= t else right
    return tree


def _tree(x, grad, hess, indices, depth, minimum):
    """Small histogram tree. Regularize each leaf by eight pseudo-observations."""
    n = len(indices)
    total = sum(grad[j] for j in indices)
    weight = sum(hess[j] for j in indices)
    leaf = 0.20 * total / (weight + 8)
    if not depth or n < minimum * 2:
        return leaf
    best = total * total / (weight + 8) + 0.01
    split = None
    for i in range(len(x[0])):
        cells = {}
        for j in indices:
            cell = cells.setdefault(x[j][i], [0.0, 0.0, 0])
            cell[0] += grad[j]
            cell[1] += hess[j]
            cell[2] += 1
        g, h, m = 0.0, 0.0, 0
        for t in sorted(cells):
            a, b, c = cells[t]
            g, h, m = g + a, h + b, m + c
            if m < minimum or n - m < minimum:
                continue
            gain = g * g / (h + 8) + (total - g) ** 2 / (weight - h + 8)
            if gain > best:
                best, split = gain, (i, t)
    if not split:
        return leaf
    i, t = split
    sides = ([], [])
    for j in indices:
        sides[int(x[j][i] > t)].append(j)
    return [i, t, *[_tree(x, grad, hess, side, depth - 1, minimum) for side in sides]]


def boost(x, y, minimum, rounds=ROUNDS):
    values = [0.0] * len(y)
    trees = []
    for _ in range(rounds):
        rates = [prob(r) for r in values]
        tree = _tree(
            x, [a - b for a, b in zip(y, rates)], [p * (1 - p) for p in rates], range(len(x)), DEPTH, minimum
        )
        trees.append(tree)
        for j, vec in enumerate(x):
            values[j] += walk(tree, vec)
    return trees


def fit(rows, code, *, trainer=boost, tools=(), sample=None, units=4):
    sensor = Sensor(code, tools)
    check(type(units) is int and 1 <= units <= 4)
    sampler = Program(sample, "sample") if sample else None
    table = priors(rows)
    x, y = [], []
    for group, cat, signal, label, _, vector in rows:
        features = base(table, cat, signal, group) + sensor(vector)
        # A curriculum sees fit labels only. Repeated votes keep their original group.
        n = sampler.run([label, *features], fuel=FUEL).value[0] if sampler else 1
        x.extend([features] * n)
        y.extend([label] * n)
    check(len(x) >= 20 and 0 < sum(y) < len(y))
    minimum = max(5, min(128, len(y) // 50))
    trees = trainer(x, y, minimum) if units == 4 else trainer(x, y, minimum, units * 8)
    return {
        "code": code,
        "priors": {k: v for k, v in table.items() if isinstance(k, str)},
        "trees": trees,
        **({"tools": list(tools)} if tools else {}),
    }


def score(model, sensor, cat, signal, vector):
    x = base(model["priors"], cat, signal) + sensor(vector)
    return round(10000 * prob(sum(walk(tree, x) for tree in model["trees"])))


def combine(prior, candidate, *, preserve):
    """Retain the prior score when a new observation would demote an alert."""
    average = (prior + candidate) // 2
    return max(prior, average) if preserve else average


class Predictor:
    def __init__(self, model):
        self.model = model
        self.sensor = Sensor(model["code"], model.get("tools", ()))
        self.anchor = model.get("anchor")
        if self.anchor:
            check("anchor" not in self.anchor)
            self.previous = Sensor(self.anchor["code"], self.anchor.get("tools", ()))

    def __call__(self, cat, signal, vector):
        value = score(self.model, self.sensor, cat, signal, vector)
        if self.anchor:
            prior = score(self.anchor, self.previous, cat, signal, vector)
            value = combine(prior, value, preserve=True)
        return value


def classify(rows, model):
    predict = Predictor(model)
    for _, cat, signal, y, first, vector in rows:
        value = predict(cat, signal, vector)
        yield value, y, first, key(cat, signal) not in model["priors"]


def choose_cut(pairs):
    """Maximize the mean of sensitivity and specificity. Use development only."""
    bins = [Counter(), Counter()]
    for value, y, _, _ in pairs:
        bins[y][value] += 1
    n, p = map(lambda a: sum(a.values()), bins)
    check(n and p)
    tp, fp, best = 0, 0, (-1, 10001)
    for point in sorted(set(bins[0]) | set(bins[1]), reverse=True):
        tp += bins[1][point]
        fp += bins[0][point]
        best = max(best, (tp * n - fp * p, point))
    return best[1]


def metrics(pairs, cut):
    bins = [Counter(), Counter()]
    for value, y, _, _ in pairs:
        bins[y][value] += 1
    n, p = (sum(a.values()) for a in bins)
    tp, fp, below, wins = 0, 0, 0, 0
    for point in sorted(set(bins[0]) | set(bins[1])):
        a, b = bins[0][point], bins[1][point]
        wins += b * (below * 2 + a)
        below += a
        if point >= cut:
            tp += b
            fp += a
    return {
        "tp": tp,
        "fp": fp,
        "fn": p - tp,
        "tn": n - fp,
        "auc": round(wins / (2 * n * p), 6) if n * p else None,
        "balanced": round((1 + tp / p - fp / n) / 2, 6) if n * p else None,
    }


def panels(pairs, cut):
    return {
        "all": metrics(pairs, cut),
        "first": metrics((r for r in pairs if r[2]), cut),
        "unseen": metrics((r for r in pairs if r[3]), cut),
    }


def rank(panels):
    """Select on development only. Equal weight per available slice and per metric."""
    useful = [r for r in panels.values() if r["balanced"] is not None]
    check(useful)
    return sum(r["balanced"] + r["auc"] for r in useful) / (2 * len(useful))


def gate(before, after, old_cut, new_cut):
    """No formerly detected positive may be lost. Additional clean hits disqualify the proposal."""
    check(len(before) == len(after))
    delta = {"lost": 0, "gained": 0, "new_false": 0, "restored": 0}
    for left, right in zip(before, after):
        check(left[1] == right[1])
        a, b = left[0] >= old_cut, right[0] >= new_cut
        if a != b:
            k = ("lost" if a else "gained") if left[1] else ("restored" if a else "new_false")
            delta[k] += 1
    passing = not (delta["lost"] or delta["new_false"]) and bool(delta["gained"] or delta["restored"])
    return {**delta, "passed": passing}
