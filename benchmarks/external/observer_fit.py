"""Optional vectorized version of observer_model.boost for large public corpora."""

from __future__ import annotations

from dynamic_immunity.immune.observer_model import DEPTH, ROUNDS


def train(features, labels, minimum):
    import numpy as np

    x = np.asarray(features, dtype=np.uint8).T.copy()
    y = np.asarray(labels, dtype=np.float64)
    values = np.zeros(len(y), dtype=np.float64)
    trees = []

    def branch(indices, depth):
        g, h = grad[indices], hess[indices]
        total, weight = g.sum(), h.sum()
        leaf = 0.20 * total / (weight + 8)
        n = len(indices)
        if not depth or n < minimum * 2:
            values[indices] += leaf
            return float(leaf)
        best = total**2 / (weight + 8) + 0.01
        split = None
        for i, column in enumerate(x):
            xs = column[indices]
            counts = np.bincount(xs).cumsum()
            left = np.bincount(xs, weights=g).cumsum()
            denominator = np.bincount(xs, weights=h).cumsum()
            score = left**2 / (denominator + 8) + (total - left) ** 2 / (weight - denominator + 8)
            score[(counts < minimum) | (counts > n - minimum)] = 0
            t = int(score.argmax())
            if score[t] > best:
                best, split = score[t], (i, t)
        if not split:
            values[indices] += leaf
            return float(leaf)
        i, t = split
        mask = x[i, indices] <= t
        return [i, t, branch(indices[mask], depth - 1), branch(indices[~mask], depth - 1)]

    for _ in range(ROUNDS):
        probability = 1 / (1 + np.exp(-values))
        grad = y - probability
        hess = probability * (1 - probability)
        trees.append(branch(np.arange(len(y)), DEPTH))
    return trees
