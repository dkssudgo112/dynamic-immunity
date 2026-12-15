"""Warm-up-only Isolation Forest control. Publish integer splits and leaf corrections, no samples."""

from __future__ import annotations

import json
import random

import numpy as np
from corpus import ROOT, WARM
from flow_independent import check, load

SEED = 21493
SCALE = 1000000


def train(raw):
    rng = random.Random(SEED)

    def node(points, height):
        size = len(points)
        minimum = points.min(axis=0)
        maximum = points.max(axis=0)
        varying = np.flatnonzero(minimum != maximum).tolist()
        if not varying or height == 8:
            return round(SCALE * (height + sum(2 / i for i in range(2, size + 1))))
        axis = rng.choice(varying)
        split = int(minimum[axis]) + rng.randrange(int(maximum[axis] - minimum[axis]))
        side = points[:, axis] <= split
        return [
            axis,
            split,
            node(points[side], height + 1),
            node(points[~side], height + 1),
        ]

    check(len(raw) > 0)
    return [
        node(raw[rng.sample(range(len(raw)), min(256, len(raw)))], 0)
        for _ in range(100)
    ]


def score(trees, raw):
    check(len(trees) == 100)
    scores = np.zeros(len(raw), dtype=np.int64)

    def walk(node, rows, depth):
        check(depth <= 8)
        if type(node) is int:
            check(0 <= node <= 20000000)
            scores[rows] -= node
            return
        axis, split, left, right = node
        check(
            type(axis) is int
            and 0 <= axis < 16
            and type(split) is int
            and 0 <= split < 65535
        )
        side = raw[rows, axis] <= split
        walk(left, rows[side], depth + 1)
        walk(right, rows[~side], depth + 1)

    for tree in trees:
        walk(tree, np.arange(len(raw)), 0)
    return scores


def compare(exp, work, verify):
    name = "isolation"
    file = ROOT / "forest.json"
    if exp.phase == "later":
        trees = train(exp.panel.raw[exp.panel.day < WARM])
        if verify:
            check(trees == load(file))
        else:
            with (work / "forest.json").open("x", encoding="ascii") as f:
                f.write(json.dumps(trees, separators=(",", ":")) + "\n")
    else:
        trees = load(file)
    exp.score(name, exp.panel.order(score(trees, exp.panel.raw)))
