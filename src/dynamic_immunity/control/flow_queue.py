"""Two private review slots per closed hour. Never an allow or deny decision."""

from __future__ import annotations

import hashlib
from itertools import groupby
from typing import NamedTuple

from .flow_pairs import learner
from .flow_review import SPAN
from .model import require

PER_HOUR = 3600 // SPAN
BASES = ("volume", "breadth", "mass", "combined", "timeline")
SLOTS = 2


class Item(NamedTuple):
    window: int
    source: str
    x: tuple
    edges: tuple
    volume: int
    breadth: int
    combined: int
    timeline: int


def method(name, programs):
    if name == "mass":
        return lambda row: row.volume * row.x[11]
    if name in BASES:
        return lambda row: getattr(row, name)
    score = learner(programs[name])
    return lambda row: score(row.x, row.edges)


def prioritize(items, arms):
    """The same exposure, fill, secondary volume, and final tie break for every arm."""
    last = -1
    for h, group in groupby(items, lambda row: row.window // PER_HOUR):
        require(h > last)
        last = h
        best = {key: {} for key in arms}
        for row in group:
            tie = hashlib.sha256(f"{row.window}/{row.source}".encode("ascii")).digest()
            for key, fn in arms.items():
                order = (fn(row), row.volume, tie, row.window, row.source)
                prior = best[key].get(row.source)
                if prior is None or order > prior:
                    best[key][row.source] = order
        yield (
            h,
            {
                key: [
                    (w, s)
                    for _, _, _, w, s in sorted(group.values(), reverse=True)[:SLOTS]
                ]
                for key, group in best.items()
            },
        )
