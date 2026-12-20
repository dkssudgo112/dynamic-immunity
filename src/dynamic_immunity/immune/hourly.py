"""An append-only offline scheduler with one protected review per active hour."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import lru_cache

from ..control.model import exact, require
from .schedule import FIELDS as BASE, MULTISCALE, scorer, slots

SPAN = 300
HOUR = 3600
LIFE = 24 * HOUR
LIMIT = 1_000_000
FIELDS = BASE + ("other_actor", "fresh_this_hour", "three_in_window", "other_action")
CONTEXT = ("burst", "four_actors", "twelve_events", "late_start", "cold_anchor", "new_action_anchor")
DEFAULT = MULTISCALE + (3, 1, 1, 1)


@dataclass(frozen=True)
class Patch:
    gate: tuple
    weights: tuple
    until: int
    threshold: int

    def applies(self, context):
        return all(x == -1 or x == y for x, y in zip(self.gate, context, strict=True))


def compile_patch(obj):
    exact(obj, ("gate", "weights", "until", "threshold"))
    gate, weights, until, threshold = (obj[k] for k in ("gate", "weights", "until", "threshold"))
    require(type(gate) is list and len(gate) == len(CONTEXT))
    require(all(type(x) is int and -1 <= x <= 1 for x in gate))
    require(type(weights) is list and len(weights) == len(FIELDS))
    require(all(type(x) is int and -64 <= x <= 64 for x in weights))
    require(type(until) is int and 1 <= until <= 12)
    require(type(threshold) is int and -128 <= threshold <= 128)
    return Patch(tuple(gate), tuple(weights), until, threshold)


FIXED = Patch((-1,) * 6, DEFAULT, 12, 128)


@dataclass
class Hour:
    start: int
    anchor: tuple
    context: tuple
    frames: list
    size: int = 0


def hours(rows, *, capture=None):
    """Summarize closed windows once. The same signature can be kept once per frame."""
    bank = {}
    features = {}
    primary = scorer(MULTISCALE)
    hour = None
    seen = set()

    def stream():
        for index, row in enumerate(rows, 1):
            bank[index] = row
            yield row

    for slot in slots(stream(), observe=features.__setitem__):
        start = (slot.end - 1) // HOUR * HOUR
        if hour is not None and hour.start != start:
            yield hour
            hour = None
            seen.clear()
        lines = range(slot.start_line, slot.start_line + slot.size)
        counts = Counter(bank[i][1] for i in lines)
        if hour is None:
            line = slot.choose(primary, False)
            context = (int(slot.burst is not None), int(len(counts) >= 4), int(slot.size >= 12),
                       int(slot.end - start > HOUR // 2), features[line] & 1, (features[line] >> 6) & 1)
            hour = Hour(start, (line, slot.end), context, [])
            actor, action = bank[line][1], bank[line][3]
        options = {}
        hour.size += slot.size
        require(hour.size <= LIMIT)
        for i in lines:
            row = bank.pop(i)
            _, who, _, verb = row
            bits = features.pop(i)
            if i != hour.anchor[0]:
                extra = (who != actor, who not in seen, counts[who] >= 3, verb != action)
                bits |= sum(1 << (j + len(BASE)) for j, flag in enumerate(extra) if flag)
                options.setdefault(bits, i)
            if capture is not None:
                capture(i, row, bits, i == hour.anchor[0])
        seen.update(counts)
        hour.frames.append((slot.end, options))
    if hour is not None:
        yield hour


@lru_cache(maxsize=256)
def scores(weights):
    @lru_cache(maxsize=4096)
    def score(bits):
        return sum(x for j, x in enumerate(weights) if bits & (1 << j))
    return score


def choose(hour, policy):
    """Stop at the first crossed threshold or the timer. Later frames never enter a past choice."""
    patch = next((p for p in reversed(policy) if p.applies(hour.context)), FIXED)
    score = scores(patch.weights)
    deadline = hour.start + patch.until * SPAN
    best = None
    for end, options in hour.frames:
        if best is not None and deadline < end:
            return best, deadline
        if options:
            key = max(options, key=score)
            if best is None or score(key) > high:
                best, high = options[key], score(key)
        if best is not None and (high >= patch.threshold or end >= deadline):
            return best, end
    return None if best is None else (best, deadline)
