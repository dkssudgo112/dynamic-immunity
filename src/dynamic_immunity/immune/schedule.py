"""Label-free review opportunities. Never decide whether to allow or block an event."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from hashlib import sha256
from itertools import groupby
from operator import itemgetter

from ..control.flow_review import MAX_HISTORY, MAX_PER_WINDOW, MAX_ROWS, SPAN
from ..control.model import require

FIELDS = (
    "cold", "burst", "slow", "quiet", "regular", "new_peer", "new_action", "familiar_pair",
    "many_peers", "many_actions", "single_peer", "single_action", "first_in_window",
    "returning", "long_history", "new_pair",
)
MULTISCALE = (1, 4, 2, 1, 3, 2, 3, 0, 3, 2, 0, 0, 1, 1, 1, 1)


def weights(value):
    require(type(value) in (tuple, list) and len(value) == len(FIELDS))
    require(all(type(x) is int and -64 <= x <= 64 for x in value))
    return tuple(value)


@dataclass(frozen=True)
class Slot:
    end: int
    start_line: int
    size: int
    # Equal features always tie. The earliest matching line wins.
    options: dict
    burst: int | None
    sample: int

    def choose(self, rule, reserved):
        if reserved or rule == "sample":
            return self.sample
        if rule == "burst":
            return self.burst or self.sample
        return self.options[max(self.options, key=rule)]


def scorer(rule):
    if rule in ("burst", "sample"):
        return rule
    coefficients = weights(rule)
    cache = {}

    def score(bits):
        if bits not in cache:
            cache[bits] = sum(c for i, c in enumerate(coefficients) if bits & (1 << i))
        return cache[bits]

    return score


def _signature(t, peer, action, past, first, seen):
    length = len(past)
    burst = length == 12 and t - past[0][0] <= 120
    peers = {p for _, p, _ in past}
    actions = {a for _, _, a in past}
    repeats = sum(p == peer and a == action for _, p, a in past)
    gap = t - past[-1][0] if length else None
    prior = past[-1][0] - past[-2][0] if length >= 2 else 0
    flags = (
        length < 12, burst, length == 12 and not burst, not length or gap > 120,
        prior > 0 and abs(gap - prior) <= max(1, prior // 5),
        peer not in peers, action not in actions, repeats >= 3,
        len(peers) >= 4, len(actions) >= 4, length >= 3 and len(peers) == 1,
        length >= 3 and len(actions) == 1, first, seen >= 2, length > 0 and t - past[0][0] > 3600,
        repeats == 0,
    )
    return sum(1 << i for i, flag in enumerate(flags) if flag)


def slots(rows, *, observe=None):
    """Ordered (completion second, actor, peer, action). No cross-recording state."""
    history = defaultdict(lambda: deque(maxlen=12))
    active = defaultdict(lambda: deque(maxlen=12))
    last = -1
    line = 0
    for window, events in groupby(rows, key=lambda r: r[0] // SPAN):
        start = line + 1
        options = {}
        trigger = None
        present = set()
        for t, batch in groupby(events, key=itemgetter(0)):
            require(type(t) is int and t > last)
            last = t
            pending = []
            for _, actor, peer, action in batch:
                line += 1
                require(line <= MAX_ROWS and line - start < MAX_PER_WINDOW)
                require(actor in history or len(history) < MAX_HISTORY)
                prior = active[actor]
                while prior and window - prior[0] > 12:
                    prior.popleft()
                bits = _signature(t, peer, action, history[actor], actor not in present, len(prior))
                if observe is not None:
                    observe(line, bits)
                options.setdefault(bits, line)
                if trigger is None and bits & 2:
                    trigger = line
                pending.append((actor, peer, action))
            # Events sharing a timestamp cannot observe one another.
            for actor, peer, action in pending:
                history[actor].append((t, peer, action))
                present.add(actor)
        for actor in present:
            active[actor].append(window)
        size = line - start + 1
        # A reproducible draw over lines, including duplicates, independent of scores.
        seed = f"di-review-v1/{window}/{start}/{size}".encode("ascii")
        sample = start + int.from_bytes(sha256(seed).digest(), "big") % size
        yield Slot((window + 1) * SPAN, start, size, options, trigger, sample)


def available(items, burst_budget):
    used = 0
    for slot in items:
        if not burst_budget or slot.burst is not None:
            used += 1
            yield slot, used % 5 == 0
