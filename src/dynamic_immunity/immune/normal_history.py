"""Compare an opportunity to earlier, independently adjudicated normal activity."""
from __future__ import annotations

from dataclasses import replace
from heapq import heappop, heappush

from ..control.model import require
from .corroboration import FIELDS as BASE, Policy, Study, Witness
from .hourly import HOUR, LIFE

FIELDS = BASE + (
    "normal_actor", "normal_peer", "timed_actor", "three_intervals", "quarter_gap",
    "typical_gap", "long_gap", "below_minimum", "usual_hour", "timed_peer",
    "quarter_peer_gap", "typical_peer_gap",
)
WINDOW = 90 * LIFE
LIMIT = 12


def _median(values):
    return sorted(values)[(len(values) - 1) // 2] if values else 0


def compare(samples, now, gap, peer):
    """One normal observation per second. Measure the gap preceding that event."""
    recent = [(stamp, other, interval) for stamp, (_, other, interval) in samples.items()
              if stamp >= now - WINDOW]
    same = [interval for _, other, interval in recent if peer == other]
    gaps = [interval for _, _, interval in recent if interval]
    middle = _median(gaps)
    reference = _median([v for v in same if v])
    usual = any(min((now - t) % LIFE, (t - now) % LIFE) <= HOUR for t, _, _ in recent)
    return tuple(map(int, (
        bool(recent), bool(same), bool(middle), len(gaps) >= 3, gap * 4 <= middle,
        middle <= gap * 2 and gap <= 2 * middle, bool(middle) and gap > 2 * middle,
        bool(gaps) and gap < min(gaps), usual, bool(reference), gap * 4 <= reference,
        reference <= gap * 2 and gap <= 2 * reference,
    )))


class NormalWitness(Witness):
    """Join delayed reviews by line. An event's grade never enters its own history."""
    def __init__(self, missing=None):
        super().__init__(missing)
        self.line = 0
        self.waiting = {}
        self.releases = []
        self.samples = {}
        self.latest = {}

    def submit(self, actor, peer, action, line, ticket, ready, positive, *, warning=False):
        require(line > self.line)
        super().submit(actor, peer, action, line, ticket, ready, positive, warning=warning)
        if not positive:
            # Scheduled review and primary warning can refer to the same event.
            self.waiting[line] = min(self.waiting.get(line, ready), ready)

    def _publish(self, now):
        while self.releases and self.releases[0][0] < now:
            _, line, actor, stamp, peer, gap = heappop(self.releases)
            group = self.samples.setdefault(actor, {})
            if stamp not in group or group[stamp][0] < line:
                group[stamp] = line, peer, gap
                if len(group) > LIMIT:
                    del group[min(group)]

    def observe(self, now, actor, peer, action, *, existing):
        base = super().observe(now, actor, peer, action, existing=existing)
        self.line += 1
        previous, before = self.latest.get(actor, (None, None))
        if previous != now:
            self.latest[actor] = now, previous
            before = previous
        if self.line in self.waiting:
            ready = self.waiting.pop(self.line)
            require(ready >= now)
            gap = now - before if before is not None else None
            heappush(self.releases, (ready, self.line, actor, now, peer, gap))
        if base is None:
            return None
        self._publish(now)
        require(before is not None and before < now)
        context = compare(self.samples.get(actor, {}), now, now - before, peer)
        return replace(base, values=base.values + context)


SUPPORT = ("all", "observed", "timed", "departure", "accelerated", "confirmed",
           "new_peer", "cold", "well_sampled", "masked_shift")


def supports(method, v, masked):
    """Never infer danger solely from lack of a normal reference."""
    if not (v[16] or v[22]):
        return False
    if method == "all":
        return True
    if method == "observed":
        return not masked
    if method == "timed":
        return bool(v[22])
    if method == "departure":
        return v[22] and not v[25] and not v[31]
    if method == "accelerated":
        return bool(v[24] or v[27] or v[30])
    if method == "confirmed":
        return bool(v[16])
    if method == "new_peer":
        return v[22] and not v[21]
    if method == "cold":
        return not v[16]
    if method == "well_sampled":
        return bool(v[23])
    require(method == "masked_shift")
    return not masked or v[16] or v[24] or v[27]


def valid_projection(features):
    return 16 in features and 22 in features and any(i < 16 and i != 4 for i in features)


class NormalPolicy(Policy):
    fields = FIELDS

    def __init__(self, stages):
        super().__init__(stages)
        for features, cells in self.rules:
            require(valid_projection(features))
            mask = (1 << features.index(16)) | (1 << features.index(22))
            require(all(cell & mask for cell in cells))


class NormalStudy(Study):
    policy_type = NormalPolicy
    accepts = staticmethod(supports)
