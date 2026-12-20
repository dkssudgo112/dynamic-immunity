"""Observe ordered changes around a confirmed incident, with no identifiers in a policy."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from heapq import heappop, heappush

from ..control.model import exact, require
from .corroboration import Policy, project
from .normal_history import NormalPolicy
from .normal_history import FIELDS as ORIGINAL, NormalWitness

# B precedes the risk R. M is the last later second up to confirmation.
# P is the last second after confirmation and strictly before the current event X.
LINKS = (("B", "R"), ("R", "M"), ("M", "P"), ("P", "X"),
         ("B", "P"), ("B", "X"), ("M", "X"), ("R", "P"))
FIELDS = ORIGINAL + ("has_before", "has_between") + tuple(
    domain + "_" + a + b for domain in ("peer", "action") for a, b in LINKS
) + (
    "peer_return", "action_return", "peer_cycle", "action_cycle",
    "peer_repeat_transition", "action_repeat_transition",
    "peer_new_transition", "action_new_transition",
    "peer_reversed_transition", "action_reversed_transition",
    "gap_faster", "gap_slower", "gap_similar", "gap_declining",
)


def ordered(before, risk, middle, previous, current, missing):
    events = dict(B=before, R=risk, M=middle, P=previous, X=current)

    def link(a, b, index):
        left, right = events[a], events[b]
        if left is None or right is None or (index == 2 and missing in (left[index], right[index])):
            return None
        return left[index] == right[index]

    def pattern(index):
        br, rm, mp, px, bp, bx, mx, rp = (link(a, b, index) for a, b in LINKS)
        rx = link("R", "X", index)
        return (px is False and rx, px is False and mx and mp is False,
                br is False and bp and rx, br and px is False and rp,
                br is False and bx and rp)

    prev_gap = risk[0] - before[0] if before is not None else 0
    gap = current[0] - previous[0]
    require(gap > 0 and previous[0] > risk[0] and prev_gap >= 0)
    turning = (before is not None and middle is not None and
               prev_gap > middle[0] - risk[0] > previous[0] - middle[0] > gap)
    patterns = zip(pattern(1), pattern(2), strict=True)
    return tuple(int(bool(v)) for v in (
        before is not None, middle is not None,
        *(link(a, b, index) for index in (1, 2) for a, b in LINKS),
        *(x for pair in patterns for x in pair),
        prev_gap and gap * 4 <= prev_gap, prev_gap and gap >= prev_gap * 4,
        prev_gap and gap * 2 >= prev_gap and gap <= prev_gap * 2, turning,
    ))


class OrderWitness(NormalWitness):
    """The anchor and its preceding observation are invisible until the verdict is due."""
    def __init__(self, missing=None):
        super().__init__(missing)
        self.recent_rows = {}
        self.scheduled = {}
        self.activations = []
        self.anchors = {}

    def submit(self, actor, peer, action, line, ticket, ready, positive, *, warning=False):
        super().submit(actor, peer, action, line, ticket, ready, positive, warning=warning)
        if positive and not warning:
            require(line not in self.scheduled)
            self.scheduled[line] = ready, ticket

    def observe(self, now, actor, peer, action, *, existing):
        while self.activations and self.activations[0][0] < now:
            _, _, key, ticket, before, risk = heappop(self.activations)
            middle = self.recent_rows[key][0]
            self.anchors[key] = ticket, before, risk, middle if middle[0] > risk[0] else None
        base = super().observe(now, actor, peer, action, existing=existing)
        last, prior = self.recent_rows.get(actor, (None, None))
        if last is not None and last[0] < now:
            prior = last
        current = now, peer, action
        self.recent_rows[actor] = current, prior
        if self.line in self.scheduled:
            ready, ticket = self.scheduled.pop(self.line)
            require(ready >= now)
            heappush(self.activations, (ready, self.line, actor, ticket, prior, current))
        if base is None:
            return None
        ticket, before, risk, middle = self.anchors[actor]
        require(base.ticket == ticket and prior is not None and prior[0] > base.ready)
        tail = ordered(before, risk, middle, prior, current, self.missing)
        return replace(base, values=base.values + tail)


def projection(bits, *, ordered_only=True):
    require(type(bits) is list and 2 <= len(bits) <= 6)
    require(all(type(x) is int and 0 <= x < len(FIELDS) for x in bits))
    require(bits == sorted(set(bits)))
    require(not ordered_only or bits[0] < len(ORIGINAL) <= bits[-1])


class OrderPolicy(Policy):
    fields = FIELDS

    def __init__(self, stages, extensions):
        self.parent = NormalPolicy(stages)
        require(type(extensions) is list and len(extensions) <= 4)
        for rule in extensions:
            exact(rule, ("features", "cells"))
            projection(rule["features"])
            require(type(rule["cells"]) is list and len(rule["cells"]) == 1)
        super().__init__(extensions)
        self.rules = self.parent.rules + self.rules

    def match(self, values):
        if not (values[16] or values[22]):
            return 0
        return super().match(values)


METRICS = ("gain", "records", "actors", "early", "late", "opposites", "mixed",
           "distance", "width", "excluded_false", "excluded_unknown", "excluded_success")


def method(data):
    exact(data, ("minimum", "both", "weights"))
    require(type(data["minimum"]) is int and 2 <= data["minimum"] <= 6)
    require(type(data["both"]) is bool)
    w = data["weights"]
    require(type(w) is list and len(w) == len(METRICS) and all(type(v) is int and -32 <= v <= 32 for v in w))


@dataclass(frozen=True)
class Option:
    features: tuple
    cell: int
    hits: frozenset
    metrics: tuple

    def rule(self):
        return dict(features=list(self.features), cells=[self.cell])


class OrderStudy:
    """Only add alerts to previously held rows. Each contrary or unknown label vetoes its cell."""
    def __init__(self, rows, stages, *, original=False):
        self.rows = list(rows)
        require(0 < len(self.rows) <= 5000)
        require(len({(r.source, r.line) for r in self.rows}) == len(self.rows))
        require(all(len(r.values) == len(FIELDS) and r.verdict in (0, 1, 2) for r in self.rows))
        self.stages = stages
        self.original = original
        base = NormalPolicy(stages)
        self.active = {i for i, r in enumerate(self.rows) if base.match(r.values)}
        self.pool = {i: r for i, r in enumerate(self.rows)
                     if i not in self.active and (r.values[16] or r.values[22])}
        self.negatives = {tuple(r.values[:32]) for r in self.pool.values() if r.verdict != 1}
        self.cache = {}
        # Equal sized, deterministic banks. Each root bit has 32 partners.
        # In the old-only control use all distinct old pairs and a third old bit.
        if original:
            self.bank = {tuple(sorted({i, (i + j + 1) % 32, (i + j + 2) % 32}))
                         for i in range(32) for j in range(32)}
            self.bank.update((i, j) for i in range(32) for j in range(i + 1, 32))
            self.bank = sorted(self.bank, key=lambda bits: (len(bits), bits))[:1024]
        else:
            self.bank = [(i, j) for i in range(32) for j in range(32, len(FIELDS))]

    def fit(self, bits):
        groups = defaultdict(list)
        for i, r in self.pool.items():
            groups[project(r.values, bits)].append(i)
        stress = Counter()
        # In a record-exclusion fit, a cell survives if all conflicting labels
        # have disappeared and two other records still independently support it.
        for ids in groups.values():
            records = {self.pool[i].source for i in ids}
            if len(records) < 3:
                continue
            contrary = {self.pool[i].source for i in ids if self.pool[i].verdict != 1}
            for i in ids:
                if not contrary or contrary == {self.pool[i].source}:
                    stress[self.pool[i].verdict] += 1
        harmful = [code for code, ids in groups.items() if any(self.pool[i].verdict != 1 for i in ids)]
        options = []
        prior = tuple(k for k in bits if k < len(ORIGINAL))
        negatives = Counter(project(r.values, prior) for r in self.pool.values() if r.verdict == 0)
        for code, ids in groups.items():
            if code in harmful:
                continue
            records = {self.pool[i].source for i in ids}
            if len(records) < 2:
                continue
            opposite = negatives[code & ((1 << len(prior)) - 1)]
            if not self.original and not opposite:
                continue
            distance = min(((code ^ other).bit_count() for other in harmful), default=0)
            mixed = sum(tuple(self.pool[i].values[:32]) in self.negatives for i in ids)
            options.append(Option(bits, code, frozenset(ids),
                                  (opposite, mixed, distance, len(bits), stress[0], stress[2], stress[1])))
        return options

    def options(self, extra=()):
        require(len(extra) <= 8)
        for bits in extra:
            projection(bits)
        for bits in sorted(set(self.bank) | {tuple(x) for x in extra}):
            if bits not in self.cache:
                self.cache[bits] = self.fit(bits)
            yield from self.cache[bits]

    def menu(self, path, extra=()):
        covered = frozenset().union(*(c.hits for c in path))
        for c in self.options(extra):
            missing = c.hits - covered
            if not missing:
                continue
            group = [self.pool[i] for i in missing]
            sources = len({r.source for r in group})
            if sources < 2:
                continue
            early = sum(not r.late and r.before_split for r in group)
            late = sum(r.late for r in group)
            actors = len({(r.source, r.actor) for r in group})
            yield c, missing, (len(group), sources, actors, early, late, *c.metrics)

    def capacity(self, path=(), extra=()):
        effects = {rows for _, rows, _ in self.menu(path, extra)}
        return dict(options=len(effects), reachable=len(frozenset().union(*effects)))

    def choose(self, path, selector, extra=(), *, visible=True):
        require(len(path) < 4)
        if type(selector) is dict:
            method(selector)
        else:
            require(selector in ("volume", "records"))
        best, chosen = None, None
        for option, _, stats in self.menu(path, extra):
            values = stats if visible else (*stats[:9], 0, 0, 0)
            gain, records, actors, early, late = values[:5]
            if selector == "volume":
                score = gain, records, actors, min(early, late)
            elif selector == "records":
                score = records, min(early, late), -sum(values[9:11]), actors, gain
            else:
                if records < selector["minimum"] or selector["both"] and not (early and late):
                    continue
                score = (sum(w * x for w, x in zip(selector["weights"], values, strict=True)),)
                if score[0] <= 0:
                    continue
            if best is None or score > best:
                best, chosen, metrics = score, option, values
        if chosen is None:
            return path, dict(reason="abstained")
        return (*path, chosen), dict(reason="selected", rule=chosen.rule(), metrics=list(metrics))
