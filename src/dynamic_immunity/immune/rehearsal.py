"""Rehearse adjudicated conflicts without replacing any review or warning."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from ..control.model import exact, require
from .corroboration import project
from .episode_order import OrderPolicy

OLD = tuple(range(32))
DETAIL = tuple(range(32, 64))
METRICS = ("rows", "actors", "streams", "days", "late", "recent", "normal",
           "distinct_normals", "expanded_hits", "exact_fallback")


def validate(step):
    exact(step, ("features", "minimum", "weights"))
    indices = step["features"]
    require(type(indices) is list and 1 <= len(indices) <= len(DETAIL))
    require(all(type(i) is int and i in DETAIL for i in indices))
    require(indices == sorted(set(indices)))
    require(type(step["minimum"]) is int and 2 <= step["minimum"] <= 6)
    w = step["weights"]
    require(type(w) is list and len(w) == len(METRICS) and all(type(i) is int and -16 <= i <= 16 for i in w))
    return step


def signature(values):
    return project(values, OLD), project(values, DETAIL)


def eligible(parent, rows):
    return [r for r in rows if (r.values[16] or r.values[22]) and not parent.match(r.values)]


@dataclass(frozen=True)
class Rule:
    old: int
    features: tuple
    value: int

    def export(self):
        return dict(old=self.old, features=list(self.features), value=self.value)

    def matches(self, v):
        return self.old == project(v, OLD) and self.value == project(v, self.features)


class ReplayPolicy(OrderPolicy):
    def __init__(self, stages, extensions, replays):
        super().__init__(stages, extensions)
        self.original_count = len(self.rules)
        require(type(replays) is list and 1 <= len(replays) <= 4)
        for rule in replays:
            exact(rule, ("old", "features", "value"))
            old, bits, value = rule["old"], rule["features"], rule["value"]
            require(type(old) is int and 0 <= old < 2**32 and old & ((1 << 16) | (1 << 22)))
            require(type(bits) is list and 1 <= len(bits) <= 32)
            require(all(type(i) is int and i in DETAIL for i in bits) and bits == sorted(set(bits)))
            require(type(value) is int and 0 <= value < 2**len(bits))
            entry = (list(OLD) + bits, {old | (value << 32)})
            require(entry not in self.rules)
            self.rules.append(entry)


@dataclass(frozen=True)
class Path:
    rules: tuple = ()
    tried: tuple = ()

    def covers(self, row):
        return any(rule.matches(row.values) for rule in self.rules)

    def export(self):
        return [rule.export() for rule in self.rules]


class Rehearsal:
    """Pick one contrast on earlier data. A later check can only veto it."""
    def __init__(self, parent, fit, check):
        require(len(fit) + len(check) <= 50_000)
        self.fit = eligible(parent, fit)
        self.check = eligible(parent, check)
        self.normal = defaultdict(Counter)
        self.anchors = {}
        positives, blocked = defaultdict(list), set()
        self.latest = 0
        for r in self.fit:
            key = signature(r.values)
            self.latest = max(self.latest, r.observed)
            if r.verdict == 1:
                positives[key].append(r)
            else:
                blocked.add(key)
                if r.verdict == 0:
                    self.normal[key[0]][key[1]] += 1
        mixed = {k: v for k, v in positives.items() if k[0] in self.normal}
        for key, group in mixed.items():
            if key in blocked:
                continue
            # Local integer indices are scoped to one recording. The product's
            # pseudonym can recur in separate files and must count only once.
            actors = len({(r.source, r.actor) if type(r.actor) is int else r.actor for r in group})
            if actors >= 2:
                self.anchors[key] = group, actors
        self.summary = dict(fit=len(self.fit), check=len(self.check), anchors=len(self.anchors),
                            normal=sum(v.total() for v in self.normal.values()),
                            check_normal=sum(r.verdict == 0 for r in self.check),
                            mixed=sum(map(len, mixed.values())),
                            separated=sum(len(v) for k, v in mixed.items() if k not in blocked),
                            replicated=sum(len(g) for g, _ in self.anchors.values()))
        self.ready = len(self.anchors) > 1 and self.summary["check_normal"] > 0

    def options(self, path, step):
        bits = tuple(step["features"])
        # The normal and unknown rows veto even an otherwise attractive projection.
        unsafe, hits = set(), Counter()
        for r in self.fit:
            cell = project(r.values, OLD), project(r.values, bits)
            if r.verdict != 1:
                unsafe.add(cell)
            elif not path.covers(r):
                hits[cell] += 1
        for key, (group, actors) in self.anchors.items():
            row = group[0]
            if key in path.tried or path.covers(row) or actors < step["minimum"]:
                continue
            old, full = key
            cell = old, project(row.values, bits)
            fallback = cell in unsafe
            rule = Rule(old, DETAIL, full) if fallback else Rule(old, bits, cell[1])
            gains = len(group) if fallback else hits[cell]
            normal = self.normal[old]
            stats = (len(group), actors, len({r.source for r in group}), len({r.observed // 86400 for r in group}),
                     sum(r.late for r in group), -((self.latest - max(r.observed for r in group)) // 86400),
                     normal.total(), len(normal), gains, int(fallback))
            rank = sum(x * y for x, y in zip(stats, step["weights"], strict=True))
            # Stable first-observation tie break, independent of the later check.
            yield (rank, -min(r.observed for r in group), -old, -full), key, rule, stats

    def advance(self, path, step):
        validate(step)
        require(len(path.tried) < 4)
        empty = dict(attempted=False, accepted=False, match=[0, 0, 0], metrics=[])
        if not self.ready:
            return path, empty
        choice = max(self.options(path, step), default=None, key=lambda opt: opt[0])
        if choice is None:
            return path, empty
        _, key, rule, stats = choice
        grades = Counter(r.verdict for r in self.check if rule.matches(r.values) and not path.covers(r))
        accepted = bool(grades[1] and not (grades[0] or grades[2]))
        child = Path(path.rules + ((rule,) if accepted else ()), path.tried + (key,))
        return child, dict(attempted=True, accepted=accepted, match=[grades[y] for y in (1, 0, 2)],
                           metrics=list(stats), candidate=rule.export())
