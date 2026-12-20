"""Learn which context differences recur across adjudicated incident histories."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache

from ..control.model import exact, require
from .corroboration import project
from .episode_order import OrderPolicy
from .rehearsal import OLD, eligible

# Missing action, prior true/false warnings, intervening normal verdict and the
# existence of a timed normal reference may never be erased from a condition.
GROUPS = {
    "peer": (0, 1), "action": (2, 3), "gap": (5, 6, 7), "activity": (8, 9, 10, 11, 12),
    "age": (13, 14), "repeat": (15,), "regular": (19,), "normal": (20, 21, *range(23, 32)),
}
NAMES = ("rows", "actors", "contexts", "mixed", "outside_largest", "normal", "streams")
RANKS = {
    "volume": (0, 1, 2, 3), "contrasts": (3, 2, 1, 0),
    "transfer": (4, 2, 6, 3), "actors": (1, 6, 3, 0), "diversity": (2, 3, 4, 1),
}


@lru_cache(maxsize=256)
def retained(drop):
    skipped = {i for j, group in enumerate(GROUPS.values()) if drop & (1 << j) for i in group}
    return tuple(i for i in OLD if i not in skipped)


def validate_detail(bits):
    require(type(bits) is list and 1 <= len(bits) <= 12)
    require(all(type(i) is int and 32 <= i < 64 for i in bits))
    require(bits == sorted(set(bits)))


def validate(step, *, locked=False):
    exact(step, ("drop", "detail", "minimum", "rank"))
    validate_detail(step["detail"])
    masks = step["drop"]
    require(type(masks) is list and len(masks) == (1 if locked else 3))
    require(all(type(m) is int and 0 <= m < 256 for m in masks))
    require(masks == [0] if locked else 0 not in masks and len(set(masks)) == 3)
    require(type(step["minimum"]) is int and 2 <= step["minimum"] <= 6)
    require(type(step["rank"]) is str and step["rank"] in RANKS)
    return step


@dataclass(frozen=True)
class Condition:
    drop: int
    detail: tuple
    context: int
    value: int

    def matches(self, bits):
        return (project(bits, retained(self.drop)) == self.context and
                project(bits, self.detail) == self.value)

    def export(self):
        return dict(drop=self.drop, detail=list(self.detail), context=self.context, value=self.value)


class InvariantPolicy(OrderPolicy):
    def __init__(self, stages, extensions, conditions, *, locked=False):
        super().__init__(stages, extensions)
        self.original_count = len(self.rules)
        require(type(conditions) is list and 1 <= len(conditions) <= 4)
        for rule in conditions:
            exact(rule, ("drop", "detail", "context", "value"))
            drop, detail = rule["drop"], rule["detail"]
            require(type(drop) is int and int(not locked) <= drop <= 255)
            validate_detail(detail)
            prefix = retained(drop)
            context, value = rule["context"], rule["value"]
            require(type(context) is int and 0 <= context < 2 ** len(prefix))
            require(type(value) is int and 0 <= value < 2 ** len(detail))
            require(context & ((1 << prefix.index(16)) | (1 << prefix.index(22))))
            entry = (list(prefix) + detail, {context | value << len(prefix)})
            require(entry not in self.rules)
            self.rules.append(entry)


def separated(rows):
    old = {r.values[:32] for r in rows if r.verdict == 0}
    blocked = {r.values for r in rows if r.verdict != 1}
    return {r.values for r in rows if r.verdict == 1 and r.values[:32] in old and r.values not in blocked}


def counts(rows):
    grades = Counter(r.verdict for r in rows)
    return [grades[k] for k in (1, 0, 2)]


def safe(grades):
    return grades[0] > 0 and not any(grades[1:])


@dataclass(frozen=True)
class Path:
    attempted: tuple = ()
    rules: tuple = ()

    def covers(self, row):
        return any(r.matches(row.values) for r in self.rules)

    def export(self):
        return [r.export() for r in self.rules]


class Study:
    """Fit on one period. A second period reveals failures. A third can veto only."""
    def __init__(self, parent, fit, feedback):
        require(len(fit) + len(feedback) <= 50_000)
        self.fit = eligible(parent, fit)
        self.feedback = eligible(parent, feedback)
        self.seeds = separated(self.fit)
        self.targets = separated(self.feedback)
        self.support = dict(fit=counts(self.fit), feedback=counts(self.feedback),
                            mixed_fit=sum(r.values in self.seeds for r in self.fit),
                            mixed_feedback=sum(r.values in self.targets for r in self.feedback))
        self.ready = all(self.support[k][0] and self.support[k][1] for k in ("fit", "feedback"))

    def options(self, path, step, *, locked=False):
        validate(step, locked=locked)
        if not self.ready:
            return
        detail = tuple(step["detail"])
        for mask in step["drop"]:
            prefix = retained(mask)
            safe_rows, veto, opposite = defaultdict(list), set(), Counter()
            for r in self.fit:
                key = project(r.values, prefix), project(r.values, detail)
                if r.verdict != 1:
                    veto.add(key)
                    if not r.verdict:
                        opposite[key[0]] += 1
                elif not path.covers(r):
                    safe_rows[key].append(r)
            for (context, tag), rows in safe_rows.items():
                rule = Condition(mask, detail, context, tag)
                if (context, tag) in veto or not opposite[context] or rule in path.attempted:
                    continue
                origins = Counter(r.values[:32] for r in rows)
                actors = {(r.source, r.actor) if type(r.actor) is int else r.actor for r in rows}
                if len(actors) < step["minimum"] or (not locked and len(origins) < 2):
                    continue
                metrics = (len(rows), len(actors), len(origins), sum(r.values in self.seeds for r in rows),
                           len(rows) - max(origins.values()), opposite[context], len({r.source for r in rows}))
                yield rule, metrics

    def advance(self, path, step, *, locked=False):
        require(len(path.attempted) < 4)
        pool = list(self.options(path, step, locked=locked))
        result = dict(options=len(pool), candidate=None, metrics=[], matched=[0, 0, 0], accepted=False)
        if not pool:
            return path, result

        def priority(item):
            rule, metrics = item
            return tuple(metrics[i] for i in RANKS[step["rank"]]) + (-rule.drop, -rule.context, -rule.value)

        rule, metrics = max(pool, key=priority)
        hits = counts(r for r in self.feedback if not path.covers(r) and rule.matches(r.values))
        ok = safe(hits)
        result.update(candidate=rule.export(), metrics=list(metrics), matched=hits, accepted=ok)
        return Path(path.attempted + (rule,), path.rules + ((rule,) if ok else ())), result


def confirm(path, rows):
    """Do not feed validation outcomes back into the generation procedure."""
    accepted = Path()
    diagnostics = []
    for rule in path.rules:
        grades = counts(r for r in rows if rule.matches(r.values) and not accepted.covers(r))
        ok = safe(grades) and any(r.verdict == 0 for r in rows)
        if ok:
            accepted = Path((), accepted.rules + (rule,))
        diagnostics.append(dict(matched=grades, accepted=ok))
    return accepted, diagnostics
