"""Evaluate a fixed bank of local corrections before choosing any of them."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from ..control.model import exact, require
from .correction import Policy, Study, projection
from .corroboration import project

METRICS = ("recover", "restore", "people", "sources", "recent", "replicas", "replicated_rows",
           "exact_repeats", "opposing_distance", "features", "prior_priority", "time_errors",
           "excluded_losses", "excluded_false", "excluded_unknown", "excluded_success")
MAX_BANK = 32
MAX_CHOICES = 256


def validate_method(method):
    exact(method, ("weights", "minimum", "distance"))
    weights = method["weights"]
    require(type(weights) is list and len(weights) == len(METRICS))
    require(all(type(w) is int and -32 <= w <= 32 for w in weights))
    require(type(method["minimum"]) is int and 2 <= method["minimum"] <= 8)
    require(type(method["distance"]) is int and 0 <= method["distance"] <= 4)


@dataclass(frozen=True)
class Choice:
    bits: tuple
    cell: tuple
    affected: frozenset
    sources: frozenset
    exact: frozenset
    distance: int
    failures: tuple

    def edit(self):
        return dict(features=list(self.bits), cells=[list(self.cell)])


def _group(lab, bits):
    grouped = defaultdict(list)
    for i, r in enumerate(lab.rows):
        if r.values[16] or r.values[22]:
            grouped[(*lab.origins[i], project(r.values, bits))].append(i)
    return grouped


def _fit(lab, bits):
    full = {tuple(v) for v in lab.fit(lab.active, bits, "two")[0]}
    early = {tuple(v) for v in lab.fit(lab.active, bits, "two", early=True)[0]}
    return full & early, early


def _observations(lab, bits, folds):
    """Measure siblings too. A globally consistent cell alone cannot reveal transfer errors."""
    cells, early = _fit(lab, bits)
    if not cells:
        return
    groups = _group(lab, bits)
    outcomes = Counter()
    repeated = defaultdict(set)
    for source, fit in folds:
        held, _ = _fit(fit, bits)
        for cell in held:
            for i in groups[cell[:3]]:
                row = lab.rows[i]
                if row.source == source:
                    outcomes[row.verdict, cell[3]] += 1
                    if row.verdict == cell[3]:
                        repeated[cell].add(source)
    errors = sum(lab.rows[i].late and lab.rows[i].verdict != cell[3] for cell in early for i in groups[cell[:3]])
    stress = (errors, outcomes[1, 0], outcomes[0, 1], outcomes[2, 0] + outcomes[2, 1],
              outcomes[1, 1] + outcomes[0, 0])
    for cell in sorted(cells):
        members = frozenset(groups[cell[:3]])
        signs = defaultdict(set)
        for i in members:
            r = lab.rows[i]
            signs[tuple(r.values)].add(r.source)
        seen = frozenset(i for i in members if len(signs[tuple(lab.rows[i].values)]) >= 2)
        opposing = [int(other[2] ^ cell[2]).bit_count() for other, indices in groups.items()
                    if other[:2] == cell[:2] and any(lab.rows[i].verdict != cell[3] for i in indices)]
        yield Choice(tuple(bits), cell, members, frozenset(repeated[cell]), seen, min(opposing, default=0), stress)


class Selection:
    """Candidate numbers are deterministic local references. They never encode an actor."""
    def __init__(self, rows, stages, bank):
        require(type(bank) is list and 1 <= len(bank) <= MAX_BANK)
        for bits in bank:
            projection(bits)
        self.lab = Study(rows, stages)
        self.rows = self.lab.rows
        require(len(self.rows) <= 5000, "split large history before bounded exclusion checks")
        self.bank = sorted({tuple(f) for f in bank})
        sources = sorted({row.source for row in self.rows})
        require(2 <= len(sources) <= 32)
        folds = [(s, Study((c for c in self.rows if c.source != s), stages)) for s in sources]
        self.choices = {}
        changes = set()
        for bits in self.bank:
            for choice in _observations(self.lab, bits, folds):
                require(len(self.choices) < MAX_CHOICES)
                require(all((i in self.lab.active) != bool(self.rows[i].verdict)
                            and self.rows[i].verdict == choice.cell[-1] for i in choice.affected))
                self.choices[len(self.choices)] = choice
                changes.add(choice.affected)
        self.info = dict(submitted=len(bank), projections=len(self.bank), conditions=len(self.choices),
                         distinct=len(changes), records=len(sources), rows=len(self.rows))
        self.info.update(self.capacity(()))

    def covered(self, path):
        return frozenset().union(*(self.choices[i].affected for i in path))

    def capacity(self, path):
        prior = self.covered(path)
        options = {c.affected - prior for c in self.choices.values() if len(c.sources) >= 2} - {frozenset()}
        union = frozenset().union(*options)
        positives = sum(self.rows[i].verdict == 1 for i in union)
        return dict(options=len(options), recoverable=positives, removable=len(union) - positives)

    def feature(self, index, path, votes=(), *, reveal=3):
        c = self.choices[index]
        target = c.affected - self.covered(path)
        group = [self.rows[i] for i in target]
        values = [len(group) if c.cell[-1] else 0, 0 if c.cell[-1] else len(group),
                  len({(r.source, r.actor) for r in group}), len({r.source for r in group}),
                  sum(r.late for r in group), len(c.sources), sum(r.source in c.sources for r in group),
                  len(c.exact & target), c.distance, len(c.bits), int(index in votes)]
        require(type(reveal) is int and 0 <= reveal <= 3)
        length = (0, 1, 4, 5)[reveal]
        return values + list(c.failures[:length]) + [0] * (5 - length)

    def select(self, path, method, votes=(), *, reveal=3, additions=False):
        require(len(path) < 4 and len(path) == len(set(path)))
        require(all(type(i) is int and i in self.choices for i in (*path, *votes)))
        if type(method) is dict:
            validate_method(method)
        else:
            require(method in ("volume", "replication"))
        status = self.capacity(path)
        if status["options"] < 2:
            return path, dict(status, reason="insufficient_choices")
        best = None
        for i, c in self.choices.items():
            v = self.feature(i, path, votes, reveal=reveal)
            if not sum(v[:2]) or len(c.sources) < 2 or (additions and not v[0]):
                continue
            if method == "volume":
                score = (sum(v[:2]), v[2], v[4], v[3])
            elif method == "replication":
                score = (v[5], v[6], -sum(v[11:15]), v[7], v[8], sum(v[:2]))
            else:
                if v[5] < method["minimum"] or v[8] < method["distance"]:
                    continue
                score = (sum(x * w for x, w in zip(v, method["weights"], strict=True)),)
                if score[0] <= 0:
                    continue
            candidate = score, -i
            if best is None or candidate > best:
                best = candidate
        if best is None:
            return path, dict(status, reason="abstained")
        index = -best[1]
        next_path = (*path, index)
        values = self.feature(index, path, votes, reveal=reveal)
        return next_path, dict(status, reason="selected", index=index, metrics=values)

    def edits(self, path):
        return [self.choices[i].edit() for i in path]

    def decisions(self, path):
        model = Policy(self.lab.stages, self.edits(path))
        actual = {i for i, r in enumerate(self.rows) if model.match(r.values)}
        require(actual == self.lab.active ^ self.covered(path))
        return actual
