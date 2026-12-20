"""Bounded corrections of advisory decisions. No changes to primary reviews or warnings."""
from __future__ import annotations

from collections import Counter, defaultdict

from ..control.model import exact, require
from .corroboration import project
from .normal_history import FIELDS, NormalPolicy

SUPPORT = ("two", "separate", "three", "margin", "reproduced")
ORDERS = ("balanced", "protect", "recover", "breadth", "time")
FIXED = dict(support="two", order="balanced")
METRICS = ("removed", "recovered", "actors", "records", "future_removed", "future_recovered",
           "future_losses", "future_false", "future_unknown", "cells", "weakest", "mixed")
MAX_CELLS = 128


def projection(bits):
    require(type(bits) is list and 2 <= len(bits) <= 8)
    require(all(type(i) is int and 0 <= i < len(FIELDS) for i in bits))
    require(bits == sorted(set(bits)))


class Policy:
    """Edits are keyed by the original matched stage and cell, never just a feature."""
    fields = FIELDS

    def __init__(self, stages, edits):
        self.parent = NormalPolicy(stages)
        self.rules = list(self.parent.rules)
        require(self.rules and type(edits) is list and len(edits) <= 4)
        self.edits = []
        for edit in edits:
            exact(edit, ("features", "cells"))
            bits, rows = edit["features"], edit["cells"]
            projection(bits)
            require(type(rows) is list and 1 <= len(rows) <= MAX_CELLS)
            table = {}
            for row in rows:
                require(type(row) is list and len(row) == 4 and all(type(x) is int for x in row))
                stage, cell, code, outcome = row
                require(0 <= stage <= len(self.parent.rules) and outcome in (0, 1))
                require(cell in self.parent.rules[stage - 1][1] if stage else cell == 0)
                require(0 <= code < 2 ** len(bits))
                token = stage, cell, code
                require(token not in table)
                table[token] = outcome
            self.edits.append((bits, table))
            self.rules.append((bits, set()))

    def origin(self, values):
        stage = self.parent.match(values)
        return stage, project(values, self.parent.rules[stage - 1][0]) if stage else 0

    def decision(self, values):
        stage, cell = self.origin(values)
        # A missing normal reference alone can never turn on a supplemental warning.
        if not (values[16] or values[22]):
            return 0, 0
        for j in range(len(self.edits) - 1, -1, -1):
            bits, table = self.edits[j]
            choice = table.get((stage, cell, project(values, bits)))
            if choice is not None:
                return len(self.parent.rules) + j + 1 if choice else 0, j + 1
        return stage, 0

    def match(self, values):
        return self.decision(values)[0]


def limits(rows, active):
    """Retrospective pointwise ceilings on this sample. No future decisions use them."""
    cells = defaultdict(set)
    for row in rows:
        cells[tuple(row.values)].add(row.verdict)
    counts = Counter(dict.fromkeys(("incident", "normal", "unknown", "inseparable", "removable",
                                    "missed", "recoverable", "no_reference"), 0))
    for i, r in enumerate(rows):
        if i in active:
            counts[("normal", "incident", "unknown")[r.verdict]] += 1
            if r.verdict == 0:
                counts["removable" if cells[tuple(r.values)] == {0} else "inseparable"] += 1
        elif r.verdict == 1:
            counts["missed"] += 1
            if not (r.values[16] or r.values[22]):
                counts["no_reference"] += 1
            elif cells[tuple(r.values)] == {1}:
                counts["recoverable"] += 1
    return dict(counts)


def rank(values, order):
    require(order in ORDERS)
    remove, gain, people, sources, forward_remove, forward_gain = values[:6]
    forward = forward_remove + forward_gain
    total = gain + remove
    return {
        "balanced": (total, people, forward, sources),
        "protect": (remove, forward_remove, people, gain),
        "recover": (gain, forward_gain, people, remove),
        "breadth": (sources, people, min(gain, remove), forward, total),
        "time": (forward, min(forward_remove, forward_gain), sources, total),
    }[order]


class Study:
    """A candidate must retain individual confirmed hits and every already correct abstention."""
    def __init__(self, rows, stages):
        self.rows = list(rows)
        require(0 < len(self.rows) <= 50_000)
        require(len({(r.source, r.line) for r in self.rows}) == len(self.rows))
        self.stages = stages
        model = Policy(stages, [])
        self.origins = [model.origin(r.values) for r in self.rows]
        self.active = {i for i, (stage, _) in enumerate(self.origins) if stage}
        self.paths = {"seed": []}
        self.decisions = {"seed": self.active}
        self.cache = {}

    def fit(self, active, bits, support, *, early=False, additions=False):
        require(support in SUPPORT)
        buckets = defaultdict(list)
        labels = defaultdict(set)
        competitors = defaultdict(set)
        for i, r in enumerate(self.rows):
            if early and (r.late or not r.before_split):
                continue
            if not (r.values[16] or r.values[22]):
                continue
            where = self.origins[i]
            code = project(r.values, bits)
            key = *where, code
            buckets[key].append(i)
            labels[key].add(r.verdict)
            competitors[where, r.verdict].add(code)
        accept, weak, mixed = [], [], 0
        for key, indices in sorted(buckets.items()):
            if len(labels[key]) != 1 or 2 in labels[key]:
                mixed += 1
                continue
            y = self.rows[indices[0]].verdict
            if not y and additions:
                continue
            errors = [self.rows[i] for i in indices if (i in active) != bool(y)]
            actors = {(r.source, r.actor) for r in errors}
            if len(actors) < (3 if support == "three" else 2):
                continue
            if support in ("separate", "reproduced") and len({r.source for r in errors}) < 2:
                continue
            if not early and len({r.late for r in errors}) < 2:
                continue
            other = competitors[key[:2], 1 - y]
            # Suppression needs a contrasting real hit from the same original condition.
            if not y and not other:
                continue
            if support == "margin" and any((key[2] ^ code).bit_count() < 2 for code in other):
                continue
            if support == "reproduced" and not early:
                if any(len({(r.source, r.actor) for r in errors if r.late == flag}) < 2 for flag in (0, 1)):
                    continue
            accept.append([*key, y])
            weak.append(len(actors))
        return accept, min(weak, default=0), mixed

    def propose(self, parent, key, bits, support, *, additions=False):
        require(key not in self.paths)
        projection(bits)
        original = self.paths[parent]
        active = self.decisions[parent]
        cells, weakest, mixed = self.fit(active, bits, support, additions=additions)
        short, _, _ = self.fit(active, bits, support, early=True, additions=additions)

        def extend(old, choices):
            if not choices or len(choices) > MAX_CELLS:
                return old
            return old + [dict(features=bits, cells=choices)]

        # Only keep individual edits learned before the split that also survived
        # later adjudication. A failed sibling cannot authorize a change.
        confirmed = {tuple(c) for c in cells}
        admitted = [c for c in short if tuple(c) in confirmed]
        full = extend(original, admitted)
        raw = extend(original, short)

        def classify(edits):
            model = Policy(self.stages, edits)
            return {i for i, r in enumerate(self.rows) if model.match(r.values)}

        now, history = classify(full), classify(raw)
        removed, added = active - now, now - active
        require(all(self.rows[i].verdict == 0 for i in removed))
        require(all(self.rows[i].verdict == 1 for i in added))
        changes = [self.rows[i] for i in removed | added]
        checks = Counter((i in history, r.verdict) for i, r in enumerate(self.rows)
                         if r.late and (i in active) != (i in history))
        values = [len(removed), len(added), len({(x.source, x.actor) for x in changes}),
                  len({x.source for x in changes}), sum(self.rows[i].late for i in removed),
                  sum(self.rows[i].late for i in added),
                  checks[False, 1], checks[True, 0], checks[False, 2] + checks[True, 2],
                  len(admitted), weakest, mixed]
        eligible = bool(changes and sum(values[4:6]) and len(short) <= MAX_CELLS)
        self.paths[key] = full
        self.decisions[key] = now
        return dict(key=key, features=bits, metrics=values, rejected=len(short) - len(admitted), eligible=eligible)

    def choose(self, parent, pool, method, *, additions=False):
        selected, score = parent, None
        audit = []
        for name, bits in pool.items():
            key = ".".join((parent, name, method["support"], "add" if additions else "both"))
            if key not in self.cache:
                self.cache[key] = self.propose(parent, key, bits, method["support"], additions=additions)
            entry = self.cache[key]
            require(entry["features"] == bits)
            audit.append(entry)
            value = rank(entry["metrics"], method["order"])
            if entry["eligible"] and (score is None or value > score):
                score, selected = value, key
        return selected, audit
