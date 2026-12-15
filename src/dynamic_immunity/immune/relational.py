"""Learn relationships for detached comparisons on operator-labelled workflows.

The program receives only training bit sets. It cannot inspect literals, choose
the scope, see the last example of either class or install its result.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from itertools import combinations
from pathlib import Path

from . import evolution
from .program import Invalid, Program

MAX_FIELDS = 10
MIN_VALUES = 3
REVISION = "f6decc03d9acd18e84b63d6bc5a38353bd0fc7c83aa03cdbc15dea39bc1b9c73"


@lru_cache(maxsize=1)
def installed():
    raw = json.loads(
        Path(__file__).with_name("initial_relations.json").read_text(encoding="utf-8")
    )
    if evolution.digest(raw) != REVISION:
        raise Invalid("unrecognized relation learner")
    return Program("".join(raw["learn"]), "learn")


def _values(view):
    # Match the literal learner's filter, using the redacted view when present.
    source = view.get("_kept", view)
    if not isinstance(source, dict):
        return {}
    args = source.get("args")
    if (
        view.get("unreadable")
        or not isinstance(args, list)
        or len(args) >= 200
        or not all(isinstance(item, str) for item in args)
    ):
        return {}
    values = {}
    for _, pair in evolution._features(source, "server"):
        key, _, value = pair.partition("=")
        values[key] = value
    # A second binding, even an ineligible one, makes that name ambiguous.
    seen = set()
    for pair in args:
        key = pair.partition("=")[0]
        if key in seen:
            values.pop(key, None)
        seen.add(key)
    return values


def _encode(pairs, values):
    mask = 0
    for i, (left, right) in enumerate(pairs):
        if left in values and right in values:
            mask |= 1 << (2 * i + int(values[left] != values[right]))
    return mask


@dataclass(frozen=True)
class Observation:
    route: str
    method: str
    pairs: tuple
    terms: tuple

    def matches(self, view):
        if view.get("route") != self.route or view.get("method") != self.method:
            return False
        mask = _encode(self.pairs, _values(view))
        return any(mask & t == t for t in self.terms)


def _supported(pairs, terms, train, denied, normal):
    # Every branch needs independent examples. Multiple copies of one binding
    # do not count. For each bit require a complete, opposite normal contrast.
    for term in terms:
        unique = [
            row
            for row, mask in zip(train, denied, strict=True)
            if [t for t in terms if mask & t == t] == [term]
        ]
        for i, pair in enumerate(pairs):
            bit = term & (3 << (2 * i))
            if not bit:
                continue
            if any(len({row[key] for row in unique}) < MIN_VALUES for key in pair):
                return False
            opposite = term ^ (3 << (2 * i))
            if not any(mask & opposite == opposite for mask in normal):
                return False
    return True


def propose(case, program: Program, *, protected=()):
    """Return a scoped observation and work spent. Abstain on insufficient evidence."""
    if (
        case.surface != "server"
        or not case.contract
        or case.evidence
        or not 4 <= len(case.deny) <= 40
        or not 3 <= len(case.allow) <= 40
    ):
        return None, 0
    method = case.deny[0].get("method")
    if (
        not method
        or not case.anchor
        or any(
            v.get("route") != case.anchor
            or v.get("method") != method
            or v.get("unreadable")
            for v in case.deny + case.allow
        )
    ):
        return None, 0
    bad = [_values(v) for v in case.deny[:-1]]
    good = [_values(v) for v in case.allow[:-1]]
    domain = defaultdict(set)
    for row in bad + good:
        for key, value in row.items():
            domain[key].add(value)
    fields = sorted(k for k in domain if len(domain[k]) >= MIN_VALUES)
    if len(fields) > MAX_FIELDS:
        return None, 0
    pairs = tuple(
        (a, b)
        for a, b in combinations(fields, 2)
        if len(domain[a] & domain[b]) >= MIN_VALUES
    )
    if not pairs:
        return None, 0
    denied = [_encode(pairs, v) for v in bad]
    normal = [_encode(pairs, v) for v in good]
    if not all(denied) or set(denied).intersection(normal):
        return None, 0
    trial = program.run(denied, normal, fuel=180_000)
    terms = tuple(trial.value)
    if not terms:
        return None, trial.steps
    if (
        len(terms) > 4
        or len(set(terms)) != len(terms)
        or any(
            t <= 0 or t.bit_length() > 2 * len(pairs) or t.bit_count() > 3
            for t in terms
        )
    ):
        raise Invalid("invalid relation mask")
    prediction = Observation(case.anchor, method, pairs, terms)
    if (
        not all(prediction.matches(v) for v in case.deny)
        or any(prediction.matches(v) for v in case.allow)
        or any(prediction.matches(v) for v in protected)
        or not _supported(
            pairs,
            terms,
            bad,
            denied,
            normal + [_encode(pairs, _values(case.allow[-1]))],
        )
    ):
        return None, trial.steps
    return prediction, trial.steps


def observations(cases, *, protected=()):
    """Only the detached comparison consumes these, never the live rule lifecycle."""
    normal = [v for case in cases if case.surface == "server" for v in case.allow]
    normal.extend(protected)
    program = installed()
    results = []
    for case in cases:
        prediction, _ = propose(case, program, protected=normal)
        if prediction:
            results.append(prediction)
    return results
