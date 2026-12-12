"""Additional positive-only search programs for sparse or overlapping evidence.

Programs can restrict an underdetermined conjunction to demonstrated categorical
contexts or cover overlapping cohorts with independently witnessed clauses.
They receive only training facts, never a route, an exam, a model or a store.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations, product

from .induction import Facts, _necessary, alternative, corroborated


@dataclass(frozen=True)
class Program:
    contrasts: int = 0
    predicates: int = 0
    branches: int = 0
    exclusive: int = 0
    witnesses: int = 0


PAIRS = {"pair%d-%d" % p: p for p in product((2, 3), (14, 22))}
COVERS = {"cover%d-%d-%d" % p: p for p in product((2, 3, 4), (2, 3), (1, 2))}
PROGRAMS = {"off": Program()}
PROGRAMS.update({k: Program(*p) for k, p in PAIRS.items()})
PROGRAMS.update({k: Program(0, 0, *p) for k, p in COVERS.items()})
PROGRAMS.update({a + "+" + b: Program(*p, *q) for a, p in PAIRS.items() for b, q in COVERS.items()})


@dataclass(frozen=True)
class Cover:
    family: str
    # Each group is OR over positive conjunctions. All groups must match.
    groups: tuple[tuple[Facts, ...], ...]
    support: tuple[int, ...]


def _independent(indices: set[int], owners: list[str] | None) -> bool:
    return len(indices) >= 2 and (owners is None or len({owners[i] for i in indices if owners[i]}) >= 2)


def _contrasts(terms: Facts, rows: set[Facts], normals: list[Facts], minimum: int) -> bool:
    # Distinct contexts, not request IDs. Every term needs a normal example
    # matching the rest of an actual positive example.
    changes = [{row - n for n in normals} for row in rows]
    return all(sum(frozenset({t}) in group for group in changes) >= minimum for t in terms)


def _pairs(plan: Program, rows: list[Facts], normals: list[Facts], base: Facts,
           owners: list[str] | None) -> Cover | None:
    if (not plan.contrasts or not _independent(set(range(len(rows))), owners)
            or not 2 <= len(base) <= 4 or not _contrasts(base, set(rows), normals, plan.contrasts)):
        return None
    common = frozenset.intersection(*rows)
    if any(kind != "method" for kind, value in common - base):
        return None
    # Extrapolate only within a fixed schema of single-valued categories.
    def project(row):
        return {value.partition("=")[0]: (kind, value) for kind, value in row if kind == "args"}

    fields = [project(row) for row in rows + normals]
    if any(len(f) != sum(k == "args" for k, _ in r) or f.keys() != fields[0].keys()
           for f, r in zip(fields, rows + normals)):
        return None
    names = sorted(fields[0].keys() - project(base).keys())
    if not 2 <= len(names) <= 10:
        return None
    observed = fields[:len(rows)]
    domains = {name: {f[name] for f in observed} for name in names}
    if any(len(values) < 2 or any(f[k] not in values for f in fields) for k, values in domains.items()):
        return None
    groups = [(common,)]
    used = len(common)
    for a, b in combinations(names, 2):
        seen = {frozenset((f[a], f[b])) for f in observed}
        if len(seen) == len(domains[a]) * len(domains[b]):
            continue
        used += 2 * len(seen)
        if used > plan.predicates:
            return None
        groups.append(tuple(sorted(seen, key=lambda p: sorted(p))))
    if len(groups) == 1:
        return None
    return Cover("pair", tuple(groups), (len(rows),))


def _overlap(plan: Program, rows: list[Facts], normals: list[Facts],
             owners: list[str] | None) -> Cover | None:
    if not plan.branches or not any(frozenset.intersection(*rows) <= n for n in normals):
        return None
    seeds = set()
    for a, b in combinations(rows, 2):
        seeds.add(a & b)
        if len(seeds) > 128:
            return None
    clauses = {}
    for shared in seeds:
        terms = _necessary(shared, normals)
        if not 2 <= len(terms) <= 5 or terms in clauses:
            continue
        indices = {i for i, v in enumerate(rows) if terms <= v}
        supporters = {rows[i] for i in indices}
        if (_necessary(frozenset.intersection(*supporters), normals) == terms
                and _contrasts(terms, supporters, normals, plan.witnesses)):
            clauses[terms] = indices
        if len(clauses) > plan.branches:
            return None
    if len(clauses) < 2 or sum(map(len, clauses)) > 22:
        return None
    # A shared row can connect cohorts, but cannot by itself support either.
    counts = [sum(i in group for group in clauses.values()) for i in range(len(rows))]
    if 0 in counts or max(counts) < 2:
        return None
    ordered = tuple(sorted(clauses, key=lambda c: sorted(c)))
    support = []
    for terms in ordered:
        unique = {i for i in clauses[terms] if counts[i] == 1}
        if (len(unique) < plan.exclusive or not _independent(unique, owners)
                or not corroborated(terms, ordered, len(unique))):
            return None
        situations = {rows[i] for i in unique}
        if not _contrasts(terms, situations, normals, len(situations)):
            return None
        support.append(len(unique))
    union = frozenset.union(*ordered)
    if alternative([r - union for r in rows], normals):
        return None
    return Cover("cover", (ordered,), tuple(support))


def infer(name: str, rows: list[Facts], normals: list[Facts], owners: list[str] | None,
          base: Facts | None = None) -> Cover | None:
    plan = PROGRAMS.get(name)
    if (not plan or name == "off" or not 2 <= len(rows) <= 39 or not 2 <= len(normals) <= 39
            or (owners is not None and len(owners) != len(rows)) or any(len(v) > 64 for v in rows + normals)):
        return None
    if base is not None:
        return _pairs(plan, rows, normals, base, owners)
    return _overlap(plan, rows, normals, owners)
