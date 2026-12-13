"""Bounded search for positive conditions proved necessary by contrasting normal use.

A policy switches on individual search operators. None can supply values, choose
the outcome, access the exam, or edit a rule. A clause needs independent support
in the training set and a normal witness for every predicate.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass

Atom = tuple[str, str]
Facts = frozenset[Atom]
Policy = tuple[str, ...]
OPERATORS = ("fields", "depth", "branches", "consensus")
POLICIES = tuple(itertools.chain.from_iterable(itertools.combinations(OPERATORS, n)
                                              for n in range(len(OPERATORS) + 1)))


@dataclass(frozen=True)
class Proof:
    clauses: tuple[tuple[Atom, ...], ...]
    support: tuple[int, ...]
    used: Policy


def alternative(rows: list[Facts], normals: list[Facts]) -> bool:
    """Can other features explain all denials, even as several subgroups?

    A pair of rows witnesses support for a possible alternative. If the
    intersection matches a normal row, none of its subsets can separate it.
    This upper bound does not require enumerating alternative rules.
    """
    covered = set()
    for i, left in enumerate(rows):
        if i in covered:
            continue
        for j, right in enumerate(rows):
            if i == j:
                continue
            rest = left & right
            if any(k != "method" for k, _ in rest) and not any(rest <= v for v in normals):
                covered.update((i, j))
                break
        else:
            return False
    return bool(covered)


def _necessary(row: Facts, normals: list[Facts]) -> Facts:
    # If only A distinguishes a denied example from an allowed one, every
    # positive conjunction covering that example must contain A.
    forced = set()
    for normal in normals:
        diff = row - normal
        if not diff:
            return frozenset()
        if len(diff) == 1:
            forced.update(diff)
    if not forced or all(k == "method" for k, _ in forced) or any(forced <= v for v in normals):
        return frozenset()
    return frozenset(forced)


def corroborated(terms: Facts, peers, exclusive: int) -> bool:
    """Overlapping branches with almost identical conditions need a third exclusive witness."""
    return exclusive >= 3 or all(terms == other or len(terms - other) >= 2 for other in peers)


def _legacy_terms(shared: Facts) -> Facts:
    return (frozenset(sorted(a for a in shared if a[0] != "method")[:10])
            | frozenset(a for a in shared if a[0] == "method"))


def context_supported(denied: list[Facts], normals: list[Facts], terms: Facts, mode: str) -> bool:
    """Check extrapolation by an ordinary conjunction across varying contexts.

    Near-miss normals reveal combinations of other attributes on which this
    decision would also apply. Unless each term has direct contrasts in at
    least half of the distinct training contexts, require pairwise support.
    The simpler modes are controls for offline experiments.
    """
    rows = set(denied)
    if mode == "off" or len(rows) <= 1:
        return True
    if any(len(v) > 64 for v in denied + normals):
        return False
    pairs = mode != "single"
    sparse = False
    if mode == "adaptive":
        witnesses = {term: 0 for term in terms}
        for row in rows:
            changes = {row - normal for normal in normals}
            for term in terms:
                witnesses[term] += frozenset({term}) in changes
        pairs = any(2 * count < len(rows) for count in witnesses.values())
        sparse = any(count < 2 for count in witnesses.values())

    def key(atom: Atom) -> tuple[str, str]:
        return atom[0], atom[1].partition("=")[0]

    chosen = {key(term) for term in terms}
    supports: dict[Atom, int] = {}
    for i, row in enumerate(rows):
        for atom in row:
            supports[atom] = supports.get(atom, 0) | (1 << i)
    if sparse:
        # A single contrast cannot distinguish a short explanation from a stricter one
        # if a category was constant on the restricted side but varied in normal work.
        common = frozenset.intersection(*rows) - terms
        varying = {key(a) for normal in normals for a in normal if a not in common}
        if any(atom[0] == "args" and key(atom) in varying for atom in common):
            return False
        # Two recurring contexts can each be familiar but unsupported together. Look
        # beyond one-term near misses, counting each distinct normal context once.
        absent = set()
        for normal in set(normals):
            context = sorted(a for a in normal if key(a) not in chosen and supports.get(a, 0).bit_count() >= 2)
            for left, right in itertools.combinations(context, 2):
                if key(left) == key(right) or supports[left] & supports[right]:
                    continue
                if (left, right) in absent:
                    return False
                absent.add((left, right))
    for normal in normals:
        if len(terms - normal) != 1:
            continue
        masks = {supports.get(atom, 0) for atom in normal if key(atom) not in chosen}
        if 0 in masks or (pairs and any((x & y) == 0 for x, y in itertools.combinations(masks, 2))):
            return False
    return True


def infer(denied: list[Facts], normals: list[Facts], policy: Policy,
          owners: list[str] | None = None) -> Proof | None:
    """Find a single unambiguous, complete cover, or abstain. All arguments are training data."""
    if not policy or policy not in POLICIES or len(denied) < 2 or not normals:
        return None
    if len(denied) > 40 or len(normals) > 40 or any(len(v) > 64 for v in denied + normals):
        return None
    if owners is not None and len(owners) != len(denied):
        return None
    common = frozenset.intersection(*denied)
    legacy = _legacy_terms(common)
    # Preserve the original search whenever its vocabulary can separate the
    # training rows. A longer proof is possible only if every term is forced.
    single = _necessary(common, normals)
    if not any(legacy <= v for v in normals) and (not single or len(single) <= 4):
        return None
    grouped = any(common <= v for v in normals)
    if grouped and "branches" not in policy:
        return None
    # A common but unexplained shortcut must never be bypassed by splitting.
    if not grouped and not single:
        return None
    seeds = set(denied) if grouped else {common}
    if grouped and "consensus" in policy:
        # A pair may agree on the policy but carry different incidental fields.
        # Cap distinct intersections so a busy route cannot exhaust the worker.
        for left, right in itertools.combinations(denied, 2):
            seeds.add(left & right)
            if len(seeds) > 128:
                return None
    covers: dict[Facts, set[int]] = {}
    needed = set()
    for seed in seeds:
        terms = _necessary(seed, normals)
        if not terms:
            continue
        hits = {i for i, row in enumerate(denied) if terms <= row}
        if len(hits) < 2:
            continue
        shared = frozenset.intersection(*(denied[i] for i in hits))
        # Recheck against *all* fields the supporting rows have in common.
        if _necessary(shared, normals) != terms:
            continue
        if owners is not None and len({owners[i] for i in hits if owners[i]}) < 2:
            return None
        if len(terms) > 6:
            return None
        if len(terms) > 4:
            needed.add("depth")
        if not terms <= _legacy_terms(shared):
            needed.add("fields")
        if grouped and not any(_necessary(denied[i], normals) == terms for i in hits):
            needed.add("consensus")
        covers[terms] = hits
        if len(covers) > 3:
            return None
    # Overlap indicates competing explanations. No scoring tie can break it.
    if sorted(i for hits in covers.values() for i in hits) != list(range(len(denied))):
        return None
    if len(covers) > 1:
        needed.add("branches")
    if not needed or not needed.issubset(policy):
        return None
    used_terms = frozenset.union(*covers)
    if alternative([row - used_terms for row in denied], normals):
        return None
    clauses = tuple(sorted(tuple(sorted(terms)) for terms in covers))
    return Proof(clauses, tuple(len(covers[frozenset(c)]) for c in clauses),
                 tuple(name for name in OPERATORS if name in needed))
