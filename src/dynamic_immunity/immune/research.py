"""Evolve the *search policy* in a deterministic classroom off the request path.

Only allowlisted combinations of induction operators can cross this boundary.
Search sees the selection deck. One frozen finalist gets a fresh paired audit.
No classroom rule, example, incident, or principal is ever published.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..rules import Rule, anchored, learned_rule_problems, lint
from . import curriculum, evolution
from .induction import OPERATORS, POLICIES, Policy

VERSION = 1
BASE = "contrast4"
LIMIT = 3
PLANS = {"+".join(p) or BASE: p for p in POLICIES}
Planner = Callable[[dict[str, Any]], list[str]]


@dataclass(frozen=True)
class Score:
    key: str
    plan: str
    hits: frozenset[int]
    harm: int
    errors: int
    trials: int


def score(plan: str, deck: list[curriculum.Task]) -> list[Score]:
    results = []
    for task in deck:
        data, record = evolution.evaluate(task.case, [], policy=PLANS[plan])
        hits, harm, errors = set(), 0, 0
        if data:
            rule = dict(data, id="classroom")
            if (task.abstain or lint(rule, allow_regex=False) or learned_rule_problems(rule)
                    or not anchored(rule) or rule.get("action") != "deny"):
                errors += 1
            else:
                candidate = Rule.from_dict(rule)
                for index, (view, expected) in enumerate(task.exam):
                    if candidate.matches(view):
                        if expected:
                            hits.add(index)
                        else:
                            harm += 1
        results.append(Score(task.key, plan, frozenset(hits), harm, errors, len(record["trials"])))
    return results


def compare(deck: list[curriculum.Task], old: str, current: list[Score],
            new: str, candidate: list[Score]) -> str:
    """Never average away an incomplete trial, a lost hit or a new refusal."""
    if (not deck or len(current) != len(deck) or len(candidate) != len(deck)
            or len({t.key for t in deck}) != len(deck) or old not in PLANS or new not in PLANS):
        return "incomplete"
    gained = False
    for task, left, right in zip(deck, current, candidate):
        if left.key != task.key or right.key != task.key or (left.plan, right.plan) != (old, new):
            return "mismatch"
        expected = {i for i, (_, yes) in enumerate(task.exam) if yes and not task.abstain}
        for row in (left, right):
            if (not row.hits <= expected or not 0 <= row.trials <= evolution.MAX_TRIALS
                    or row.errors or row.harm):
                return "unsafe"
        if left.hits - right.hits:
            return "regression"
        gained |= bool(right.hits - left.hits)
    return "improved" if gained else "tie"


def summarize(deck: list[curriculum.Task], scores: list[Score]) -> dict[str, Any]:
    return {"solved": [t.family for t, s in zip(deck, scores)
                       if not t.abstain and not s.harm and not s.errors and
                       len(s.hits) == sum(yes for _, yes in t.exam)],
            "hits": sum(len(s.hits) for s in scores), "harm": sum(s.harm for s in scores),
            "errors": sum(s.errors for s in scores), "trials": sum(s.trials for s in scores)}


def _combine(*parents: str) -> str:
    genes = {op for name in parents for op in PLANS[name]}
    return "+".join(op for op in OPERATORS if op in genes) or BASE


def allowed(plan: str, revoked: list[str]) -> bool:
    # Withhold combinations dependent on a withdrawn proof as well.
    return plan in PLANS and not any(name in PLANS and name != BASE and
                                     set(PLANS[name]) <= set(PLANS[plan]) for name in revoked)


def _pool(active: str, archive: dict[str, str], visits: dict[str, int],
          gaps: list[str], revoked: list[str]) -> dict[str, list[str]]:
    pool = {}
    # A useful component of a losing trial can join the incumbent.
    for parent in dict.fromkeys(archive.values()):
        child = _combine(active, parent)
        if child not in (active, parent):
            pool.setdefault(child, [active, parent])
    # Try independent mutations too, including operators with no solo wins.
    for gene in sorted(OPERATORS, key=lambda g: visits.get(_combine(active, g), 0)):
        child = _combine(active, gene)
        if child != active:
            pool.setdefault(child, [active])
    for gene in OPERATORS:
        if gene != active:
            pool.setdefault(gene, [BASE])

    def order(name: str) -> tuple[int, int, int]:
        parents = pool[name]
        addressed = sum(archive.get(gap) in parents for gap in gaps)
        return visits.get(name, 0), -addressed, -len(parents)

    return {name: pool[name] for name in sorted(pool, key=order) if allowed(name, revoked)}


def _seal(state: dict[str, Any]) -> str:
    return evolution.digest({k: v for k, v in state.items() if k != "stamp"})


def valid(state: Any) -> bool:
    return (isinstance(state, dict) and state.get("version") == VERSION and
            state.get("stamp") == _seal(state) and state.get("active") in PLANS)


def step(previous: dict[str, Any], generation: int, revoked: list[str],
         planner: Planner | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """One bounded generation. The optional selector is for offline comparisons only."""
    restored = valid(previous)
    old = previous["active"] if restored else BASE
    rollback = ("invalid_state" if previous and not restored else
                "withdrawn" if not allowed(old, revoked) else "")
    if not restored or rollback:
        previous = {}
    active = previous.get("active", BASE)
    archive = dict(previous.get("archive", {}))
    visits = dict(previous.get("visits", {}))
    selection = curriculum.deck("selection", generation)
    current = score(active, selection)
    gaps = [t.family for t, s in zip(selection, current) if not t.abstain and not s.hits]
    pool = _pool(active, archive, visits, gaps, revoked)
    options = list(pool)[:LIMIT]
    if planner and not rollback:
        picks = planner({"active": active, "gaps": gaps, "available": list(pool),
                         "specialists": archive.copy(), "visits": visits.copy(), "limit": LIMIT})
        options = list(dict.fromkeys(p for p in picks if isinstance(p, str) and p in pool))[:LIMIT]
    trials = []
    best = active
    rank = (0, 0)
    for name in ([] if rollback else options):
        visits[name] = min(1_000_000, visits.get(name, 0) + 1)
        results = score(name, selection)
        verdict = compare(selection, active, current, name, results)
        totals = summarize(selection, results)
        trials.append({"plan": name, "parents": pool[name], "result": verdict, **totals})
        # Specialists must first be valid in their own right. Publication
        # below has the additional requirement of preserving every old hit.
        if compare(selection, name, results, name, results) == "tie":
            for family in totals["solved"]:
                if family not in archive or len(PLANS[name]) < len(PLANS[archive[family]]):
                    archive[family] = name
        priority = (len(totals["solved"]), totals["hits"])
        if verdict == "improved" and priority > rank:
            best, rank = name, priority

    audit = curriculum.deck("audit", generation)
    baseline = score(BASE, audit)
    incumbent = baseline if active == BASE else score(active, audit)
    guard = compare(audit, BASE, baseline, active, incumbent)
    challenger = incumbent if best == active else score(best, audit)
    verdict = compare(audit, active, incumbent, best, challenger)
    if guard not in ("improved", "tie"):
        rollback = "audit_" + guard
    if rollback:
        published, archive, visits = BASE, {}, {}
    else:
        published = best if verdict == "improved" else active
    result = "rollback" if rollback else "promoted" if published != active else "retained"
    audit_log = {"deck": evolution.digest([t.key for t in audit]), "result": verdict,
                 "incumbent": summarize(audit, incumbent), "finalist": summarize(audit, challenger),
                 "positive": sum(yes for t in audit if not t.abstain for _, yes in t.exam),
                 "normal": sum(not yes for t in audit if not t.abstain for _, yes in t.exam),
                 "controls": sum(t.abstain for t in audit)}
    state = {"version": VERSION, "active": published, "archive": archive, "visits": visits,
             "generation": generation, "audit": evolution.digest([published, audit_log])}
    state["stamp"] = _seal(state)
    receipt = {"version": VERSION, "generation": generation, "old": old, "active": published,
               "result": result, "reason": rollback, "specialists": archive,
               "selection": evolution.digest([t.key for t in selection]), "gaps": gaps, "attempts": trials,
               "finalist": best, "audit": audit_log, "revoked": revoked, "stamp": state["stamp"]}
    return state, receipt
