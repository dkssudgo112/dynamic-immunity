"""Learn portable cross-domain policies. Training, final holdout and external qualification are disjoint."""
from __future__ import annotations

from itertools import combinations

from ..immune import hyper
from ..immune.program import Invalid
from .model import FACTS, HEX, PRESENCE, check_policy, digest, exact, follows, require, supports_inventory


def samples(rows):
    require(isinstance(rows, list) and 4 <= len(rows) <= 512, "insufficient or oversized evidence")
    for row in rows:
        exact(row, ("id", "owner", "facts", "label", "time"))
        require(all(isinstance(row[k], str) and 1 <= len(row[k]) <= 128 for k in ("id", "owner")))
        require(row["label"] in ("normal", "incident") and type(row["time"]) is int)
        require(isinstance(row["facts"], list) and 1 <= len(row["facts"]) <= len(FACTS)
                and all(f in FACTS for f in row["facts"]) and len(set(row["facts"])) == len(row["facts"]))
    for field in ("id", "owner"):
        require(len({r[field] for r in rows}) == len(rows), "repeated identity in evaluation")
    return sorted(rows, key=lambda r: (r["time"], r["id"]))


def triggers(policy, facts):
    return bool(policy and any(set(clause) <= set(facts) for clause in policy["clauses"]))


def assess(policy, rows):
    true = false = missed = normal = 0
    for item in rows:
        found = triggers(policy, item["facts"])
        if item["label"] == "incident":
            true += found
            missed += not found
        else:
            false += found
            normal += not found
    return {"detected": true, "missed": missed, "false_positive": false, "normal": normal}


def _masks(rows):
    return [sum(1 << FACTS.index(k) for k in r["facts"]) for r in rows]


def _candidate(positive, normal, learner):
    # The AI is free to implement an induction algorithm. Even a good
    # classroom model has no authority to change these admission criteria.
    allowed = [set(r["facts"]) for r in normal]
    incidents = [set(r["facts"]) for r in positive]
    options = []
    if learner:
        try:
            masks = learner[1].run(_masks(positive), _masks(normal)).value
        except Invalid:
            masks = []
        for value in masks:
            if 0 < value < (1 << len(FACTS)):
                options.append((frozenset(f for i, f in enumerate(FACTS) if value & (1 << i)), learner[0]))
    # Deterministic fallback, also useful for a cold start. Include only
    # intersections of independent episodes. No single event defines a rule.
    for a, b in combinations(incidents, 2):
        common = a & b
        required = set()
        for clean in allowed:
            delta = common - clean
            if len(delta) == 1:
                required.update(delta)
        options.append((frozenset(required), "contrast"))
    seen = set()
    for terms, origin in options:
        if not 2 <= len(terms) <= 6 or terms in seen:
            continue
        seen.add(terms)
        if len({term.partition(".")[0] for term in terms}) < 2 or any(terms <= row for row in allowed):
            continue
        # Every required signal has a counterexample differing in that signal.
        if not all(any(terms - row == {t} for row in allowed) for t in terms):
            continue
        hits = {i for i, row in enumerate(incidents) if terms <= row}
        if len(hits) >= 2 and set(terms) - set(PRESENCE):
            yield sorted(terms), hits, origin


def learn(tenant, rows, targets, revision, *, prior=None, ttl=120, learner=None):
    ordered = samples(rows)
    bad, good = ([r for r in ordered if r["label"] == label] for label in ("incident", "normal"))
    require(min(len(bad), len(good)) >= 3, "need three independent examples per outcome")
    held = [bad.pop(), good.pop()]
    # Never pass the final examples to proposals, selection or repair.
    clauses = list(prior["clauses"]) if prior else []
    draft = {"format": "di.control.v1", "tenant": tenant, "revision": revision, "ttl": ttl,
             "parent": digest(prior) if prior else "", "clauses": clauses, "targets": sorted(targets)}
    unseen = {i for i, r in enumerate(bad) if not triggers(prior, r["facts"])}
    generators = []
    # A new inventory association must not disrupt an existing mixed-scope learner.
    candidates = [entry for entry in _candidate(bad, good, learner) if supports_inventory(entry[0], targets)]
    while unseen and len(clauses) < 16:
        if not candidates:
            break
        terms, hits, method = min(candidates, key=lambda c: (-len(c[1] & unseen), len(c[0]), c[0]))
        if not hits & unseen:
            break
        clauses.append(terms)
        generators.append(method)
        unseen -= hits
    if not generators or unseen:
        return {"result": "insufficient_contrast"}
    draft["clauses"].sort()
    follows(draft, prior)
    if assess(draft, good)["false_positive"]:
        return {"result": "normal_conflict"}
    grade = assess(draft, held)
    if grade["missed"] or grade["false_positive"]:
        return {"result": "failed_holdout"}
    return {"result": "candidate", "policy": draft, "authors": generators,
            "evidence": digest(ordered), "owners": sorted(digest(r["owner"]) for r in ordered),
            "ids": sorted(digest(r["id"]) for r in ordered), "holdout": grade, "training": assess(draft, bad + good)}


def qualify(candidate, external, prior=None):
    exact(candidate, ("result", "policy", "authors", "evidence", "owners", "ids", "holdout", "training"))
    require(candidate.get("result") == "candidate", "no candidate")
    require(HEX.fullmatch(candidate["evidence"]))
    for field in ("owners", "ids"):
        values = candidate[field]
        require(isinstance(values, list) and 6 <= len(values) <= 512 and values == sorted(set(values))
                and all(HEX.fullmatch(item) for item in values), "missing provenance")
    require(len(candidate["ids"]) == len(candidate["owners"]))
    for part in ("training", "holdout"):
        score = candidate[part]
        exact(score, ("detected", "missed", "false_positive", "normal"))
        require(not score["missed"] and not score["false_positive"] and score["detected"] and score["normal"],
                "candidate did not pass prior checks")
    proposed = candidate["policy"]
    follows(proposed, prior)
    rows = samples(external)
    require(not set(candidate["owners"]).intersection(digest(r["owner"]) for r in rows)
            and not set(candidate["ids"]).intersection(digest(r["id"]) for r in rows), "evaluation leakage")
    after, before = assess(proposed, rows), assess(prior, rows)
    require(after["normal"] >= 2 and not after["false_positive"] and not after["missed"]
            and after["detected"] >= 2 and after["detected"] > before["detected"], "no safe independent gain")
    for clause in proposed["clauses"]:
        require(sum(set(clause) <= set(r["facts"]) for r in rows if r["label"] == "incident") >= 2,
                "untested policy branch")
        for term in clause:
            require(any(r["label"] == "normal" and set(clause) - set(r["facts"]) == {term} for r in rows),
                    "missing independent normal contrast")
    return {"dataset": digest(rows), "candidate": digest(candidate), "before": before, "after": after}


def investigate(engine, store, settings):
    """Worker-side autonomous improvement from confirmed evidence. Never sign or deploy here."""
    from .stream import examples
    tenant = settings["tenant"]
    rows = examples(store, tenant)
    previous = settings.get("prior")
    if previous:
        check_policy(previous)
        require(previous["tenant"] == tenant, "wrong parent tenant")
    if min(sum(r["label"] == v for r in rows) for v in ("normal", "incident")) < 3:
        return {"result": "waiting_for_labels", "cases": len(rows)}
    learner = hyper.current(engine) if engine.config["learning"].get("authored", True) else None
    dataset = digest(rows)
    attempt = digest([dataset, settings["targets"], previous, settings.get("ttl", 120),
                      learner[0] if learner else None])
    state = store.get("control_research", {})
    if dataset in state.get("sealed", []) or state.get("attempt") == attempt:
        return {"result": "unchanged", "previous": state["result"]}
    revision = settings.get("revision", previous["revision"] + 1 if previous else 1)
    result = learn(tenant, rows, settings["targets"], revision, prior=previous,
                   ttl=settings.get("ttl", 120), learner=learner)
    sealed = state.get("sealed", [])
    if result["result"] in ("failed_holdout", "candidate"):
        sealed = ([dataset] + sealed)[:64]
    with store.atomic():
        store.put("control_research", {"attempt": attempt, "result": result["result"], "sealed": sealed})
        store.put("control_candidate", result)
    return {"result": result["result"], "digest": digest(result), "cases": len(rows),
            "authors": result.get("authors", [])}
