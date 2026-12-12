"""Bounded experiments on defensive rules. No network, arbitrary code, or synthetic incident writes.

An operator contract gives examples of two outcomes on one capability. In its
absence we can still use previously flagged, strongly supported evidence with
independent normal use. Only positive, exact predicates are generated. Reuse
of an earlier recipe changes scheduling, never acceptance.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .. import notify
from ..engine import Engine
from ..events import SECRET_PARAMS, upgrade_view
from ..rules import LEARNED_ORIGINS, Rule, signature
from . import lifecycle, normal_check
from .verify import capability, example_view

View = dict[str, Any]
Atom = tuple[str, str]
CATALOG = [dict(zip(normal_check.HEADERS, values)) for values in
           itertools.product(*(choices for _, choices in normal_check.HEADERS.values()))]
# Interleave clients, then languages and encodings. No client cohort monopolises a round.
CATALOG = sorted(CATALOG, key=lambda x: (x["encoding"], x["language"], x["client"]))
MAX_CASES = 12
MAX_TRIALS = 24
MAX_PROPOSALS = 3


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass
class Case:
    surface: str
    anchor: str
    deny: list[View]
    allow: list[View]
    evidence: list[str]
    contract: str = ""


def _distinct(views: list[View]) -> list[View]:
    seen = {}
    for view in views:
        key = digest([view.get(k) for k in ("method", "route", "args", "tool", "input")])
        seen.setdefault(key, view)
    return list(seen.values())


def contracts(engine: Engine) -> list[Case]:
    items = engine.config["learning"].get("contracts", [])
    if not isinstance(items, list) or len(items) > MAX_CASES:
        raise ValueError("learning.contracts must be a list of up to 12 example sets")
    cases = []
    for idx, item in enumerate(items):
        error = f"invalid learning.contracts[{idx}]"
        if not isinstance(item, dict) or item.get("surface", "server") not in ("server", "agent"):
            raise ValueError(error)
        surface = item.get("surface", "server")
        sets = []
        for field in ("deny", "allow"):
            examples = item.get(field)
            if not isinstance(examples, list) or not 3 <= len(examples) <= 40:
                raise ValueError(error + ": expected 3 to 40 examples per outcome")
            views = []
            for example in examples:
                built = example_view(surface, example, engine.config["agent"])
                if not built or built[1].get("unreadable"):
                    raise ValueError(error + ": unreadable example")
                views.append(built[1])
            if len(_distinct(views)) != len(views):
                raise ValueError(error + ": examples must be distinct")
            sets.append(views)
        deny, allow = sets
        anchors = {capability(v) for v in deny + allow}
        if len(anchors) != 1 or not all(anchors) or len(_distinct(deny + allow)) != len(deny + allow):
            raise ValueError(error + ": use disjoint examples for one capability")
        cases.append(Case(surface, anchors.pop(), deny, allow, [], digest(item)))
    return cases


def _observed(engine: Engine) -> list[Case]:
    """Do not mine generated traffic, bare throttling, or unlabelled client history."""
    groups: dict[str, dict[str, View]] = defaultdict(dict)
    trusted = {}
    for row in engine.store.events(surface="server", flagged=True, drill=False, limit=400):
        who = row["principal"]
        if who not in trusted:
            trusted[who] = bool(engine.store.principal(who)["labels"].get("_strong"))
        if not trusted[who]:
            continue
        view = upgrade_view(json.loads(row["payload"])["view"])
        if view.get("route") and view.get("args"):
            groups[view["route"]][row["id"]] = view
    if not groups:
        return []
    normal: dict[str, list[View]] = defaultdict(list)
    people: dict[str, set[str]] = defaultdict(set)
    for row in engine.store.corpus_samples("server"):
        if not row["vouched"]:
            continue
        view = upgrade_view(json.loads(row["payload"])["view"])
        route = view.get("route")
        if route in groups:
            normal[route].append(view)
            people[route].add(row["principal"])
    result = []
    for route, group in groups.items():
        # The store returns newest first. Keep the newest records for the exam.
        ids = list(reversed(list(group)[:40]))
        good = list(reversed(_distinct(normal[route])[:40]))
        bad = [group[key] for key in ids]
        if (len(people[route]) >= 2 and len(good) >= 3 and
                len(_distinct(bad)) >= max(3, int(engine.config["learning"]["min_support"]))):
            result.append(Case("server", route, bad, good, ids))
    return result


def _features(view: View, surface: str) -> set[Atom]:
    if surface == "agent":
        # No commands, paths, names of people, or raw tool input in a generated rule.
        return {("labels", label) for label in view.get("labels", [])
                if isinstance(label, str) and re.fullmatch("[a-z_]{3,40}", label)}
    atoms = set()
    for pair in view.get("args", []):
        name, _, value = pair.partition("=")
        if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name)
                or any(s in name for s in SECRET_PARAMS)
                or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,31}", value)):
            continue
        atoms.add(("args", pair))
    return atoms


def _recipe(atoms: tuple[Atom, ...]) -> str:
    # Transfer field selections, never a route or value. The receiving case supplies all values.
    return digest(sorted((field, value.partition("=")[0]) for field, value in atoms))


def _separate(case: Case, common: list[Atom], limit: int, minimize: bool) -> tuple[Atom, ...]:
    """Choose the fewest high-contrast features greedily, using only the training set."""
    choices = common[:]
    methods = {view.get("method") for view in case.deny[:-1]}
    if case.surface == "server" and len(methods) == 1:
        choices.append(("method", methods.pop()))
    normal = [_features(v, case.surface) | {("method", v.get("method"))} for v in case.allow[:-1]]
    remaining = normal
    selected = []
    while remaining and choices and len(selected) < limit:
        best = min(choices, key=lambda a: sum(a in row for row in remaining))
        if all(best in row for row in remaining):
            return ()
        choices.remove(best)
        selected.append(best)
        remaining = [row for row in remaining if best in row]
    if minimize:
        # A feature which appeared useful early may no longer be necessary.
        for atom in selected[:]:
            shorter = set(selected) - {atom}
            if not any(shorter.issubset(row) for row in normal):
                selected.remove(atom)
    if remaining or not any(name != "method" for name, _ in selected):
        return ()
    return tuple(sorted(selected))


def _candidates(case: Case, memory: list[str], budget: int, strategy: str) -> list[tuple[tuple[Atom, ...], str]]:
    training = case.deny[:-1]
    common = sorted(set.intersection(*(_features(v, case.surface) for v in training)))[:10]
    families = {str(n): list(itertools.combinations(common, n)) for n in (1, 2, 3)}
    methods = {v.get("method") for v in training}
    if case.surface == "server" and len(methods) == 1:
        method = methods.pop()
        families["method"] = [(feature, ("method", method)) for feature in common]
    pool = []
    if strategy == "single":
        pool = [(atoms, "1") for atoms in families["1"]]
    elif strategy == "ordered":
        pool = [(atoms, name) for name, entries in families.items() for atoms in entries]
    elif strategy in ("diverse", "contrast", "contrast4", "unpruned"):
        for batch in itertools.zip_longest(*families.values()):
            pool.extend((atoms, family) for atoms, family in zip(batch, families) if atoms)
        if strategy != "diverse":
            separator = _separate(case, common, 3 if strategy == "contrast" else 4, strategy != "unpruned")
            if separator:
                pool = [(separator, "contrast")] + [p for p in pool if p[0] != separator]
    else:
        raise ValueError("unknown search strategy")
    # Reserve one slot for previously successful structure. Always explore other families too.
    for recipe in memory:
        winner = next((p for p in pool if _recipe(p[0]) == recipe), None)
        if winner:
            pool.remove(winner)
            pool.insert(0, (winner[0], "reuse"))
            break
    return pool[:budget]


def _rule(case: Case, atoms: tuple[Atom, ...]) -> dict[str, Any]:
    field = "route" if case.surface == "server" else "tool"
    predicates = [{"field": field, "op": "eq", "value": case.anchor}]
    predicates += [{"field": name, "op": "eq" if name == "method" else "has", "value": value}
                   for name, value in atoms]
    return {"title": "Verified defensive pattern " + digest(predicates)[:10], "surface": case.surface,
            "match": {"all": predicates}, "action": "deny", "danger": 30}


def evaluate(case: Case, memory: list[str], *, budget: int = MAX_TRIALS,
             strategy: str = "contrast4", abstain: bool = True) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Compare candidates with a fixed split. One final exam, no tuning on holdout failures."""
    trials = []
    ranked = []
    candidates = _candidates(case, memory, budget, strategy)
    for index, (atoms, family) in enumerate(candidates):
        data = _rule(case, atoms)
        rule = Rule.from_dict(dict(data, id="trial"))
        stops = sum(rule.matches(v) for v in case.deny[:-1])
        harms = sum(rule.matches(v) for v in case.allow[:-1])
        row = {"signature": signature(data), "family": family, "recipe": _recipe(atoms),
               "hits": stops, "conflicts": harms, "width": len(atoms)}
        trials.append(row)
        if not harms and stops == len(case.deny) - 1:
            ranked.append((len(atoms), index, data, rule))
    record = {"case": digest([case.surface, case.anchor, case.contract, case.evidence]),
              "source": "operator" if case.contract else "history", "trials": trials,
              "train": [len(case.deny) - 1, len(case.allow) - 1], "result": "no_winner"}
    if not ranked:
        return None, record
    _, index, data, rule = min(ranked)
    record["selected"] = trials[index]
    # A coincidental field can look perfect. If a different, disjoint set of
    # predicates explains the same observations, wait for better examples.
    if abstain:
        best = set(candidates[index][0])
        def facts(view: View) -> set[Atom]:
            values = _features(view, case.surface)
            if case.surface == "server":
                values.add(("method", view["method"]))
            return values

        # Check the whole remaining conjunction, not just the sampled trials.
        # If even one normal row contains all remaining features then no
        # subset of them could be a disjoint explanation.
        rest = set.intersection(*(facts(v) for v in case.deny[:-1])) - best
        if (any(k != "method" for k, _ in rest)
                and not any(rest.issubset(facts(v)) for v in case.allow[:-1])):
            record["result"] = "ambiguous"
            return None, record
    record["holdout"] = [rule.matches(case.deny[-1]), not rule.matches(case.allow[-1])]
    if not all(record["holdout"]):
        record["result"] = "failed_holdout"
        return None, record
    record["result"] = "passed"
    return data, record


def conflict(engine: Engine, rule: Rule) -> str:
    """Apply the accumulated normal-use regression suite to proposals and promotions."""
    if rule.action != "deny":
        return ""
    profiles = engine.store.get("evolution", {}).get("profiles", []) if (
        rule.applies_to("server") and normal_check.profile_sensitive(rule)) else []
    for case in contracts(engine):
        if not rule.applies_to(case.surface):
            continue
        for view in case.allow:
            if rule.matches(view) or (case.surface == "server" and any(
                    rule.matches(normal_check.with_profile(view, CATALOG[i])) for i in profiles)):
                return "matches a protected example in an operator contract"
    if profiles:
        for item in engine.store.keeps("server"):
            if item["source"] != "operator":
                continue
            built = example_view("server", item["example"])
            if built and any(rule.matches(normal_check.with_profile(built[1], CATALOG[i])) for i in profiles):
                return f"normal client profile conflict with operator example {item['id']}"
    return ""


def _normal_history(engine: Engine) -> dict[str, View]:
    """Select recent normal shapes seen from independent clients. These are diagnostic only."""
    clients: dict[str, set[str]] = defaultdict(set)
    examples = {}
    for row in engine.store.corpus_samples("server"):
        if not row["vouched"] or not row["principal"]:
            continue
        try:
            view = upgrade_view(json.loads(row["payload"])["view"])
        except (ValueError, KeyError, TypeError):
            continue
        if not view.get("route") or not isinstance(view.get("headers"), dict):
            continue
        shape = digest([view.get("method"), view["route"],
                        sorted({x.partition("=")[0] for x in view.get("args", [])})])
        clients[shape].add(row["principal"])
        examples.setdefault(shape, view)
    shared = [key for key in examples if len(clients[key]) >= 2]
    return {key: examples[key] for key in shared[:32]}


def _profile_round(engine: Engine, state: dict[str, Any]) -> dict[str, Any]:
    """Grow a regression suite for approved normal traffic, even on a completely quiet site."""
    known = state.get("profiles", [])
    start = state.get("cursor", 0)
    indices = [(start + i) % len(CATALOG) for i in range(12)]
    state["cursor"] = (start + len(indices)) % len(CATALOG)
    state["profiles"] = sorted(set(known).union(indices))
    indices = list(dict.fromkeys(state.get("recheck", []) + indices))
    history = _normal_history(engine)
    previous = set(state.get("normal_shapes", []))
    state["normal_shapes"] = list(history)
    examples = []
    for item in engine.store.keeps("server"):
        if item["source"] == "operator" and (built := example_view("server", item["example"])):
            examples.append((item["id"], built[1]))
    for case in contracts(engine):
        if case.surface == "server":
            examples.extend((f"contract-{case.contract[:12]}-{i}", view) for i, view in enumerate(case.allow))
    examples.extend((f"sample-{key[:12]}", view) for key, view in history.items())
    # Only the UA and headers vary. Rules insensitive to both need no repeated checks.
    guards = [r for r in engine.rules if r.applies_to("server") and r.action == "deny"
              and r.origin in LEARNED_ORIGINS and normal_check.profile_sensitive(r)]
    conflicts = []
    checked = 0
    for sample, base in examples:
        checked += 1
        for index in indices:
            view = normal_check.with_profile(base, CATALOG[index])
            for rule in guards:
                if rule.matches(view):
                    conflicts.append([sample, rule.id, index])
                    if len(conflicts) == 20:
                        break
            if len(conflicts) == 20:
                break
        if len(conflicts) == 20:
            break
    state["recheck"] = list(dict.fromkeys(hit[2] for hit in conflicts))[:4]
    return {"profiles": len(state["profiles"]), "checked_examples": checked, "conflicts": conflicts,
            "normal_shapes": len(history), "new_shapes": len(set(history) - previous), "recheck": state["recheck"]}


def run(engine: Engine, *, outbox: Any = None, preview: bool = False) -> dict[str, Any]:
    if not engine.config["learning"].get("enabled", True):
        return {"skipped": "learning disabled"}
    cases = contracts(engine)
    cases.extend(_observed(engine))
    state = engine.store.get("evolution", {})
    generation = state.get("generation", 0) + 1
    memory = [r["recipe"] for r in state.get("recipes", [])
              if (record := engine.store.antibody(r["rule"])) and record["state"] in ("observing", "active")]
    recipes = [r for r in state.get("recipes", []) if r["recipe"] in memory]
    failed = state.get("failed", {})
    summary = _profile_round(engine, state)
    proposals, records = [], []
    # Rotate across routes if there are more cases than the per-round limit.
    offset = ((generation - 1) * MAX_CASES) % max(1, len(cases))
    for case in (cases[offset:] + cases[:offset])[:MAX_CASES]:
        if len(proposals) >= MAX_PROPOSALS:
            break
        fingerprint = digest([case.contract, case.evidence, case.deny, case.allow])
        if fingerprint in failed:
            records.append({"dataset": fingerprint, "trials": [], "result": "unchanged_failure",
                            "previous": failed[fingerprint]})
            continue
        data, record = evaluate(case, memory)
        record["dataset"] = fingerprint
        if record.get("selected", {}).get("family") == "reuse":
            record["parent"] = next(r["rule"] for r in recipes if r["recipe"] == record["selected"]["recipe"])
        records.append(record)
        if not data:
            # Do not adapt to the exam. Reopen the search only when the input snapshot changes.
            failed[fingerprint] = record["result"]
            failed = dict(list(failed.items())[-64:])
            continue
        existing = engine.store.antibody_by_signature(signature(data))
        if existing:
            record["result"] = "already_" + existing["state"]
            continue
        # Count actual incremental coverage against the same views. This is a match comparison
        # for a fresh principal, not a claim about authorisation or service responses.
        active = [rule for rule in engine.rules if rule.state == "active" and rule.action == "deny"
                  and rule.applies_to(case.surface)]
        covered = sum(any(rule.matches(view) for rule in active) for view in case.deny)
        record["before"] = covered
        record["after"] = len(case.deny)
        if covered == len(case.deny):
            record["result"] = "no_gain"
            continue
        if preview:
            record["result"] = "preview_only"
            continue
        outcome = lifecycle.propose(engine, data, origin="learned", evidence=case.evidence,
                                    preventive=bool(case.contract), contract=case.contract,
                                    note=f"Defense experiment {generation}, case {record['case'][:12]}")
        record["result"] = outcome["state"]
        if outcome["accepted"]:
            record["rule"] = outcome["id"]
            proposals.append(outcome["id"])
            # Only lifecycle-accepted recipes can influence future scheduling.
            recipe = record["selected"]["recipe"]
            memory = [recipe] + [r for r in memory if r != recipe][:15]
            recipes = [{"recipe": recipe, "rule": outcome["id"]}] + [r for r in recipes if r["recipe"] != recipe][:15]
    ambiguous = [r["dataset"][:12] for r in records if r["result"] == "ambiguous"]
    summary.update(generation=generation, ts=engine.clock(), preview=preview, ambiguous=ambiguous,
                   cases=len(records), trials=sum(len(r["trials"]) for r in records),
                   proposed=proposals, outcomes=[r["result"] for r in records])
    if not preview:
        state.update(generation=generation, recipes=recipes, failed=failed)
        with engine.store.atomic():
            engine.store.put("evolution", state)
            engine.store.put("evolution_last", summary)
            engine.store.put(f"evolution_run_{generation % 16}", {"summary": summary, "cases": records})
        if proposals or summary["conflicts"] or ambiguous:
            notify.emit(engine.home, "evolution", summary)
            if outbox is not None:
                outbox.notify("evolution", f"Defense experiment {generation}",
                              f"{len(proposals)} new rules observing. "
                              f"{len(summary['conflicts'])} possible conflicts with approved normal traffic. "
                              f"{len(ambiguous)} ambiguous cases need contrasting normal examples.",
                              severity="warning" if summary["conflicts"] or ambiguous else "info",
                              dedupe="evolution:" + digest([proposals, summary["conflicts"], ambiguous]))
    return summary
