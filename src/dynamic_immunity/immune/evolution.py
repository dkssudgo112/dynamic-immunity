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
from dataclasses import dataclass, replace
from typing import Any

from .. import dreaming, notify, outcomes
from .. import memory as journal
from ..engine import Engine
from ..events import SECRET_PARAMS, upgrade_view
from ..feeds import exposure
from ..rules import LEARNED_ORIGINS, Rule, signature
from . import frontier, induction, lifecycle, normal_check
from .verify import capability, example_view

View = dict[str, Any]
Atom = induction.Atom
CATALOG = [dict(zip(normal_check.HEADERS, values)) for values in
           itertools.product(*(choices for _, choices in normal_check.HEADERS.values()))]
# Interleave clients, then languages and encodings. No client cohort monopolises a round.
CATALOG = sorted(CATALOG, key=lambda x: (x["encoding"], x["language"], x["client"]))
MAX_CASES = 12
MAX_TRIALS = 24
MAX_PROPOSALS = 3
MAX_CONTRAST_POOL = 500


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
    owners: list[str] | None = None


def _identity(view: View) -> str:
    return digest([view.get("method"), view.get("route"), sorted(view.get("args", [])),
                   view.get("tool"), view.get("input")])


def _distinct(views: list[View]) -> list[View]:
    seen = {}
    for view in views:
        seen.setdefault(_identity(view), view)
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


def _observed(engine: Engine, *, uncovered: bool = False) -> list[Case]:
    """Do not mine generated traffic, bare throttling, or unlabelled client history."""
    groups: dict[str, dict[str, tuple[str, View, str]]] = defaultdict(dict)
    trusted = {}
    active = [rule for rule in engine.rules if rule.applies_to("server") and rule.state == "active"
              and rule.action == "deny" and rule.origin in LEARNED_ORIGINS] if uncovered else []
    for row in engine.store.events(surface="server", flagged=True, drill=False, limit=400):
        who = row["principal"]
        if who not in trusted:
            trusted[who] = bool(engine.store.principal(who)["labels"].get("_strong"))
        if not trusted[who]:
            continue
        view = upgrade_view(json.loads(row["payload"])["view"])
        if view.get("route") and view.get("args") and not view.get("unreadable"):
            # Once a pattern has its own defence, repetitions should not fill the
            # 40 training slots or count as support for an unrelated new pattern.
            if any(rule.matches(view) for rule in active):
                continue
            groups[view["route"]].setdefault(_identity(view), (row["id"], view, who))
    if not groups:
        return []
    normal: dict[str, dict[str, tuple[View, str]]] = defaultdict(dict)
    for row in engine.store.corpus_samples("server"):
        if not row["vouched"] or not row["principal"]:
            continue
        view = upgrade_view(json.loads(row["payload"])["view"])
        route = view.get("route")
        if route in groups and not view.get("unreadable"):
            normal[route].setdefault(_identity(view), (view, row["principal"]))
    result = []
    for route, group in groups.items():
        # The store returns newest first. Keep the newest records for the exam.
        if group.keys() & normal[route].keys():
            continue
        samples = list(reversed(list(normal[route].values())[:40]))
        examples = list(reversed(list(group.values())[:40]))
        if (len({who for _, who in samples}) >= 2 and len(samples) >= 3 and
                len(examples) >= max(3, int(engine.config["learning"]["min_support"]))):
            ids, bad, owners = zip(*examples)
            if not set(owners).intersection(who for _, who in samples):
                result.append(Case("server", route, list(bad), [v for v, _ in samples],
                                   list(ids), owners=list(owners)))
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


def _contrasts(engine: Engine, cases: list[Case]) -> dict[str, list[View]]:
    """Only operator-confirmed examples can extend training on a known route."""
    # A full training set still needs the independent normal-use veto.
    wanted = {case.anchor for case in cases if case.surface == "server"}
    extra: dict[str, list[View]] = defaultdict(list)
    if wanted:
        for item in reversed(engine.store.keeps("server")):
            if item["source"] != "operator":
                continue
            built = example_view("server", item["example"])
            if built and not built[1].get("unreadable"):
                route = capability(built[1])
                if route in wanted and len(extra[route]) < MAX_CONTRAST_POOL:
                    extra[route].append(built[1])
    return extra


def _select_contrasts(case: Case, pool: list[View]) -> list[View]:
    """Spend remaining training slots on missing normal witnesses. Newest wins ties."""
    slots = 40 - len(case.allow)
    if case.surface != "server" or slots <= 0:
        return []
    # The two reserved rows participate only in duplicate exclusion.
    seen = {_identity(v) for v in case.deny + case.allow}
    options = []
    for view in pool[:MAX_CONTRAST_POOL]:
        key = _identity(view)
        if key not in seen:
            seen.add(key)
            options.append(view)
    if len(options) <= slots:
        return options

    def facts(view):
        return frozenset(_features(view, "server") | {("method", view["method"])})

    denied = set(map(facts, case.deny[:-1]))

    def witnesses(view):
        normal = facts(view)
        return {(row, missing) for row in denied if len(missing := row - normal) == 1}

    covered = set().union(*(witnesses(v) for v in case.allow[:-1]))
    offers = [witnesses(v) - covered for v in options]
    chosen = set()
    while len(chosen) < slots:
        best = max(range(len(offers)), key=lambda i: len(offers[i]))
        if not offers[best]:
            break
        chosen.add(best)
        added = offers[best].copy()
        for offer in offers:
            offer.difference_update(added)
    for i in range(len(options)):
        if len(chosen) == slots:
            break
        chosen.add(i)
    return [options[i] for i in sorted(chosen)]


def with_contrasts(case: Case, pool: list[View]) -> Case:
    """Use the same evidence in selection and retention. Never mutate the original contract."""
    if not pool:
        return case
    added = _select_contrasts(case, pool)
    return replace(case, allow=[*case.allow[:-1], *added, case.allow[-1]]) if added else case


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


def _certified(case: Case, policy: induction.Policy) -> tuple[dict[str, Any], dict[str, Any]] | None:
    def facts(view: View) -> induction.Facts:
        return frozenset(_features(view, case.surface) | {("method", view["method"])})

    proof = induction.infer([facts(v) for v in case.deny[:-1]], [facts(v) for v in case.allow[:-1]],
                            policy, case.owners[:-1] if case.owners is not None else None)
    if not proof:
        return None
    data = _rule(case, proof.clauses[0])
    if len(proof.clauses) > 1:
        branches = [{"all": _rule(case, clause)["match"]["all"][1:]} for clause in proof.clauses]
        data["match"]["all"][1:] = [{"any": branches}]
        data["title"] = "Verified defensive alternatives " + signature(data)[:10]
    rule = Rule.from_dict(dict(data, id="trial"))
    row = {"family": "witness", "operators": list(proof.used), "support": list(proof.support),
           "width": sum(map(len, proof.clauses)), "signature": signature(data),
           "hits": sum(rule.matches(v) for v in case.deny[:-1]),
           "conflicts": sum(rule.matches(v) for v in case.allow[:-1])}
    return data, row


def _refine(case: Case, program: str, base: frozenset[Atom] | None = None):
    def facts(view):
        return frozenset(_features(view, "server") | {("method", view["method"])})

    proof = frontier.infer(program, [facts(v) for v in case.deny[:-1]], [facts(v) for v in case.allow[:-1]],
                           case.owners[:-1] if case.owners is not None else None, base)
    if proof is None:
        return None
    data = _rule(case, ())
    width = 0
    for group in proof.groups:
        branches = []
        for terms in group:
            width += len(terms)
            branches.append({"all": _rule(case, tuple(sorted(terms)))["match"]["all"][1:]})
        if len(branches) == 1:
            data["match"]["all"].extend(branches[0]["all"])
        else:
            data["match"]["all"].append({"any": branches})
    data["title"] = "Verified contextual policy " + signature(data)[:10]
    rule = Rule.from_dict(dict(data, id="trial"))
    if any(rule.matches(v) for v in case.allow[:-1]) or not all(rule.matches(v) for v in case.deny[:-1]):
        return None
    row = {"family": "frontier", "program": program, "operator": proof.family,
           "support": list(proof.support), "width": width, "signature": signature(data),
           "hits": len(case.deny) - 1, "conflicts": 0}
    return data, row


def evaluate(case: Case, memory: list[str], *, budget: int = MAX_TRIALS,
             strategy: str = "contrast4", abstain: bool = True,
             policy: induction.Policy = (), context: str = "adaptive",
             program: str = "off", learner=None) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Compare candidates with a fixed split. One final exam, no tuning on holdout failures."""
    trials = []
    ranked = []
    proof = _certified(case, policy) if policy and budget > 0 and case.surface == "server" else None
    extended = (case.surface == "server" and policy == induction.OPERATORS and budget > 0
                and program in frontier.PROGRAMS and program != "off")
    if extended and not proof:
        proof = _refine(case, program)
    if learner and not proof and budget and case.surface == "server":
        from . import hyper
        from .program import Invalid
        # Reserve the authored hypothesis for a training gap. Never let it
        # override the incumbent's ambiguity or failed final exam.
        common = set.intersection(*(_features(v, "server") | {("method", v["method"])} for v in case.deny[:-1]))
        if any(common <= _features(v, "server") | {("method", v["method"])} for v in case.allow[:-1]):
            try:
                proof, _ = hyper.propose(case, learner[1])
                if proof:
                    proof[1]["author_code"] = learner[0]
            except Invalid:
                proof = None
    candidates = [] if proof else _candidates(case, memory, budget, strategy)
    if proof:
        data, row = proof
        trials.append(row)
        if not row["conflicts"] and row["hits"] == len(case.deny) - 1:
            ranked.append((row["width"], 0, data, Rule.from_dict(dict(data, id="trial"))))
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
    if abstain and not proof:
        best = set(candidates[index][0])
        def facts(view: View) -> set[Atom]:
            values = _features(view, case.surface)
            if case.surface == "server":
                values.add(("method", view["method"]))
            return values

        denied = [frozenset(facts(v)) for v in case.deny[:-1]]
        normal = [frozenset(facts(v)) for v in case.allow[:-1]]
        if induction.alternative([row - best for row in denied], normal):
            record["result"] = "ambiguous"
            return None, record
        if case.surface == "server" and not induction.context_supported(denied, normal, frozenset(best), context):
            refined = _refine(case, program, frozenset(best)) if extended else None
            if not refined:
                record.update(result="ambiguous", cause="limited_context")
                return None, record
            data, row = refined
            row["parent_signature"] = trials[index]["signature"]
            record["selected"] = trials[index] = row
            rule = Rule.from_dict(dict(data, id="trial"))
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
    from . import label_review
    protected = label_review.conflict(engine, rule)
    if protected:
        return protected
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


def _search(engine: Engine, state: dict[str, Any], reactive: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    from . import methods, research

    saved = state.get("research", {})
    generation = state.get("classroom", 0)
    summary = {"generation": generation, "active": research.BASE, "program": "off", "result": "disabled"}
    if not engine.config["learning"].get("strategy_search", True):
        return summary, {}
    revoked = engine.store.get("evolution_revoked", [])
    blocked = engine.store.get("method_revoked", [])
    prior = state.get("methods", {})
    if reactive:
        if research.valid(saved) and research.allowed(saved["active"], revoked):
            summary.update(active=saved["active"], result="reused")
            if research.PLANS[saved["active"]] == induction.OPERATORS:
                summary["program"] = methods.published(prior, blocked)
        else:
            summary["result"] = "baseline"
        return summary, {}
    generation += 1
    saved, log = research.step(saved, generation, revoked)
    _, context = exposure.context(engine)
    hint = dreaming.advice(engine)
    state["methods"], comparison = methods.advance(prior, generation, blocked, outcomes.experience(engine),
                                                    context["urgent"], advice=hint)
    if hint:
        summary["memory"] = {"day": hint["day"], "topic": hint["topic"],
                             "candidate": comparison["memory_candidate"]}
        if comparison["memory_candidate"]:
            state["nomination_day"] = hint["day"]
    log.update(methods=comparison, exposure=context)
    if research.PLANS[saved["active"]] == induction.OPERATORS:
        summary["program"] = comparison["active"]
    summary.update(method_result=comparison["result"], focus=comparison["focus"])
    state.update(research=saved, classroom=generation)
    audit = log["audit"]
    summary.update(generation=generation, active=log["active"], result=log["result"],
                   reason=log["reason"], attempts=len(log["attempts"]), positive=audit["positive"],
                   before=audit["incumbent"]["hits"], finalist=audit["finalist"]["hits"],
                   normal=audit["normal"], conflicts=audit["finalist"]["harm"], controls=audit["controls"])
    return summary, log


def _replay(engine, cases, key, *, persist):
    """Independent policy checks, never included in production effectiveness."""
    from ..events import Event
    totals = {"normal": 0, "normal_failed": 0, "restricted": 0, "restricted_failed": 0}
    pending = []
    for case in cases:
        for kind, rows in (("normal", case.allow), ("restricted", case.deny)):
            for view in rows:
                event = Event(case.surface, "contract", ["replay:anonymous"], view, dry_run=True)
                decision = engine.evaluate(event)
                ok = decision.action == "allow" if kind == "normal" else decision.action in ("deny", "decoy", "ask")
                totals[kind] += 1
                totals[kind + "_failed"] += int(not ok)
                if persist:
                    pending.append((kind, digest([key, case.contract, _identity(view)]), ok, case.surface))
    if pending:
        with engine.store.atomic():
            for kind, identity, ok, surface in pending:
                outcomes.record(engine, "replay", kind, identity, "ok" if ok else "failed", family=surface)
    return totals


def run(engine: Engine, *, outbox: Any = None, preview: bool = False, reactive: bool = False,
        advisory: bool = False, contract_surface: str | None = None) -> dict[str, Any]:
    from . import hyper, research

    learning = engine.config["learning"]
    if not learning.get("enabled", True):
        return {"skipped": "learning disabled"}
    adaptive = learning.get("strategy_search", True)
    if (reactive or advisory) and not adaptive:
        return {"skipped": "strategy search disabled"}
    weights, risk = exposure.context(engine)
    if advisory:
        # A remote feed may trigger a read-only drill of already labelled
        # workflows. It cannot publish a policy, add evidence or pick a rule.
        bound = [c for c in contracts(engine) if c.surface == "server" and c.anchor in weights]
        evidence = _replay(engine, bound, risk.get("snapshot", "absent"), persist=not preview)
        report = {"ts": engine.clock(), "exposure": risk, "contracts": len(bound), "checks": evidence}
        if not preview:
            engine.store.put("exposure_review", report)
        return report
    cases = [] if reactive else contracts(engine)
    if contract_surface:
        cases = [case for case in cases if case.surface == contract_surface]
    protected = cases[:]
    if not contract_surface:
        cases.extend(_observed(engine, uncovered=adaptive))
    if reactive and not cases:
        return {"skipped": "insufficient evidence"}
    state = engine.store.get("evolution", {})
    search, study = _search(engine, state, reactive)
    learner = hyper.current(engine) if adaptive and learning.get("authored", True) else None
    search["learner"] = learner[0] if learner else None
    policy = research.PLANS[search["active"]]
    generation = state.get("generation", 0) + 1
    recipes = [r for r in state.get("recipes", [])
               if (record := engine.store.antibody(r["rule"])) and record["state"] in ("observing", "active")]
    memory = [r["recipe"] for r in recipes]
    failed = state.get("failed", {})
    summary = ({"profiles": len(state.get("profiles", [])), "conflicts": []}
               if reactive else _profile_round(engine, state))
    if protected:
        summary["replay"] = _replay(engine, protected, generation, persist=not preview)
    summary["exposure"] = risk
    proposals, records = [], []
    # Rotate across routes if there are more cases than the per-round limit.
    offset = ((generation - 1) * MAX_CASES) % max(1, len(cases))
    ordered = cases[offset:] + cases[:offset]
    if weights and adaptive and generation % 3:
        ordered.sort(key=lambda c: -weights.get(c.anchor, 0) if c.surface == "server" else 0)
    batch = ordered[:MAX_CASES]
    extra = _contrasts(engine, batch) if adaptive else {}
    for case in batch:
        if len(proposals) >= MAX_PROPOSALS:
            break
        # Replaying an event under a new ID or reordering arguments is not new evidence.
        principals = case.owners or [""] * len(case.deny)
        original = digest([case.surface, case.anchor,
                           sorted((_identity(v), who) for v, who in zip(case.deny, principals)),
                           sorted(_identity(v) for v in case.allow)])
        first_added = len(case.allow) - 1
        case = with_contrasts(case, extra.get(case.anchor, []))
        additions = case.allow[first_added:-1]
        fingerprint = digest([original, sorted(map(_identity, additions))]) if additions else original
        attempt = digest([fingerprint, search["active"], search["program"], search["learner"]])
        previous = ("failed_holdout" if failed.get(original) == "failed_holdout" else
                    failed.get(fingerprint) or failed.get(attempt)
                    or journal.prior_failure(engine, original, fingerprint, attempt))
        if previous:
            records.append({"dataset": fingerprint, "trials": [], "result": "unchanged_failure",
                            "previous": previous})
            continue
        data, record = evaluate(case, memory, policy=policy, program=search["program"], learner=learner)
        record["attempt"] = attempt
        record["priority"] = weights.get(case.anchor, 0) if case.surface == "server" else 0
        record["dataset"] = fingerprint
        record["extra_normals"] = len(additions)
        # Selection only limits the learner. Even a preview must not recommend
        # a rule that would block an approved normal outside its training set.
        if data and case.surface == "server" and case.anchor in extra:
            trial = Rule.from_dict(dict(data, id="trial"))
            if any(trial.matches(view) for view in extra[case.anchor]):
                record.update(result="protected_normal", cause="operator_conflict")
                records.append(record)
                continue
        if record.get("selected", {}).get("family") == "reuse":
            record["parent"] = next(r["rule"] for r in recipes if r["recipe"] == record["selected"]["recipe"])
        records.append(record)
        if not data:
            # A different policy may retry a training miss. Never retry a
            # failed exam or resolve ambiguity just because a new policy won.
            key = attempt if record["result"] == "no_winner" or record.get("cause") == "limited_context" else fingerprint
            if record["result"] == "failed_holdout":
                key = original
            failed[key] = record["result"]
            record["failure_key"] = key
            failed = dict(list(failed.items())[-64:])
            continue
        existing = engine.store.antibody_by_signature(signature(data))
        if existing and (case.contract or not lifecycle.fresh_evidence(engine, existing, case.evidence)):
            record["result"] = "already_" + existing["state"]
            continue
        # Count actual incremental coverage against the same views. This is a match comparison
        # for a fresh principal, not a claim about authorisation or service responses.
        active = [rule for rule in engine.rules if rule.state == "active" and rule.action == "deny"
                  and rule.applies_to(case.surface)]
        covered = sum(any(rule.matches(view) for rule in active) for view in case.deny)
        record["before"] = covered
        candidate = Rule.from_dict(dict(data, id="trial"))
        record["after"] = sum(candidate.matches(view) or any(r.matches(view) for r in active) for view in case.deny)
        if covered >= record["after"]:
            record["result"] = "no_gain"
            continue
        if preview:
            record["result"] = "preview_only"
            continue
        outcome = lifecycle.propose(engine, data, origin="learned", evidence=case.evidence,
                                    preventive=bool(case.contract), contract=case.contract,
                                    method=record["selected"].get("operator", ""),
                                    author_code=record["selected"].get("author_code", ""),
                                    operators=tuple(record["selected"].get("operators", [])),
                                    note=f"Defense experiment {generation}, case {record['case'][:12]}")
        record["result"] = outcome["state"]
        if outcome["accepted"]:
            record["rule"] = outcome["id"]
            proposals.append(outcome["id"])
            # Only lifecycle-accepted recipes can influence future scheduling.
            recipe = record["selected"].get("recipe")
            if not recipe:
                continue
            memory = [recipe] + [r for r in memory if r != recipe][:15]
            recipes = [{"recipe": recipe, "rule": outcome["id"]}] + [r for r in recipes if r["recipe"] != recipe][:15]
    ambiguous = [r["dataset"][:12] for r in records if r["result"] == "ambiguous"]
    summary.update(generation=generation, ts=engine.clock(), preview=preview, ambiguous=ambiguous,
                   trigger="incident" if reactive else "scheduled_or_manual", search=search,
                   cases=len(records), trials=sum(len(r["trials"]) for r in records),
                   proposed=proposals, outcomes=[r["result"] for r in records])
    if not preview:
        state.update(generation=generation, recipes=recipes, failed=failed)
        with engine.store.atomic():
            engine.store.put("evolution", state)
            engine.store.put("evolution_last", summary)
            engine.store.put(f"evolution_run_{generation % 16}", {"summary": summary, "cases": records, "study": study})
            # Keep a scorecard rather than a second copy of examples or model inputs.
            scorecard = {}
            if study:
                scorecard = {key: study[key] for key in ("version", "selection", "gaps", "finalist")}
                scorecard["audit"] = study["audit"]["deck"]
                scorecard["scores"] = {key: search[key] for key in ("before", "finalist", "positive", "conflicts")}
                scorecard["plans"] = [{key: row[key] for key in ("plan", "parents", "hits", "harm", "result")}
                                      for row in study["attempts"]]
                scorecard["methods"] = {key: study["methods"][key] for key in
                                        ("previous", "active", "candidate", "result", "before", "after", "harm",
                                         "errors", "audit")}
                scorecard["probes"] = [{k: row[k] for k in ("program", "extra", "qualified", "preserved")}
                                       for row in study["methods"]["attempts"]]
                scorecard["focus"] = search["focus"]
                if "memory" in search:
                    scorecard["memory"] = search["memory"]
            journal.record(engine, "research", "search", search["result"], generation=generation,
                           trigger=summary["trigger"], strategy=search["active"], program=search["program"],
                           learner=search["learner"], cases=len(records), trials=summary["trials"],
                           proposals=len(proposals), skipped=summary["outcomes"].count("unchanged_failure"), **scorecard)
            for case_record in records:
                if case_record["result"] == "unchanged_failure":
                    continue  # A cache hit is not a new experiment.
                selected = case_record.get("selected", {})
                journal.record(engine, "experiment", case_record.get("failure_key", case_record["attempt"]),
                               case_record["result"], generation=generation, dataset=case_record["dataset"],
                               attempt=case_record["attempt"], source=case_record["source"],
                               strategy=search["active"], program=search["program"], learner=search["learner"],
                               selected=selected.get("signature"), before=case_record.get("before"),
                               after=case_record.get("after"), cause=case_record.get("cause"),
                               trials=[{k: trial[k] for k in ("signature", "family", "hits", "conflicts", "width")
                                        if k in trial} for trial in case_record["trials"][:MAX_TRIALS]])
            if study:
                engine.store.put("research_last", study)
                result = study["methods"]["result"]
                outcomes.record(engine, "runtime", "research", str(search["generation"]),
                                "failed" if result == "rollback" else "ok" if result == "promoted" else "unknown",
                                family="frontier")
        rollback = search["result"] == "rollback" or search.get("method_result") == "rollback"
        if proposals or summary["conflicts"] or ambiguous or rollback:
            notify.emit(engine.home, "evolution", summary)
            if outbox is not None:
                outbox.notify("evolution", f"Defense experiment {generation}",
                              f"{len(proposals)} new rules observing. "
                              f"{len(summary['conflicts'])} possible conflicts with approved normal traffic. "
                              f"{len(ambiguous)} ambiguous cases need contrasting normal examples."
                              + (" Search reverted to the baseline." if rollback else ""),
                              severity="warning" if summary["conflicts"] or ambiguous or rollback else "info",
                              dedupe="evolution:" + digest([proposals, summary["conflicts"], ambiguous, rollback]))
    return summary


class Practice:
    """Evaluate the last published strategy inside the arena's disposable engine."""

    def __init__(self, saved: dict[str, Any], revoked: list[str], *, procedures=None, blocked=None,
                 agent=None, withdrawn=None) -> None:
        from . import methods, research

        self.saved = saved if research.valid(saved) and research.allowed(saved["active"], revoked) else {}
        self.procedures = procedures if methods.published(procedures, blocked or []) != "off" else {}
        self.agent = agent
        self.withdrawn = withdrawn or []
        self.active = self.saved.get("active", research.BASE)
        self.eligible = self.proposed = 0

    def __call__(self, private: Engine) -> list[Any]:
        from . import synthesize

        prior = synthesize.synthesize(private)
        if private.store.get("evolution") is None:
            private.store.put("evolution", {"research": self.saved, "methods": self.procedures,
                                            "classroom": self.saved.get("generation", 0)})
            if self.agent is not None:
                private.store.put("hyper", self.agent)
            private.store.put("hyper_revoked", self.withdrawn)
        report = run(private, reactive=True)
        self.eligible += report.get("cases", 0)
        extra = report.get("proposed", [])
        self.proposed += len(extra)
        return prior + extra
