"""Search over evidence selection and positive rule construction under a fixed evaluator."""
from __future__ import annotations

import random
from itertools import product
from typing import Any

from . import curriculum, evolution, frontier, induction


def challenge(family: str, seed: str) -> curriculum.Task:
    """Alternatives may overlap. The context cases have unobserved categorical pairs."""
    rng = random.Random(seed)
    route = "/library/" + seed[:12]
    keys = rng.sample([f"column{n}" for n in range(40)], 8)
    deny, allow, probes = [], [], []

    def view(on, index):
        args = [f"{key}={'yes' if i in on else 'no'}" for i, key in enumerate(keys[:width])]
        args.append(f"page={index}")
        rng.shuffle(args)
        return {"method": "GET", "args": args, "route": route}

    if family.startswith("pair"):
        width = 6
        patterns = [(0, 0), (1, 0), (0, 1)]
        context = [(*left, *right) for left in patterns for right in
                   (patterns if family == "pair-wide" else product((0, 1), repeat=2))]
        rng.shuffle(context)
        positives = [{0, 1} | {i + 2 for i, bit in enumerate(bits) if bit} for bits in context]
        for x in positives:
            deny.append(view(x, len(deny)))
        for i in (0, 1):
            for x in positives[:2]:
                allow.append(view(x - {i}, 40 + len(allow)))
        allow.append(view({0, 2, 3}, 70))
        def policy(on):
            return {0, 1} <= on and not {2, 3} <= on and (family != "pair-wide" or not {4, 5} <= on)
    else:
        count = 2 if family in ("rare", "conflict") else int(family[-1])
        width = count * 2
        terms = [{2 * i, 2 * i + 1} for i in range(count)]
        positives = []
        for i, c in enumerate(terms):
            for _ in range(1 if family == "rare" and i == 0 else 2):
                positives.append(c)
                deny.append(view(c, len(deny)))
            for j in sorted(c):
                allow.append(view(c - {j}, 50 + len(allow)))
        deny.append(view(terms[0] | terms[1], len(deny)))
        def policy(on):
            return any(c <= on for c in terms)

    deny.append(view(positives[-1], 39))
    allow.append(view(positives[-1] if family == "conflict" else set(), 99))
    case = evolution.Case("server", route, deny, allow, [], "study")
    for index in range(1 << width):
        on = {i for i in range(width) if index & (1 << i)}
        probes.append((view(on, 100 + index), policy(on)))
    return curriculum.Task(family, evolution.digest([case.deny, case.allow, probes]), case,
                           probes, family in ("rare", "conflict"))


VERSION = 1
FAMILIES = ("pair", "pair-wide", "cover2", "cover3", "cover4", "rare", "conflict")
POLICIES = ("explore", "mutate", "combine")
LIMIT = 3


def _deck(phase, n, focus):
    families = list(FAMILIES)
    if focus == "precision":
        families.extend(("conflict", "rare"))
    if focus == "coverage":
        families.extend(("cover3", "pair-wide"))
    return [challenge(f, evolution.digest([VERSION, phase, n, i, f])) for i, f in enumerate(families)]


def evaluate(name, deck):
    """Each hit is a specific exam row on a specific task. Counts alone cannot mask lost hits."""
    from ..rules import Rule, anchored, learned_rule_problems, lint

    hits, errors, harm, solved = set(), 0, 0, []
    for t in deck:
        data, record = evolution.evaluate(t.case, [], policy=induction.OPERATORS, program=name)
        if len(record["trials"]) > evolution.MAX_TRIALS:
            errors += 1
        if not data:
            continue
        raw = dict(data, id="practice")
        if (t.abstain or raw.get("action") != "deny" or not anchored(raw) or learned_rule_problems(raw)
                or lint(raw, allow_regex=False)):
            errors += 1
            continue
        rule = Rule.from_dict(raw)
        correct = True
        for i, (view, expected) in enumerate(t.exam):
            found = rule.matches(view)
            correct &= found == expected
            if found and expected:
                hits.add((t.key, i))
            if found and not expected:
                harm += 1
        if correct:
            solved.append(t.family)
    return {"hits": hits, "errors": errors, "harm": harm, "solved": solved,
            "keys": tuple(t.key for t in deck), "name": name}


def _safe(result, deck, name):
    keys = tuple(task.key for task in deck)
    return (bool(keys) and len(set(keys)) == len(keys) and result["keys"] == keys
            and result["name"] == name and not result["errors"] and not result["harm"])


def _eligible(name, blocked):
    return name in frontier.PROGRAMS and not any(part.startswith(op) for op in blocked for part in name.split("+"))


def valid(state):
    return (isinstance(state, dict) and state.get("version") == VERSION
            and state.get("digest") == evolution.digest({k: v for k, v in state.items() if k != "digest"})
            and state.get("active") in frontier.PROGRAMS)


def published(state, blocked):
    return state["active"] if valid(state) and _eligible(state["active"], blocked) else "off"


def _selection(state, blocked, generation):
    """Learn the proposal mix. Each arm has an exploration floor and discounted evidence."""
    active = state.get("active", "off")
    elites = set(state.get("elites", {}).values())
    components = {part for name in elites | {active} for part in name.split("+")}
    seen = state.get("visits", {})
    rewards = state.get("rewards", {})
    rng = random.Random(evolution.digest(["schedule", generation, active]))
    available = [k for k in frontier.PROGRAMS if k not in ("off", active) and _eligible(k, blocked)]
    rng.shuffle(available)
    choices = []
    for _ in range(LIMIT):
        if not available:
            break
        variants = {}
        parent = frontier.PROGRAMS[active]
        a = vars(parent)
        for name in available:
            b = vars(frontier.PROGRAMS[name])
            changes = sum(a[key] != b[key] for key in a)
            if changes == 1:
                variants.setdefault("mutate", []).append(name)
            if "+" in name and all(part in components for part in name.split("+")):
                variants.setdefault("combine", []).append(name)
            if "+" not in name or active != "off":
                variants.setdefault("explore", []).append(name)
        if not variants:
            break

        def priority(arm):
            score, tries = rewards.get(arm, [0, 0])
            used = sum(t[0] == arm for t in choices)
            return (score + 1) / (tries + 1) - 0.18 * used

        arm = max(variants, key=priority)
        names = variants[arm]
        # Reserve a place for each distinct kind of induction during bootstrap.
        def cost(name):
            component = name.split("-")[0].rstrip("0123456789")
            occupied = sum(n.startswith(component) for _, n in choices)
            return (occupied if active == "off" else 0, seen.get(name, 0))
        name = min(names, key=cost)
        available.remove(name)
        choices.append((arm, name))
    return choices


def advance(previous, generation, blocked, experience, risk, *, advice=None):
    """Selection can use past feedback and urgency. The promotion test is always independent."""
    restored = valid(previous)
    state = previous if restored else {}
    active = state.get("active", "off")
    reason = "invalid_state" if previous and not restored else ""
    if not _eligible(active, blocked):
        reason = "withdrawn"
    caution = sum(experience.get(k, 0) for k in ("normal_failed", "false_positive_failed", "recovery_failed",
                                                  "update_failed", "rule_failed"))
    gaps = sum(experience.get(k, 0) for k in ("incident_failed", "restricted_failed", "action_failed"))
    success = sum(experience.get(k, 0) for k in ("action_ok", "recovery_ok", "rule_ok", "update_ok"))
    focus = "precision" if caution > success // 4 else "coverage" if risk or gaps else "balanced"
    advice = advice or {}
    topic = advice.get("topic")
    if topic == "precision" or (topic == "coverage" and focus == "balanced"):
        focus = topic
    deck = _deck("selection", generation, focus)
    if topic == "transfer":
        for family in ("pair-wide", "conflict"):
            deck.append(challenge(family, evolution.digest(["transfer-practice", generation, family])))
    incumbent = evaluate(active, deck)
    if not _safe(incumbent, deck, active):
        reason = "unsafe"
    elites = dict(state.get("elites", {}))
    visits = dict(state.get("visits", {}))
    rewards = {arm: [round(x * 0.9, 5) for x in state.get("rewards", {}).get(arm, [0, 0])]
               for arm in POLICIES}
    finalist = active
    gain = 0
    attempts = []
    choices = [] if reason else _selection(state, blocked, generation)
    nominee = advice.get("candidate")
    if (choices and advice.get("baseline") == active and nominee not in (None, active, "off")
            and _eligible(nominee, blocked) and all(name != nominee for _, name in choices)):
        # Use one existing trial slot. Every candidate faces the same independent audit.
        choices[-1] = ("combine", nominee)
    for arm, name in choices:
        result = evaluate(name, deck)
        safe = _safe(result, deck, name)
        visits[name] = min(100000, visits.get(name, 0) + 1)
        program = frontier.PROGRAMS[name]
        # On repeated adverse outcomes, raise the evidence threshold for
        # *new* methods. Never retire existing rules from aggregate counts.
        qualified = focus != "precision" or (
            program.witnesses != 1 and program.contrasts != 2)
        preserved = safe and qualified and incumbent["hits"] <= result["hits"]
        improvement = len(result["hits"] - incumbent["hits"]) if preserved else 0
        if safe:
            for key in result["solved"]:
                if key not in elites or len(name) < len(elites[key]):
                    elites[key] = name
        if improvement > gain:
            gain, finalist = improvement, name
        attempts.append({"arm": arm, "program": name, "extra": improvement, "qualified": qualified,
                         "preserved": preserved, "normal_errors": result["harm"], "invalid": result["errors"]})
        rewards[arm][1] += 1
        rewards[arm][0] += 0.25 if improvement else 0

    audit = _deck("audit", generation, "balanced")
    before = evaluate(active, audit)
    after = evaluate(finalist, audit) if finalist != active else before
    if not _safe(before, audit, active) or not _safe(evaluate("off", audit), audit, "off"):
        reason = "audit_failure"
    improved = not reason and _safe(after, audit, finalist) and before["hits"] < after["hits"]
    if improved:
        winner = next(r for r in attempts if r["program"] == finalist)
        rewards[winner["arm"]][0] += 0.75
    deployed = "off" if reason else finalist if improved else active
    if reason:
        visits, elites, rewards = {}, {}, {}
    receipt = {"generation": generation, "focus": focus, "risk_assets": risk, "experience": experience,
               "previous": active, "active": deployed, "candidate": finalist,
               "result": "rollback" if reason else "promoted" if improved else "retained",
               "reason": reason, "attempts": attempts, "blocked": blocked,
               "selection": evolution.digest(incumbent["keys"]), "audit": evolution.digest(before["keys"]),
               "before": len(before["hits"]), "after": len(after["hits"]), "harm": after["harm"],
               "errors": after["errors"], "solved": after["solved"], "rewards": rewards}
    if topic:
        receipt.update(memory_focus=topic, memory_candidate=nominee if any(n == nominee for _, n in choices) else None)
    updated = {"version": VERSION, "active": deployed, "visits": visits, "elites": elites,
               "rewards": rewards, "generation": generation, "audit": evolution.digest(receipt)}
    updated["digest"] = evolution.digest(updated)
    return updated, receipt
