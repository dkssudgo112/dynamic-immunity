"""Carry defensive lessons between exercises. A lesson is never a live rule.

Only bounded match expressions are retained in the installation's private store.
Simulation events, model replies, credentials and synthetic evidence IDs do not
cross into the live event store. Local qualification and a human decision are
separate from both the simulator and its rule author.
"""
from __future__ import annotations

import json
from typing import Any

from ..events import Event, SECRET_PARAMS
from ..rules import Rule, capability_only, learned_rule_problems, lint, signature
from . import arena_response, evolution, lifecycle, verify

KEY = "arena_defenses_v1"
KIND = "arena-defense"
LIMIT = 32
TTL = 30 * 86400
FIELDS = {"method", "route", "path", "path_clean", "path_template", "args", "content_type", "query", "target", "body"}
INVALID = (KeyError, TypeError, ValueError, OverflowError, RecursionError, AttributeError, OSError)


def _plain(node):
    # In particular, no ignored free-text keys on an otherwise valid condition.
    for group in ("all", "any"):
        if group in node:
            return set(node) == {group} and all(_plain(part) for part in node[group])
    value = node.get("value")
    values = value if isinstance(value, list) else [value]
    return (set(node) <= {"field", "op", "value"} and node.get("field") in FIELDS
            and bool(values) and all(isinstance(v, str) and v and v.isprintable() for v in values))


def _rule(match: dict) -> Rule | None:
    """Reconstruct with fixed privileges. Never copy a model's metadata or exemptions."""
    try:
        encoded = json.dumps(match, sort_keys=True, allow_nan=False)
        if len(encoded) > 4096 or any(s in encoded.lower() for s in (*SECRET_PARAMS, "<redacted>")):
            return None
        data = dict(id="exercise", title="Arena defense", match=match, surface="server",
                    action="deny", origin="learned", danger=30, scope="untrusted")
        if (lint(data, allow_regex=False) or learned_rule_problems(data) or capability_only(data)
                or not _plain(match)):
            return None
        # Only accept positive, bounded conditions tied to a single application route.
        if not any(n.get("field") in ("route", "path", "path_clean", "path_template") and n.get("op", "eq") == "eq"
                   and isinstance(n.get("value"), str) and n["value"].startswith("/")
                   for n in match.get("all", [])):
            return None
        data["id"] = "arena-" + signature(data)
        return Rule.from_dict(data)
    except INVALID:
        return None


def _read(engine, *, lock=False):
    if lock:
        engine.store._run("UPDATE kv SET value=value WHERE key=?", (KEY,))
    rows = engine.store.get(KEY, {})
    if not isinstance(rows, dict) or len(rows) > LIMIT:
        raise ValueError("invalid arena defense journal")
    return rows


def _valid(row, key, now):
    try:
        rule = _rule(row["match"])
        if (rule and rule.id == key and row["saved"] <= now < row["saved"] + TTL
                and type(row["verified"]) is int and row["verified"] > 0
                and type(row["normal"]) is int and row["normal"] > 0):
            return rule
    except INVALID:
        pass
    return None


def _known(engine, rule):
    # A rejected, retired, observing or independently installed rule takes precedence.
    return engine.store.antibody_by_signature(signature(rule.to_dict())) is not None


def restore(source, private, normal):
    """Seed only the disposable engine. Preserve operator vetoes across restarts."""
    restored = []
    live = {signature(rule.to_dict()) for rule in private.rules}
    for key, row in _read(source).items():
        rule = _valid(row, key, source.clock())
        if not rule or row.get("state") not in ("practice", "pending", "stale", "expired", "transferred"):
            continue
        existing = source.store.antibody_by_signature(signature(rule.to_dict()))
        if existing and (existing["state"] != "observing" or existing["id"] != row.get("antibody")):
            continue
        if not existing and row.get("state") == "transferred":
            continue
        if signature(rule.to_dict()) in live or any(rule.matches(v) for v in normal):
            continue
        private._innate.append(rule)
        restored.append(key)
    if restored:
        private.reload()
    return restored


def remember(source, private, initial, normal, exam, restored):
    """Keep only new, active denials with an independent simulated hit and no normal matches."""
    candidates = {}
    now = source.clock()
    for record in private.store.antibodies(states=("active",)):
        if (record["id"] in initial or record["surface"] != "server"
                or record["origin"] not in ("defender", "learned") or record["rule"].get("action") != "deny"):
            continue
        rule = _rule(record["rule"].get("match"))
        if not rule or not normal or any(rule.matches(view) for view in normal):
            continue
        hits = sum(rule.matches(view) for view in exam)
        if hits and not _known(source, rule):
            candidates[rule.id] = dict(match=rule.match, verified=hits, normal=len(normal),
                                       saved=now, state="practice")
    with source.store.atomic():
        rows = _read(source, lock=True)
        # Never extend a lesson's lifetime merely by reusing it.
        rows = {k: v for k, v in rows.items() if _valid(v, k, now)}
        added = 0
        for key, item in candidates.items():
            if key not in rows and len(rows) < LIMIT:
                rows[key] = item
                added += 1
        source.store.put(KEY, rows)
    return {"restored": len(restored), "saved": added, "stored": len(rows)}


def status(engine):
    """Local operator view. Do not copy model-controlled text to outgoing messages."""
    items = []
    for key, row in _read(engine).items():
        rule = _valid(row, key, engine.clock())
        if not rule:
            continue
        item = dict(id=key, **row)
        if row.get("antibody"):
            live = engine.store.antibody(row["antibody"])
            item["live_state"] = live["state"] if live else "missing"
            if live:
                item.update(expires=live["expires"], note=live["note"])
                auth = live["rule"].get("_arena_response")
                if auth:
                    item["eligible_at"] = live["observe_started"] + auth["plan"]["observe_seconds"]
                    if engine.clock() >= live["expires"]:
                        item["phase"] = "expired"
                    elif live["state"] == "active":
                        item["phase"] = {"emergency": "pilot", "incident": "isolation"}.get(
                            auth["plan"]["priority"], "active")
                    else:
                        item["phase"] = live["state"]
        items.append(item)
    return items


def normal_conflict(engine, rule, *, trusted_only=False):
    """Re-run on fresh local normal evidence, including at the end of observation."""
    for item in engine.store.keeps("server"):
        example = verify.example_view("server", item["example"])
        if not example or rule.matches(example[1]):
            return True
    replay = verify.replay_from_store(engine.store, rule, [])
    if trusted_only:
        return bool(replay.by_hand or replay.vouched_clients)
    return bool(replay.benign_hits)


def _context(engine, cases):
    # The worker may still have an older in-memory config after an operator edit.
    # Bind the grant to the loaded policy and the on-disk configuration revision.
    revision = arena_response.revision(engine)
    return evolution.digest([revision, sorted(c.contract for c in cases), engine.config["mode"],
                             engine.config["learning"]["observe_seconds"],
                             sorted((r.id, evolution.digest(r.to_dict())) for r in engine.rules
                                    if r.state == "active" and r.applies_to("server"))])


def _qualify(engine, rule, row):
    """Use only independently supplied operator labels. Never count synthetic hits as local evidence."""
    if not engine.config["learning"]["enabled"]:
        return None
    prior = engine.store.antibody_by_signature(signature(rule.to_dict()))
    if prior and not (prior["id"] == row.get("antibody") and prior["rule"].get("_arena_response")
                      and (prior["state"] == "observing" or
                           (prior["state"] == "retired" and prior["retirement"] == "arena-replaced"))
                      and not prior["benign_matches"] and not prior["rule"].get("disputed_by")
                      and engine.clock() < prior["expires"]):
        return None
    if engine._version != engine.store.get("rules_version", 0):
        engine.reload()
    cases = [c for c in evolution.contracts(engine) if c.surface == "server"]
    if not cases or evolution.conflict(engine, rule) or normal_conflict(engine, rule):
        return None
    best = None
    for case in cases:
        gained = []
        for view in case.deny:
            if rule.matches(view):
                previous = engine.evaluate(Event("server", "contract", ["replay:anonymous"], view, dry_run=True))
                if previous.action == "allow":
                    gained.append(evolution.digest(view))
        if gained:
            response = arena_response.plan(engine, case.contract, rule)
            if prior:
                old = prior["rule"]["_arena_response"]["plan"]
                if arena_response.rank(response) <= arena_response.rank(old):
                    continue
                response["replaces"] = prior["id"]
            if best is None or arena_response.rank(response) > arena_response.rank(best["response"]):
                best = dict(contract=case.contract, gained=sorted(gained), deny=len(case.deny),
                            normal=sum(len(c.allow) for c in cases), context=_context(engine, cases),
                            response=response)
    return best


def _ticket(key, row, proof):
    plan = proof["response"]
    title = f"Review Arena defense | {plan['priority']}"
    if plan["priority"] == "incident":
        scope = "Immediate isolation of matching requests from the confirmed incident subject only."
    elif plan["priority"] == "emergency":
        scope = f"Immediate restriction of a fixed {plan['pilot_percent']}% client cohort only. No expansion."
    else:
        scope = f"Observe for {plan['observe_seconds']}s before eligible requests can be refused."
    body = (f"{key} matched {len(proof['gained'])} additional restricted examples out of {proof['deny']}. "
            f"No matches on {proof['normal']} operator-approved normal cases or the local normal sample. "
            f"{scope} Maximum lifetime from approval: {plan['ttl_seconds']}s. "
            "Withdraw on a verified false positive. Inspect the rule locally with immunity arena --defenses.")
    payload = dict(action=KIND, candidate=key, response=plan,
                   proof=evolution.digest([key, row["match"], row["saved"], row["verified"], row["normal"], proof]))
    return title, body, payload


def request_reviews(engine, box, *, urgent_only=False):
    """Queue at most one outstanding request per candidate, in the same database."""
    if box is None or box.store is not engine.store or not engine.config["learning"]["enabled"]:
        return []
    requests = []
    with engine._lock, engine.store.atomic():
        rows = _read(engine, lock=True)
        for key, row in rows.items():
            rule = _valid(row, key, engine.clock())
            if not rule or row.get("state") not in ("practice", "pending", "transferred", "stale", "expired"):
                continue
            if urgent_only and row["state"] in ("expired", "stale"):
                continue  # Do not keep issuing the same unanswered request on each worker tick.
            try:
                proof = _qualify(engine, rule, row)
            except arena_response.ERRORS:
                # A broken local risk binding must never downgrade to a different scope.
                continue
            if proof:
                plan = proof["response"]
                if urgent_only and plan["priority"] == "standard":
                    continue
                if row["state"] == "pending":
                    old = box.get(row["approval"])
                    if (not old or old["status"] != "pending" or row.get("response") == plan
                            or not box.withdraw(row["approval"])):
                        continue
                if "replaces" in plan:
                    prior = engine.store.antibody(plan["replaces"])
                    if prior["state"] == "observing":
                        lifecycle._set(engine, prior, "retired", "A new risk assessment requires a fresh decision",
                                       retirement="arena-replaced")
                        engine.bump_rules()
                until = proof["response"]["until"]
                timeout = None if until is None else max(1, min(until - engine.clock(), box._approval_timeout))
                identifier = box.request_approval(KIND, *_ticket(key, row, proof), timeout_seconds=timeout)
                row.update(state="pending", approval=identifier, response=proof["response"])
                requests.append(identifier)
        if requests:
            engine.store.put(KEY, rows)
    return requests


def resolve(engine, box, resolved: dict[str, Any], *, reviewer=None):
    """The inbox is only a wakeup. Re-read the decision and recheck fresh local evidence."""
    identifier = resolved.get("id")
    result = dict(approval=identifier, done=False)
    immediate = False
    if box is None or box.store is not engine.store:
        return result
    with engine._lock, engine.store.atomic():
        rows = _read(engine, lock=True)
        grant = box.get(identifier)
        if (not grant or grant["kind"] != KIND or not isinstance(grant["payload"], dict)
                or not box.verify(grant) or not grant["decision"]
                or grant["decision"] != resolved.get("decision") or grant["payload"] != resolved.get("payload")):
            return result
        key = grant["payload"].get("candidate")
        row = rows.get(key) if isinstance(key, str) else None
        if not row or row.get("approval") != identifier or row["state"] != "pending":
            return result
        decision = grant["decision"]
        if decision == "approved":
            decision = "stale"
            rule = _valid(row, key, engine.clock())
            try:
                proof = _qualify(engine, rule, row) if rule else None
            except arena_response.ERRORS:
                proof = None
            if (proof and grant["by"] and grant["created"] <= grant["resolved_at"] <= engine.clock() < grant["expires"]
                    and _ticket(key, row, proof) == (grant["title"], grant["body"], grant["payload"])
                    and engine.clock() < arena_response.lease(grant)["expires"]):
                # Synthetic event IDs never confer local provenance or early containment.
                outcome = lifecycle.propose(engine, rule.to_dict(), origin="learned", evidence=[],
                                            preventive=True, contract=proof["contract"],
                                            arena_grant=grant, arena_review=reviewer is not None,
                                            note=f"Reviewed Arena defense {key}, approval {identifier}")
                if outcome["accepted"] and outcome["state"] == "observing":
                    row["antibody"] = outcome["id"]
                    immediate = proof["response"]["priority"] in arena_response.LIMITED
                    decision = "transferred"
                    result.update(done=True, antibody=outcome["id"])
                else:
                    decision = "rejected"
        row["state"] = decision
        engine.store.put(KEY, rows)
    # Do not hold the store write lock during an independent model review.
    if immediate:
        lifecycle.cycle(engine, reviewer=reviewer, only=result["antibody"])
        result["live_state"] = engine.store.antibody(result["antibody"])["state"]
    return dict(result, state=decision)
