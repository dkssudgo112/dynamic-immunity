"""Antibody lifecycle: candidate -> observing -> active, or rejected.

    propose()   lint, de-duplicate, replay-verify, then start observing
    cycle()     promote what proved itself, reject what touched normal traffic, expire the rest
    retire()    operator action
    report_false_positive()   operator action

An observing antibody never blocks. It only records what it would have
matched. It is promoted when the observation period has passed.

A learned rule can be wrong in two directions, and both can be provoked on
purpose. Too broad, and it refuses legitimate use: one real attack is enough
to make a careless writer conclude "exports are dangerous". Thrown out too
easily, and an attacker who keeps a few well-behaved clients around can veto
every rule. So a learned rule carries a scope:

    all         refuses everyone it matches. Granted only when normal use of
                the same route or tool was seen and the rule left it alone.
    untrusted   leaves clients in good standing alone (a few passes per day);
                refuses everyone else. This is what a rule gets when its
                effect on normal use is unknown or disputed.

Clients in good standing who match a rule are a dispute, not a verdict. Two
independent ones narrow the scope; five reject a rule that is still observing.
"""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Callable

from .. import memory, notify
from ..engine import Engine
from ..rules import LEARNED_ORIGINS, REGEX_ORIGINS, Rule, anchored, capability_only, learned_rule_problems, lint, signature
from .verify import _view, also_refuses, replay_from_store

# Says whether a rule may start to block, and why. None in place of a yes or no: nobody answered.
Reviewer = Callable[[dict[str, Any]], tuple[bool | None, str]]


def expire(engine: Engine, record: dict) -> bool:
    """Only the clock can produce an expiry eligible for revalidation."""
    now = engine.clock()
    with engine.store.atomic():
        updated = engine.store._run(
            "UPDATE antibodies SET state='retired', retirement='ttl', note=?, rule=?, updated=? "
            "WHERE id=? AND state IN ('active','observing') AND expires>0 AND expires<=? AND updated=?",
            ("expired without further matches", json.dumps(dict(record["rule"], state="retired")), now,
             record["id"], now, record["updated"]))
        if not updated.rowcount:
            return False
        from .. import knowledge
        knowledge.record(engine, knowledge.rule, dict(record, state="retired"), "ttl")
        memory.record(engine, "rule", record["signature"], "expired", rule=memory.rule_ref(record["id"]))
    notify.emit(engine.home, "antibody", {"id": record["id"], "state": "retired",
                                        "title": record["rule"].get("title", ""), "why": "expired without further matches"})
    return True


def fresh_evidence(engine: Engine, prior: dict, evidence: list[str]) -> list[str]:
    """Use only independent, flagged local observations from after expiry."""
    if (prior["state"] != "retired" or prior.get("retirement") != "ttl"
            or prior["origin"] not in ("defender", "learned") or not prior["expires"]
            or prior["rule"].get("_contract") or prior["rule"].get("fleet")):
        return []
    rule = Rule.from_dict(prior["rule"])
    fresh = []
    for event_id in dict.fromkeys(evidence):
        row = engine.store.event(event_id)
        if (row and row["flagged"] and not row["drill"] and row["surface"] == prior["surface"]
                and prior["expires"] < row["ts"] <= engine.clock() and event_id not in prior["evidence"]
                and rule.matches(_view(row["payload"]))):
            fresh.append(event_id)
    return fresh


def propose(engine: Engine, rule: dict[str, Any], *, origin: str, evidence: list[str], note: str = "",
            preventive: bool = False, must_allow: list[Any] | None = None, author: str = "",
            contract: str = "", operators: tuple[str, ...] = (), method: str = "",
            author_code: str = "", arena_grant: dict | None = None, arena_review: bool = False,
            rewrites: int = 0, foreseen: bool = False, observed_since: float = 0.0, replaces: str = "") -> dict[str, Any]:
    """Submit a candidate rule. Returns ``{"accepted", "id", "state", "reason", "replay"}``.

    ``preventive`` is for rules written before any attack was seen (from an advisory or a code review).
    There is nothing to replay them against, so they only have to leave the normal sample alone.
    ``must_allow`` are legitimate requests the writer says have to keep working; they are checked
    together with the ones already on record. ``foreseen`` marks a rule that was written without the source: it guesses, so a
    single regular who does the same narrows it instead of ending it. ``observed_since`` is for a rewrite of a rule that has
    observed: what was sent meanwhile is on record and the rewrite is replayed against it here, so it need not wait as long again.
    ``replaces`` names a rule in force that is withdrawn when this one takes effect.
    """
    data = dict(rule)
    data.pop("_foreseen", None)
    if foreseen:
        data["_foreseen"] = True
    data.pop("_author", None)
    data.pop("_contract", None)
    data.pop("_operators", None)
    data.pop("_method", None)
    data.pop("_author_code", None)
    data.pop("_arena_approval", None)
    data.pop("_arena_response", None)
    data.pop("_arena_review", None)
    data.pop("_confirmed", None)
    data.pop("_rewrites", None)
    data.pop("_replaces", None)
    if replaces:
        data["_replaces"] = replaces
    if rewrites:
        data["_rewrites"] = rewrites
    if arena_grant:
        from .arena_response import lease
        data["_arena_approval"] = arena_grant["id"]
        data["_arena_response"] = lease(arena_grant)
        data["_arena_review"] = arena_review
    if author_code:
        data["_author_code"] = author_code
    if method in ("pair", "cover"):
        data["_method"] = method
    if operators:
        data["_operators"] = list(operators)
    if author:
        data["_author"] = author
    if contract:
        data["_contract"] = contract
    # A proposal is never an instruction to replace an existing DB row.
    data["id"] = "ab-" + uuid.uuid4().hex[:10]
    data.setdefault("title", "Learned rule")
    data["origin"] = origin
    data["state"] = "candidate"
    data.setdefault("action", "deny")
    data.setdefault("danger", 30)
    if data["action"] not in ("deny", "tag"):
        return _refused(data, "a learned rule may only deny or tag")
    problems = lint(data, allow_regex=origin in REGEX_ORIGINS)
    if not problems and origin in LEARNED_ORIGINS:
        problems = learned_rule_problems(data)
    if problems:
        return _refused(data, "; ".join(problems))
    learning = engine.config["learning"]
    live = engine.store.antibodies(states=("observing", "active"))
    if len(live) >= int(learning["max_antibodies"]):
        return _refused(data, f"{len(live)} learned rules are already in force; retire some first")

    sig = signature(data)
    existing = engine.store.antibody_by_signature(sig)
    replacement = (existing and arena_grant and existing["state"] == "retired"
                   and existing["retirement"] == "arena-replaced"
                   and existing["id"] == data["_arena_response"]["plan"].get("replaces"))
    if existing and not preventive and not contract and origin in ("learned", "defender"):
        fresh = fresh_evidence(engine, existing, evidence)
    else:
        fresh = []
    if existing and not fresh and not replacement:
        confirm(engine, existing, origin, evidence)
        return {"accepted": existing["state"] in ("observing", "active"), "id": existing["id"],
                "state": existing["state"], "reason": f"same rule already {existing['state']}", "replay": None}
    if existing:
        # A new generation has its own counters, observation window and audit identity.
        evidence = fresh

    # Requests that are known to be legitimate: named by an operator, read from the application's code
    # by the survey, or listed by the defender with an earlier rule. A sample of traffic can be planted
    # or can simply lack what has not happened yet; these cannot.
    surface = data.get("surface", "any")
    kept = [k["example"] for k in engine.store.keeps(None if surface == "any" else surface)] + list(must_allow or [])
    hits, _ = also_refuses(Rule.from_dict(data), kept, engine.config["agent"], limit=600) if kept else ([], 0)
    by_provenance_only = surface == "agent" and bool(evidence) and not preventive
    if hits and not by_provenance_only:
        return _refused(data, "it would refuse requests that must keep working: " + "; ".join(hits[:3]))
    from .evolution import conflict
    problem = conflict(engine, Rule.from_dict(data))
    if problem:
        return _refused(data, problem)
    # An event that is cited as evidence of an attack is not a sample of normal traffic, whatever the
    # engine thought of it when it happened.
    engine.store.drop_corpus(events=evidence)
    # A request that looks like the attack can be sent ahead of it, to make the rule look as if it broke
    # normal use: from throwaway addresses, or from one that was kept clean for the purpose. So a rule
    # written from an attack recorded here is thrown out only when several independent clients did the
    # same thing at different times; anything less narrows whom it applies to, and whoever did it is named
    # with the rule. A rule from anywhere else (an advisory, a code review, another site) protects against
    # nothing seen here yet: any match with normal traffic rejects it.
    local = bool(evidence) and not preventive
    # On the agent surface "good standing" is provenance: the session read nothing from outside. A rule
    # learned from an injection that also matches what such sessions do is not thrown out; it is kept
    # for the sessions that did read outside content, which is where an injected action comes from.
    by_provenance = local and data.get("surface") == "agent"
    result = replay_from_store(engine.store, Rule.from_dict(data), evidence,
                               int(learning["reject_quorum"]) if local else 1, vouched_rejects=not by_provenance,
                               window=float(learning["normal_window_seconds"]),
                               support_windows=int(learning["normal_support_windows"]) if local else 1,
                               ratio=float(learning["normal_to_hostile_ratio"]) if local else 0.0)
    passed, reason = result.passed, result.reason
    if passed and result.earlier:
        # Requests that already passed and that the new rule matches: an earlier, quieter part of the
        # same campaign, or a person who does this legitimately. A person can tell which.
        reason += "; sent before the rule existed by " + ", ".join(result.earlier[:3])
    if preventive and result.attacks == 0 and result.benign_hits == 0:
        passed, reason = True, f"preventive rule: matches none of {result.benign} normal samples"
    scope, scope_reason = _scope(data, result, learning)
    noted = [rule for e in evidence for rule in (engine.store.event(e) or {"rules": []})["rules"]] if local and scope == "all" else []
    if noted and all(rule.startswith(("patrol.", "passed:", "observe:")) for rule in noted):
        scope, scope_reason = "untrusted", "nothing objected to the requests it was written from"
    if hits:
        # On the agent surface the difference between the attack and the legitimate request is where the
        # instruction came from, which no rule can see. The rule is kept for sessions that read outside content.
        scope, scope_reason = "untrusted", "it matches requests that must keep working when the user asks for them"
    data["scope"] = scope
    data.pop("disputed_by", None)
    if passed and scope == "untrusted":
        reason = f"{reason}; applies to clients without good standing only ({scope_reason})"
    now = engine.clock()
    record = {
        "id": data["id"], "origin": origin, "surface": data.get("surface", "any"), "rule": data, "signature": sig,
        "created": now, "evidence": evidence[:50], "note": note or reason,
        "expires": now + engine.config["learning"]["antibody_ttl_seconds"],
    }
    if arena_grant:
        record["expires"] = data["_arena_response"]["expires"]
    if passed:
        record["state"] = "observing"
        record["observe_started"] = min(now, observed_since) if observed_since else now
    else:
        record["state"] = "rejected"
        record["note"] = reason
    record["rule"]["state"] = record["state"]
    with engine.store.atomic():
        engine.store._run("UPDATE antibodies SET updated=updated WHERE id=?", (data["id"],))
        if engine.store.antibody(data["id"]) is not None:
            return _refused(data, "rule identifier already allocated")
        if existing:
            # Do not race a second proposal, withdrawal or operator veto.
            claimed = engine.store._run(
                "UPDATE antibodies SET retirement='superseded' WHERE id=? AND state='retired' AND retirement=?",
                (existing["id"], "arena-replaced" if replacement else "ttl"))
            if not claimed.rowcount:
                return _refused(data, "expired rule was already revisited or withdrawn")
        engine.store.save_antibody(record)
        from .. import knowledge
        knowledge.record(engine, knowledge.rule, record, previous=existing["id"] if existing else None)
        memory.record(engine, "rule", sig, record["state"], rule=memory.rule_ref(record["id"]),
                      previous=memory.rule_ref(existing["id"]) if existing else None, evidence=len(evidence))
    if passed:
        engine.bump_rules()
        notify.emit(engine.home, "antibody", {"id": record["id"], "state": "observing", "title": data["title"],
                                              "origin": origin, "why": reason})
    response = {"accepted": passed, "id": record["id"], "state": record["state"], "reason": reason,
                "scope": scope, "scope_reason": scope_reason, "replay": result.to_dict()}
    # Keep the exploratory cohort out of the acceptance, scope and promotion calculations.
    from . import label_review
    study = label_review.experimental_replay(engine, Rule.from_dict(data), evidence)
    if study:
        response["unconfirmed_replay"] = study
    return response


def _scope(data: dict[str, Any], result: Any, learning: dict[str, Any]) -> tuple[str, str]:
    """Whom a new rule may refuse. Everyone, only if its effect on normal use is known to be nil."""
    if result.vouched_clients:
        who = "sessions that read nothing from outside do" if data.get("surface") == "agent" else \
            "clients in good standing did"
        return "untrusted", f"{who} this too ({result.vouched_clients} seen)"
    if result.benign_hits:
        return "untrusted", f"it matches samples from {result.benign_clients} client(s) nothing is known about"
    if capability_only(data):
        return "untrusted", "it names a route or tool and nothing about the request itself"
    if not anchored(data):
        # Normal use of the attacked route says nothing about what the rule does elsewhere, and an
        # attacker can choose a pattern for what it will match elsewhere.
        return "untrusted", "it is not tied to one route or tool (add path_clean or tool as a condition)"
    if result.precedent < int(learning["precedent_samples"]) or result.precedent_clients < 2:
        return "untrusted", (f"normal use of the same route or tool has not been seen enough to know what the "
                             f"rule would do to it ({result.precedent} sample(s))")
    return "all", ""


def confirm(engine: Engine, record: dict[str, Any], origin: str, evidence: list[str]) -> None:
    """Note on a rule written ahead of any attack that a recorded attack led to the same rule.

    Without it, what was learned from an attack cannot be told from what was known before. It changes nothing
    about how the rule is judged.
    """
    if origin not in ("defender", "learned") or record["origin"] in ("defender", "learned") or not evidence:
        return
    with engine._lock, engine.store.atomic():
        engine.store._run("UPDATE antibodies SET updated=updated WHERE id=?", (record["id"],))
        latest = engine.store.antibody(record["id"])
        if latest and latest["state"] in ("observing", "active") and not latest["rule"].get("_confirmed"):
            latest["rule"]["_confirmed"] = {"at": engine.clock(), "events": evidence[:10]}
            engine.store.save_antibody(latest)


UNTRIED = "observed long enough; it goes to review when a request matches it"
HELD = "held by review: "
ASK_AGAIN = 3600.0      # when no reviewer answered


def supersede(engine: Engine, antibody_id: str, successor: str) -> bool:
    """Withdraw an observing rule whose narrower rewrite has been accepted. A rule in force is never touched."""
    with engine._lock, engine.store.atomic():
        engine.store._run("UPDATE antibodies SET updated=updated WHERE id=?", (antibody_id,))
        record = engine.store.antibody(antibody_id)
        if not record or record["state"] != "observing":
            return False
        _set(engine, record, "retired", f"rewritten after review as {successor}", retirement="refined")
    engine.bump_rules()
    return True


def _relieve(engine: Engine, record: dict[str, Any]) -> None:
    """Withdraw the rule in force that this one, which has just taken effect, was written to replace."""
    with engine._lock, engine.store.atomic():
        old = engine.store.antibody(str(record["rule"].get("_replaces", "")))
        if old and old["state"] == "active" and old["id"] != record["id"] and old["origin"] in LEARNED_ORIGINS:
            _set(engine, old, "retired", f"rewritten as {record['id']}, because people with a clean history kept doing what it refused", retirement="refined")


def _refused(data: dict[str, Any], reason: str) -> dict[str, Any]:
    return {"accepted": False, "id": data.get("id", ""), "state": "refused", "reason": reason, "replay": None}


def cycle(engine: Engine, reviewer: Reviewer | None = None, *, contract_surface: str | None = None,
          hold_promotions: bool = False, only: str | None = None) -> dict[str, list[str]]:
    """Advance every antibody one step. ``reviewer`` is an optional second opinion before promotion."""
    now, waiting = engine.clock(), 0
    changed: dict[str, list[str]] = {"promoted": [], "rejected": [], "expired": [], "held": []}
    learning = engine.config["learning"]
    from .evolution import conflict, digest
    current = {digest(item) for item in learning.get("contracts", [])}
    for record in engine.store.antibodies(states=("observing", "active")):
        if only is not None and record["id"] != only:
            continue
        wait = learning["observe_seconds"]
        contract = record["rule"].get("_contract")
        if contract_surface and (not contract or record["surface"] != contract_surface or record["evidence"]):
            continue
        if contract and contract not in current:
            _set(engine, record, "retired", "operator contract changed or was removed", retirement="contract")
            changed["expired"].append(record["id"])
            continue
        managed = "_arena_response" in record["rule"]
        if managed:
            from . import arena_response
            if now >= record["expires"]:
                if expire(engine, record):
                    changed["expired"].append(record["id"])
                continue
            problem = arena_response.check(engine, record, now)
            if problem:
                _set(engine, record, "rejected", "Arena defense withdrawn: " + problem,
                     retirement="arena-" + problem)
                changed["rejected"].append(record["id"])
                continue
            wait = record["rule"]["_arena_response"]["plan"]["observe_seconds"]
        if record["origin"] == "cve" and record["state"] == "active":
            _set(engine, record, "observing", "advisory draft requires independent virtual patch approval")
        doubters = len(record["rule"].get("disputed_by", []))
        proven = bool(record["evidence"])           # written from a recorded attack, not ahead of one
        foreseen = bool(record["rule"].get("_foreseen"))
        if record["state"] == "observing" and doubters and (
                not (proven or foreseen) or doubters >= int(learning["reject_quorum"])):
            _set(engine, record, "rejected",
                 f"matched normal traffic from {doubters} client(s) in good standing while observing")
            changed["rejected"].append(record["id"])
        elif record["expires"] and record["expires"] < now:
            if expire(engine, record):
                changed["expired"].append(record["id"])
        elif record["state"] == "observing" and now - record["observe_started"] >= wait:
            candidate = Rule.from_dict(record["rule"])
            problem = "" if managed else conflict(engine, candidate)
            if record["rule"].get("_arena_approval") and not managed:
                from .arena_memory import normal_conflict
                if not learning["enabled"]:
                    changed["held"].append(record["id"])
                    continue
                if normal_conflict(engine, candidate):
                    problem = "Arena defense overlaps local normal traffic during observation"
            if problem:
                _set(engine, record, "rejected", problem)
                changed["rejected"].append(record["id"])
                continue
            # Advisory drafts are never production grants. Only the separate, scoped
            # virtual patch gate can enforce a qualification with a human decision.
            if (hold_promotions or record["origin"] == "cve"
                    or (managed and record["rule"].get("_arena_review") and reviewer is None)):
                changed["held"].append(record["id"])
                continue
            # Written ahead of any attack, and nothing has matched it yet.
            if foreseen and doubters and record["rule"].get("scope", "all") == "all":
                # Whoever did the same has a history here, so the reviewer judges a rule for everybody else.
                record["rule"]["scope"] = "untrusted"
                engine.store.save_antibody(record)
            untried = reviewer is not None and not (proven or managed or contract or record["hits"]
                                                    or engine.store.sightings(record["id"], record["created"], 1))
            if untried and (record["origin"] != "survey" or now < record["rule"].get("_review_after", 0)):
                # A rule about this application's own source can be judged by what it says, once. Any other waits
                # for a match to be judged by. Its observation period is not started again, so the first match
                # brings the review at once.
                if record["note"] != UNTRIED and not record["note"].startswith(HELD):
                    with engine.store.atomic():
                        engine.store._run("UPDATE antibodies SET note=? WHERE id=? AND state='observing'",
                                          (UNTRIED, record["id"]))
                changed["held"].append(record["id"])
                waiting += 1
                continue
            if reviewer is not None:
                agreed, why = reviewer(record)
                if not agreed:
                    record["note"] = f"{HELD}{why}"[:300]
                    if not untried:
                        record["observe_started"] = now  # look again after another observation period
                    with engine.store.atomic():
                        engine.store._run("UPDATE antibodies SET updated=updated WHERE id=?", (record["id"],))
                        latest = engine.store.antibody(record["id"])
                        if not latest or latest["state"] != "observing":
                            continue
                        latest.update(note=record["note"], observe_started=record["observe_started"])
                        if untried:
                            # The same question would only be repeated until somebody says yes. So after an
                            # objection it takes a match to ask again. If nobody answered, a while is enough.
                            latest["rule"]["_review_after"] = now + min(wait, ASK_AGAIN) if agreed is None else record["expires"]
                        if managed:
                            latest["rule"]["_arena_review"] = True
                        engine.store.save_antibody(latest)
                    changed["held"].append(record["id"])
                    continue
            if proven:
                # Look at normal traffic once more, with everything that was seen while the rule observed.
                agent = record["surface"] == "agent"
                again = replay_from_store(
                    engine.store, Rule.from_dict({**record["rule"], "id": record["id"]}), record["evidence"],
                    int(learning["reject_quorum"]), vouched_rejects=not agent,
                    window=float(learning["normal_window_seconds"]),
                    support_windows=int(learning["normal_support_windows"]),
                    ratio=float(learning["normal_to_hostile_ratio"]), count_attacks=False)
                if again.too_broad:
                    _set(engine, record, "rejected", f"after observing, it {again.overlap}")
                    changed["rejected"].append(record["id"])
                    continue
                if again.vouched_clients and not agent and record["rule"].get("scope", "all") == "all":
                    record["rule"]["scope"] = "untrusted"
            note = (f"observed {int(now - record['observe_started'])}s with {record['hostile_matches']} hostile "
                    f"and {record['benign_matches']} normal matches")
            if doubters >= int(learning["clean_quorum"]) and record["rule"].get("scope", "all") == "all":
                record["rule"]["scope"] = "untrusted"
                note += f"; {doubters} clients in good standing matched it, so it applies to other clients only"
            if managed:
                # The reviewer may have taken time. A concurrent veto must win.
                with engine._lock, engine.store.atomic():
                    engine.store._run("UPDATE antibodies SET updated=updated WHERE id=?", (record["id"],))
                    current_record = engine.store.antibody(record["id"])
                    if not current_record or current_record["state"] != "observing":
                        continue
                    problem = arena_response.check(engine, current_record, engine.clock())
                    if problem:
                        _set(engine, current_record, "rejected", "Arena defense withdrawn: " + problem,
                             retirement="arena-" + problem)
                        changed["rejected"].append(record["id"])
                        continue
                    _set(engine, current_record, "active", note)
            else:
                _set(engine, record, "active", note)
                _relieve(engine, record)
            changed["promoted"].append(record["id"])
    # Rules may wait for weeks. That alone is no reason for every process to load all rules again each minute.
    if sum(map(len, changed.values())) > waiting:
        engine.bump_rules()
    return changed


def _set(engine: Engine, record: dict[str, Any], state: str, note: str, *, retirement: str = "") -> None:
    record["state"] = state
    record["rule"]["state"] = state
    record["note"] = note
    with engine.store.atomic():
        engine.store.save_antibody(record, retirement=retirement)
        from .. import knowledge
        knowledge.record(engine, knowledge.rule, record, retirement)
        memory.record(engine, "rule", record["signature"], state, rule=memory.rule_ref(record["id"]),
                      retirement=retirement)
        if record["rule"].get("_author_code") and state in ("active", "rejected"):
            from . import hypotheses
            hypotheses.field(engine, record["rule"]["_author_code"], state)
    if state in ("active", "rejected"):
        from .. import outcomes
        outcomes.record(engine, "runtime", "rule", record["id"] + ":" + state,
                        "ok" if state == "active" else "failed", family=_family(record),
                        seconds=max(0, engine.clock() - record["created"]))
    notify.emit(engine.home, "antibody", {"id": record["id"], "state": state,
                                          "title": record["rule"].get("title", ""), "why": note})


def keep(engine: Engine, surface: str, example: Any, *, source: str, origin: str = "") -> dict[str, Any]:
    """Put a legitimate request on record as one that must keep working.

    Every later candidate rule is checked against it. Rules that are already in force are touched only
    when a person added the example: an example from a model reaches back to nothing, because a model
    that reads attackers' text must not be able to take an existing rule down by "remembering" that the
    attack is legitimate.
    """
    from .verify import example_view

    built = example_view("agent" if surface == "agent" else "server", example, engine.config["agent"])
    if built is None:
        return {"added": False, "error": 'not readable; use "GET /path?query" or {"tool": ..., "input": {...}}'}
    added = engine.store.add_keep(surface, example, source, origin)
    withdrawn: list[str] = []
    if source == "operator":
        for record in engine.store.antibodies(states=("observing", "active")):
            rule = Rule.from_dict({**record["rule"], "id": record["id"]})
            if rule.applies_to(surface) and rule.matches(built[1]):
                _withdraw_search(engine, record)
                _set(engine, record, "rejected", "it refuses a request an operator said must keep working")
                withdrawn.append(record["id"])
        if withdrawn:
            engine.bump_rules()
    return {"added": added, "example": built[0], "withdrawn": withdrawn}


def retire(engine: Engine, antibody_id: str, reason: str = "retired by operator") -> bool:
    record = engine.store.antibody(antibody_id)
    if record is None:
        return False
    _set(engine, record, "retired", reason, retirement="operator")
    engine.bump_rules()
    return True


def _family(record: dict[str, Any]) -> str:
    rule = record["rule"]
    if rule.get("_author_code"):
        return "authored"
    return "frontier" if rule.get("_method") else "witness" if rule.get("_operators") else "ordinary"


def _withdraw_search(engine: Engine, record: dict[str, Any]) -> None:
    """Only an operator can withhold search capabilities from later experiments."""
    from .. import outcomes
    outcomes.record(engine, "runtime", "false_positive", record["id"], "failed", family=_family(record))
    code = record["rule"].get("_author_code")
    if code:
        with engine.store.atomic():
            from . import hypotheses
            hypotheses.field(engine, code, "withdrawn")
            revoked = engine.store.get("hyper_revoked", [])
            if code not in revoked:
                engine.store.put("hyper_revoked", [code] + revoked[:127])
    method = record["rule"].get("_method")
    if method in ("pair", "cover"):
        with engine.store.atomic():
            blocked = set(engine.store.get("method_revoked", []))
            engine.store.put("method_revoked", sorted(blocked | {method}))
    if record["rule"].get("_operators"):
        # Revoke the minimum search combination behind this rule. This
        # prevents a descendant policy from reusing it on another route.
        from .research import PLANS
        proof = "+".join(record["rule"]["_operators"])
        if proof in PLANS:
            with engine.store.atomic():
                revoked = set(engine.store.get("evolution_revoked", []))
                engine.store.put("evolution_revoked", sorted(revoked | {proof}))


def report_false_positive(engine: Engine, antibody_id: str, by: str = "operator") -> bool:
    """An operator says this antibody blocked something legitimate. It stops matching immediately."""
    record = engine.store.antibody(antibody_id)
    if record is None:
        return False
    _withdraw_search(engine, record)
    record["benign_matches"] += 1
    _set(engine, record, "rejected", f"false positive reported by {by}")
    engine.bump_rules()
    return True


def age_text(seconds: float) -> str:
    seconds = max(0, int(seconds))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def summary(engine: Engine) -> list[dict[str, Any]]:
    now = time.time()
    rows = []
    for record in engine.store.antibodies():
        rows.append({"id": record["id"], "state": record["state"], "origin": record["origin"],
                     "surface": record["surface"], "title": record["rule"].get("title", ""),
                     "scope": record["rule"].get("scope", "all"),
                     "hits": record["hits"], "hostile": record["hostile_matches"], "normal": record["benign_matches"],
                     "age": age_text(now - record["created"]), "note": record["note"],
                     "learned_again": bool(record["rule"].get("_confirmed"))})
    return rows
