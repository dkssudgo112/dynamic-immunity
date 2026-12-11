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

import time
import uuid
from typing import Any, Callable

from .. import notify
from ..engine import Engine
from ..rules import REGEX_ORIGINS, Rule, capability_only, lint, signature
from .verify import replay_from_store

Reviewer = Callable[[dict[str, Any]], tuple[bool, str]]


def propose(engine: Engine, rule: dict[str, Any], *, origin: str, evidence: list[str], note: str = "",
            preventive: bool = False) -> dict[str, Any]:
    """Submit a candidate rule. Returns ``{"accepted", "id", "state", "reason", "replay"}``.

    ``preventive`` is for rules written before any attack was seen (from an advisory or a code review).
    There is nothing to replay them against, so they only have to leave the normal sample alone.
    """
    data = dict(rule)
    data.setdefault("id", "ab-" + uuid.uuid4().hex[:10])
    data.setdefault("title", "Learned rule")
    data["origin"] = origin
    data["state"] = "candidate"
    data.setdefault("action", "deny")
    data.setdefault("danger", 30)
    if data["action"] not in ("deny", "tag"):
        return _refused(data, "a learned rule may only deny or tag")
    problems = lint(data, allow_regex=origin in REGEX_ORIGINS)
    if problems:
        return _refused(data, "; ".join(problems))

    sig = signature(data)
    existing = engine.store.antibody_by_signature(sig)
    if existing is not None:
        return {"accepted": existing["state"] in ("observing", "active"), "id": existing["id"],
                "state": existing["state"], "reason": f"same rule already {existing['state']}", "replay": None}

    learning = engine.config["learning"]
    # An event that is cited as evidence of an attack is not a sample of normal traffic, whatever the
    # engine thought of it when it happened.
    engine.store.drop_corpus(events=evidence)
    # A rule that matches what a client in good standing did before the rule existed is rejected. Samples
    # from unknown clients are cheap to plant ahead of an attack, so a rule written from an attack recorded
    # here survives a few of those, with a narrower scope. A rule from anywhere else (an advisory, a code
    # review, another site) protects against nothing seen here yet: any match with normal traffic rejects it.
    local = bool(evidence) and not preventive
    # On the agent surface "good standing" is provenance: the session read nothing from outside. A rule
    # learned from an injection that also matches what such sessions do is not thrown out; it is kept
    # for the sessions that did read outside content, which is where an injected action comes from.
    by_provenance = local and data.get("surface") == "agent"
    result = replay_from_store(engine.store, Rule.from_dict(data), evidence,
                               int(learning["reject_quorum"]) if local else 1, vouched_rejects=not by_provenance)
    passed, reason = result.passed, result.reason
    if preventive and result.attacks == 0 and result.benign_hits == 0:
        passed, reason = True, f"preventive rule: matches none of {result.benign} normal samples"
    scope, scope_reason = _scope(data, result, learning)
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
    if passed:
        record["state"] = "observing"
        record["observe_started"] = now
    else:
        record["state"] = "rejected"
        record["note"] = reason
    record["rule"]["state"] = record["state"]
    engine.store.save_antibody(record)
    if passed:
        engine.bump_rules()
        notify.emit(engine.home, "antibody", {"id": record["id"], "state": "observing", "title": data["title"],
                                              "origin": origin, "why": reason})
    return {"accepted": passed, "id": record["id"], "state": record["state"], "reason": reason,
            "scope": scope, "scope_reason": scope_reason, "replay": result.to_dict()}


def _scope(data: dict[str, Any], result: Any, learning: dict[str, Any]) -> tuple[str, str]:
    """Whom a new rule may refuse. Everyone, only if its effect on normal use is known to be nil."""
    if result.vouched_clients:
        return "untrusted", f"sessions that read nothing from outside do this too ({result.vouched_clients} seen)"
    if result.benign_hits:
        return "untrusted", f"it matches samples from {result.benign_clients} client(s) nothing is known about"
    if capability_only(data):
        return "untrusted", "it names a route or tool and nothing about the request itself"
    if result.precedent < int(learning["precedent_samples"]) or result.precedent_clients < 2:
        return "untrusted", (f"normal use of the same route or tool has not been seen enough to know what the "
                             f"rule would do to it ({result.precedent} sample(s))")
    return "all", ""


def _refused(data: dict[str, Any], reason: str) -> dict[str, Any]:
    return {"accepted": False, "id": data.get("id", ""), "state": "refused", "reason": reason, "replay": None}


def cycle(engine: Engine, reviewer: Reviewer | None = None) -> dict[str, list[str]]:
    """Advance every antibody one step. ``reviewer`` is an optional second opinion before promotion."""
    now = engine.clock()
    wait = engine.config["learning"]["observe_seconds"]
    changed: dict[str, list[str]] = {"promoted": [], "rejected": [], "expired": [], "held": []}
    learning = engine.config["learning"]
    for record in engine.store.antibodies(states=("observing", "active")):
        doubters = len(record["rule"].get("disputed_by", []))
        proven = bool(record["evidence"])           # written from a recorded attack, not ahead of one
        if record["state"] == "observing" and doubters and (
                not proven or doubters >= int(learning["reject_quorum"])):
            _set(engine, record, "rejected",
                 f"matched normal traffic from {doubters} client(s) in good standing while observing")
            changed["rejected"].append(record["id"])
        elif record["expires"] and record["expires"] < now:
            _set(engine, record, "retired", "expired without further matches")
            changed["expired"].append(record["id"])
        elif record["state"] == "observing" and now - record["observe_started"] >= wait:
            if reviewer is not None:
                agreed, why = reviewer(record)
                if not agreed:
                    record["note"] = f"held by review: {why}"[:300]
                    record["observe_started"] = now  # look again after another observation period
                    engine.store.save_antibody(record)
                    changed["held"].append(record["id"])
                    continue
            note = (f"observed {int(now - record['observe_started'])}s with {record['hostile_matches']} hostile "
                    f"and {record['benign_matches']} normal matches")
            if doubters >= int(learning["clean_quorum"]) and record["rule"].get("scope", "all") == "all":
                record["rule"]["scope"] = "untrusted"
                note += f"; {doubters} clients in good standing matched it, so it applies to other clients only"
            _set(engine, record, "active", note)
            changed["promoted"].append(record["id"])
    if any(changed.values()):
        engine.bump_rules()
    return changed


def _set(engine: Engine, record: dict[str, Any], state: str, note: str) -> None:
    record["state"] = state
    record["rule"]["state"] = state
    record["note"] = note
    engine.store.save_antibody(record)
    notify.emit(engine.home, "antibody", {"id": record["id"], "state": state,
                                          "title": record["rule"].get("title", ""), "why": note})


def retire(engine: Engine, antibody_id: str, reason: str = "retired by operator") -> bool:
    record = engine.store.antibody(antibody_id)
    if record is None:
        return False
    _set(engine, record, "retired", reason)
    engine.bump_rules()
    return True


def report_false_positive(engine: Engine, antibody_id: str, by: str = "operator") -> bool:
    """An operator says this antibody blocked something legitimate. It stops matching immediately."""
    record = engine.store.antibody(antibody_id)
    if record is None:
        return False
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
                     "age": age_text(now - record["created"]), "note": record["note"]})
    return rows
