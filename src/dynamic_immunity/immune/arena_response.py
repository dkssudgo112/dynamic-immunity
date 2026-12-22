"""Time-bounded authority for an independently reviewed server exercise.

The model cannot set priority, choose a cohort or attest to a real incident.
Those inputs come from the installation and are bound to the operator's vote.
"""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re

from ..control.model import digest, require, secret
from ..ops import virtual_patch
from ..outbox import Outbox
from ..rules import Rule
from . import verify

MAX_TTL = {"standard": 30 * 86400, "high": 86400, "emergency": 3600, "incident": 900}
LIMITED = ("emergency", "incident")
ERRORS = virtual_patch.ERRORS


def rank(policy):
    return ("standard", "high", "emergency", "incident").index(policy["priority"])


def revision(engine):
    path = engine.home / "config.json"
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def _contract(engine, key):
    return next((item for item in engine.config["learning"].get("contracts", [])
                 if digest(item) == key), None)


def _incident(engine, key, rule):
    """Only a recent human-confirmed, non-drill snapshot of this rule's subject qualifies."""
    require(isinstance(key, str) and 0 < len(key) <= 128)
    incident = engine.store.incident(key)
    now = engine.clock()
    require(incident and incident["surface"] == "server" and 0 <= now - incident["updated"] < MAX_TTL["incident"])
    rows = engine.store._all("SELECT evidence,decided FROM case_opinions WHERE incident=? AND events=? "
                             "AND human='attack'", (key, incident["events"]))
    events = engine.store.incident_events(key, limit=40)
    require(len(rows) == 1 and incident["events"] == len(events)
            and incident["updated"] <= rows[0]["decided"] <= now
            and rows[0]["evidence"] == digest([(e["id"], e["payload"]) for e in events]))
    require(all(not e["drill"] and e["principal"] == incident["principal"] for e in events)
            and any(rule.matches(verify._view(e["payload"])) for e in events))
    return digest(incident["principal"]), rows[0]["evidence"], incident["updated"] + MAX_TTL["incident"]


def plan(engine, contract, rule):
    """Derive the scope from the exact operator contract used for local qualification."""
    item = _contract(engine, contract)
    require(item and item.get("surface", "server") == "server")
    cfg = item.get("arena_response", {})
    require(type(cfg) is dict and set(cfg) <= {"priority", "reference", "virtual_patch", "incident",
                                              "ttl_seconds", "pilot_percent", "health", "health_env"})
    priority = cfg.get("priority", "standard")
    source, subject, until = "standard", None, None
    if "virtual_patch" in cfg:
        require(not ({"priority", "incident", "reference"} & set(cfg)))
        level, source = virtual_patch.arena_risk(engine, cfg["virtual_patch"])
        priority = "standard" if level == "internal" else level
    elif priority == "incident":
        require("reference" not in cfg)
        subject, source, until = _incident(engine, cfg.get("incident"), rule)
    elif priority != "standard":
        reference = cfg.get("reference")
        require(type(reference) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", reference),
                "an elevated site priority requires an operator reference")
        source = digest(reference)
    require(priority in MAX_TTL and ("incident" not in cfg or priority == "incident"))
    learning = engine.config["learning"]
    wait = 0 if priority == "incident" else virtual_patch.TIMING[priority][0]
    if priority == "standard":
        # A short global rehearsal clock cannot turn an ordinary site grant into an emergency.
        wait = max(wait, learning["observe_seconds"])
    require(type(wait) in (float, int) and math.isfinite(wait) and wait >= 0)
    maximum = min(MAX_TTL[priority], learning["antibody_ttl_seconds"])
    lifetime = cfg.get("ttl_seconds", maximum)
    require(type(lifetime) in (float, int) and math.isfinite(lifetime) and wait < lifetime <= maximum)
    percent = cfg.get("pilot_percent", 10) if priority == "emergency" else None
    require("pilot_percent" not in cfg or priority == "emergency")
    if priority == "emergency":
        require(type(percent) is int and 1 <= percent <= 25)
    monitor = bool({"health", "health_env"} & set(cfg))
    if monitor:
        require(type(cfg.get("health")) is str and Path(cfg["health"]).is_absolute())
        secret(cfg.get("health_env"))
    return dict(priority=priority, observe_seconds=wait, ttl_seconds=lifetime, pilot_percent=percent,
                mode=engine.config["mode"],
                subject=subject, source=source, until=until, monitor=monitor, revision=revision(engine),
                contract=contract, match=digest(rule.match))


def lease(grant):
    plan = grant["payload"]["response"]
    approved = grant["resolved_at"]
    require(grant["decision"] == "approved" and grant["by"]
            and grant["created"] <= approved < grant["expires"])
    expires = approved + plan["ttl_seconds"]
    if plan["until"] is not None:
        expires = min(expires, plan["until"])
    return dict(plan=plan, approved=approved, expires=expires,
                receipt=digest([grant["id"], grant["title"], grant["body"], grant["payload_sha256"],
                                grant["by"], grant["via"], approved]))


def _authority(engine, record, now):
    """Check the grant even when a worker is stopped or a different process withdrew it."""
    data = record["rule"]
    auth = data["_arena_response"]
    saved = auth["plan"]
    require(record["expires"] == auth["expires"] and auth["approved"] <= now < auth["expires"])
    require(data["action"] == "deny" and record["surface"] == data["surface"] == "server" and not record["evidence"]
            and saved["match"] == digest(data["match"]) and data["_contract"] == saved["contract"])
    require(engine.config["learning"]["enabled"] and saved["mode"] == engine.config["mode"]
            and saved["revision"] == revision(engine))
    contract = _contract(engine, saved["contract"])
    require(contract is not None)
    rows = engine.store._all("SELECT * FROM outbox_approvals WHERE id=?", (data["_arena_approval"],))
    require(len(rows) == 1)
    grant = Outbox._public(rows[0])
    require(grant["kind"] == "arena-defense" and Outbox.verify(grant)
            and grant["payload"]["action"] == "arena-defense" and lease(grant) == auth)
    return contract.get("arena_response", {}), grant


def _health(cfg, grant, now):
    policy = grant["payload"]["response"]
    if not policy["monitor"]:
        return ""
    start = grant["resolved_at"] + policy["observe_seconds"]
    if now < start:
        return ""
    report = virtual_patch.health_report(cfg, grant["id"], grant["payload"]["proof"], start, now)
    if report and report["false_positives"]:
        return "false_positive"
    if report and not report["healthy"]:
        return "unhealthy"
    if (not report or not report["samples"]) and now - start >= virtual_patch.HEARTBEAT:
        return "health_timeout"
    return ""


def check(engine, record, now):
    """Requalify before promotion and throughout use. A problem removes only this rule."""
    from . import arena_memory, evolution

    data = record["rule"]
    try:
        cfg, grant = _authority(engine, record, now)
        policy = data["_arena_response"]["plan"]
        rule = Rule.from_dict(data)
        require(plan(engine, data["_contract"], rule) == {k: v for k, v in policy.items() if k != "replaces"})
        if evolution.conflict(engine, rule) or arena_memory.normal_conflict(
                engine, rule, trusted_only=record["state"] == "active"):
            return "false_positive"
        if record["rule"].get("disputed_by") or record["benign_matches"]:
            return "false_positive"
        return engine.store.get("arena-stop:" + grant["id"]) or _health(cfg, grant, now)
    except ERRORS:
        return "unverified"


def permits(engine, rule, principal, now, *, standing, dry):
    """Authorize one matched denial, without broadening the approved scope."""
    try:
        record = engine.store.antibody(rule.id)
        if not record or record["state"] != "active" or rule.match != record["rule"]["match"]:
            return False
        cfg, grant = _authority(engine, record, now)
        policy = record["rule"]["_arena_response"]["plan"]
        if now < max(record["observe_started"], grant["resolved_at"]) + policy["observe_seconds"]:
            return False
        if policy["monitor"]:
            key = "arena-stop:" + grant["id"]
            if engine.store.get(key):
                return False
            reason = _health(cfg, grant, now)
            if reason:
                if not dry:
                    engine.store.put(key, reason)
                return False
        if policy["priority"] == "incident":
            return digest(principal) == policy["subject"]
        if rule.scope == "untrusted" and standing == "clean":
            return False
        if policy["priority"] == "emergency":
            return virtual_patch.in_pilot(grant["id"], principal, policy["pilot_percent"])
        return True
    except ERRORS:
        return False
