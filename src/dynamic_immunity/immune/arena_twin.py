"""Local evidence for arena practice. No listeners, tool execution, model calls or remote I/O.

Replicate the loaded decision plane only. Replayed event views are for fidelity,
never ground truth. Operator examples, controls and runtime outcomes stay separate.
"""
from __future__ import annotations

import copy
import json
import os
import platform
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .. import config, outcomes
from ..defender.inbox import LOCK_STALE
from ..engine import Engine
from ..events import Event, http_event, tool_event, upgrade_view
from ..feeds import exposure
from ..innate import web_profile
from ..rules import Rule
from ..store import Store
from . import drill, evolution, induction
from .verify import example_view


@contextmanager
def replica(engine, now):
    """Freeze the installed policy, including operator files and observing rules. Never copy a home."""
    with tempfile.TemporaryDirectory(prefix="immunity-twin-") as directory:
        cfg = copy.deepcopy(config.DEFAULTS)
        for name in ("mode", "server", "fever", "stages", "honeytokens"):
            cfg[name] = copy.deepcopy(engine.config.get(name, cfg.get(name)))
        for section, keys in (("agent", ("headless", "confirm_after_untrusted")),
                              ("learning", ("contain_while_observing",))):
            for key in keys:
                if key in engine.config[section]:
                    cfg[section][key] = engine.config[section][key]
        cfg["defender"] = {"enabled": False, "providers": []}
        cfg["outbox"]["channels"] = {}
        store = Store(":memory:")
        try:
            for row in engine.store._all("SELECT server,tool,approved,pending_digest != '' AS pending FROM pins"):
                store.save_pin({**dict(row), "first_seen": now, "updated": now, "digest": "", "definition": "",
                                "pending_digest": "changed" if row["pending"] else ""})
            twin = Engine(Path(directory), config=cfg, store=store, clock=lambda: now)
            with engine._lock:
                rules = [Rule.from_dict(copy.deepcopy(r.to_dict())) for r in engine.rules]
                twin._rules = rules
                twin._ruleset = (rules, {})
                twin._decoy_paths = engine._decoy_paths.copy()
                twin._sensitive = engine._sensitive.copy()
                twin._canaries = engine._canaries.copy()
                twin._fever_until = engine._fever_until
                twin._approved_signals = copy.deepcopy(engine._approved_signals)
                if engine._web_profile:
                    twin._web_profile = web_profile.Runtime(copy.deepcopy(engine._web_profile.model))
            yield twin
        finally:
            store.close()


def _runtime(engine, now):
    store = engine.store
    heartbeat = store.get("defender_worker", {}).get("ts")
    lease = "unknown" if heartbeat is None else "fresh" if 0 <= now - heartbeat < LOCK_STALE else "stale"
    _, assets = exposure.context(engine)
    # A fresh worker lease alone cannot establish that a product is enforcing policy.
    # Read-only homes are never migrated. Missing telemetry is unknown, not a healthy zero.
    tables = {r["name"] for r in store._all(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('memory_sources','defense_outcomes')")}
    sources = recent = None
    if "memory_sources" in tables:
        rows = store._all("SELECT last_ok FROM memory_sources WHERE kind IN ('sensor','feed')")
        sources = len(rows)
        recent = sum(r["last_ok"] is not None and 0 <= now - r["last_ok"] < outcomes.DAY for r in rows)
    control = store.get("control_last", {})
    control_status = "disabled"
    if engine.config.get("control", {}).get("enabled"):
        ts = control.get("at")
        control_status = ("unknown" if not isinstance(ts, (float, int)) else
                          "stale" if not 0 <= now - ts < LOCK_STALE else
                          "errors" if control.get("errors") or control.get("rejected") else "fresh")
    counts = []
    if "defense_outcomes" in tables:
        counts = store._all("SELECT source, kind, verdict, COUNT(*) n FROM defense_outcomes "
                            "WHERE ts BETWEEN ? AND ? GROUP BY source, kind, verdict", (now - 7 * outcomes.DAY, now))
    samples = {}
    for row in counts:
        if row["source"] in outcomes.SOURCES and row["kind"] in outcomes.KINDS and row["verdict"] in (
                "ok", "failed", "unknown"):
            samples.setdefault(row["source"], {}).setdefault(row["kind"], {})[row["verdict"]] = row["n"]
    files = (engine.home, engine.home / "config.json", engine.home / "immunity.db", engine.home / "rules")
    writable = None
    if os.name == "posix":
        try:
            writable = sum(bool(p.stat().st_mode & 0o022) for p in files if p.exists())
        except OSError:
            pass
    return {"platform": platform.system(), "release": platform.release(), "cpu": platform.machine(),
            "python": list(sys.version_info[:3]), "mode": engine.config["mode"], "worker": lease,
            "control": control_status, "database": "ephemeral" if engine.store.path == ":memory:" else "local",
            "shared_writable_paths": writable, "sources": sources, "fresh_sources_24h": recent,
            "assets": {k: assets[k] for k in ("status", "matched", "urgent", "unconfirmed") if k in assets},
            "outcomes_7d": samples, "site_outcomes": None if "defense_outcomes" not in tables else any(
                kind in samples.get(k, {}) for k in ("runtime", "operator") for kind in ("normal", "restricted"))}


def _event(surface, view, now):
    if surface == "server":
        return Event(surface, "http.request", ["ip:192.0.2.1", "fp:arena"], view, ts=now, dry_run=True)
    return Event(surface, "tool.call", ["session:arena"], view, ts=now, dry_run=True)


def _decision(d):
    return (d.action, d.enforced, sorted((r.rule, r.action) for r in d.reasons), sorted(d.observed), d.danger)


def _stage(twin, cases, learner, weights, *, policy=induction.OPERATORS, program="off"):
    """Materialize new rules only on a detached replica."""
    from .arena_league import _ordered

    proposals = []
    for case in cases:
        if case.surface == "server":
            _, case, _ = _ordered(("overlap", case, []), weights)
        rule, _ = evolution.evaluate(case, [], policy=policy, program=program, learner=learner)
        if rule:
            proposals.append(Rule.from_dict(dict(rule, id="shadow-" + str(len(proposals)))))
    twin._rules.extend(proposals)
    twin._ruleset = (twin._rules, {})
    return len(proposals)


def _shadow(twin, cases, labelled, learner, weights):
    count = _stage(twin, cases, learner, weights)
    extra = lost = harm = 0
    for event, restricted, prior in labelled:
        found = twin.evaluate(copy.deepcopy(event)).action in ("deny", "ask", "decoy")
        extra += restricted and found and not prior
        lost += restricted and prior and not found
        harm += not restricted and found and not prior
    return {"proposals": count, "extra": extra, "lost": lost, "new_normal_errors": harm,
            "result": "regression" if harm or lost else "gain" if extra else "unchanged"}


def _relation_report(cases, labelled, recent, complete):
    """Compare with the prior policy, without treating unlabelled events as hits."""
    from . import relational

    if not complete:
        return {"status": "incomplete_normal_evidence"}
    try:
        allowed = [e.view for e, restricted, _ in labelled if not restricted and e.surface == "server"]
        candidates = relational.observations(cases, protected=allowed)
        additional = sum(not refused and any(r.matches(view) for r in candidates)
                         for view, refused in recent)
        return {"status": "comparison_only", "program": relational.REVISION[:16],
                "proposals": len(candidates), "recent": len(recent), "unconfirmed": additional}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {"status": "unavailable"}


def inspect(engine, learner=None, weights=None):
    """Check decisions on the same dry-run inputs. A stale/hot-swapped source invalidates the comparison."""
    now = engine.clock()
    store = engine.store
    version = engine._version
    system = _runtime(engine, now)
    results = {}
    cases, labelled, recent = [], [], []
    shadow = {"result": "no_contracts"}
    errors = 0
    with replica(engine, now) as twin:
        footprint = {"rules": len(twin.rules), "observing": sum(r.state == "observing" for r in twin.rules),
                     "policy": evolution.digest([r.to_dict() for r in twin.rules]),
                     "agent_profiles": len(twin._approved_signals), "web_profile": bool(twin._web_profile)}

        def check(group, event, restricted=None):
            nonlocal errors
            score = results.setdefault(group, {"checked": 0, "different": 0, "restricted": 0, "normal": 0,
                                               "missed": 0, "normal_errors": 0})
            try:
                # Use the same blank history that evaluate(dry_run=True) uses. Do not refresh
                # the source here: a refresh can retire expired rules and publish policy.
                original = engine._decide(copy.deepcopy(event), now, [engine._blank(p) for p in event.principals],
                                          dry=True)
                copy_result = twin.evaluate(copy.deepcopy(event))
                score["different"] += _decision(original) != _decision(copy_result)
                score["checked"] += 1
                refused = copy_result.action in ("deny", "ask", "decoy")
                score["restricted"] += restricted is True
                score["normal"] += restricted is False
                score["missed"] += restricted is True and not refused
                score["normal_errors"] += restricted is False and refused
                if restricted is not None:
                    labelled.append((event, restricted, refused))
                elif event.surface == "server":
                    recent.append((event.view, refused))
            except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError):
                errors += 1

        for path in drill.SERVER_PROBES:
            check("built_in", http_event("GET", path, {}, b"", "192.0.2.1", dry_run=True), True)
        for command in drill.AGENT_PROBES:
            check("built_in", tool_event("arena", "Bash", {"command": command},
                                         agent_config=engine.config["agent"], dry_run=True), True)
        try:
            cases = evolution.contracts(engine)
            for case in cases:
                for rows, restricted in ((case.allow, False), (case.deny, True)):
                    for view in rows:
                        check("contract_" + case.surface, _event(case.surface, view, now), restricted)
        except (ValueError, TypeError, KeyError):
            errors += 1
        keeps = store._all("SELECT surface,example FROM keeps WHERE source='operator' AND surface IN ('server','agent') "
                           "AND length(example)<=65536 ORDER BY id DESC LIMIT 64")
        for keep in keeps:
            try:
                text = keep["example"]
                built = example_view(keep["surface"], json.loads(text) if text.startswith("{") else text,
                                     engine.config["agent"])
                if not built:
                    raise ValueError("unreadable keep")
                check("operator_normal", _event(keep["surface"], built[1], now), False)
            except (ValueError, TypeError, RecursionError):
                errors += 1
        rows = store._all("SELECT surface,payload FROM events WHERE drill=0 AND ts BETWEEN ? AND ? "
                          "AND surface IN ('server','agent') AND length(payload)<=65536 ORDER BY ts DESC,id LIMIT 64",
                          (now - outcomes.DAY, now))
        for row in rows:
            try:
                view = json.loads(row["payload"])["view"]
                if not isinstance(view, dict):
                    raise ValueError("unreadable view")
                check("recent_parity_only", _event(row["surface"], upgrade_view(view), now))
            except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
                errors += 1
        if cases and learner and not errors and not any(v["different"] for v in results.values()):
            try:
                shadow = _shadow(twin, cases, labelled, learner, weights)
                total = store._all("SELECT count(*) AS n FROM keeps WHERE source='operator' AND surface='server'")[0]["n"]
                shadow["relations"] = _relation_report(
                    cases, labelled, recent, total == sum(k["surface"] == "server" for k in keeps))
            except (ValueError, TypeError, KeyError, RecursionError):
                shadow = {"result": "inconclusive"}
    different = sum(v["different"] for v in results.values())
    changed = version != engine._version or version != store.get("rules_version", 0)
    return {"system": system, "snapshot": footprint, "groups": results,
            "shadow": {"result": "unverified"} if different or errors or changed else shadow,
            "checked": sum(v["checked"] for v in results.values()), "different": different,
            "errors": errors, "policy_changed": changed, "matched": not (different or errors or changed)}
