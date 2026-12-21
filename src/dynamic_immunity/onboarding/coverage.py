"""Compare independent reference assets with signed, operation-specific evidence. Never authorize from this view."""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from pathlib import Path

from .. import knowledge
from ..control.model import FUTURE, WINDOW, digest, name, require
from ..store import Store
from . import scope, sources

ACTIONS = {
    "missing": "enroll_source", "missing_export": "supply_audit_export", "unsafe_export": "isolate_audit_file",
    "duplicate_binding": "disambiguate_asset_ids", "role_unmapped": "map_role", "role_conflict": "resolve_role",
    "register_unavailable": "restore_directory", "observer_unavailable": "restore_observer",
    "mapping_required": "review_decoder", "schema_drift": "revalidate_adapter", "design_error": "review_examples",
    "generation_mismatch": "refresh_generation", "generation_unverified": "bind_generation",
    "channel_mismatch": "check_assignment", "domain_mismatch": "review_operation_domain",
    "unverified_gate": "connect_site_monitor", "missing_checks": "verify_operations",
    "command_policy_unavailable": "check_product_policy",
    "awaiting_backend": "verify_backend", "stream_backend_error": "restore_backend",
    "listed_only": "connect_evidence", "previous_generation": "collect_fresh_evidence",
    "observer_capacity": "split_observer", "observer_expired": "refresh_observer",
    "invalid_system_id": "map_catalog_member", "stale": "restore_collection",
}
GOOD = {"observing", "idle", "awaiting_checks", "gate_unverified", "awaiting_backend",
        "awaiting_commands", "stream_backend_error", "command_policy_unavailable"}
OK = {"observed", "checked"}


def current(snapshot, now):
    """Do not revive cached observations after a wall clock rollback."""
    return snapshot["at"] <= now + FUTURE and now < snapshot["expires"]


def _peers(engine, requested):
    paths, seen = {}, set()
    if engine.store.path != ":memory:":
        stat = Path(engine.store.path).stat()
        seen.add((stat.st_dev, stat.st_ino))
    require(len(requested) <= 16)
    for arg in requested:
        peer, sep, filename = arg.partition("=")
        require(sep and filename and name(peer) != scope.LOCAL and peer not in paths)
        paths[peer] = Path(filename)
    return paths, seen


def _read_peer(path, tenant, now, seen):
    # Peer homes are supplied by the local operator only. Do not load a peer's config, credentials or plugins.
    db = sources.local(path.resolve(strict=True), "immunity.db")
    stat = db.stat()
    key = stat.st_dev, stat.st_ino
    require(key not in seen and stat.st_nlink == 1, "duplicate observer store")
    seen.add(key)
    with closing(Store(db, read_only=True)) as store, store.atomic():
        snapshot = store.get("connections")
        require(snapshot and snapshot["tenant"] == tenant and not store.get("inventory_invalid")
                and not store.get("receiver_stopped"))
        require(snapshot.get("stage") in ("connected", "attention", "draining"))
        require(type(snapshot["at"]) is int and snapshot["at"] <= now+FUTURE)
        require(type(snapshot["expires"]) is int and snapshot["at"] < snapshot["expires"])
        require(isinstance(snapshot["systems"], list) and len(snapshot["systems"]) <= 4096)
        return snapshot


def _sources(engine, plan, local, peers, now):
    paths, seen = _peers(engine, peers)
    expected = {p.observer for a in plan.assets for p in a.paths}
    snapshots, unavailable = {scope.LOCAL: local}, {}
    for peer in sorted(expected.union(paths)-{scope.LOCAL}):
        try:
            report = _read_peer(paths[peer], plan.tenant, now, seen)
            ids = {row["id"] for row in report["systems"]}
            require(len(ids) == len(report["systems"]) and all(isinstance(k, str) for k in ids))
            if report["expires"] <= now:
                unavailable[peer] = "observer_expired"
            else:
                snapshots[peer] = report
        except scope.FAILURES:
            unavailable[peer] = "observer_unavailable"
    return snapshots, unavailable


def _observed(item, since, now):
    return (item.get("reachable") is True and item.get("stage") in GOOD and item.get("level") != "metadata"
            and since <= item.get("latest", -1) <= now+FUTURE)


def _proof(item, since, now):
    gate = item.get("gate", {})
    if (item["stage"] in ("gate_unverified", "awaiting_checks") or gate.get("recent_checks") is not True
            or type(gate.get("revision")) is not int or gate["revision"] < 1
            or type(gate.get("health_at")) is not int or not now-30 <= gate["health_at"] <= now+FUTURE
            or gate.get("expires", now+1) <= now):
        return {}
    return {target: at for target, at in gate.get("target_at", {}).items()
            if type(at) is int and now-WINDOW < at <= now+FUTURE and at >= since and at > 0}


def _resolve(result, check, item, now):
    rule = check.rule
    if not item:
        return "missing"
    if item.get("catalog") != rule.get("catalog"):
        return "duplicate_binding"
    stage = item.get("stage", "unavailable")
    if stage not in GOOD:
        return stage if isinstance(stage, str) and stage not in OK else "invalid_evidence"
    if item.get("domain") != rule["domain"]:
        return "domain_mismatch"
    if rule.get("channel") and item.get("channel") != rule["channel"]:
        return "channel_mismatch"
    revision = item.get("directory_revision")
    if rule.get("require_generation") and not (revision and check.generation):
        return "generation_unverified"
    if revision and check.generation and revision != check.generation:
        return "generation_mismatch"
    if type(item.get("latest")) is not int or not 0 < item["latest"] <= now+FUTURE:
        return "invalid_evidence"
    if check.since > now or item["latest"] < check.since:
        return "previous_generation"
    if item.get("reachable") is not True:
        return "source_error"
    if "design" in item:
        result["candidate"] = {k: item["design"][k] for k in ("revision", "mode", "author", "contract")}
    proof = _proof(item, check.since, now)
    result["observed"] = bool(_observed(item, check.since, now) or proof)
    if not result["required"]:
        return "observed" if result["observed"] else "listed_only"
    result["confirmed"] = {op: proof[op] for op in result["required"] if op in proof}
    result["missing"] = sorted(set(result["required"])-result["confirmed"].keys())
    if result["confirmed"]:
        # A peer can retain a directory longer than its signed receipts. Cache a
        # comparison only while every fact supporting its counts is still valid.
        gate = item["gate"]
        end = min(gate["health_at"] + 31, min(result["confirmed"].values()) + WINDOW)
        result["expires"] = min(end, gate.get("expires", end))
    if result["missing"]:
        return "missing_checks" if item.get("gate") else "unverified_gate"
    backend = item.get("stream_backend", {})
    if stage in ("stream_backend_error", "command_policy_unavailable"):
        return stage
    if rule.get("backend"):
        if not (item.get("format") == "stream" and backend.get("opened") is True
                and type(backend.get("at")) is int and type(backend.get("expires")) is int
                and backend["expires"] > now and max(check.since, now-WINDOW+1) <= backend["at"] <= now+FUTURE):
            return "awaiting_backend"
        result["expires"] = min(result["expires"], backend["expires"], backend["at"] + WINDOW)
    return "checked"


def _path(index, check, item, unavailable, now):
    targets = check.rule.get("targets", [])
    result = {"path": index, "observer": check.observer, "domain": check.rule["domain"],
              "required": targets, "confirmed": {}, "missing": targets, "observed": False}
    # Catalog IDs are pseudonyms, but direct system IDs can be private names.
    if check.key:
        result["binding"] = digest([check.observer, check.key])[:24]
    try:
        stage = (check.problem or unavailable.get(check.observer) or _resolve(result, check, item, now))
    except scope.FAILURES:
        stage = "invalid_evidence"
        result.update(observed=False, confirmed={}, missing=targets)
    result["stage"] = stage
    if stage not in OK:
        result["next"] = ACTIONS.get(stage, "review_source")
    return result


def compare(engine, plan, local, peers):
    now = int(engine.clock())
    snapshots, unavailable = _sources(engine, plan, local, peers, now)
    by_id = {(source, item["id"]): item for source, report in snapshots.items() for item in report["systems"]}
    expires = min(report["expires"] for report in snapshots.values())
    if plan.expires is not None:
        expires = min(expires, plan.expires)
    counts, reasons, rows, claimed = Counter(), Counter(), [], set()
    for asset in plan.assets:
        row = {"ref": asset.ref, "group": asset.group, "paths": []}
        if asset.role:
            row["role"] = asset.role
        for index, check in enumerate(asset.paths):
            claimed.add(check.address)
            result = _path(index, check, by_id.get(check.address), unavailable, now)
            row["paths"].append(result)
            counts["required_operations"] += len(result["required"])
            counts["confirmed_operations"] += len(result["confirmed"])
            if result["confirmed"]:
                expires = min(expires, result["expires"])
            if result["stage"] not in OK and not asset.problem:
                reasons[result["stage"]] += 1
        if asset.problem:
            row.update(stage=asset.problem, next=ACTIONS[asset.problem])
            reasons[asset.problem] += 1
        else:
            problems = [item for item in row["paths"] if item["stage"] not in OK]
            if problems:
                row.update(stage=problems[0]["stage"], next=problems[0]["next"])
            else:
                row["stage"] = "checked" if any(r["required"] for r in row["paths"]) else "observed"
        counts["with_observations"] += any(item["observed"] for item in row["paths"])
        counts["checked"] += row["stage"] == "checked"
        counts["observe_only"] += row["stage"] == "observed"
        counts["needs_review"] += row["stage"] not in OK
        rows.append(row)
    complete = all(g["stage"] == "ready" for g in plan.registries)
    extra = sorted(digest(list(key))[:24] for key in by_id.keys()-claimed) if complete else []
    bad = not complete or unavailable or expires <= now
    summary = {"tenant": plan.tenant, "scope": plan.binding, "at": now, "expires": expires,
               "expected": len(rows), "inactive": plan.inactive, "retired": len(plan.retired),
               "unmatched": len(extra), "unlisted_exports": len(plan.extra_files) if complete else 0,
               "unclassified": 0 if complete else len(by_id.keys()-claimed),
               **{k: counts[k] for k in ("checked", "observe_only", "with_observations", "needs_review",
                                         "required_operations", "confirmed_operations")},
               "gaps": dict(reasons), "registries": plan.registries, "unavailable": unavailable}
    summary["stage"] = ("unverified" if bad else "attention" if not rows or counts["needs_review"] or extra
                        or plan.extra_files else "met")
    return {"summary": summary, "assets": rows, "unmatched": extra, "retired": sorted(plan.retired),
            "unlisted_exports": sorted(plan.extra_files) if complete else []}


def persist(engine, plan, report, peers, outbox):
    detail = compare(engine, plan, report, peers)
    summary = detail["summary"]
    previous = engine.store.get("coverage_last", {})
    delta = {row["ref"]: row["stage"] for row in detail["assets"]}
    old = previous.get("assets", {}) if previous.get("scope") == plan.binding else {}
    summary["regressed"] = sum(old.get(k) in OK and v not in OK for k, v in delta.items())
    summary["recovered"] = sum(k in old and old[k] not in OK and v in OK for k, v in delta.items())
    missing = [[r["ref"], p["path"], p["stage"], p["missing"]] for r in detail["assets"]
               for p in r["paths"] if p["stage"] not in OK]
    fingerprint = digest([plan.binding, delta, sorted(missing), summary["stage"], summary["gaps"], summary["unavailable"],
                          detail["unmatched"], detail["unlisted_exports"]])
    if outbox and previous.get("fingerprint") != fingerprint and (
            summary["stage"] != "met" or (old and previous.get("stage") in ("attention", "unverified"))):
        warning = summary["stage"] != "met"
        outbox.notify("control", "Enterprise coverage needs review" if warning else "Enterprise coverage restored",
                      f'{summary["expected"]} reference assets, {summary["needs_review"]} with gaps, '
                      f'{summary["unmatched"]} unmatched connections. Inspect onboard coverage --gaps locally.',
                      severity="warning" if warning else "info",
                      dedupe="coverage-"+digest([plan.tenant, summary["at"], fingerprint]))
    engine.store.put("coverage_registers", {"binding": plan.binding, "groups": plan.state})
    engine.store.put("coverage_last", {"scope": plan.binding, "fingerprint": fingerprint, "stage": summary["stage"],
                                       "assets": delta})
    engine.store.put("coverage_detail", detail)
    engine.store.put("coverage_summary", summary)
    knowledge.record(engine, knowledge.coverage, detail)
    day = summary["at"] // 86400
    series = engine.store.get("coverage_daily", {})
    days = {k: v for k, v in series.pop(plan.binding, {}).items() if int(k) > day-90}
    bucket = days.setdefault(str(day), {"polls": 0, "utc_start": day*86400})
    bucket["polls"] += 1
    for key in ("expected", "checked", "observe_only", "needs_review", "required_operations",
                "confirmed_operations", "unmatched", "unlisted_exports", "regressed", "recovered"):
        bucket[key] = bucket.get(key, 0) + summary[key]
    series[plan.binding] = days
    engine.store.put("coverage_daily", dict(list(series.items())[-8:]))
    report["coverage"] = summary
    if report["stage"] == "connected" and summary["stage"] != "met":
        report["stage"] = "attention"


def expire(summary, reason):
    summary.update(stage=reason, checked=0, observe_only=0, with_observations=0, confirmed_operations=0,
                   needs_review=summary["expected"], gaps={reason: summary["expected"]})


def public_summary(engine):
    """Small projection for the unauthenticated loopback dashboard and metrics. No asset or directory names."""
    summary = engine.store.get("coverage_summary")
    if not summary:
        return None
    if (engine.store.get("inventory_invalid") or engine.store.get("receiver_stopped")
            or not current(summary, engine.clock())):
        expire(summary, "expired")
    return {k: summary[k] for k in ("stage", "at", "expected", "checked", "observe_only", "needs_review",
                                    "required_operations", "confirmed_operations", "unmatched", "unlisted_exports")}


def status(engine, *, gaps=False, history=False, resolve=None):
    with engine.store.batch():
        report = engine.store.get("connections", {})
        detail = engine.store.get("coverage_detail")
        require(detail and detail["summary"] == report.get("coverage"), "connect with --scope before checking coverage")
        summary = detail["summary"]
        now = engine.clock()
        if (engine.store.get("inventory_invalid") or engine.store.get("receiver_stopped")
                or not current(report, now) or not current(summary, now)):
            expire(summary, "expired")
            for row in detail["assets"]:
                row.update(stage="expired", next="refresh_observer", paths=[])
        if gaps:
            detail["assets"] = [r for r in detail["assets"] if r["stage"] not in OK]
        if history:
            detail["history"] = [r["coverage"] for r in engine.store.get("connection_history", [])
                                 if r.get("coverage", {}).get("scope") == summary["scope"]]
            detail["daily"] = engine.store.get("coverage_daily", {}).get(summary["scope"], {})
        if resolve:
            scope.resolve(detail, engine.store.get("coverage_registers"), resolve)
        return detail
