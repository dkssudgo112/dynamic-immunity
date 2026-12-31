"""Route trusted inventory matches to every notice channel, without waiting for a model."""
from __future__ import annotations

import hashlib
import json
import subprocess
from collections import defaultdict
from typing import Any, Callable

from .. import memory, notify, outcomes
from ..engine import Engine
from ..ops import update
from . import exposure, kev, nginx, osv


def _id(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _plan(engine: Engine, source: str, ecosystem: str, package: str, event: str) -> str:
    """Prefer exact policies. Generic handlers require a separate opt-in for each event type."""
    exact = {"source": source, "ecosystem": ecosystem, "package": package}
    levels = [[exact]]
    if source == "osv":
        scope = {"source": source, "event": event}
        levels = [[{**exact, "event": event}], [{**scope, "ecosystem": ecosystem}], [scope]]
        if event == "vulnerability":
            levels[0].append(exact)
    for level in levels:
        plans = [name for name, record in update.registered(engine).items()
                 if isinstance(record, dict) and record.get("watch") in level]
        if plans:
            return plans[0] if len(plans) == 1 else ""
    return ""


def _changes_versions(engine: Engine) -> bool:
    from .. import weak_spots
    from ..ops import versions
    return versions.on(engine) and weak_spots.source(engine) is not None


def _route(engine: Engine, outbox: Any, source: str, group: list[dict[str, Any]],
           enqueue: Callable[[dict[str, Any]], None] | None) -> dict[str, Any] | None:
    first = group[0]
    eco, package, version = first["ecosystem"], first["package"], first["version"]
    marker = osv.incident_key(eco, package, version)
    signals = sorted({key for row in group if (key := osv.malicious_id(row))}) if source == "osv" else []
    if source == "osv" and not signals:
        signals = engine.store.get(marker, [])
    incident = bool(signals)
    category = "malicious-package" if incident else "vulnerability"
    plan = _plan(engine, source, eco, package, category)
    binding = _id(update.registered(engine).get(plan)) if plan else ""
    # Advisory prose, URLs and model output cannot choose a program or its arguments.
    uri = nginx.URL if source == "nginx" else "https://osv.dev/"
    key = (source, eco, package, version, category)
    with engine.store.atomic():
        if incident:
            engine.store.put(marker, signals)
        fresh = []
        for entry in group:
            inserted = engine.store.save_advisory(entry)
            if inserted and enqueue is not None and source == "osv" and not incident:
                enqueue(entry)
            identity = signals if incident else [entry["id"], entry.get("fixed", "")]
            event = "advisory-notice:" + _id([key, identity, plan, binding])
            if outbox is not None and not engine.store._run(
                    "INSERT OR IGNORE INTO kv (key, value) VALUES (?, 'true')", (event,)).rowcount:
                continue
            if inserted or outbox is not None:
                fresh.append(entry)
        if not fresh:
            return None
        ids = signals if incident else sorted({item["id"] for item in fresh})
        fixed = [] if incident else sorted({item.get("fixed", "") for item in group if item.get("fixed")})
        urgent = incident or source == "nginx" or any(
            str(a.get("severity", "")).upper() in ("CRITICAL", "HIGH", "IMPORTANT") for a in fresh)
        report = {"source": source, "event": category, "ecosystem": eco, "package": package,
                  "version": version, "ids": ids, "fixed": fixed,
                  "cves": kev.cve_ids(fresh) if not incident else [],
                  "severity": "critical" if urgent else "warning", "url": uri}
        reason = (f"{package} {version} · {len(ids)} new advisory IDs: {', '.join(ids[:10])}. "
                  f"Published fixes: {', '.join(fixed)[:240] or 'not specified'}. {uri}")
        if incident:
            report["signals"] = signals
            report["url"] = f"https://osv.dev/vulnerability/{signals[0]}"
            reason = f"{eco} {package} {version} · {', '.join(signals[:5])}. {report['url']}"
        if plan and "response" in update.registered(engine)[plan]:
            # A protected plan always follows the qualification path, including on a feed refresh.
            report["response_plan"] = plan
        elif plan and (fixed or incident) and outbox is not None and "advisory_watch" not in engine.config:
            evidence = {"source": uri, "event": category, "package": package, "ecosystem": eco, "version": version,
                        "signals": signals, "fixed": fixed,
                        "ids": ids, "fixes": [a["fixes"] for a in group if a.get("fixes")]}
            if source == "osv" and any(a.get("installed_python") for a in group):
                evidence["installed_python"] = True
            result = update.request(engine, outbox, plan, reason, advisory=evidence)
            if result["ok"]:
                report["approval"] = result["approval"]
            else:
                report["error"] = result["error"]
        if outbox is not None:
            status = (f"Approval {report['approval']} is pending." if report.get("approval") else
                      "No update starts by itself. If the version can be changed in the source, you will be asked about that change."
                      if fixed and source == "osv" and _changes_versions(engine) else
                      "Review locally. No automatic update is queued.")
            subject = "Security update" if fixed else "Advisory without a known fix"
            if incident:
                subject = "Malicious package match"
                status += (" Check deployments and CI history. If run, isolate affected systems and rotate exposed "
                           "credentials from a clean environment. An upgrade alone cannot resolve exposure.")
            if report["cves"] and source == "osv":
                status += " CVE references: " + ", ".join(report["cves"][:6])
            outbox.notify("security.supply-chain" if incident else "security.advisory",
                          f"{subject} for {package} {version}", status,
                          severity=report["severity"], untrusted=reason,
                          fields={"source": report["url"], "advisories": len(ids), "approval": report.get("approval", "")})
    notify.emit(engine.home, "security.advisory", report)
    family = "vendor" if source == "nginx" else category
    outcomes.record(engine, "runtime", "notice", _id([key, ids]), "ok", family=family)
    return report


def scan(engine: Engine, outbox: Any, *, packages: list[dict[str, str]] | None = None,
         enqueue: Callable[[dict[str, Any]], None] | None = None, fetch: osv.Fetch | None = None,
         nginx_fetch: Callable[[], str] | None = None, flush: Callable[[], None] | None = None,
         matched: Callable[[dict[tuple[str, str, str], list[str]]], None] | None = None) -> dict[str, Any]:
    errors: list[str] = []
    scans = {}
    prior = {name: memory.source(engine.store, "feed", name) for name in ("osv", "nginx", "vendor", "kev")}
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    settings = engine.config.get("feeds", {}).get("nginx")
    notices = []
    applicable = []
    if settings:
        matches = []
        try:
            matches = nginx.check(settings, nginx_fetch)
        except (ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            errors.append(f"nginx check failed ({type(exc).__name__})")
        else:
            applicable.extend(matches)
            for actionable in (True, False):
                batch = [item for item in matches if bool(item["fixed"]) == actionable]
                if not batch:
                    continue
                notice = _route(engine, outbox, "nginx", batch, None)
                if notice:
                    notices.append(notice)
                    if flush:
                        flush()

        scans["nginx"] = {"inventory": 1, "matched": len(matches), "errors": len(errors)}

    def early_incident(rows: list[dict[str, Any]]) -> None:
        applicable.extend(rows)
        notice = _route(engine, outbox, "osv", rows, None)
        if notice:
            notices.append(notice)
            if flush:
                flush()

    inventory = []
    error_base, match_base = len(errors), len(applicable)
    progress = {"detail_offset": prior["osv"]["cursor"].get("detail_offset", 0)}
    try:
        inventory = osv.configured(engine, errors=errors) if packages is None else packages
        discovery_errors = len(errors) - error_base
        remote = inventory if engine.config["feeds"].get("osv_enabled", True) else []
        for row in osv.query(remote, fetch=fetch, errors=errors, on_incident=early_incident, progress=progress):
            groups["osv", row["ecosystem"], row["package"], row["version"]].append(row)
    except (TypeError, AttributeError, KeyError, ValueError, OSError) as exc:
        discovery_errors = 1
        errors.append(f"OSV check failed ({type(exc).__name__})")
    for key, group in sorted(groups.items(), key=lambda item: not any(osv.malicious_id(r) for r in item[1])):
        applicable.extend(group)
        item = _route(engine, outbox, key[0], group, enqueue)
        if item:
            notices.append(item)
    if matched is not None and groups:
        matched({key[1:]: [row["id"] for row in group] for key, group in groups.items()})
    inventory_errors = len(errors) - error_base
    settings = engine.config.get("feeds", {})
    if settings.get("osv_enabled", True) and (inventory or inventory_errors):
        scans["osv"] = dict(progress, inventory=len(inventory), errors=inventory_errors,
                            matched=len(applicable) - match_base,
                            snapshot=memory.fingerprint(sorted((p["ecosystem"], p["name"], p["version"])
                                                               for p in inventory)) if not discovery_errors else None)
    error_base, match_base = len(errors), len(applicable)
    for row in exposure.vendor_matches(engine, inventory, errors):
        applicable.append(row)
        identity = _id(row)
        if not engine.store._run("INSERT OR IGNORE INTO kv (key, value) VALUES (?, 'true')",
                                 ("vendor-notice:" + identity,)).rowcount:
            continue
        notice = {"source": "vendor", "event": "vulnerability", "package": row["package"],
                  "ecosystem": row["ecosystem"], "version": row["version"], "ids": [row["id"]],
                  "cves": kev.cve_ids([row]), "severity": "warning", "fixed": []}
        notices.append(notice)
        notify.emit(engine.home, "security.advisory", notice)
        outcomes.record(engine, "runtime", "notice", identity, "ok", family="vendor")
        if outbox is not None:
            outbox.notify("security.advisory", "Local vendor record matches an inventory item",
                          "Verify the affected installation and review the vendor guidance.",
                          untrusted=f"{row['package']} {row['version']} {row['id']}", severity="warning")
    if settings.get("vendor_files"):
        scans["vendor"] = {"inventory": len(inventory), "matched": len(applicable) - match_base,
                           "errors": len(errors) - error_base + discovery_errors}
    # Recheck existing advisories, including those that became urgent since their original alert.
    priority = {}
    # Without anything to compare it with, nobody is asked for the list.
    if engine.config.get("feeds", {}).get("kev") is True and (inventory or applicable):
        error_base = len(errors)
        priority = kev.correlate(engine, outbox, applicable, errors)
        scans["kev"] = {"inventory": len(applicable), "matched": priority.get("matches") or 0,
                        "errors": len(errors) - error_base or int(priority.get("status") != "available")}
    assets = exposure.snapshot(engine, applicable, inventory, priority, errors)
    errors = sorted(set(errors))
    if errors:
        notify.emit(engine.home, "feed.failure", {"errors": errors})
        if outbox is not None:
            outbox.notify("feed.failure", "Security advisory check incomplete", ", ".join(errors),
                          severity="warning", dedupe="feed.failure")
    summary = {"ts": engine.clock(), "new_advisories": sum(len(n["ids"]) for n in notices),
               "notices": notices, "errors": errors, "kev": priority, "exposure": assets}
    with engine.store.atomic():
        engine.store.put("feed_last", summary)
        if notices:
            engine.store.put("security_last", notices[:12])
        for source, counters in scans.items():
            counters["notices"] = sum(n["source"] == source for n in notices)
            status = "partial" if counters["errors"] else "ok"
            if memory.advance(engine, "feed", source, prior[source], status, counters, complete=status == "ok"):
                memory.record(engine, "feed", source, status, **counters)
    return summary
