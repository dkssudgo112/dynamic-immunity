"""Route trusted inventory matches to every notice channel, without waiting for a model."""
from __future__ import annotations

import hashlib
import json
import subprocess
from collections import defaultdict
from typing import Any, Callable

from .. import notify
from ..engine import Engine
from ..ops import update
from . import kev, nginx, osv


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
        if plan and (fixed or incident) and outbox is not None:
            evidence = {"source": uri, "event": category, "package": package, "ecosystem": eco, "version": version,
                        "signals": signals, "fixed": fixed,
                        "ids": ids, "fixes": [a["fixes"] for a in group if a.get("fixes")]}
            result = update.request(engine, outbox, plan, reason, advisory=evidence)
            if result["ok"]:
                report["approval"] = result["approval"]
            else:
                report["error"] = result["error"]
        if outbox is not None:
            status = (f"Approval {report['approval']} is pending." if report.get("approval") else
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
    return report


def scan(engine: Engine, outbox: Any, *, packages: list[dict[str, str]] | None = None,
         enqueue: Callable[[dict[str, Any]], None] | None = None, fetch: osv.Fetch | None = None,
         nginx_fetch: Callable[[], str] | None = None, flush: Callable[[], None] | None = None) -> dict[str, Any]:
    errors: list[str] = []
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    settings = engine.config.get("feeds", {}).get("nginx")
    notices = []
    applicable = []
    if settings:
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

    def early_incident(rows: list[dict[str, Any]]) -> None:
        notice = _route(engine, outbox, "osv", rows, None)
        if notice:
            notices.append(notice)
            if flush:
                flush()

    try:
        inventory = osv.configured(engine, errors=errors) if packages is None else packages
        for row in osv.query(inventory, fetch=fetch, errors=errors, on_incident=early_incident):
            groups["osv", row["ecosystem"], row["package"], row["version"]].append(row)
    except (TypeError, AttributeError, KeyError, ValueError, OSError) as exc:
        errors.append(f"OSV check failed ({type(exc).__name__})")
    for key, group in sorted(groups.items(), key=lambda item: not any(osv.malicious_id(r) for r in item[1])):
        applicable.extend(group)
        item = _route(engine, outbox, key[0], group, enqueue)
        if item:
            notices.append(item)
    # Recheck existing advisories, including those that became urgent since their original alert.
    priority = {}
    if engine.config.get("feeds", {}).get("kev") is True:
        priority = kev.correlate(engine, outbox, applicable, errors)
    errors = sorted(set(errors))
    if errors:
        notify.emit(engine.home, "feed.failure", {"errors": errors})
        if outbox is not None:
            outbox.notify("feed.failure", "Security advisory check incomplete", ", ".join(errors),
                          severity="warning", dedupe="feed.failure")
    summary = {"ts": engine.clock(), "new_advisories": sum(len(n["ids"]) for n in notices),
               "notices": notices, "errors": errors, "kev": priority}
    engine.store.put("feed_last", summary)
    if notices:
        engine.store.put("security_last", notices[:12])
    return summary
