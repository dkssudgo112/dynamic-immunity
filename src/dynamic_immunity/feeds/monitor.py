"""Route trusted inventory matches to every notice channel, without waiting for a model."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import defaultdict
from typing import Any, Callable

from .. import notify
from ..engine import Engine
from ..ops import update
from . import nginx, osv


def _id(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _plan(engine: Engine, source: str, ecosystem: str, package: str) -> str:
    # An explicit, exact binding. A package supplied by OSV cannot request an nginx update.
    expected = {"source": source, "ecosystem": ecosystem, "package": package}
    plans = [name for name, record in update.registered(engine).items()
             if isinstance(record, dict) and record.get("watch") == expected]
    return plans[0] if len(plans) == 1 else ""


def _route(engine: Engine, outbox: Any, source: str, group: list[dict[str, Any]],
           enqueue: Callable[[dict[str, Any]], None] | None) -> dict[str, Any] | None:
    first = group[0]
    eco, package, version = first["ecosystem"], first["package"], first["version"]
    plan = _plan(engine, source, eco, package)
    binding = _id(update.registered(engine).get(plan)) if plan else ""
    # Advisory prose, URLs and model output cannot choose a program or its arguments.
    uri = nginx.URL if source == "nginx" else "https://osv.dev/"
    key = (source, eco, package, version)
    with engine.store.atomic():
        fresh = []
        for entry in group:
            inserted = engine.store.save_advisory(entry)
            if inserted and enqueue is not None and source == "osv":
                enqueue(entry)
            event = "advisory-notice:" + _id([key, entry["id"], entry.get("fixed", ""), plan, binding])
            if outbox is not None and not engine.store._run(
                    "INSERT OR IGNORE INTO kv (key, value) VALUES (?, 'true')", (event,)).rowcount:
                continue
            if inserted or outbox is not None:
                fresh.append(entry)
        if not fresh:
            return None
        ids = sorted({item["id"] for item in fresh})
        fixed = sorted({item.get("fixed", "") for item in group if item.get("fixed")})
        urgent = source == "nginx" or any(str(a.get("severity", "")).upper() in
                                         ("CRITICAL", "HIGH", "IMPORTANT") for a in fresh)
        report = {"source": source, "package": package, "version": version, "ids": ids, "fixed": fixed,
                  "severity": "critical" if urgent else "warning", "url": uri}
        reason = (f"{package} {version} · {len(ids)} new advisory IDs: {', '.join(ids[:10])}. "
                  f"Published fixes: {', '.join(fixed)[:240] or 'not specified'}. {uri}")
        if plan and fixed and outbox is not None:
            evidence = {"source": uri, "package": package, "ecosystem": eco, "version": version,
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
            outbox.notify("security.advisory", f"{subject} for {package} {version}", status,
                          severity=report["severity"], untrusted=reason,
                          fields={"source": uri, "advisories": len(ids), "approval": report.get("approval", "")})
    notify.emit(engine.home, "security.advisory", report)
    return report


def scan(engine: Engine, outbox: Any, *, packages: list[dict[str, str]] | None = None,
         enqueue: Callable[[dict[str, Any]], None] | None = None, fetch: osv.Fetch | None = None,
         nginx_fetch: Callable[[], str] | None = None, flush: Callable[[], None] | None = None) -> dict[str, Any]:
    errors: list[str] = []
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    settings = engine.config.get("feeds", {}).get("nginx")
    notices = []
    if settings:
        try:
            matches = nginx.check(settings, nginx_fetch)
        except (ValueError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            errors.append(f"nginx check failed ({type(exc).__name__})")
        else:
            for actionable in (True, False):
                batch = [item for item in matches if bool(item["fixed"]) == actionable]
                if not batch:
                    continue
                notice = _route(engine, outbox, "nginx", batch, None)
                if notice:
                    notices.append(notice)
                    if flush:
                        flush()
    try:
        inventory = osv.configured(engine) if packages is None else packages
        for row in osv.query(inventory, fetch=fetch, errors=errors):
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", row["id"]):
                errors.append("OSV invalid identifier")
                continue
            groups["osv", row["ecosystem"], row["package"], row["version"]].append(row)
    except (TypeError, AttributeError, KeyError, ValueError, OSError) as exc:
        errors.append(f"OSV check failed ({type(exc).__name__})")
    for key, group in groups.items():
        item = _route(engine, outbox, key[0], group, enqueue)
        if item:
            notices.append(item)
    errors = sorted(set(errors))
    if errors:
        notify.emit(engine.home, "feed.failure", {"errors": errors})
        if outbox is not None:
            outbox.notify("feed.failure", "Security advisory check incomplete", ", ".join(errors),
                          severity="warning", dedupe="feed.failure")
    summary = {"ts": engine.clock(), "new_advisories": sum(len(n["ids"]) for n in notices),
               "notices": notices, "errors": errors}
    engine.store.put("feed_last", summary)
    if notices:
        engine.store.put("security_last", notices[:12])
    return summary
