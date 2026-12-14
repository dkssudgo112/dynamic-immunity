"""Durable local outcome measurements. Keep independent denominators for real and test work."""
from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

DAY = 86400
SOURCES = ("operator", "runtime", "loopback", "replay")
KINDS = ("normal", "restricted", "incident", "action", "update", "rollback", "recovery", "false_positive",
         "rule", "research", "notice", "approval")
FAMILIES = ("unknown", "ordinary", "witness", "frontier", "authored", "vulnerability", "malicious-package",
            "vendor", "asset", "manual", "server", "agent", "host", "enterprise")


def _number(x: Any) -> bool:
    return type(x) in (int, float) and 0 <= x <= 1e12 and math.isfinite(x)


def record(engine, source: str, kind: str, key: str, verdict: str, *, seconds: float | None = None,
           family: str = "unknown", ts: float | None = None) -> bool:
    """One immutable measurement per source, category and stable ID, including across restarts."""
    now = engine.clock()
    ts = now if ts is None else ts
    if (source not in SOURCES or kind not in KINDS or family not in FAMILIES
            or verdict not in ("ok", "failed", "unknown") or not isinstance(key, str)
            or not key.strip() or len(key) > 512 or not _number(ts) or ts > now
            or (seconds is not None and not _number(seconds))):
        raise ValueError("invalid outcome")
    identity = hashlib.sha256(json.dumps([source, kind, key]).encode()).hexdigest()
    return bool(engine.store._run(
        "INSERT OR IGNORE INTO defense_outcomes(identity,ts,source,kind,verdict,seconds,family) "
        "VALUES (?,?,?,?,?,?,?)", (identity, ts, source, kind, verdict, seconds, family)).rowcount)


def ingest(engine, rows: list[dict[str, Any]]) -> int:
    """Explicitly labelled outcomes from a local operator. No implicit classification from HTTP codes."""
    if not isinstance(rows, list) or not 1 <= len(rows) <= 10000:
        raise ValueError("expected 1 to 10000 labelled results")
    count = 0
    with engine.store.atomic():
        for row in rows:
            if (not isinstance(row, dict) or set(row) - {"id", "kind", "verdict", "ts", "seconds"}
                    or row.get("kind") not in ("normal", "restricted", "recovery", "action")
                    or not _number(row.get("ts")) or row["ts"] < engine.clock() - DAY * 366):
                raise ValueError("invalid operator measurement")
            count += record(engine, "operator", row["kind"], row.get("id"), row.get("verdict"),
                            ts=row["ts"], seconds=row.get("seconds"))
    return count


def _aggregate(engine, days: int, source: str | None = None, daily: bool = False):
    if type(days) is not int or not 1 <= days <= 366 or source is not None and source not in SOURCES:
        raise ValueError("invalid measurement window")
    end = engine.clock()
    start = max(0, end - days * DAY)
    query = ("SELECT source, kind, count(*) AS n, sum(verdict='ok') AS ok, sum(verdict='failed') AS failed,"
             "count(seconds) AS timed, avg(seconds) AS mean, max(seconds) AS worst, "
             + ("CAST(ts/86400 AS INTEGER)" if daily else "0") + " AS bucket "
             "FROM defense_outcomes WHERE ts BETWEEN ? AND ? ")
    params = [start, end]
    if source:
        query += "AND source=? "
        params.append(source)
    data = engine.store._all(query + "GROUP BY source, kind, bucket ORDER BY bucket, source, kind", params)
    output = {}
    for row in data:
        known = row["ok"] + row["failed"]
        group = output
        if daily:
            date = datetime.fromtimestamp(row["bucket"] * DAY, timezone.utc).date().isoformat()
            group = output.setdefault(date, {})
        group.setdefault(row["source"], {})[row["kind"]] = {
            "ok": row["ok"], "failed": row["failed"], "unknown": row["n"] - known,
            "timed": row["timed"], "mean_seconds": row["mean"], "max_seconds": row["worst"],
            "rate": (row["failed" if row["kind"] == "restricted" else "ok"] / known if known else None)}
    return output


def report(engine, days: int = 30, source: str | None = None, *, daily: bool = False) -> dict[str, Any]:
    summary = _aggregate(engine, days, source)
    rates = {}
    for name, totals in summary.items():
        rates[name] = {metric: totals.get(kind, {}).get(field) for metric, kind, field in (
            ("normal_success", "normal", "rate"), ("miss_rate", "restricted", "rate"),
            ("mean_response_seconds", "action", "mean_seconds"), ("recovery_success", "recovery", "rate"))}
    result = {"days": days, "totals": summary, "rates": rates}
    if daily:
        result["daily_utc"] = _aggregate(engine, days, source, daily=True)
    return result


def continuity(store, start, end, source=None):
    """Evidence span and gaps within a fixed window. A gap need not mean service downtime."""
    if (not _number(start) or not _number(end) or not 0 < end - start <= 366 * DAY
            or source is not None and source not in SOURCES):
        raise ValueError("invalid continuity window")
    sql = """WITH ordered AS (
        SELECT source,kind,ts,verdict,ts-lag(ts) OVER (PARTITION BY source,kind ORDER BY ts) gap
        FROM defense_outcomes WHERE ts>=? AND ts<?"""
    params = [start, end]
    if source is not None:
        sql += " AND source=?"
        params.append(source)
    rows = store._all(sql + """)
        SELECT source,kind,count(*) n,sum(verdict='ok') healthy,sum(verdict='failed') failed,
               min(ts) first,max(ts) last,max(gap) largest,count(distinct CAST((ts-?)/3600 AS INTEGER)) hours
        FROM ordered GROUP BY source,kind ORDER BY source,kind""", [*params, start])
    groups = {}
    for row in rows:
        n, ok, failed = row["n"], row["healthy"], row["failed"]
        unknown = n - ok - failed
        groups.setdefault(row["source"], {})[row["kind"]] = {
            "samples": n, "ok": ok, "failed": failed, "unknown": unknown,
            "span_seconds": round(row["last"] - row["first"], 3),
            "hours_with_evidence": row["hours"], "first_delay_seconds": round(row["first"] - start, 3),
            "last_age_seconds": round(end - row["last"], 3),
            "largest_internal_gap_seconds": round(row["largest"], 3) if row["largest"] is not None else None,
            "failure_rate_bounds": [failed/n, (failed + unknown)/n]}
    return {"window_seconds": end - start, "sources": groups}


def prune(engine) -> None:
    engine.store._run("DELETE FROM defense_outcomes WHERE ts < ?", (engine.clock() - 366 * DAY,))


def experience(engine) -> dict[str, Any]:
    """Bounded feedback for the next study. The classroom and loopback service never label production."""
    rows = engine.store._all(
        "SELECT kind, family, verdict, count(*) AS n FROM defense_outcomes "
        "WHERE ts BETWEEN ? AND ? AND source IN ('runtime','operator') GROUP BY kind, family, verdict",
        (engine.clock() - 90 * DAY, engine.clock()))
    counters = defaultdict(int)
    for row in rows:
        if row["verdict"] != "unknown":
            counters[row["kind"] + "_" + row["verdict"]] += row["n"]
    return dict(counters)
