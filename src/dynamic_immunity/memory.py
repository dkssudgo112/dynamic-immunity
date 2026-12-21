"""Per-home recovery cursors and compact history. Neither grants authority.

The caller owns the transaction that also commits the work. Only locally
derived identifiers, status codes and measurements belong in this journal.
Keep raw evidence, executable programs and trust decisions in their own stores.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

KINDS = ("sensor", "incident", "rule", "feed", "experiment", "research", "drill", "arena", "dream", "hypothesis",
         "benchmark", "signal")
RETENTION = 366 * 86400
MAX_ROWS = 10000  # per kind: noisy sensors cannot evict research history


def fingerprint(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def rule_ref(identifier: str) -> str:
    """Expose generated IDs. Treat arbitrary imported identifiers as untrusted text."""
    return identifier if re.fullmatch(r"ab-[0-9a-f]{10}", identifier) else fingerprint(identifier)


def source(store, kind: str, subject: str) -> dict:
    rows = store._all("SELECT * FROM memory_sources WHERE kind=? AND subject=?", (kind, subject))
    if not rows:
        return {"revision": 0, "cursor": {}, "last_ok": None}
    row = dict(rows[0])
    row["cursor"] = json.loads(row["cursor"])
    return row


def advance(engine, kind: str, subject: str, prior: dict, status: str, cursor: dict, *, complete: bool) -> bool:
    """Claim one revision before applying effects. A competing reader must discard its batch."""
    now = engine.clock()
    values = (now, now if complete else prior["last_ok"], status, json.dumps(cursor), kind, subject)
    if not prior["revision"]:
        sql = ("INSERT OR IGNORE INTO memory_sources(checked,last_ok,status,cursor,kind,subject,revision)"
               " VALUES (?,?,?,?,?,?,1)")
    else:
        sql = ("UPDATE memory_sources SET checked=?,last_ok=?,status=?,cursor=?,revision=revision+1 "
               "WHERE kind=? AND subject=? AND revision=?")
        values += (prior["revision"],)
    return bool(engine.store._run(sql, values).rowcount)


def record(engine, kind: str, subject: str, result: str, **metrics: Any) -> None:
    store = engine.store
    seq = store._run("INSERT INTO memory_journal(ts,kind,subject,result,metrics) VALUES(?,?,?,?,?)",
                     (engine.clock(), kind, subject, result, json.dumps(metrics, separators=(",", ":")))).lastrowid
    if kind == "research":
        from . import knowledge
        knowledge.record(engine, knowledge.research, subject, result, metrics)
    if seq % 256 == 0:
        prune(engine)


def prune(engine) -> None:
    store = engine.store
    store._run("DELETE FROM memory_journal WHERE ts<?", (engine.clock() - RETENTION,))
    store._run("DELETE FROM hypotheses WHERE due IS NULL AND created<?", (engine.clock() - 730 * 86400,))
    for kind in KINDS:
        store._run("DELETE FROM memory_journal WHERE kind=? AND seq <= "
                   "(SELECT seq FROM memory_journal WHERE kind=? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
                   (kind, kind, MAX_ROWS))


def prior_failure(engine, original: str, dataset: str, attempt: str) -> str | None:
    """Keep failed exams sealed. New operator examples may resolve training ambiguity."""
    rows = engine.store._all(
        "SELECT result FROM memory_journal WHERE kind='experiment' AND ts>=? AND "
        "((subject=? AND result='failed_holdout') OR "
        "(subject IN (?,?) AND result IN ('no_winner','ambiguous'))) ORDER BY seq DESC LIMIT 1",
        (engine.clock() - RETENTION, original, dataset, attempt))
    return rows[0]["result"] if rows else None


def report(store, *, kind: str | None = None, subject: str | None = None, before: int | None = None,
           limit: int = 30) -> dict:
    """Read a bounded page without opening an engine, replaying inputs or running a model."""
    if not 1 <= limit <= 200:
        raise ValueError("limit must be between 1 and 200")
    where, args = ["1"], []
    for column, value in (("kind", kind), ("subject", subject)):
        if value:
            where.append(column + "=?")
            args.append(value)
    condition = " AND ".join(where)
    sources = []
    for raw in store._all("SELECT * FROM memory_sources WHERE " + condition + " ORDER BY checked DESC LIMIT ?",
                          (*args, limit)):
        row = dict(raw)
        cursor = json.loads(row.pop("cursor"))
        row["progress"] = {k: v for k, v in cursor.items() if k in (
            "offset", "backlog", "total", "historical", "gaps", "inventory", "matched", "detail_offset",
            "errors", "notices", "details", "snapshot", "version", "day")}
        sources.append(row)
    totals = {r["kind"]: r["n"] for r in store._all(
        "SELECT kind,count(*) AS n FROM memory_journal WHERE " + condition + " GROUP BY kind", args)}
    if before is not None:
        condition += " AND seq<?"
        args.append(before)
    rows = store._all("SELECT * FROM memory_journal WHERE " + condition + " ORDER BY seq DESC LIMIT ?",
                      (*args, limit + 1))
    entries = [dict(r, metrics=json.loads(r["metrics"])) for r in rows[:limit]]
    return {"sources": sources, "counts": totals, "entries": entries,
            "next_before": entries[-1]["seq"] if len(rows) > limit else None}
