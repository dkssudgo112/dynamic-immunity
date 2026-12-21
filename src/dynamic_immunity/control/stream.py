"""Authenticated ingestion, bounded correlation windows and durable labelled cases."""
from __future__ import annotations

import json
from collections import defaultdict

from . import long_cases
from .adapters import validate_ingress, verify
from .model import PRESENCE, SUBJECTS, WINDOW, canonical, digest, name, require

SCHEMA = (
    *long_cases.SCHEMA,
    """CREATE TABLE IF NOT EXISTS control_events(
       id TEXT PRIMARY KEY, tenant TEXT NOT NULL, ts INTEGER NOT NULL,
       actor TEXT NOT NULL, session TEXT NOT NULL, asset TEXT NOT NULL,
       data TEXT NOT NULL, processed INTEGER NOT NULL DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS control_pending ON control_events(processed,ts)",
    "CREATE INDEX IF NOT EXISTS control_time ON control_events(tenant,ts)",
    *(f"CREATE INDEX IF NOT EXISTS control_{key} ON control_events(tenant,{key},ts)" for key in SUBJECTS),
    """CREATE TABLE IF NOT EXISTS control_cases(
       id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL,
       opened INTEGER NOT NULL, updated INTEGER NOT NULL, data TEXT NOT NULL, label TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS control_owner ON control_cases(tenant,subject,updated)",
)


def setup(store):
    for statement in SCHEMA:
        store._run(statement)


def bind(store, config):
    """Never allow the central worker and an execution site to share an evidence store."""
    owner = [name(config["tenant"]), name(config["audience"])]
    with store.atomic():
        current = store.get("control_owner")
        require(current is None or current == owner, "use a separate home for each tenant and destination")
        if not current:
            store.put("control_owner", owner)
    setup(store)


def accept(store, config, frames, now):
    """Check the entire batch before appending. Nothing in the message picks a credential or action."""
    require(isinstance(frames, list) and 1 <= len(frames) <= 256, "invalid batch size")
    validate_ingress(config)
    bind(store, config)
    events = [verify(config, frame, now) for frame in frames]
    added = 0
    with store.atomic():
        for e in events:
            row = store._run("INSERT OR IGNORE INTO control_events(id,tenant,ts,actor,session,asset,data) "
                             "VALUES(?,?,?,?,?,?,?)", (e["id"], e["tenant"], e["time"], e["actor"],
                                                       e["session"], e["asset"], canonical(e).decode()))
            added += row.rowcount
    return {"accepted": added, "duplicates": len(events) - added}


def link(window, pivot):
    """Link only to attested identities. A shared workstation alone cannot join two users."""
    valid = [v for v in window if v["tenant"] == pivot["tenant"]]
    holders = defaultdict(set)
    for event in valid:
        for field in ("session", "asset"):
            if event[field] and event["actor"]:
                holders[field, event[field]].add(event["actor"])
    actor = pivot["actor"]
    if not actor:
        candidates = set().union(*(holders[k, pivot[k]] for k in ("session", "asset") if pivot[k]))
        if len(candidates) == 1:
            actor = next(iter(candidates))
    if actor:
        direct = [v for v in valid if v["actor"] == actor]
        linked = [v for v in valid if not v["actor"] and any(
            v[k] and holders[k, v[k]] == {actor} for k in ("session", "asset"))
            and all(not holders[k, v[k]] or holders[k, v[k]] == {actor} for k in ("session", "asset"))]
        return actor, direct + linked
    if pivot["session"] and not holders["session", pivot["session"]]:
        return pivot["session"], [v for v in valid if v["session"] == pivot["session"] and not v["actor"]]
    if pivot["asset"] and not holders["asset", pivot["asset"]]:
        return pivot["asset"], [v for v in valid if v["asset"] == pivot["asset"] and not v["actor"]]
    return "", []


def correlated(store, pivot, now):
    """Fetch only records that may link to the incoming event. Refuse truncated identity evidence."""
    tenant = pivot["tenant"]
    seen = {}
    visited = set()

    def fetch(field, value):
        if not value or (field, value) in visited:
            return
        visited.add((field, value))
        require(len(visited) <= 32, "too many linked subjects")
        rows = store._all(f"SELECT id,data FROM control_events WHERE tenant=? AND {field}=? AND ts>? "
                          "AND ts<=? ORDER BY ts DESC LIMIT 257", (tenant, value, now - WINDOW, now))
        for row in rows:
            seen[row["id"]] = json.loads(row["data"])
        require(len(seen) <= 256, "correlation limit")

    for field in SUBJECTS:
        fetch(field, pivot[field])
    actor, _ = link(list(seen.values()), pivot)
    if actor:
        fetch("actor", actor)
        for event in list(seen.values()):
            if event["actor"] == actor:
                for field in ("session", "asset"):
                    fetch(field, event[field])
    return link(list(seen.values()), pivot)


def evidence(events, clause):
    """Return exact witnesses from independent zones. Repetition cannot establish independence."""
    wanted = set(clause)
    matches = [v for v in events if v["fact"] in wanted]
    if ({v["fact"] for v in matches} != wanted or len({v["zone"] for v in matches}) < 2
            or len({v["fact"].partition(".")[0] for v in matches}) < 2):
        return []
    return matches


def process(store, tenant, now, consume=None, limit=256, *, history_days=14):
    """Drain once. Callback runs inside the same local transaction as the cursor advance."""
    changed, reviews = [], []
    with store.atomic():
        central = consume is None and store.get("control_owner") == [tenant, "central"]
        if central:
            long_cases.expire(store, now, history_days)
            from . import observation

            sensor = observation.prepare(store, tenant, now)
        pending = store._all(
            "SELECT data FROM control_events WHERE tenant=? AND processed=0 AND ts<=? ORDER BY ts,id LIMIT ?",
            (tenant, now, limit),
        )
        for row in pending:
            pivot = json.loads(row["data"])
            store._run("UPDATE control_events SET processed=1 WHERE id=?", (pivot["id"],))
            if central:
                candidate = long_cases.observe(store, pivot, now, history_days)
                if candidate:
                    reviews.append(candidate)
                if sensor:
                    observation.capture(store,sensor,pivot,now)
            if pivot["time"] <= now - WINDOW:
                continue
            try:
                subject, linked = correlated(store, pivot, now)
            except ValueError:
                store.put("control_overflow", int(now))
                continue
            if not subject or not linked or not any(v["id"] == pivot["id"] for v in linked):
                continue
            if consume is not None:
                consume(pivot, linked)
                continue
            facts = sorted({v["fact"] for v in linked})
            if not set(facts) - set(PRESENCE) or not evidence(linked, facts):
                continue
            first = min(v["time"] for v in linked)
            last = max(v["time"] for v in linked)
            previous = store._all("SELECT id,opened,data,label FROM control_cases WHERE tenant=? AND subject=? "
                                  "AND updated>=? AND opened>? ORDER BY updated DESC LIMIT 1",
                                  (tenant, subject, first, now - WINDOW))
            # Labelled evidence is immutable. Never add new events to a past adjudication.
            if previous and previous[0]["label"]:
                continue
            identifier = previous[0]["id"] if previous else digest([tenant, subject, pivot["id"]])
            details = {"facts": facts, "events": sorted(v["id"] for v in linked),
                       "zones": sorted({v["zone"] for v in linked}), "detected": int(now)}
            if previous:
                prior = json.loads(previous[0]["data"])
                details["detected"] = prior["detected"]
            store._run("INSERT INTO control_cases(id,tenant,subject,opened,updated,data) VALUES(?,?,?,?,?,?) "
                       "ON CONFLICT(id) DO UPDATE SET opened=min(opened,excluded.opened),updated=excluded.updated,"
                       "data=excluded.data WHERE label=''",
                       (identifier, tenant, subject, first, last, canonical(details).decode()))
            if identifier not in changed:
                changed.append(identifier)
        store._run("DELETE FROM control_events WHERE ts<=?", (now - 2 * WINDOW,))
        store._run("DELETE FROM control_cases WHERE updated<?", (now - 90 * 86400,))
    result = {"processed": len(pending), "cases": changed}
    if reviews:
        result["long_cases"] = reviews
    return result


def cases(store, tenant, limit=50):
    result = []
    for r in store._all("SELECT * FROM control_cases WHERE tenant=? ORDER BY updated DESC,id LIMIT ?",
                        (name(tenant), limit)):
        detail = json.loads(r["data"])
        result.append({"id": r["id"], "opened": r["opened"], "last": r["updated"], "label": r["label"],
                       "facts": detail["facts"], "zones": len(detail["zones"]), "events": len(detail["events"]),
                       "seconds_to_detection": detail["detected"] - r["opened"]})
    return result


def label(store, tenant, case_id, verdict):
    require(verdict in ("normal", "incident"), "invalid case label")
    require(store._run("UPDATE control_cases SET label=? WHERE tenant=? AND id=? AND label=''",
                       (verdict, tenant, case_id)).rowcount == 1, "unknown or already labelled case")


def examples(store, tenant):
    """One recent adjudication per principal. A later holdout cannot share a training principal."""
    owners = set()
    result = []
    for r in store._all("SELECT * FROM control_cases WHERE tenant=? AND label!='' ORDER BY updated DESC,id LIMIT 512",
                        (tenant,)):
        if r["subject"] in owners:
            continue
        owners.add(r["subject"])
        result.append({"id": r["id"], "owner": r["subject"], "facts": json.loads(r["data"])["facts"],
                       "label": r["label"], "time": r["updated"]})
    return list(reversed(result[:80]))
