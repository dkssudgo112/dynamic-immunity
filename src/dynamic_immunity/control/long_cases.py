"""Long-horizon incident review. Never used to issue an enforcement decision."""

from __future__ import annotations

import json
from bisect import bisect_left
from collections import defaultdict

from .model import PRESENCE, WINDOW, canonical, digest, name, require

DAY = 86400
HORIZON = 14 * DAY
PERIODS = (30, 90, 180, 365)
LIMIT = 64


def horizon(days):
    require(type(days) is int and days in (14, *PERIODS), "unsupported history period")
    return days * DAY


def features(kind, seconds, count, context):
    """Discretise time and ambiguity. No subject ID enters the estimator."""
    return (
        kind,
        bisect_left((WINDOW, 3600, DAY - 1, 3 * DAY, 7 * DAY), seconds),
        min(3, count.bit_length() - 1),
        context,
    )


class Profile:
    """Empirical association frequency with backoff for sparse local judgements."""

    def __init__(self):
        self.counts = defaultdict(lambda: [0, 0])

    def observe(self, key, positive):
        for width in (4, 3, 2, 1):
            cell = self.counts[key[:width]]
            cell[0] += int(positive)
            cell[1] += 1

    def estimate(self, key):
        for width in (4, 3, 2, 1):
            n, total = self.counts.get(key[:width], (0, 0))
            if total >= 12:
                return (n + 1) / (total + 2), total
        return 0, 0


SCHEMA = (
    """CREATE TABLE IF NOT EXISTS historical_signals(
       id TEXT PRIMARY KEY, tenant TEXT NOT NULL, actor TEXT NOT NULL, ts INTEGER NOT NULL,
       fact TEXT NOT NULL, zone TEXT NOT NULL, source TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS historical_actor ON historical_signals(tenant,actor,ts)",
    "CREATE INDEX IF NOT EXISTS historical_fact ON historical_signals(tenant,fact,ts)",
    "CREATE INDEX IF NOT EXISTS historical_age ON historical_signals(ts)",
    """CREATE TABLE IF NOT EXISTS historical_cases(
       id TEXT PRIMARY KEY, tenant TEXT NOT NULL, actor TEXT NOT NULL, opened INTEGER NOT NULL,
       updated INTEGER NOT NULL, data TEXT NOT NULL, label TEXT NOT NULL DEFAULT '')""",
    "CREATE INDEX IF NOT EXISTS historical_recent ON historical_cases(tenant,updated)",
    "CREATE INDEX IF NOT EXISTS historical_expiry ON historical_cases(updated)",
)


def expire(store, now, days=14):
    age = horizon(days)
    store._run("DELETE FROM historical_signals WHERE ts<?", (now - age,))
    store._run("DELETE FROM historical_cases WHERE updated<?", (now - max(age, 90 * DAY),))


def prior(store, tenant, actor):
    model = Triage()
    seen = {actor}
    for item in store._all(
        "SELECT actor,label,data FROM historical_cases WHERE tenant=? AND label!='' "
        "ORDER BY updated DESC,id LIMIT 512",
        (tenant,),
    ):
        if item["actor"] not in seen:
            detail = json.loads(item["data"])
            first, last = (detail["timeline"][i] for i in detail["pair"])
            if last["ts"] - first["ts"] > HORIZON:
                continue
            seen.add(item["actor"])
            model.learn(keys(model, first, last), item["label"] == "incident")
    return model


def keys(model, first, last):
    return model.keys(
        last["fact"].partition(".")[0], last["fact"], first["fact"], last["ts"] - first["ts"], "actor"
    )


def observe(store, event, now, days=14):
    """Only for authenticated central evidence. Bound both sides of out-of-order arrivals."""
    actor, tenant, at = event["actor"], event["tenant"], event["time"]
    age = horizon(days)
    if not actor or event["fact"] in PRESENCE or not now - age <= at <= now:
        return
    inserted = store._run(
        "INSERT OR IGNORE INTO historical_signals VALUES(?,?,?,?,?,?,?)",
        (event["id"], tenant, actor, at, event["fact"], event["zone"], event["source"]),
    )
    if not inserted.rowcount:
        return
    rows = store._all(
        "SELECT id,ts,fact,zone,source FROM historical_signals WHERE tenant=? AND actor=? "
        "AND ts>=? AND ts<=? AND (ts<? OR ts>?) AND source!=? AND zone!=? ORDER BY ts DESC,id LIMIT ?",
        (tenant, actor, now - age, now, at - WINDOW, at + WINDOW, event["source"], event["zone"], LIMIT + 1),
    )
    if len(rows) > LIMIT:
        store.put("control_overflow", int(now))
        return
    matches = [dict(r) for r in rows if r["fact"].partition(".")[0] != event["fact"].partition(".")[0]]
    if not matches:
        return
    profile = prior(store, tenant, actor)
    current = {k: event[k] for k in ("id", "fact", "source", "zone")}
    current["ts"] = at
    proposals = []
    for row in matches:
        earlier, later = sorted((row, current), key=lambda item: item["ts"])
        key = features("actor", later["ts"] - earlier["ts"], len(matches), earlier["fact"] + "/" + later["fact"])
        rate, n = profile.rate(keys(profile, earlier, later))
        if (later["ts"] - earlier["ts"] > HORIZON or
                profile.cells.get((later["fact"].partition(".")[0], later["fact"]), (0, 0))[1] < 12):
            rate, n = 0, 0
        proposals.append((rate, earlier["ts"] - later["ts"], row["id"], key, n, earlier, later))
    rate, _, _, key, n, first, last = max(proposals)
    identifier = digest(["review", tenant, first["id"], last["id"]])
    # One witness per independent zone and domain. Every event must be tied
    # directly to the pivot. Context cannot bridge identities or extend the window.
    timeline = [first, last]
    domains = {v["fact"].partition(".")[0] for v in timeline}
    zones = {v["zone"] for v in timeline}
    for item in matches:
        domain = item["fact"].partition(".")[0]
        if domain not in domains and item["zone"] not in zones:
            timeline.append(item)
            domains.add(domain)
            zones.add(item["zone"])
            if len(timeline) == 8:
                break
    timeline.sort(key=lambda v: (v["ts"], v["id"]))
    detail = {
        "timeline": timeline,
        "pair": [timeline.index(first), timeline.index(last)],
        "features": key,
        "support": n,
        "estimated_rate": round(rate, 4) if n else None,
    }
    result = store._run(
        "INSERT OR IGNORE INTO historical_cases(id,tenant,actor,opened,updated,data) VALUES(?,?,?,?,?,?)",
        (identifier, tenant, actor, timeline[0]["ts"], timeline[-1]["ts"], canonical(detail).decode()),
    )
    if result.rowcount:
        return identifier


def review(store, tenant, limit=50):
    require(1 <= limit <= 500)
    return [
        {"id": r["id"], "label": r["label"], "span": r["updated"] - r["opened"], **json.loads(r["data"])}
        for r in store._all(
            "SELECT * FROM historical_cases WHERE tenant=? ORDER BY updated DESC,id LIMIT ?", (name(tenant), limit)
        )
    ]


def adjudicate(store, tenant, identifier, verdict):
    require(verdict in {"normal", "incident"})
    require(
        store._run(
            "UPDATE historical_cases SET label=? WHERE tenant=? AND id=? AND label=''",
            (verdict, name(tenant), identifier),
        ).rowcount
        == 1,
        "unknown or already labelled review",
    )
    return {"labelled": identifier, "verdict": verdict}


class Triage:
    """Estimate how often operators confirmed an incident, distinct from linkage accuracy."""

    def __init__(self):
        self.cells = defaultdict(lambda: [0, 0])

    @staticmethod
    def keys(category, signal, previous=None, age=0, kind=""):
        yield ()
        yield (category,)
        yield (category, signal)
        if previous is not None:
            bucket = bisect_left((WINDOW, 3600, DAY - 1, 3 * DAY, 7 * DAY), age)
            yield (category, signal, bucket)
            yield (category, signal, bucket, kind)
            yield (category, signal, bucket, kind, previous)

    def learn(self, keys, incident):
        for key in keys:
            cell = self.cells[key]
            cell[0] += int(incident)
            cell[1] += 1

    def rate(self, keys):
        posterior, support = 0.5, 0
        for key in keys:
            hits, n = self.cells.get(key, (0, 0))
            if n >= 12:
                posterior = (hits + 12 * posterior) / (n + 12)
                support = n
        return posterior, support
