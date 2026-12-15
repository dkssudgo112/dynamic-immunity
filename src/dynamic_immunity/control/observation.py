"""Bounded, strictly earlier context. Model programs receive counts only, never identities."""

from __future__ import annotations

import json

from .. import memory
from .long_cases import DAY, HORIZON, LIMIT
from .model import PRESENCE, WINDOW, require

KINDS = ("identity", "device", "mail", "file", "network", "process", "service")
FIELDS = (
    "identified",
    "evidence",
    "kinds",
    *KINDS,
    "actor_5m",
    "actor_1h",
    "actor_1d",
    "actor_14d",
    "actor_sources",
    "actor_repeats",
    "actor_gap",
    "different_gap",
    "source_5m",
    "source_1h",
    "source_1d",
    "source_14d",
    "source_actors",
    "source_gap",
    "shared_recent",
)
VOTE_FIELDS = (
    "category_normal", "category_incident", "fact_normal", "fact_incident",
    "last_review_gap", "review_span",
)
# The final bit belongs to the evaluator. It is never a model input.
REVIEW_FIELDS = VOTE_FIELDS + ("fact_followup",)
MAX = 255
TRACE_DEPTH = 12
TRACE_FIELDS = tuple(f"{name}_age_{n + 1}" for name in ("actor", "fact") for n in range(TRACE_DEPTH))
SETTINGS = "observer_settings"
ACTIVE = "observer_active"
STUDY = "observer_study"
MAX_CASES = 30000


def trace_ages(now, actors, sources):
    """Two newest-first streams. Zero marks an absent event, never a concurrent one."""
    out = []
    for stream in (actors, sources):
        ages = []
        for stamp, _ in stream:
            if now - HORIZON <= stamp < now:
                ages.append(min(MAX, now - stamp))
                if len(ages) == TRACE_DEPTH:
                    break
        out.extend(ages + [0] * (TRACE_DEPTH - len(ages)))
    return tuple(out)


def context(now, actor, signal, evidence, actors, sources):
    """Inputs are (timestamp, different key) pairs, newest first. Ignore simultaneous evidence."""

    def history(stream):
        out = []
        for ts, other in stream:
            if ts < now - HORIZON:
                break
            if ts < now:
                out.append((now - ts, other))
                if len(out) == LIMIT:
                    break
        return out

    def volumes(events):
        return [sum(age <= limit for age, _ in events) for limit in (WINDOW, 3600, DAY, HORIZON)]

    def gap(events):
        # Zero denotes no prior history. Positive values encode floor(log2(seconds))+1.
        return events[0][0].bit_length() if events else 0

    user = history(actors) if actor is not None else []
    group = history(sources)
    different = [pair for pair in user if pair[1] != signal]
    counts = [
        int(actor is not None),
        *evidence,
        *volumes(user),
        len({k for _, k in user}),
        len(user) - len(different),
        gap(user),
        gap(different),
        *volumes(group),
        len({k for _, k in group if k is not None}),
        gap(group),
        sum(age <= 3600 and other == actor for age, other in group if actor is not None),
    ]
    if len(counts) != len(FIELDS) or not all(type(n) is int and n >= 0 for n in counts):
        raise ValueError("invalid observation")
    return tuple(min(n, MAX) for n in counts)


def owner(store):
    binding = store.get("control_owner")
    require(binding and binding[1] == "central", "bind a central collection home first")
    return binding[0]


def review_counts(ts, fact, prior):
    """Summarize other principals' completed reviews, newest first.

    Each principal contributes at most one vote per scope. A normal
    judgement cannot cancel an incident in the same window.
    """
    category, exact = {}, {}
    newest = oldest = None
    for actor, signal, incident, reviewed in prior:
        category[actor] = category.get(actor, False) or incident
        if signal == fact:
            exact[actor] = exact.get(actor, False) or incident
        if newest is None:
            newest = reviewed
        oldest = reviewed
    if newest is None:
        return (0,) * len(VOTE_FIELDS)
    cat_hits, exact_hits = sum(category.values()), sum(exact.values())
    return (
        len(category) - cat_hits, cat_hits, len(exact) - exact_hits, exact_hits,
        max(1, int(ts - newest)).bit_length(), int(newest - oldest).bit_length(),
    )


def followup(fact, prior):
    """A different subject must be observed strictly after a first verdict.

    Completion order may differ from event order. The two earliest distinct
    subjects suffice to find the first verdict outside any one subject.
    """
    earliest, latest = {}, {}
    for actor, signal, incident, reviewed, observed in prior:
        if signal != fact:
            continue
        if incident:
            return 0
        earliest[actor] = min(reviewed, earliest.get(actor, reviewed))
        latest[actor] = max(observed, latest.get(actor, observed))
    if len(earliest) < 2:
        return 0
    first, other = sorted(earliest, key=earliest.get)[:2]
    return int(any(start > earliest[other if actor == first else first] for actor, start in latest.items()))


def prior_reviews(store, tenant, actor, ts, fact, *, now=None, with_followup=False):
    """Use the event clock even for late or replayed source batches."""
    rows = store._all(
        "SELECT actor,fact,label,reviewed_at,ts FROM sensor_cases "
        "WHERE tenant=? AND substr(fact,1,instr(fact,'.')-1)=? "
        "AND reviewed_at>=? AND reviewed_at<? AND ts>=? AND ts<=reviewed_at "
        "AND actor!=? AND label IN ('incident','normal') ORDER BY reviewed_at DESC,id DESC LIMIT ?",
        (tenant, fact.partition(".")[0], ts - HORIZON, min(ts, now) if now is not None else ts,
         ts - HORIZON, actor, LIMIT),
    )
    prior = [(r["actor"], r["fact"], r["label"] == "incident", r["reviewed_at"], r["ts"]) for r in rows]
    votes = review_counts(ts, fact, (r[:4] for r in prior))
    return votes + (followup(fact, prior),) if with_followup else votes


def prepare(store, tenant, now):
    """Check capture permissions once per signed batch. A missing author never stops ingestion."""
    store._run("DELETE FROM sensor_cases WHERE tenant=? AND ts<?", (tenant, now - 90 * DAY))
    if not store.get(SETTINGS, {}).get("enabled"):
        return None
    capacity = MAX_CASES - store._all("SELECT count(*) n FROM sensor_cases WHERE tenant=?", (tenant,))[0]["n"]
    if capacity <= 0:
        store.put("observer_full", int(now))
        return None
    active = store.get(ACTIVE)
    state = {"room": capacity}
    if active:
        from ..immune import observer_model as model

        try:
            require(memory.fingerprint(active["record"]) == active["proof"])
            spec = active["record"]["model"]
            state.update(active=active, sensor=model.Predictor(spec))
        except (ValueError, KeyError, TypeError, IndexError):
            store.put("observer_invalid", int(now))
    return state


def shape(event):
    domain = event["fact"].split(".", 1)[0]
    kinds = [
        int(bool(event["actor"])),
        int(bool(event["asset"])),
        0,
        0,
        int(domain == "network"),
        int(domain == "host"),
        int(domain not in ("network", "host")),
    ]
    return [sum(kinds) + int(bool(event["session"])), sum(kinds), *kinds]


def capture(store, state, event, now):
    """Summarize a verified central signal without extending the control window."""
    actor, tenant, ts, fact = event["actor"], event["tenant"], event["time"], event["fact"]
    if not actor or fact in PRESENCE or not now - HORIZON <= ts <= now or not state["room"]:
        return

    def recent(column, other, value):
        return [
            (r["ts"], r[other])
            for r in store._all(
                f"SELECT ts,{other} FROM historical_signals WHERE tenant=? AND {column}=? AND ts<? AND ts>=? "
                "ORDER BY ts DESC,id LIMIT ?",
                (tenant, value, ts, ts - HORIZON, LIMIT),
            )
        ]

    actors, sources = recent("actor", "fact", actor), recent("fact", "actor", fact)
    raw = context(ts, actor, fact, shape(event), actors, sources)
    # Persist the exact evidence available for this decision. Later reviews
    # must not change training inputs, including after a restart.
    raw += prior_reviews(store, tenant, actor, ts, fact, now=now, with_followup=True)
    raw += trace_ages(ts, actors, sources)
    decision = None
    if state.get("active"):
        active = state["active"]
        record = active["record"]
        try:
            value = state["sensor"](fact.partition(".")[0], fact, raw,
                                    trace_error=lambda: store.put("observer_invalid", int(now)))
            decision = json.dumps({"model": active["proof"], "score": value, "cut": record["cut"],
                                   "review": value >= record["cut"]})
        except (KeyError, TypeError, ValueError, ArithmeticError, IndexError):
            store.put("observer_invalid", int(now))
    ok = store._run(
        "INSERT OR IGNORE INTO sensor_cases(id,tenant,actor,ts,fact,counts,decision) VALUES(?,?,?,?,?,?,?)",
        (event["id"], tenant, actor, ts, fact, json.dumps(raw), decision),
    )
    state["room"] -= ok.rowcount


def cases(store, now, limit=50, *, open_only=False):
    tenant = owner(store)
    require(1 <= limit <= 500)
    return [
        {
            "id": r["id"],
            "ts": r["ts"],
            "fact": r["fact"],
            "label": r["label"],
            "counts": dict(zip(FIELDS + REVIEW_FIELDS + TRACE_FIELDS, json.loads(r["counts"]))),
            "advisory": json.loads(r["decision"]) if r["decision"] else None,
        }
        for r in store._all(
            "SELECT * FROM sensor_cases WHERE tenant=? AND ts>=? AND (?=0 OR label='') ORDER BY ts DESC,id LIMIT ?",
            (tenant, now - 90 * DAY, int(open_only), limit),
        )
    ]


def label(store, now, case, verdict):
    require(verdict in ("incident", "normal"))
    require(
        store._run(
            "UPDATE sensor_cases SET label=?, reviewed_at=? WHERE id=? AND tenant=? AND label='' "
            "AND ts BETWEEN ? AND ?",
            (verdict, now, case, owner(store), now - 90 * DAY, now),
        ).rowcount
        == 1,
        "unknown or reviewed signal",
    )
    return {"id": case, "label": verdict}
