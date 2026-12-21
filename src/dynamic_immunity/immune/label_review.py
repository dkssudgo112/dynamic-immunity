"""Separate model judgements, calibrated research candidates, and operator-confirmed examples."""
from __future__ import annotations

from collections import Counter
import math
import secrets

from ..control.model import digest, require

HORIZON = 90 * 86400
HIGH = .95
CAPACITY = 4000
MINIMUM = 40
SAMPLE_EVERY = 10


def capture(engine, incident, verdict, family):
    """Bind a single model opinion to the exact incident snapshot shown to it."""
    store = engine.store
    value = verdict["confidence"]
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:
        return
    if not family or verdict["verdict"] not in ("attack", "benign", "suspicious"):
        return
    key, now = incident["id"], engine.clock()
    with store.atomic():
        store._run("DELETE FROM case_opinions WHERE created<?", (now-HORIZON,))
        current = store.incident(key)
        if not current or current["events"] != incident["events"] or current["updated"] != incident["updated"]:
            return
        rows = store.incident_events(key, limit=40)
        if len(rows) != incident["events"] or not rows or any(e["drill"] for e in rows):
            return
        evidence = digest([(r["id"], r["payload"]) for r in rows])
        prior = store._all("SELECT evidence,human FROM case_opinions WHERE incident=? AND events=?", (key, len(rows)))
        # Re-running the model cannot replace a human judgement or resample a difficult case.
        if prior:
            return
        if store._all("SELECT COUNT(*) FROM case_opinions")[0][0] >= CAPACITY:
            store.put("opinion_full", now)
            return
        sampled = secrets.randbelow(SAMPLE_EVERY) == 0
        token = digest([key, evidence, verdict, now, family, secrets.token_hex(16)])
        store._run("INSERT INTO case_opinions "
                   "(incident,surface,family,actor,events,evidence,prediction,confidence,sampled,created,proof) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (key, incident["surface"], digest(family), digest(incident["principal"]), len(rows),
                    evidence, verdict["verdict"], value, int(sampled), now, token))


def lower(correct, n):
    """95% Wilson lower bound, conditional on the completed review sample."""
    if not n:
        return 0.
    p, z = correct / n, 1.96
    return (p + z*z/(2*n) - z*math.sqrt((p*(1-p)+z*z/(4*n))/n)) / (1+z*z/n)


def _group(row):
    return row["surface"], row["family"], row["prediction"]


def _eligible(row):
    return row["prediction"] != "suspicious" and row["confidence"] >= HIGH


def classify(rows):
    """One vote per principal per model, surface and class. Never self-calibrate on AI predictions."""
    samples, successes = Counter(), Counter()
    seen = set()
    for row in rows:
        group = _group(row)
        vote = (group, row["actor"])
        if row["human"] in ("attack", "benign") and _eligible(row) and row["sampled"] and vote not in seen:
            seen.add(vote)
            samples[group] += 1
            successes[group] += row["human"] == row["prediction"]
    for row in rows:
        g = _group(row)
        floor = lower(successes[g], samples[g])
        if row["human"]:
            state = "held" if row["human"] == "unsure" else "confirmed"
        elif row["sampled"] and _eligible(row):
            state = "audit"
        elif _eligible(row) and samples[g] >= MINIMUM and floor >= .90:
            state = "candidate"
        else:
            state = "review"
        yield {"id": row["incident"], "model": row["family"][:12], "prediction": row["prediction"],
               "confidence": row["confidence"], "human": row["human"], "proof": row["proof"],
               "state": state, "audited_principals": samples[g], "lower95": round(floor, 4)}


def _recent(engine):
    now = engine.clock()
    rows = engine.store._all(
        "SELECT c.*,i.events AS latest FROM case_opinions c LEFT JOIN incidents i ON c.incident=i.id "
        "WHERE c.created BETWEEN ? AND ? ORDER BY c.created DESC,c.incident LIMIT ?",
        (now-HORIZON, now, CAPACITY))
    return rows


def report(engine, key=None):
    rows = _recent(engine)
    values = [item for item, row in zip(classify(rows), rows) if row["latest"] == row["events"]]
    if key is not None:
        return next((r for r in values if r["id"] == key), None)
    counts = Counter(r["state"] for r in values)
    waiting = [r["id"] for r in reversed(values) if r["state"] in ("audit","review")]
    return {"counts": dict(counts), "pending": waiting[:60], "capacity": len(rows) >= CAPACITY,
            "candidate_only": True, "retention_days": 90}


def experimental_replay(engine, rule, evidence):
    """Unconfirmed opinions are diagnostic only. They cannot count as approval evidence."""
    from .verify import _view
    rows = _recent(engine)
    results = Counter()
    citations = set(evidence)
    for opinion, row in zip(classify(rows), rows):
        if row["events"] != row["latest"] or opinion["state"] != "candidate":
            continue
        if not rule.applies_to(row["surface"]) or results["cases"] >= 128:
            continue
        events = engine.store.incident_events(opinion["id"], limit=40)
        if (not events or any(r["id"] in citations for r in events)
                or digest([(r["id"], r["payload"]) for r in events]) != row["evidence"]):
            continue
        results["cases"] += 1
        if any(rule.matches(_view(r["payload"])) for r in events):
            results["matched_" + opinion["prediction"]] += 1
    return dict(results)


def decide(engine, key, proof, label):
    """Resolve the case label only. No model, rule, approval, or installation pointer is changed."""
    require(all(type(v) is str for v in (key,proof,label)) and label in ("attack","benign","unsure"))
    store, now = engine.store, engine.clock()
    with store.atomic():
        before = store._all("SELECT * FROM case_opinions WHERE incident=? AND proof=? AND human='' "
                            "AND created BETWEEN ? AND ?", (key,proof,now-HORIZON,now))
        require(len(before) == 1)
        row = before[0]
        incident = store.incident(key)
        events = store.incident_events(key, limit=40)
        require(incident and incident["events"] == row["events"] == len(events))
        require(row["evidence"] == digest([(r["id"], r["payload"]) for r in events]))
        result = store._run("UPDATE case_opinions SET human=?,decided=? WHERE incident=? AND proof=? AND human=''",
                            (label,now,key,proof))
        require(result.rowcount == 1)
        from .. import knowledge
        knowledge.record(engine, knowledge.reviewed, row, label)
        if label == "benign":
            store._run("DELETE FROM case_protected WHERE reviewed<?", (now-HORIZON,))
            for event in events:
                store._run("INSERT OR REPLACE INTO case_protected VALUES(?,?,?)",
                           (event["id"], now, digest(event["payload"])))
    return {"ok": True, "label": label, "policy_changed": False}


def conflict(engine, rule):
    from .verify import _view
    now = engine.clock()
    rows = engine.store._all("SELECT e.payload,e.surface,c.payload_digest FROM case_protected c "
                             "JOIN events e ON e.id=c.event WHERE c.reviewed BETWEEN ? AND ? AND e.drill=0",
                             (now-HORIZON,now))
    for item in rows:
        if (rule.applies_to(item["surface"]) and digest(item["payload"]) == item["payload_digest"]
                and rule.matches(_view(item["payload"]))):
            return "matches an operator-confirmed benign incident"
    return ""
