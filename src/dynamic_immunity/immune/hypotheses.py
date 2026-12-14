"""Preregister model predictions, then try to falsify them on a calendar.

Only learn() runs, in the value interpreter. A finding grants no authority.
Free text lives in the local proposal and never becomes an instruction.
"""
from __future__ import annotations

import ast
import json
from collections import Counter

from .. import memory
from . import evolution, hyper
from .program import Invalid, Program

DAY = 86400
WINDOWS = (0, 1, 7, 30, 90, 180, 365)
PROTOCOL = 1
CAPACITY = 4096
BATCH = 16
METRICS = {"extra_hits": (1, 50), "steps_saved_pct": (10, 90)}
STATES = ("pending", "promising", "supported", "refuted", "inconclusive", "withdrawn", "invalid")
FIELDS = {"claim", "mechanism", "scope", "metric", "minimum"}


def validate(prediction):
    if not isinstance(prediction, dict) or set(prediction) != FIELDS:
        raise Invalid("incomplete prediction")
    for name in ("claim", "mechanism"):
        value = prediction[name]
        if not isinstance(value, str) or not value.isprintable() or not 16 <= len(value.strip()) <= 320:
            raise Invalid("invalid explanation")
    metric = prediction["metric"]
    if (not isinstance(metric, str) or metric not in METRICS or
            prediction["scope"] not in (*hyper.FAMILIES, "all")):
        raise Invalid("unknown endpoint")
    low, high = METRICS[metric]
    if type(prediction["minimum"]) is not int or not low <= prediction["minimum"] <= high:
        raise Invalid("invalid threshold")


def experience(engine, references=None):
    """Only bounded classroom measurements and fixed vocabulary leave this module."""
    store = engine.store
    rows = store._all("SELECT result,metrics FROM memory_journal WHERE kind='research' AND subject!='search' "
                      "AND length(metrics)<=16384 "
                      "ORDER BY seq DESC LIMIT 256")
    results = Counter()
    misses = [0] * len(hyper.FAMILIES)
    for row in rows:
        if row["result"] in ("valid", "regression", "invalid_program", "failed_audit"):
            results[row["result"]] += 1
        try:
            data = json.loads(row["metrics"])
        except (ValueError, RecursionError):
            continue
        score = data.get("selection") if isinstance(data, dict) else None
        if isinstance(score, list) and len(score) >= 7:
            for i, number in enumerate(score[3:7]):
                if type(number) is int and 0 <= number <= 100:
                    misses[i] += number
    # Do not send claims, code IDs, deployment counters, customer data or held-out examples.
    studies = []
    for row in store._all("SELECT * FROM hypotheses WHERE verdict!='invalid' "
                          "ORDER BY created DESC,id LIMIT 8"):
        try:
            body, checks = _read(store, row)
            p = body["prediction"]
            if row["verdict"] not in STATES:
                continue
            study = {**{k: p[k] for k in ("scope", "metric", "minimum")},
                     "verdict": row["verdict"], "structure": _shape(body["candidate"])}
            if checks:
                evidence = checks[-1]
                for field in ("lost", "steps_saved_pct", "extra_hits"):
                    value = evidence[field]
                    if type(value) is int:
                        study[field] = max(-100, min(value, 100))
            studies.append(study)
            if references is not None:
                references.append(row["id"])
        except (KeyError, ValueError, TypeError, RecursionError):
            continue
    return {"trials": dict(results), "misses": dict(zip(hyper.FAMILIES, misses)), "prior_predictions": studies}


def _shape(source):
    """A structural hint about past algorithms, with no model-chosen names or strings."""
    Program(source, "learn")
    counts = Counter(type(n).__name__ for n in ast.walk(ast.parse(source)))
    return {k: counts[k] for k in ("For", "While", "Break", "If", "BitAnd", "Call")}


def withdrawn(store):
    """A full short-term revocation list must not revive a still-withdrawn study."""
    return set(store.get("hyper_revoked", [])) | {
        row["learner"] for row in store._all("SELECT DISTINCT learner FROM hypotheses WHERE withdrawn IS NOT NULL")}


def _comparison(baseline, candidate):
    # Ignore comments, formatting and the wording/threshold of a repeated bet.
    a, b = (ast.dump(ast.parse(code)) for code in (baseline, candidate))
    if a == b:
        raise Invalid("unchanged learner")
    return evolution.digest([PROTOCOL, a, b])


def register(engine, *, prediction, baseline, candidate, generation, basis, parent, researcher):
    """Commit the comparator and endpoint before grading this child on any panel."""
    validate(prediction)
    for code in (baseline, candidate):
        Program(code, "learn")
    comparison = _comparison(baseline, candidate)
    now = float(engine.clock())
    proposal = {"created": now, "protocol": PROTOCOL, "curriculum": hyper.VERSION, "windows": list(WINDOWS),
                "baseline": baseline, "candidate": candidate, "prediction": prediction, "basis": basis,
                "parent": parent, "researcher": researcher, "generation": generation}
    key = evolution.digest(proposal)
    learner = evolution.digest(candidate)[:16]
    store = engine.store
    with store.atomic():
        # Taking the writer lock before checking quota also serializes competing registrars.
        store._run("DELETE FROM hypotheses WHERE due IS NULL AND created<?", (now - 730 * DAY,))
        if store._all("SELECT 1 FROM hypotheses WHERE comparison=?", (comparison,)):
            raise Invalid("duplicate comparison")
        if store._all("SELECT count(*) n FROM hypotheses")[0]["n"] >= CAPACITY:
            store._run("DELETE FROM hypotheses WHERE id IN (SELECT id FROM hypotheses WHERE due IS NULL "
                       "ORDER BY created,id LIMIT 1)")
            if store._all("SELECT count(*) n FROM hypotheses")[0]["n"] >= CAPACITY:
                raise Invalid("registry full")
        if learner in withdrawn(store):
            raise Invalid("revoked learner")
        store._run("INSERT INTO hypotheses(id,created,proposal,comparison,learner,due,verdict) VALUES(?,?,?,?,?,?,?)",
                   (key, now, json.dumps(proposal), comparison, learner, now, "pending"))
        memory.record(engine, "hypothesis", key, "registered", generation=generation, learner=learner,
                      metric=prediction["metric"], minimum=prediction["minimum"], scope=prediction["scope"])
    return key


def field(engine, learner, event):
    """Called inside the rule lifecycle transaction, including after the final scheduled test."""
    store = engine.store
    if event == "withdrawn":
        for row in store._all("SELECT id FROM hypotheses WHERE learner=? AND withdrawn IS NULL", (learner,)):
            memory.record(engine, "hypothesis", row["id"], "withdrawn")
        store._run("UPDATE hypotheses SET withdrawn=?,verdict='withdrawn',due=NULL "
                   "WHERE learner=? AND withdrawn IS NULL", (engine.clock(), learner))
    elif event in ("active", "rejected"):
        column = "activated" if event == "active" else "rejected"
        store._run(f"UPDATE hypotheses SET {column}={column}+1 WHERE learner=?", (learner,))


def measure(body, day, contracts):
    """Paired, unseen classroom cases. Require full-panel retention even for a subgroup claim."""
    prediction = body["prediction"]
    tasks = hyper.deck("replication", [body["created"], body["generation"], day])
    scope = prediction["scope"]
    subset = [task for task in tasks if task[0] == scope]
    programs = [body["baseline"], body["candidate"]]
    control, child = (hyper.grade(code, tasks) for code in programs)
    a, b = (hyper.grade(code, subset) for code in programs) if subset else (control, child)
    lost = len(control.hits - child.hits)
    learned = [Program(code, "learn") for code in programs]
    solved = [case for case in contracts if case.surface == "server" and hyper._preserves_contract(learned[0], case)]
    forgotten = sum(not hyper._preserves_contract(learned[1], case) for case in solved)
    extra = len(b.hits) - len(a.hits)
    saved = (a.steps - b.steps) * 100 // max(1, a.steps)
    value = saved if prediction["metric"] == "steps_saved_pct" else extra
    safe = (bool(b.hits) and not any((control.invalid, control.harm, child.invalid, child.harm, lost, forgotten)))
    return {"panel": evolution.digest([t[1].anchor for t in tasks]), "baseline": control.row(), "candidate": child.row(),
            "lost": lost, "contracts": len(solved), "forgotten": forgotten, "extra_hits": extra,
            "steps_saved_pct": saved, "passed": safe and value >= prediction["minimum"]}


def _read(store, row):
    body = json.loads(row["proposal"])
    validate(body["prediction"])
    if (evolution.digest(body) != row["id"] or body["created"] != row["created"] or
            body["protocol"] != PROTOCOL or body["curriculum"] != hyper.VERSION or body["windows"] != list(WINDOWS)
            or evolution.digest(body["candidate"])[:16] != row["learner"]):
        raise Invalid("proposal changed")
    checks, chain = [], ""
    for check in store._all("SELECT * FROM hypothesis_checks WHERE study=? ORDER BY day", (row["id"],)):
        item = {"day": check["day"], "measured": check["measured"], **json.loads(check["evidence"])}
        chain = evolution.digest([row["id"], chain, item])
        if check["stamp"] != chain or item["day"] not in WINDOWS:
            raise Invalid("observation changed")
        checks.append(item)
    if chain != row["chain"]:
        raise Invalid("missing observation")
    following = None if row["due"] is None else round((row["due"] - row["created"]) / DAY)
    expected = "withdrawn" if row["withdrawn"] is not None else _verdict(checks, following)
    if row["verdict"] != expected:
        raise Invalid("outcome changed")
    return body, checks


def _verdict(checks, following):
    if any(not item["passed"] for item in checks):
        return "refuted"
    if following == 0 and not checks:
        return "pending"
    last_due = WINDOWS[-1] if following is None else WINDOWS[WINDOWS.index(following) - 1]
    if not checks or checks[-1]["day"] != last_due:
        return "inconclusive"
    if len(checks) >= 3 and checks[-1]["measured"] - checks[0]["measured"] >= 30 * DAY:
        return "supported"
    if following is None:
        return "inconclusive"
    return "promising"


def run(engine):
    """At most one real observation per due study. No backfill or model calls."""
    options = engine.config["learning"]
    if not all(options.get(k, True) for k in ("enabled", "authored", "strategy_search")):
        return {"skipped": "research disabled"}
    store = engine.store
    now = float(engine.clock())
    due = store._all("SELECT * FROM hypotheses WHERE due<=? ORDER BY due,id LIMIT ?", (now, BATCH))
    contracts = evolution.contracts(engine) if due else []
    changed = []
    for row in due:
        key = row["id"]
        result = None
        day = int((now - row["created"]) // DAY)
        remaining = [d for d in WINDOWS if d > day]
        future = row["created"] + remaining[0] * DAY if remaining else None
        try:
            body, checks = _read(store, row)
            if day in WINDOWS:
                result = measure(body, day, contracts)
                checks.append({"day": day, "measured": now, **result})
            state = _verdict(checks, remaining[0] if remaining else None)
        except (TypeError, KeyError, ValueError, RecursionError, OverflowError):
            state, future, result = "invalid", None, None
        with store.atomic():
            chain = evolution.digest([key, row["chain"], checks[-1]]) if result else row["chain"]
            if not store._run("UPDATE hypotheses SET verdict=?,due=?,chain=? WHERE id=? AND due=? AND proposal=?",
                              (state, future, chain, key, row["due"], row["proposal"])).rowcount:
                continue
            if row["learner"] in store.get("hyper_revoked", []):
                field(engine, row["learner"], "withdrawn")
                continue
            if result is not None:
                store._run("INSERT INTO hypothesis_checks VALUES(?,?,?,?,?)",
                           (key, day, now, json.dumps(result), chain))
            memory.record(engine, "hypothesis", key, state, day=day, measured=result is not None,
                          panel=result["panel"] if result else None,
                          passed=result["passed"] if result else None)
            changed.append({"id": key, "state": state, "day": day, "measured": result is not None})
    return {"updated": changed, "remaining": store._all("SELECT count(*) n FROM hypotheses WHERE due<=?", (now,))[0]["n"]}


def health(engine):
    now = engine.clock()
    row = engine.store._all("SELECT count(*) total,count(due) tracking,min(due) next_due,"
                            "count(CASE WHEN due<=? THEN 1 END) due FROM hypotheses", (now,))[0]
    return {**dict(row), "overdue_days": max(0, int((now - row["next_due"]) // DAY)) if row["due"] else 0}


def report(engine, key=None, *, before=None, limit=20):
    store = engine.store
    now = engine.clock()
    if key:
        rows = store._all("SELECT rowid,* FROM hypotheses WHERE id=?", (key,))
    elif before is not None:
        rows = store._all("SELECT rowid,* FROM hypotheses WHERE rowid<? ORDER BY rowid DESC LIMIT ?", (before, limit+1))
    else:
        rows = store._all("SELECT rowid,* FROM hypotheses ORDER BY rowid DESC LIMIT ?", (limit+1,))
    items = []
    for row in rows[:limit]:
        item = {k: row[k] for k in ("id", "created", "learner", "verdict", "due", "activated", "rejected", "withdrawn")}
        try:
            body, checks = _read(store, row)
            seen = [c["day"] for c in checks]
            until = min(now, row["withdrawn"]) if row["withdrawn"] is not None else now
            item.update(prediction=body["prediction"], days=seen, generation=body["generation"],
                        missed=[d for d in WINDOWS if d not in seen and row["created"] + (d + 1) * DAY <= until])
            if key:
                item.update(proposal=body, checks=checks)
        except (TypeError, KeyError, ValueError, RecursionError, OverflowError):
            item["verdict"] = "invalid"
        items.append(item)
    return {"hypotheses": items, "windows_days": list(WINDOWS), **health(engine),
            "next_before": rows[limit-1]["rowid"] if len(rows) > limit else None}
