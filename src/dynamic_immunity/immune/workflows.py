"""Optional trusted application workflow receipts and advisory model lifecycle."""

from __future__ import annotations

import json

from .. import memory
from . import meaning, web_users
from .program import Invalid, check

DAY = 86400
MAX_RUNS = 30000


def scope(engine, tenant):
    web_users.reference(engine, tenant, "workflow")
    return web_users._mac(engine._account_secret, ["scope-v1", tenant])


def _row(store, identifier):
    rows = store._all("SELECT * FROM workflow_runs WHERE id=?", (identifier,))
    return dict(rows[0]) if rows else None


def _prefix(items):
    first = items[0][0]
    return {"steps": [step for _, step in items], "seconds": [t - first for t, _ in items]}


def note(engine, event, decision, identity, descriptor):
    """Application supplies a local case, symbolic action and optional completion label."""
    if event.surface != "server" or event.dry_run or decision.blocked or decision.shed:
        return
    pending = engine._pending.get(event.id)
    if not pending or "account_receipt" not in pending or not engine.config["learning"]["enabled"]:
        return
    check(type(descriptor) is tuple and len(descriptor) == 3)
    case, action, outcome = descriptor
    check(type(case) is str and case.isprintable() and case.strip() == case and 1 <= len(case) <= 256)
    meaning.symbol(action)
    if outcome is not None:
        meaning.symbol(outcome)
    account, generation = pending["account_receipt"][:2]
    check(account == web_users.reference(engine, *identity))
    group = scope(engine, identity[0])
    identifier = web_users._mac(engine._account_secret, ["workflow-v1", group, account, case])
    now = int(engine.clock())
    row = _row(engine.store, identifier)
    if row and (row["goal"] or now - row["started"] > 30 * DAY or row["updated"] > now):
        return
    items = json.loads(row["steps"]) if row else []
    if len(items) >= meaning.MAX_STEPS and not outcome:
        return
    clean = not decision.reasons and (not outcome or bool(items))
    if clean:
        pending["workflow_receipt"] = (identifier, group, account, generation, now, action, outcome, None)
    tag = engine.store.get("workflow_model_" + group)
    if tag:
        cached = getattr(engine, "_workflow_model", None)
        if not cached or cached[0] != tag:
            active = engine.store.get("workflow_active_" + group)
            check(tag == [group, active["id"], memory.fingerprint(active["model"])])
            cached = engine._workflow_model = (
                tag,
                active["model"],
                meaning.Program(active["model"]["code"], "encode"),
            )
        # Do not let the terminal action reveal its own label.
        if not outcome:
            items.append([now, action])
        if items:
            decision.workflow = meaning.predict(cached[1], _prefix(items), cached[2])
            if clean and outcome:
                result = (
                    tag[1],
                    int(decision.workflow["goal"] == outcome),
                    int(decision.workflow["unknown"] > 0),
                    memory.fingerprint(items),
                )
                pending["workflow_receipt"] = (*pending["workflow_receipt"][:-1], result)


def complete(engine, ticket, status, ok):
    if (
        type(status) is not int
        or not 200 <= status < 300
        or ok is False
        or not engine.config["learning"]["enabled"]
    ):
        return
    identifier, group, account, generation, at, action, outcome, forecast = ticket
    if not 0 <= engine.clock() - at <= 300:
        return
    store = engine.store
    with store.atomic():
        web_users._write_lock(store, account)
        profile = web_users._load(engine, account)
        if not profile or profile["generation"] != generation:
            return
        row = _row(store, identifier)
        if row and (row["goal"] or row["updated"] > at or at - row["started"] > 30 * DAY):
            return
        items = json.loads(row["steps"]) if row else []
        if outcome:
            if not items:
                return
            if forecast and memory.fingerprint(items) == forecast[3]:
                store._run(
                    "INSERT INTO workflow_metrics VALUES(?,?,?,1,?,?) ON CONFLICT(group_id,day,study) "
                    "DO UPDATE SET completed=completed+1,correct=correct+excluded.correct,"
                    "unknown=unknown+excluded.unknown",
                    (group, at // DAY, *forecast[:3]),
                )
        elif len(items) < meaning.MAX_STEPS:
            items.append([at, action])
        else:
            return
        if not row and store._all("SELECT count(*) n FROM workflow_runs")[0]["n"] >= MAX_RUNS:
            return
        store._run(
            "INSERT INTO workflow_runs(id,group_id,account,started,updated,steps,goal) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,steps=excluded.steps,goal=excluded.goal",
            (identifier, group, account, items[0][0], at, json.dumps(items), outcome or ""),
        )


def prune(engine):
    with engine.store.atomic():
        engine.store._run("DELETE FROM workflow_metrics WHERE day<?", (int(engine.clock() // DAY) - 179,))
        engine.store._run(
            "DELETE FROM workflow_runs WHERE updated<? OR (goal='' AND started<?)",
            (engine.clock() - 90 * DAY, engine.clock() - 30 * DAY),
        )
        for row in engine.store._all(
            "SELECT id FROM workflow_studies WHERE created<? AND owner IS NULL", (engine.clock() - 180 * DAY,)
        ):
            forget(engine, row["id"])


def forget(engine, key):
    with engine.store.atomic():
        data, _, _ = meaning.load(engine, key)
        group = data.get("scope", "")
        if (engine.store.get("workflow_active_" + group) or {}).get("id") == key:
            return {"skipped": "active forecast"}
        if (engine.store.get("workflow_graph_"+group) or {}).get("study")==key:
            engine.store._run("DELETE FROM kv WHERE key=?",("workflow_graph_"+group,))
        groups = engine.store.get("workflow_watch", {})
        if groups.get(group, {}).get("id") == key:
            groups[group].pop("id")
            engine.store.put("workflow_watch", groups)
        check(
            engine.store._run(
                "DELETE FROM workflow_studies WHERE id=? AND (owner IS NULL OR lease<=?)", (key, engine.clock())
            ).rowcount
        )
        memory.record(engine, "signal", key, "workflow-forgotten")
    return {"forgotten": key}


def metrics(engine, tenant):
    group = scope(engine, tenant)
    return {
        "active": (engine.store.get("workflow_active_" + group) or {}).get("id"),
        "days": [
            dict(r)
            for r in engine.store._all(
                "SELECT day,study,completed,correct,unknown FROM workflow_metrics WHERE group_id=? AND day>=? "
                "ORDER BY day DESC,study",
                (group, int(engine.clock() // DAY) - 179),
            )
        ],
    }


def follow(engine, tenant, enable):
    group = scope(engine, tenant)
    with engine.store.atomic():
        groups = engine.store.get("workflow_watch", {})
        if enable:
            groups.setdefault(group, {"after": 0, "next": 0})
            check(len(groups) <= 16)
        else:
            groups.pop(group, None)
        engine.store.put("workflow_watch", groups)
    return {"enabled": enable}


def collect(engine, group, after=0):
    """One prefix per distinct account. No case may cross a chronological cutoff."""
    rows = engine.store._all(
        "SELECT * FROM workflow_runs WHERE group_id=? AND goal!='' AND started>? "
        "AND updated>=? ORDER BY updated,id LIMIT 12000",
        (group, after, engine.clock() - 90 * DAY),
    )
    unique = {}
    for r in rows:
        unique.setdefault(r["account"], r)
    rows = list(unique.values())
    if len(rows) < 50:
        return {"waiting": len(rows)}
    a, b = (rows[len(rows) * i // 5 - 1]["updated"] + 1 for i in (3, 4))
    splits = [[], [], []]
    for row in rows:
        if any(row["started"] < t <= row["updated"] for t in (a, b)):
            continue
        index = 0 if row["updated"] < a else 1 if row["updated"] < b else 2
        splits[index].append({**_prefix(json.loads(row["steps"])), "goal": row["goal"]})
    if min(map(len, splits)) < 10:
        return {"waiting": len(rows)}
    data = meaning.dataset(*splits)
    data["scope"] = group
    return {"id": meaning.register(engine, data), "through": rows[-1]["updated"]}


def refresh(engine):
    """Opt-in, daily collection. Model calls still go through the scheduled research job."""
    if not engine.config["learning"]["enabled"]:
        return
    now = engine.clock()
    for group, state in engine.store.get("workflow_watch", {}).items():
        if state["next"] > now:
            continue
        update = {**state, "next": now + DAY}
        try:
            key = state.get("id")
            if key:
                _, _, phase = meaning.load(engine, key)
                if phase == "frozen":
                    meaning.evaluate(engine, key)
                    phase = "assessed"
                if phase == "assessed":
                    update.pop("id")
            else:
                result = collect(engine, group, state["after"])
                if "id" in result:
                    update.update(id=result["id"], after=result["through"])
        except Invalid:
            update["error"] = "unsupported study"
        with engine.store.atomic():
            groups = engine.store.get("workflow_watch", {})
            if groups.get(group) == state:
                groups[group] = update
                engine.store.put("workflow_watch", groups)
        break


def review(engine, key):
    data, history, state = meaning.load(engine, key)
    result = {"id": key, "state": state, "history": history}
    if state == "assessed" and "scope" in data and history["independent"]["supported"]:
        previous = engine.store.get("workflow_active_" + data["scope"], {})
        if previous:
            if previous["id"] == key:
                return {**result, "active": True}
            try:
                old = result["incumbent"] = meaning.grade(previous["model"], data["test"])
                if meaning.quality(old) > meaning.quality(history["independent"]["selected"]):
                    return {**result, "rejected": "regression against active forecast"}
            except Invalid:
                result["incumbent"] = "unsupported input"
        result["proof"] = memory.fingerprint([key, history, previous.get("id"), previous.get("digest")])
    return result


def activate(engine, key, proof):
    data, history, _ = meaning.load(engine, key)
    check("scope" in data and history.get("independent", {}).get("supported"))
    check(meaning.assess(data, history) == history["independent"])
    model = meaning.train(data["fit"], history["selected"])
    digest = memory.fingerprint(model)
    groups = next((turn["concepts"] for turn in history["turns"] if turn.get("code") == history["selected"]), [])
    with engine.store.atomic():
        check(proof and review(engine, key).get("proof") == proof)
        engine.store.put(
            "workflow_active_" + data["scope"], {"id": key, "model": model, "digest": digest, "concepts": groups}
        )
        engine.store.put("workflow_model_" + data["scope"], [data["scope"], key, digest])
        memory.record(engine, "signal", key, "workflow-approved", digest=digest)
    return {"active": key, "advisory": True}


def withdraw(engine, key):
    data, _, _ = meaning.load(engine, key)
    with engine.store.atomic():
        name = "workflow_active_" + data["scope"]
        check((engine.store.get(name) or {}).get("id") == key)
        engine.store._run("DELETE FROM kv WHERE key=?", (name,))
        engine.store._run("DELETE FROM kv WHERE key=?", ("workflow_model_" + data["scope"],))
        memory.record(engine, "signal", key, "workflow-withdrawn")
    return {"withdrawn": key}
