"""Local, non-authoritative evidence index. Never queried from the request path.

Only the owners of the underlying records can verify, apply or revoke them.
Edges carry typed, scoped references, not event payloads, prose or executable rules.
"""
from __future__ import annotations

from collections import Counter
import json
import logging
import sqlite3

from . import __version__
from .memory import fingerprint as fp

DAY = 86400
MAX_AGE = 366 * DAY
MAX_NODES = 50000
MAX_EDGES = 150000
LOCAL = fp(["site", "runtime"])
LAB = fp(["site", "simulation"])


def enabled(engine):
    options = engine.config.get("knowledge", {})
    return type(options) is dict and options.get("enabled", True) is True


def ref(scope, kind, key):
    return fp(["di.graph.1", scope, kind, key])


def partition(service, tenant=None):
    return fp(["service", service, tenant])


def versions(engine):
    """Opaque revisions, never provider credentials, model text or rule bodies."""
    from .immune import hyper
    agent = hyper.installed(engine)
    policy = engine.store.get("rules_version", 0)
    return dict(release=__version__, policy=policy,
                settings=fp([engine.config.get("learning"), engine.config.get("mode")]),
                learner=fp(agent.get("champion")), generation=agent.get("generation", 0))


class Graph:
    def __init__(self, engine, scope=LOCAL, *, ttl=MAX_AGE):
        self.engine, self.store, self.scope = engine, engine.store, scope
        self.now = engine.clock()
        self.until = self.now + min(ttl, MAX_AGE)

    def node(self, kind, key, status="recorded", **details):
        identity = ref(self.scope, kind, key)
        encoded = json.dumps(details, separators=(",", ":"), sort_keys=True, allow_nan=False)
        if len(encoded) > 4096:
            raise ValueError("oversized graph projection")
        self.store._run(
            "INSERT INTO knowledge_nodes VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "updated=excluded.updated, expires=excluded.expires, status=excluded.status, details=excluded.details "
            "WHERE knowledge_nodes.scope=excluded.scope AND knowledge_nodes.kind=excluded.kind",
            (identity, self.scope, kind, status, self.now, self.now, self.until, encoded))
        return identity

    def link(self, left, relation, right):
        if left != right:
            self.store._run(
                "INSERT INTO knowledge_edges VALUES(?,?,?,?,?,?) ON CONFLICT(scope,src,relation,dst) "
                "DO UPDATE SET updated=excluded.updated, expires=excluded.expires",
                (self.scope, left, relation, right, self.now, self.until))
        return right

    def snapshot(self, subject, **pins):
        data = dict(versions(self.engine), **pins)
        key = fp(data)
        snapshot_id = self.link(subject, "used", self.node("snapshot", key, **data))
        self.link(snapshot_id, "learner", self.node("learner", data["learner"][:16]))
        return key

    def approval(self, subject, ticket, grant=None):
        if not ticket:
            return
        node = self.node("approval", ticket)
        self.link(subject, "requires", node)
        if grant and grant.get("id") == ticket:
            status = grant.get("decision")
            if status in ("approved", "denied", "expired", "withdrawn"):
                proof = fp([ticket, status, grant.get("by"), grant.get("resolved_at"), grant.get("payload")])
                self.link(node, "decision", self.node("review", proof, status, proof=proof,
                                                      at=grant.get("resolved_at")))


def record(engine, project, *args, **kwargs):
    """Savepoint isolates the secondary index from each authoritative transaction."""
    if not enabled(engine):
        return
    try:
        with engine.store.atomic():
            project(engine, *args, **kwargs)
    except Exception as error:
        # Do not log arbitrary database contents or model text.
        logging.getLogger(__name__).warning("Evidence index incomplete (%s, %s)", project.__name__,
                                            type(error).__name__)
        try:
            engine.store.put("knowledge_incomplete", engine.clock())
        except sqlite3.Error:
            pass


def prune(engine):
    store, now = engine.store, engine.clock()
    for table, capacity in (("knowledge_edges", MAX_EDGES), ("knowledge_nodes", MAX_NODES)):
        store._run(f"DELETE FROM {table} WHERE expires<=?", (now,))
        store._run(f"DELETE FROM {table} WHERE rowid IN "
                   f"(SELECT rowid FROM {table} ORDER BY updated DESC,rowid DESC LIMIT -1 OFFSET ?)", (capacity,))


def _pattern(incident, version):
    return fp([incident["surface"], sorted(incident["rules"]), version])


def incident(engine, case, verdict, family, transcript, before, prior):
    graph = Graph(engine, ttl=90 * DAY)
    rows = graph.store.incident_events(case["id"], limit=40)
    if any(event["drill"] for event in rows):
        return
    surface = case["surface"] if case["surface"] in ("server", "agent", "host") else "other"
    root = graph.node("incident", case["id"], surface=surface)
    identity = [case["id"], case["events"], transcript, family, before, prior]
    decision = graph.link(root, "assessed", graph.node("assessment", identity, "model" if family else "unreviewed",
                          prediction=verdict, replies=len(transcript), transcript=fp(transcript)))
    graph.snapshot(decision, models=fp(family), protocol=fp(transcript), **before)
    from .onboarding.coverage import public_summary
    coverage_state = public_summary(engine)
    if coverage_state:
        graph.link(decision, "coverage", graph.node("coverage", coverage_state, coverage_state["stage"],
                                                    checked=coverage_state["checked"],
                                                    expected=coverage_state["expected"],
                                                    at=coverage_state["at"]))
    for source in prior:
        if graph.store._all("SELECT 1 FROM knowledge_nodes WHERE id=? AND scope=?", (source, graph.scope)):
            graph.link(decision, "consulted", source)
    for event in rows:
        graph.link(root, "observed", graph.node("event", event["id"]))
    for rid in case["rules"][:40]:
        graph.link(root, "matched", graph.node("signature", rid))
    # An opinion is an immutable evidence set, identified by the label review proof.
    opinion = graph.store._all("SELECT * FROM case_opinions WHERE incident=? AND events=?",
                               (case["id"], case["events"]))
    if opinion and case["rules"] and "policy" in before:
        row = opinion[0]
        if row["human"] or row["prediction"] != verdict or row["family"] != fp(family):
            return
        evidence = graph.node("evidence", row["proof"], "unreviewed", digest=row["evidence"])
        graph.link(decision, "based_on", evidence)
        graph.link(evidence, "pattern", graph.node("pattern", _pattern(case, before["policy"])))


def reviewed(engine, row, label):
    g = Graph(engine, ttl=90 * DAY)
    evidence = g.node("evidence", row["proof"], label, digest=row["evidence"])
    g.link(g.node("incident", row["incident"], surface=row["surface"]), "reviewed", evidence)


def recall(engine, case, policy):
    """Counts from distinct, *other* actors, joined back to human labels. No model-to-model voting."""
    if (not enabled(engine) or engine.config.get("knowledge", {}).get("recall", True) is not True
            or not case["rules"]):
        return {}, []
    store, now = engine.store, engine.clock()
    pattern = ref(LOCAL, "pattern", _pattern(case, policy))
    try:
        # Bounded lookup. A stale row or a forged graph edge alone cannot create a voting case.
        ids = {r["src"] for r in store._all(
            "SELECT src FROM knowledge_edges WHERE scope=? AND dst=? AND relation='pattern' AND expires>? "
            "ORDER BY updated DESC LIMIT 128", (LOCAL, pattern, now))}
        if not ids or store.get("knowledge_incomplete") is not None:
            return {}, []
        if any(event["drill"] for event in store.incident_events(case["id"], limit=40)):
            return {}, []
        votes, sources = {}, []
        rows = store._all(
            "SELECT o.actor,o.proof,o.human,o.evidence,i.id,i.rules,i.events FROM case_opinions o "
            "JOIN incidents i ON i.id=o.incident "
            "WHERE o.surface=? AND i.surface=o.surface AND i.events=o.events AND o.human IN ('attack','benign') "
            "AND o.actor<>? AND o.incident<>? AND o.created>=? AND o.decided<=? ORDER BY o.decided DESC LIMIT 256",
            (case["surface"], fp(case["principal"]), case["id"], now-90*DAY, now))
        for row in rows:
            node = ref(LOCAL, "evidence", row["proof"])
            if (node in ids and row["actor"] not in votes
                    and sorted(json.loads(row["rules"])) == sorted(case["rules"])):
                events = store.incident_events(row["id"], limit=40)
                if (len(events) != row["events"] or any(e["drill"] for e in events)
                        or fp([(r["id"], r["payload"]) for r in events]) != row["evidence"]):
                    continue
                votes[row["actor"]] = row["human"]
                sources.append(node)
                if len(votes) == 8:
                    break
        if not votes:
            return {}, []
        counts = Counter(votes.values())
        return {"confirmed_attack": counts["attack"], "confirmed_normal": counts["benign"]}, sources
    except (sqlite3.Error, TypeError, ValueError, KeyError):
        return {}, []


def rule(engine, row, retirement="", previous=None):
    g = Graph(engine)
    key = row["id"]
    r = g.node("rule", key, row["state"], fingerprint=row["signature"])
    g.link(r, "defines", g.node("signature", key))
    result = g.link(r, "history", g.node("outcome", [key, row["state"], retirement],
                                        row["state"], reason=fp(retirement) if retirement else None))
    g.snapshot(result, definition=fp(row["rule"]))
    for eid in row["evidence"][:50]:
        g.link(r, "tested_on", g.node("event", eid))
    if previous:
        parent = ref(g.scope, "rule", previous)
        if g.store._all("SELECT 1 FROM knowledge_nodes WHERE id=?", (parent,)):
            g.link(r, "derived_from", parent)


def practice(engine, state, trials):
    g = Graph(engine, LAB)
    run = g.node("exercise", state["stamp"], "synthetic", step=state["step"])
    g.snapshot(run, exercise_learner=fp(state["learner"]))
    for trial in trials:
        task = g.node("task", trial["goal"])
        g.link(run, "evaluated", task)
        if trial["parent"]:
            g.link(task, "derived_from", g.node("task", trial["parent"]))
        proof = fp(trial)
        g.link(task, "retest", g.node("test", proof, trial["retest"]["status"], proof=proof,
                                    gained=trial["gained"], lost=trial["lost"]))


def workflow(engine, scope, key, edges):
    g = Graph(engine, fp(["workflow", scope, key]), ttl=180*DAY)
    g.store._run("INSERT OR IGNORE INTO knowledge_studies VALUES(?,?)", (key, g.scope))
    study = g.node("study", key)
    for edge in edges:
        left, right = g.node("step", edge["subject"]), g.node("step", edge["object"])
        claim = g.node("relationship", [key, edge], edge["status"], relation=edge["relation"],
                       fit=edge["fit"], dev=edge["dev"])
        g.link(study, "measured", claim)
        g.link(left, "subject_of", claim)
        g.link(claim, "object", right)


def _service(engine, name):
    # Explicit service IDs are local to one home. Never join across homes or tenants by display name.
    plan = engine.config.get("defense_reviews", {}).get(name) or {}
    return Graph(engine, partition(name, plan.get("scope")))


def _deployment(g, service, package, version, runtime, case, advisories):
    area = g.node("service", service)
    software = g.link(area, "runs", g.node("software", [package, version], version=fp(version)))
    build = g.link(software, "deployed", g.node("artifact", runtime))
    event = g.link(build, "exposure", g.node("incident", case))
    for advisory in advisories:
        g.link(event, "concerns", g.node("advisory", advisory))
    return event


def _receipt(g, parent, role, proof, state, **details):
    event = g.node("outcome", [parent, role, proof, state, details], state, proof=proof, **details)
    g.link(parent, role, event)
    return event


def update(engine, row, grant=None, result=None):
    case = row["case"]
    g = _service(engine, case["service"])
    event = _deployment(g, case["service"], case["package"], case["version"], case["runtime_sha256"],
                        case["case"], case["ids"])
    exposure = g.node("exposure", [case["case"], case["exposure"]], case["exposure"])
    g.link(event, "observed", exposure)
    for kind in ("source", "detections"):
        info = case[kind]
        counters = {k: v for k, v in info.items() if type(v) is int and k in (
            "detected", "missed", "unresolved", "events", "unreviewed", "normal_alerts")}
        g.link(event, kind, g.node("evidence", [kind, info], info["state"], **counters))
    state = row["state"]
    if result is not None:
        state = ("verified" if result["verified"] else "recovered" if result.get("recovered") else "failed")
    change = g.link(event, "update", g.node("update", row["revision"], state))
    g.snapshot(change, deployment=row["revision"], evidence=fp(case), test=fp(row.get("qualification")))
    g.approval(change, row.get("approval"), grant)
    _receipt(g, change, "history", fp(result or row), state)


def patch(engine, row, grant=None):
    record = row.get("record")
    if not record:
        return
    ctx = record["context"]
    binding = ctx["binding"]
    g = _service(engine, binding["service"])
    event = _deployment(g, binding["service"], ctx["package"], binding["version"], binding["runtime_sha256"],
                        ctx["incident"], [binding["advisory"]])
    g.link(event, "observed", g.node("exposure", [ctx["incident"], ctx["exposure"]], ctx["exposure"]))
    g.link(event, "source", g.node("evidence", ctx["review"], ctx["mode"]))
    g.link(event, "detections", g.node("evidence", ctx["evidence"], missed=ctx["missed"]))
    identity = fp([row["attempt"], row["started"], record])
    overlay = g.link(event, "mitigation", g.node("patch", identity, row["state"], mode=ctx["mode"]))
    g.approval(overlay, row.get("approval"), grant)
    check = record["checks"]
    g.link(overlay, "tested", g.node("test", check, "passed" if check["passed"] else "failed"))
    change = _receipt(g, overlay, "history", identity, row["state"], hits=row.get("hits", 0))
    g.snapshot(change, binding=fp(binding), evidence=ctx["evidence"], plan=ctx["config"],
               proposal=fp(record["proposal"]))


def defense(engine, service, record, phase, ticket=None, grant=None, scan=None, inputs=()):
    """Bind a reviewed alert, its evidence, independent checks, human decision and later outcomes."""
    g = _service(engine, service)
    ctx = record.get("context", {})
    proof = fp(record)
    service_id = g.node("service", service)
    identity = ticket or proof
    rule_id = g.link(service_id, "supplement", g.node("defense", identity, phase, mode=ctx.get("mode")))
    if record.get("parent"):
        parent = ref(g.scope, "defense", record["parent"])
        if g.store._all("SELECT 1 FROM knowledge_nodes WHERE id=?", (parent,)):
            g.link(rule_id, "derived_from", parent)
    if record.get("transfer"):
        source = record["transfer"]["receipt"]
        g.link(rule_id, "informed_by", g.node("transfer", source, "advisory"))
    if ctx:
        g.link(rule_id, "source", g.node("evidence", ctx["review"], ctx["mode"]))
    g.approval(rule_id, ticket, grant)
    for kind, batch in zip(("trained", "checked"), inputs):
        g.link(rule_id, kind, g.node("batch", batch))
    if record.get("result"):
        report = record["result"]
        data = report["assessment"]
        test = g.node("test", proof, "failed" if record["reasons"] else "passed",
                      gained=data["added_hits"], false_alarms=data["added_false_positives"],
                      unknown=data["incomplete_matches"] + data["unreviewed_matches"],
                      lost=record["changes"].get("independent", {}).get("lost", 0))
        g.link(rule_id, "tested", test)
        g.link(test, "against", g.node("batch", report["evidence"]))
    details = {k: v for k, v in (scan or {}).items() if type(v) is int}
    outcome = _receipt(g, rule_id, "history", proof, phase, **details)
    g.snapshot(outcome, inputs=fp(inputs), author=fp((record.get("candidate") or {}).get("author")),
               binding=ctx.get("binding"), proposal=fp(record.get("candidate")))


def coverage(engine, detail):
    summary = detail["summary"]
    g = Graph(engine, fp(["inventory", summary["scope"]]), ttl=90*DAY)
    for asset in detail["assets"][:256]:
        key = g.node("asset", asset["ref"], asset["stage"])
        path = _receipt(g, key, "observed", fp(asset), asset["stage"], operations=len(asset["paths"]))
        for item in asset["paths"][:32]:
            proof = fp(item)
            g.link(path, "checked", g.node("evidence", proof, item["stage"],
                                          confirmed=len(item["confirmed"]), required=len(item["required"])))


def investigation_version(engine, roster):
    if not enabled(engine):
        return {}
    try:
        version = versions(engine)
        version["profiles"] = fp([(p.name, getattr(p, "model", None)) for p in roster.providers])
        return version
    except Exception:
        logging.getLogger(__name__).warning("Cannot pin investigation settings, skipping recall")
        return {}


def research(engine, subject, outcome, metrics):
    """Accepted and unsuccessful generations share stable identities with other lab snapshots."""
    g = Graph(engine, LAB)
    proof = fp([subject, outcome, metrics])
    trial = g.node("experiment", proof, outcome, generation=metrics.get("generation", 0),
                   promoted=metrics.get("promoted") is True, proof=proof)
    g.link(trial, "candidate", g.node("learner", subject))
    if metrics.get("parent"):
        g.link(trial, "previous", g.node("learner", metrics["parent"]))
    if metrics.get("audit_panel"):
        g.link(trial, "checked", g.node("batch", metrics["audit_panel"]))
    if metrics.get("active"):
        g.link(trial, "retained", g.node("learner", metrics["active"]))


def reconcile(engine):
    """Index retained facts without backdating approvals, inferring labels or recreating old model versions."""
    from .immune import adapt
    from .ops import virtual_patch
    store = engine.store
    with store.atomic():
        store._run("UPDATE kv SET value=value WHERE key='knowledge_incomplete'")
        previous_fault = store.get("knowledge_incomplete")
        graph = Graph(engine, ttl=90*DAY)
        total = Counter()
        for case in store.incidents(limit=256):
            key = ref(graph.scope, "incident", case["id"])
            if store._all("SELECT 1 FROM knowledge_nodes WHERE id=?", (key,)):
                continue
            if case["surface"] not in ("server", "agent", "host") or case["updated"] < graph.now-90*DAY:
                continue
            events = store.incident_events(case["id"], limit=40)
            if not events or any(e["drill"] for e in events):
                continue
            root = graph.node("incident", case["id"], "historical", surface=case["surface"], at=case["updated"])
            for row in events:
                graph.link(root, "observed", graph.node("event", row["id"]))
            total["incidents"] += 1
        # A legacy record is for navigation only. It cannot create a vote without a pinned assessment.
        for item in store.antibodies(states=("active", "observing"))[:500]:
            key = ref(LOCAL, "rule", item["id"])
            if store._all("SELECT 1 FROM knowledge_nodes WHERE id=?", (key,)):
                continue
            root = graph.node("rule", item["id"], "historical", definition=fp(item["rule"]))
            graph.link(root, "defines", graph.node("signature", item["id"]))
            for event in item["evidence"][:50]:
                graph.link(root, "tested_on", graph.node("event", event))
            total["rules"] += 1
        for service in list(engine.config.get("defense_reviews", {}))[:128]:
            state = adapt._read(store, service)
            for slot in ("active", "pending"):
                entry = state.get(slot)
                if entry:
                    g = _service(engine, service)
                    ticket = entry["approval"]
                    if not store._all("SELECT 1 FROM knowledge_nodes WHERE id=?",
                                      (ref(g.scope, "defense", ticket),)):
                        g.approval(g.link(g.node("service", service), "supplement",
                                          g.node("defense", ticket, "historical")), ticket)
                        total["defenses"] += 1
        for name in list(engine.config.get("virtual_patches", {}))[:128]:
            row = store.get(virtual_patch._key(name))
            if row and row.get("record"):
                ctx = row["record"]["context"]
                g = _service(engine, ctx["binding"]["service"])
                identity = fp([row["attempt"], row["started"], row["record"]])
                if not store._all("SELECT 1 FROM knowledge_nodes WHERE id=?", (ref(g.scope, "patch", identity),)):
                    root = g.node("patch", identity, "historical")
                    g.link(g.node("incident", ctx["incident"]), "mitigation", root)
                    g.approval(root, row.get("approval"))
                    total["patches"] += 1
        if store._all("PRAGMA foreign_key_check(knowledge_edges)"):
            raise ValueError("inconsistent graph")
        prune(engine)
        if previous_fault is not None:
            store.put("knowledge_history_gap", previous_fault)
            store.put("knowledge_incomplete", None)
        store.put("knowledge_indexed", graph.now)
    return dict(indexed=dict(total), previous_gap=previous_fault, enforcement=False)
