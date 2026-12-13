"""Human-approved response to a live, signed session restriction. No account-wide operation exists here."""
from __future__ import annotations

import sqlite3
import subprocess
from http.client import HTTPException

from . import adapters, node, service, stream
from .model import PRESENCE, canonical, digest, mac, require, secret, subject
from .session_products import LIMIT, Directory, Session

ERRORS = (ValueError, OSError, KeyError, AttributeError, TypeError, IndexError, OverflowError, RecursionError,
          HTTPException, sqlite3.Error, subprocess.SubprocessError)


def setup(store):
    store._run("""CREATE TABLE IF NOT EXISTS control_session_response(
        lease TEXT PRIMARY KEY, channel TEXT NOT NULL, subject TEXT NOT NULL, ticket TEXT UNIQUE NOT NULL,
        binding TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL,
        claimed INTEGER, updated INTEGER NOT NULL)""")
    store._run("CREATE INDEX IF NOT EXISTS session_recent ON control_session_response(subject,expires)")
    store._run("CREATE INDEX IF NOT EXISTS session_rate ON control_session_response(claimed)")


def status(store):
    setup(store)
    return [dict(row) for row in store._all(
        "SELECT channel,lease,ticket,binding,state,created,expires,claimed,updated "
        "FROM control_session_response ORDER BY updated DESC,rowid DESC LIMIT 100")]


def _healthy(site, target):
    slot = site.sync()
    if not (site.active and site.cfg["node"] != site.cfg["canary"] and slot.get("healthy")
            and not slot.get("rolled_back") and slot["high"] == site.active["revision"]
            and 0 <= site.clock() - slot["end"] <= 30 and target in site.active["targets"]):
        return False
    if site.cfg.get("health_path"):
        health = service.read(site.cfg["health_path"])
        return (health["node"] == site.cfg["node"] and health["revision"] == slot["high"] and health["ok"] is True
                and type(health["at"]) is int and slot["start"] <= health["at"] <= site.clock() <= health["at"] + 30)
    return True


def _frames(cfg, directory, sessions, now):
    """Only a product read through the locally configured connector supplies these signed presence facts."""
    group = directory.group
    src = cfg["sources"][group]
    require(src["format"] == "json" and src["domain"] == directory.domain
            and src["map"] == {"active": directory.domain + ".active"}
            and not set(src).intersection({"fields", "milliseconds"})
            and not set(src.get("aliases", {})).intersection({"session", "asset"}),
            "bind the session source to its own active fact")
    require(directory.target in cfg["targets"])
    adapters.validate_ingress(cfg)
    frames, entries = [], {}
    for item in sessions:
        if item.state != "active":
            continue
        handle = item.handle(directory)
        raw = {"event": "active", "actor": item.actor, "session": handle, "time": int(now // 30) * 30, "id": handle}
        event = adapters.normalize(cfg, group, raw)
        require(event["session"] not in entries)
        entries[event["session"]] = (item, event)
        frames.append(adapters.seal(cfg, event))
    return entries, frames


def collect(cfg, root, group, now):
    """Read only the designated collector grant. Sign specifically for the central evidence store."""
    require(cfg["audience"] == "central" and not cfg.get("node"))
    items = cfg["session_response"]["directories"]
    require(isinstance(items, list) and 1 <= len(items) <= 16)
    require(all(set(item) == {"catalog", "mode"} and item["mode"] == "evidence" for item in items))
    matching = [item["catalog"] for item in items if item["catalog"]["id"] == group]
    require(len(matching) == 1, "one read-only session catalog required")
    directory = Directory(root, matching[0])
    return _frames(cfg, directory, directory.list()[1], now)[1]


def ingest(store, cfg, group, incoming, now):
    """Use the standard authenticated batches under a single transaction, including for a large directory."""
    require(cfg["audience"] == "central" and not cfg.get("node"))
    src = cfg["sources"][group]
    fact = src["domain"] + ".active"
    require(fact in PRESENCE and src["map"] == {"active": fact})
    frames = []
    for frame in incoming:
        event = frame["event"]
        require(len(frames) < LIMIT and len(canonical(frame)) <= 2048)
        require(event["source"] == group and event["fact"] == fact and event["actor"] and event["session"])
        frames.append(frame)
    accepted = 0
    with store.atomic():
        stream.bind(store, cfg)
        for pos in range(0, len(frames), 256):
            accepted += stream.accept(store, cfg, frames[pos:pos+256], now)["accepted"]
    return {"accepted": accepted, "duplicates": len(frames) - accepted}


def _observe(site, directory, sessions):
    cfg, now = site.cfg, site.clock()
    entries, frames = _frames(cfg, directory, sessions, now)
    for pos in range(0, len(frames), 256):
        stream.accept(site.store, cfg, frames[pos:pos+256], now)
    return entries


def _matches(site, lease, event):
    """Require supporting facts for this same session, source, policy and lease at the time of the action."""
    if not _healthy(site, lease["target"]) or lease["revision"] != site.active["revision"]:
        return False
    now = site.clock()
    if lease["until_ts"] <= now or lease["subject"] != event["session"]:
        return False
    if not site.store._all("SELECT 1 FROM control_leases WHERE id=? AND status='waiting' AND until_ts>?",
                           (lease["id"], now)):
        return False
    _, linked = stream.correlated(site.store, event, now)
    if not any(v["id"] == event["id"] for v in linked):
        return False
    for clause in site.active["clauses"]:
        if event["fact"] not in clause:
            continue
        # The latest presence pulse must not renew an old incident or pick a different session.
        selected = [v for v in linked if v["fact"] != event["fact"] or v["id"] == event["id"]]
        policy = dict(site.active, clauses=[clause])
        actions = node.restrictions(policy, selected, [lease["target"]], now)
        if any(digest(action) == lease["id"] for action in actions):
            return True
    return False


def _plan(site, lease, event, item, directory, settings):
    key = secret(site.cfg["identity_env"])
    tenant = site.cfg["tenant"]
    return {"action": "single-session", "provider": directory.kind, "channel": directory.group,
            "operation": "logout" if directory.kind == "keycloak" else "disconnect",
            "tenant": site.cfg["tenant"], "node": site.cfg["node"], "revision": lease["revision"],
            "policy": digest(site.active), "lease": lease["id"], "expires": lease["until_ts"],
            "subject": lease["subject"], "actor": subject(key, tenant, "actor", item.actor),
            "linked_actor": event["actor"], "session": item.binding(directory), "started": item.started,
            "native_ref": mac(key, ["session-ref-v1", tenant, item.sid]),
            "app_refs": [mac(key, ["app-ref-v1", tenant, label]) for _, label in item.applications],
            "asset_ref": mac(key, ["host-ref-v1", tenant, item.host]) if item.host else "",
            "applications": len(item.applications), "configuration": digest([site.cfg, settings])}


def _request(site, outbox, plan):
    now, store = int(site.clock()), site.store
    binding = digest(plan)
    with store.atomic():
        prior = store._all("SELECT * FROM control_session_response WHERE lease=?", (plan["lease"],))
        if prior:
            return dict(prior[0])
        # A new supporting event can lengthen a restriction. Do not generate parallel requests or replay a write.
        if store._all("SELECT 1 FROM control_session_response WHERE subject=? AND "
                      "(state IN ('executing','unconfirmed') OR expires>?)",
                      (plan["subject"], now)):
            return None
        if store._all("SELECT count(*) AS n FROM control_session_response WHERE state='waiting' "
                      "AND expires>?", (now,))[0]["n"] >= site.cfg["session_response"].get("max_pending", 8):
            return None
        ttl = min(120, plan["expires"] - now)
        if ttl < 2:
            return None
        ticket = outbox.request_approval(
            "control", f"Approve one {plan['provider']} session {plan['operation']}?",
            f"Site {plan['node']}. Source {plan['channel']}. User reference {plan['actor'][:16]}. "
            f"Session {plan['subject'][:16]}. Started {plan['started']}. Affected applications {plan['applications']}. "
            f"Policy v{plan['revision']}. This action cannot be undone by lease expiry. "
            f"Check the local session review before approving. Digest {binding}.",
            {**plan, "binding": binding}, timeout_seconds=ttl)
        store._run("INSERT INTO control_session_response VALUES(?,?,?,?,?,'waiting',?,?,NULL,?)",
                   (plan["lease"], plan["channel"], plan["subject"], ticket, binding, now, now+ttl, now))
        site._record(plan["revision"], "session_requested", binding)
        return dict(store._all("SELECT * FROM control_session_response WHERE lease=?", (plan["lease"],))[0])


def _decision(outbox, row, plan, now):
    if now >= row["expires"] or now >= plan["expires"]:
        return "expired"
    if digest(plan) != row["binding"]:
        return "changed"
    receipt = outbox.get(row["ticket"])
    if not (receipt and receipt["kind"] == "control" and outbox.verify(receipt)
            and receipt["payload"] == {**plan, "binding": row["binding"]}
            and row["created"] <= receipt["created"] < row["expires"]):
        return "invalid"
    if receipt["decision"] == "approved":
        if (receipt["by"] and receipt["created"] <= receipt["resolved_at"] <= now < receipt["expires"]):
            return "approved"
        return "invalid"
    return "waiting" if receipt["status"] == "pending" else "declined"


def _finish(site, outbox, row, plan, result, expected="waiting"):
    with site.store.atomic():
        changed = site.store._run("UPDATE control_session_response SET state=?,updated=? WHERE lease=? AND state=?",
                                  (result, int(site.clock()), row["lease"], expected)).rowcount
        if not changed:
            return
        if expected == "waiting":
            outbox.withdraw(row["ticket"])
        site._record(plan["revision"], "session_" + result, row["binding"])
        if expected == "executing":
            outcome = "applied" if result == "verified" else "failed"
            site.store._run("UPDATE control_leases SET status=?,receipt=? WHERE id=? AND status='waiting'",
                            (outcome, str(int(site.clock())), row["lease"]))
        outbox.notify("control", "Session response result", f"Approval {row['ticket']}. Result {result}.",
                      severity="info" if result == "verified" else "warning", dedupe="session-" + row["ticket"])


def _at_limit(site, limit, now):
    return site.store._all("SELECT count(*) AS n FROM control_session_response WHERE claimed>?",
                           (now - 3600,))[0]["n"] >= limit


def _perform(site, outbox, directory, item, event, lease, row, plan, settings, limit, pinned):
    decision = _decision(outbox, row, plan, site.clock())
    if decision != "approved":
        if decision != "waiting":
            _finish(site, outbox, row, plan, decision)
        return decision
    # Resolve the ID again, including holder, start and every application in the sign-on session.
    if _at_limit(site, limit, site.clock()):
        return "rate_limited"
    require(pinned(), "configuration changed")
    token = directory.writer_token(settings["writer"])
    if not pinned() or directory.resolve(item) != item:
        _finish(site, outbox, row, plan, "changed")
        return "changed"
    # Reserve once, durably, before dispatch. An ambiguous network failure must never trigger a second write.
    with site.store.atomic():
        now = site.clock()
        if not pinned() or _decision(outbox, row, plan, now) != "approved" or not _matches(site, lease, event):
            _finish(site, outbox, row, plan, "cancelled")
            return "cancelled"
        if _at_limit(site, limit, now):
            return "rate_limited"
        if not site.store._run("UPDATE control_session_response SET state='executing',claimed=?,updated=? "
                               "WHERE lease=? AND state='waiting' AND claimed IS NULL AND binding=?",
                               (int(now), int(now), row["lease"], row["binding"])).rowcount:
            return "already_claimed"
        site._record(plan["revision"], "session_claimed", row["binding"])
    try:
        directory.execute(item, token)
        result = "verified" if directory.verified(item) else "unconfirmed"
    except ERRORS:
        result = "unconfirmed"
    _finish(site, outbox, row, plan, result, expected="executing")
    return result


def _withdraw(site, outbox, group, valid=()):
    """A later matching snapshot must never revive a ticket that previously lost its scope."""
    for row in site.store._all(
            "SELECT r.*,l.revision FROM control_session_response r LEFT JOIN control_leases l ON l.id=r.lease "
            "WHERE r.channel=? AND r.state='waiting'", (group,)):
        if row["lease"] not in valid:
            _finish(site, outbox, row, {"revision": row["revision"] or 0}, "cancelled")


def _pending(site, directory):
    # The general action view is capped across all products. A backlog for a different product must not
    # prevent this directory from revalidating approvals. Always service outstanding tickets first.
    return [dict(r) for r in site.store._all(
        "SELECT l.id,l.revision,l.target,l.kind,l.subject,l.until_ts FROM control_leases l "
        "LEFT JOIN control_session_response r ON r.lease=l.id "
        "WHERE l.target=? AND l.revision=? AND l.status='waiting' AND l.until_ts>? "
        "AND (r.state IS NULL OR (r.state='waiting' AND r.channel=?)) "
        "ORDER BY r.ticket IS NULL,l.until_ts DESC,l.id",
        (directory.target, site.active["revision"], site.clock(), directory.group))]


def _run(site, outbox, root, settings, limit, pinned):
    require(isinstance(settings, dict) and set(settings) <= {"catalog", "mode", "writer"})
    mode = settings.get("mode", "observe")
    require(mode in ("observe", "evidence", "approval") and ("writer" in settings) == (mode == "approval"))
    directory = Directory(root, settings["catalog"])
    if mode == "approval":
        require(site.cfg["node"] != site.cfg["canary"], "pilot never changes product sessions")
        directory._credentials(settings["writer"])
    apps, sessions = directory.list()
    if mode == "observe":
        _withdraw(site, outbox, directory.group)
        return {"channel": directory.group, "mode": mode, "sessions": len(sessions), "stage": "observing",
                "active": sum(s.state == "active" for s in sessions), "issued": 0, "results": []}
    entries = _observe(site, directory, sessions)
    result = {"channel": directory.group, "mode": mode, "sessions": len(sessions), "active": len(entries),
              "issued": site.drain()["issued"], "results": []}
    if mode == "evidence" or not _healthy(site, directory.target):
        _withdraw(site, outbox, directory.group)
        result["stage"] = "evidence" if mode == "evidence" else "site_unhealthy"
        return result
    result["stage"] = "ready"
    candidates = {}
    for lease in _pending(site, directory):
        if lease["target"] != directory.target or lease["subject"] not in entries:
            continue
        item, event = entries[lease["subject"]]
        if directory.kind == "keycloak" and not all(apps.get(k) == v for k, v in item.applications):
            result["results"].append({"lease": lease["id"], "state": "outside_scope"})
            continue
        if not _matches(site, lease, event):
            continue
        candidates[lease["id"]] = (lease, item, event)
    _withdraw(site, outbox, directory.group, candidates)
    for lease, item, event in candidates.values():
        plan = _plan(site, lease, event, item, directory, settings)
        row = _request(site, outbox, plan)
        if not row:
            result["results"].append({"lease": lease["id"], "state": "deferred"})
        else:
            state = row["state"]
            if state == "waiting":
                state = _perform(site, outbox, directory, item, event, lease, row, plan, settings, limit, pinned)
            result["results"].append({"ticket": row["ticket"], "lease": row["lease"], "state": state})
    return result


def tick(site, outbox, root, pinned=lambda: True):
    require(pinned(), "configuration changed, restart the session worker")
    settings = site.cfg["session_response"]
    require(set(settings) <= {"directories", "max_per_hour", "max_pending"})
    slots = settings.get("max_pending", 8)
    require(type(slots) is int and 1 <= slots <= 64)
    groups, limit = settings["directories"], settings.get("max_per_hour", 2)
    require(type(limit) is int and 1 <= limit <= 100 and isinstance(groups, list) and 1 <= len(groups) <= 16)
    names = {entry["catalog"]["id"] for entry in groups}
    require(len(names) == len(groups))
    setup(site.store)
    result = {"directories": [], "errors": []}
    now = int(site.clock())
    with site.store.atomic():
        for row in site.store._all("SELECT DISTINCT channel FROM control_session_response WHERE state='waiting'"):
            if row["channel"] not in names:
                _withdraw(site, outbox, row["channel"])
        site.store._run("UPDATE control_session_response SET state='expired',updated=? "
                        "WHERE state='waiting' AND expires<=?", (now, now))
        site.store._run("UPDATE control_session_response SET state='unconfirmed',updated=? "
                        "WHERE state='executing' AND claimed<?", (now, now-60))
        site.store._run("DELETE FROM control_session_response WHERE state!='unconfirmed' AND updated<?",
                        (now-90*86400,))
    for index, group in enumerate(groups):
        try:
            region = _run(site, outbox, root, group, limit, pinned)
            result["directories"].append(region)
            if (region["stage"] == "site_unhealthy" or any(r["state"] in (
                    "outside_scope", "unconfirmed", "invalid", "rate_limited") for r in region["results"])):
                result["errors"].append(index)
        except ERRORS:
            result["errors"].append(index)
            _withdraw(site, outbox, group["catalog"]["id"])
    if result["errors"]:
        outbox.notify("control", "Session bridge needs review",
                      "Check the site's signed policy, service health, reader and approval queue locally.",
                      severity="warning", dedupe="session-bridge-review")
    return result


def review(site, outbox, identifier, actor=None):
    """Resolve a private operator-supplied user ID locally, without echoing it into the report."""
    setup(site.store)
    rows = site.store._all("SELECT binding,state FROM control_session_response WHERE ticket=?", (identifier,))
    approval = outbox.get(identifier)
    require(rows and approval and approval["kind"] == "control" and outbox.verify(approval), "invalid session ticket")
    plan = dict(approval["payload"])
    require(plan.pop("binding") == rows[0]["binding"] == digest(plan) and plan["action"] == "single-session"
            and site.cfg["node"] == plan["node"] and site.cfg["tenant"] == plan["tenant"])
    result = {"plan": plan, "status": rows[0]["state"], "decision": approval["decision"]}
    if actor is not None:
        require(isinstance(actor, dict) and "actor" in actor and
                set(actor) <= {"actor", "session", "application", "host"})
        key, tenant = secret(site.cfg["identity_env"]), plan["tenant"]
        match = subject(key, tenant, "actor", actor["actor"]) == plan["actor"]
        if "session" in actor:
            match &= mac(key, ["session-ref-v1", tenant, actor["session"]]) == plan["native_ref"]
        if "application" in actor:
            match &= mac(key, ["app-ref-v1", tenant, actor["application"]]) in plan["app_refs"]
        if "host" in actor:
            match &= mac(key, ["host-ref-v1", tenant, actor["host"]]) == plan["asset_ref"]
        result["matches"] = match
    return result


def reconcile(site, outbox, root, identifier, identity):
    """After an ambiguous write, prove only the present product state. Never re-issue the write."""
    require(isinstance(identity, dict) and {"actor", "session"} <= set(identity)
            and all(isinstance(v, str) for v in identity.values()))
    details = review(site, outbox, identifier, identity)
    require(details["status"] == "unconfirmed" and details["decision"] == "approved" and details["matches"],
            "expected a matching unconfirmed request")
    plan = details["plan"]
    configs = [s for s in site.cfg["session_response"]["directories"] if s["catalog"]["id"] == plan["channel"]]
    require(len(configs) == 1 and digest([site.cfg, configs[0]]) == plan["configuration"])
    directory = Directory(root, configs[0]["catalog"])
    item = Session(identity["session"], identity["actor"], plan["started"], (), "active", identity.get("host", ""))
    expected = subject(secret(site.cfg["identity_env"]), site.cfg["tenant"], "session", item.handle(directory))
    require(expected == plan["subject"], "wrong native session reference")
    if not directory.verified(item):
        return {"ticket": identifier, "state": "unconfirmed"}
    with site.store.atomic():
        require(site.store._run("UPDATE control_session_response SET state='reconciled',updated=? WHERE "
                                "ticket=? AND binding=? AND state='unconfirmed'",
                                (int(site.clock()), identifier, digest(plan))).rowcount == 1)
        site._record(plan["revision"], "session_reconciled", digest(plan))
        outbox.notify("control", "Session state confirmed by later read",
                      f"Approval {identifier}. Session is no longer active. Original cause unknown.",
                      dedupe="reconciled-" + identifier)
    return {"ticket": identifier, "state": "reconciled"}
