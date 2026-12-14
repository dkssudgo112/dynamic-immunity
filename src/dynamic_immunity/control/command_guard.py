"""Site-local command checks and bounded, unlabelled observations for reviewed product learning."""
from __future__ import annotations

import json
import secrets
from statistics import median

from . import client, commands, envoy
from .command_values import Result
from .model import WINDOW, canonical, digest, require

RETENTION = 7 * 86400
SAMPLES = 8192
# Wire order in the signed receipt. Append fields without reordering them.
COUNTS = ("seen", "verified", "denied", "would_deny", "unknown", "burst", "unusual", "adapter_checks",
          "adapter_denied", "adapter_errors", "adapter_unavailable", "invalid_frames",
          "parameter_checks", "parameter_rejected", "transaction_rejected", "response_checks",
          "response_matches", "response_denied", "input_rejected", "script_rejected", "preflight_rejected",
          "commit_prevented")
LEGACY_COUNTS = (COUNTS.index("parameter_checks"), COUNTS.index("input_rejected"))
LEGACY_COUNT = LEGACY_COUNTS[0]


def setup(store):
    for sql in (
        """CREATE TABLE IF NOT EXISTS command_rates(
            owner TEXT, tick INTEGER, units INTEGER, PRIMARY KEY(owner,tick)) WITHOUT ROWID""",
        "CREATE INDEX IF NOT EXISTS command_ticks ON command_rates(tick)",
        """CREATE TABLE IF NOT EXISTS command_patterns(
            owner TEXT, shape TEXT, period INTEGER, seen INTEGER, updated INTEGER,
            PRIMARY KEY(owner,shape,period)) WITHOUT ROWID""",
        "CREATE INDEX IF NOT EXISTS command_recency ON command_patterns(updated)",
        """CREATE TABLE IF NOT EXISTS command_samples(
            channel TEXT, ref TEXT, stamp INTEGER, sample BLOB)""",
        "CREATE INDEX IF NOT EXISTS command_time ON command_samples(stamp)",
        """CREATE TABLE IF NOT EXISTS command_totals(
            ref TEXT PRIMARY KEY, revision INTEGER, stamp INTEGER, counts BLOB)""",
    ):
        store._run(sql)


def receipts(store, assigned, revision, now):
    store._run("DELETE FROM command_rates WHERE tick<?", ((now - WINDOW) * 10,))
    store._run("DELETE FROM command_patterns WHERE updated<?", (now - RETENTION,))
    store._run("DELETE FROM command_samples WHERE stamp<?", (now - RETENTION,))
    store._run("DELETE FROM command_totals WHERE revision!=? OR stamp<=?", (revision, now - WINDOW))
    result = {}
    for row in store._all("SELECT * FROM command_totals WHERE revision=? AND stamp<=?", (revision, now)):
        ref = row["ref"]
        if ref in assigned:
            counts = json.loads(row["counts"])
            # Bound to the checked member in the same signed receipt. Fixed order keeps large rosters compact.
            result[assigned[ref][0]] = [row["stamp"], [counts.get(k, 0) for k in COUNTS]]
    return result


def samples(site, channel, limit):
    """Export only inspection projections. Neither a successful connection nor frequency supplies a label."""
    require(type(limit) is int and 1 <= limit <= 512)
    require(channel in site.cfg["fleet_gate"]["routes"] and any(
        channel in access["plan"].get("inspection", {}) for access in site.cfg["fleet_gate"]["streams"].values()))
    setup(site.store)
    rows = site.store._all("SELECT sample FROM command_samples WHERE channel=? AND stamp>? AND stamp<=? "
                           "ORDER BY rowid DESC LIMIT ?", (channel, site.clock()-RETENTION, site.clock(), limit))
    return [json.loads(row["sample"]) for row in reversed(rows)]


def _valid(gate, session, slot):
    member = gate.current["members"].get(session.key)
    now = gate.site.clock()
    require(not session.revoked.is_set() and slot["high"] == session.revision and member
            and member[:2] == [session.channel, session.ref] and member[2] <= now < member[3])
    require(set(gate.opts["routes"][session.channel]["targets"]) <= set(gate.site.active["targets"]))
    require(gate.site._decide(envoy.TARGET, {"actor": session.subject}, None)["decision"] == "pass")
    return now


def _rate(store, owner, now, units, ceiling):
    # Aggregate across all sessions of one certificate principal and service generation.
    # Include the boundary bucket conservatively (at most 100 ms extra traffic).
    tick = int(now * 10)
    store._run("INSERT INTO command_rates VALUES(?,?,?) ON CONFLICT(owner,tick) "
               "DO UPDATE SET units=units+excluded.units", (owner, tick, units))
    total = store._all("SELECT sum(units) n FROM command_rates WHERE owner=? AND tick BETWEEN ? AND ?",
                       (owner, tick-10, tick))[0]["n"]
    if total > ceiling:
        return "limit"
    if total <= 8:
        return "typical"
    history = store._all("SELECT sum(units) n FROM command_rates WHERE owner=? AND tick>=? AND tick<? "
                         "GROUP BY tick/10 ORDER BY tick/10 DESC LIMIT 60",
                         (owner, tick-WINDOW*10, (int(now)-1)*10))
    if len(history) >= 8 and total > median(row["n"] for row in history) * 4:
        return "surge"
    return "typical"


def _project(store, session, policy, op, now):
    owner = session.subject  # Per-member pseudonym assigned by the authenticated directory.
    period = int(now // 21600) % 4
    shape = digest([policy["protocol"], op.verb, op.target, op.resource])
    history = store._all("SELECT shape,period,seen FROM command_patterns WHERE owner=? AND updated BETWEEN ? AND ?",
                         (owner, int(now)-RETENTION, int(now)))
    if any(row["shape"] == shape and row["period"] == period for row in history):
        pattern = "seen"
    elif sum(row["seen"] for row in history) < 8:
        pattern = "warming"
    else:
        pattern = "shift" if any(row["shape"] == shape for row in history) else "new"
    pace = "typical"
    if op.target in (commands.READ, commands.EXPORT):
        pace = _rate(store, owner, now, op.units, policy["reads_per_second"])
    size = "large" if op.units > policy["max_batch"] else "several" if op.units > 1 else "one"
    event = {"actor": owner, "time": int(now), "event": op.target, "verb": op.verb,
             "resource": op.resource, "period": period, "pattern": pattern, "batch": size,
             "pace": pace, "protocol": policy["protocol"]}
    return event, shape


def _count(store, session, now, **increments):
    rows = store._all("SELECT stamp,counts FROM command_totals WHERE ref=? AND revision=? AND stamp>?",
                      (session.ref, session.revision, int(now)-WINDOW))
    counts = dict.fromkeys(COUNTS, 0)
    if rows:
        counts.update(json.loads(rows[0]["counts"]))
    # A framing error on an idle service must not renew an old observation.
    stamp = int(now) if increments.get("seen") or not counts["seen"] else rows[0]["stamp"]
    if increments.get("adapter_errors") or increments.get("adapter_checks"):
        counts["adapter_unavailable"] = int(increments["adapter_errors"])
    for key, amount in increments.items():
        counts[key] += int(amount)
    store._run("INSERT OR REPLACE INTO command_totals VALUES(?,?,?,?)",
               (session.ref, session.revision, stamp, canonical(counts)))


def invalid(gate, session):
    with gate.transaction() as slot:
        now = _valid(gate, session, slot)
        _count(gate.site.store, session, now, invalid_frames=1)


def _decide(gate, session, policy, op, event, shape, now, adapter=None):
    site, channel = gate.site, session.channel
    store = site.store
    enforce = policy["mode"] == "gate"
    burst = event["pace"] != "typical" or event["batch"] == "large"
    unusual = event["pattern"] in ("new", "shift") or op.refused
    failed = adapter is False
    learned = bool(adapter and adapter["denied"])
    would_deny = op.refused or event["pace"] == "limit" or event["batch"] == "large" or learned or failed
    denied = enforce and would_deny
    control = op.action in ("begin", "commit", "rollback")
    if enforce:
        # Only pre-approved facts, at most one per type and sampling window.
        # A lone local anomaly cannot satisfy a multi-domain policy.
        for trigger, marker in ((burst, "burst"), (unusual or learned, "unusual")):
            if trigger:
                envoy.sample(gate, channel, session.ref, session.actor, product="stream",
                             share=policy.get("share_findings", False), marker=marker)
        if op.approved and not failed:
            if control:
                # Transaction boundaries require live permission but provide no evidence of DML.
                denied = would_deny or site._decide(op.target, {"actor": session.subject}, None)["decision"] != "pass"
            else:
                identity = {"actor": session.actor, "session": None}
                denied = gate._record(channel, session.ref, op.target, identity, veto=would_deny)["decision"] != "pass"
        if site._decide(envoy.TARGET, {"actor": session.subject}, None)["decision"] != "pass":
            denied = True
            gate.stream_stats.revoke(session.subject)
    _count(store, session, now, seen=1, verified=enforce and op.approved and not failed and not control,
           denied=denied, would_deny=would_deny,
           input_rejected=op.issue == "input", script_rejected=op.issue == "script",
           preflight_rejected=op.issue == "preflight",
           parameter_checks=op.parameters, parameter_rejected=op.issue == "parameter",
           transaction_rejected=op.issue == "transaction", unknown=not op.approved,
           burst=burst, unusual=unusual, adapter_checks=bool(adapter),
           adapter_denied=learned, adapter_errors=failed)
    if control:
        return not denied
    if not would_deny and not denied and not burst:
        store._run("INSERT INTO command_patterns VALUES(?,?,?,1,?) ON CONFLICT(owner,shape,period) "
                   "DO UPDATE SET seen=seen+1,updated=excluded.updated",
                   (session.subject, shape, event["period"], int(now)))
    # Store only the bounded projection. The operator reviews outcomes independently.
    sample = {"id": secrets.token_hex(16), "actor": session.subject, "target": op.target,
              "time": event["time"], "event": event}
    row = store._run("INSERT INTO command_samples VALUES(?,?,?,?)",
                     (channel, session.ref, int(now), canonical(sample)))
    store._run("DELETE FROM command_samples WHERE rowid<=?", (row.lastrowid-SAMPLES,))
    return not denied


def check(gate, session, op):
    policy = gate.inspections[session.channel]
    with gate.transaction() as slot:
        now = _valid(gate, session, slot)
        if isinstance(op, Result):
            require("responses" in policy)
            denied = policy["mode"] == "gate" and op.blocked
            _count(gate.site.store, session, now, response_checks=1, response_matches=op.blocked,
                   response_denied=denied, commit_prevented=denied and op.provisional)
            if denied:
                envoy.sample(gate, session.channel, session.ref, session.actor, product="stream",
                             share=policy.get("share_findings", False),
                             marker="unusual" if op.sensitive else "burst")
                if gate.site._decide(envoy.TARGET, {"actor": session.subject}, None)["decision"] != "pass":
                    gate.stream_stats.revoke(session.subject)
            return not denied
        event, shape = _project(gate.site.store, session, policy, op, now)
        adapter = policy.get("adapter")
        # A local refusal is final. Do not forward rejected input to a narrower product vocabulary.
        if (op.refused or event["pace"] == "limit" or event["batch"] == "large"
                or not adapter or op.target not in adapter["targets"]):
            return _decide(gate, session, policy, op, event, shape, now)
    # Never hold the transaction or the site lock while waiting for a different process.
    verdict = client.command_verdict(adapter, gate.tenant, event)
    with gate.transaction() as slot:
        now = _valid(gate, session, slot)
        require(0 <= now-event["time"] <= 5)
        return _decide(gate, session, policy, op, event, shape, now, verdict)
