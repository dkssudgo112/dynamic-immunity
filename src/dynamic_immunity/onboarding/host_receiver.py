"""Enroll a reporting host by certificate. A source never selects another system or a signing scope."""
from __future__ import annotations

import re

from ..control import service
from ..control.model import FUTURE, HEX, WINDOW, canonical, digest, exact, mac, name, parse, require
from . import catalogs, fleet, host_agent, host_logs

SCHEMA = """CREATE TABLE IF NOT EXISTS host_members(
    channel TEXT NOT NULL, member TEXT NOT NULL, scope TEXT NOT NULL, since INTEGER, checked INTEGER,
    PRIMARY KEY(channel,member))"""


def publish(queue, batch):
    """Index the current directory in the transaction that commits the poll and acknowledges its records."""
    if "roster" not in queue.cfg:
        return
    queue.store._run("DELETE FROM host_members WHERE channel=?", (queue.binding,))
    if batch.failed:
        return
    # Only active, unambiguous roles receive a profile in fleet.load. An unhealthy reader must be able
    # to submit a later recovery heartbeat without being eligible for a product check in the meantime.
    values = [(queue.binding, key, m.scope, m.since, batch.cursor["directory_at"])
              for key, m in batch.members.items() if m.profile]
    queue.store.conn.executemany("INSERT INTO host_members VALUES(?,?,?,?,?)", values)


def enqueue(queue, row, now):
    """One compact request marker per host poll, with a separate pending-body budget."""
    from .receiver import CAPACITY, Busy
    store = queue.store
    binding, _, member, *_ = row
    with store.atomic():
        store._run("DELETE FROM incoming_events WHERE channel=? AND ts<=? AND body IS NULL",
                   (binding, now-WINDOW))
        if "roster" not in queue.cfg:
            added = store._run("INSERT OR IGNORE INTO host_members VALUES(?,?,?,0,0)",
                               (binding, member, "")).rowcount
            if added:
                size = store._all("SELECT count(*) AS n FROM host_members WHERE channel=?", (binding,))[0]["n"]
                if size > queue.member_limit:
                    raise Busy()
        added = store._run("INSERT OR IGNORE INTO incoming_events"
                           "(channel,peer,member,fingerprint,ts,body) VALUES(?,?,?,?,?,?)", row).rowcount
        if added:
            pending = store._all("SELECT count(*) AS n FROM incoming_events WHERE channel=? AND body IS NOT NULL",
                                 (binding,))[0]["n"]
            own = store._all("SELECT count(*) AS n FROM incoming_events WHERE channel=? AND member=?",
                             (binding, member))[0]["n"]
            if pending > CAPACITY or own > 64:
                raise Busy()
    queue.add("accepted" if added else "duplicates", 1)
    return {"accepted": added, "duplicates": 1-added}


def validate(cfg):
    require(cfg.get("domain", "host") == "host")
    require(30 <= cfg["max_age"] <= 3600)
    streams = host_logs.validate(cfg["streams"])
    common = catalogs.COMMON | {"streams", "member_limit"}
    if "roster" not in cfg:
        require(set(cfg) <= common)
        return
    require(set(cfg) <= common | {"profiles", "zone", "roster", "group_by", "format"})
    require(cfg["group_by"] == "certificate" and cfg["format"] == "native" and name(cfg["zone"]))
    require(1 <= len(cfg["profiles"]) <= 128 and not cfg.get("bindings"))
    # Only reviewed, provider-specific Windows IDs or events from a systemd unit can have a signed map.
    allowed = set()
    for alias, spec in streams.items():
        if spec["os"] == "windows" and spec["channel"].casefold() != "forwardedevents":
            allowed.update(f"{alias}.id-{n}" for n in spec.get("event_ids", []))
        if spec["os"] == "linux" and "unit" in spec:
            allowed.update(alias+"."+kind for kind in ("error", "warning"))
    for role, details in cfg["profiles"].items():
        require(set(details) <= {"domain", "signal"} and details["domain"] == "host")
        if "signal" in details:
            signal = details["signal"]
            require(set(signal) == {"channel", "map"} and set(signal["map"]) <= allowed,
                    "review the native source and event identity before signing")
            fleet.channel(cfg, role)


def _system(queue, peer, now, issued):
    cfg = queue.cfg
    if "roster" not in cfg:
        return catalogs.identifier(queue.tenant, cfg["id"], [peer]), "", 0
    alias = peer.removesuffix("." + cfg["source"]["dns_suffix"])
    require(re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", alias))
    key = catalogs.identifier(queue.tenant, cfg["id"], [alias])
    records = queue.store._all("SELECT * FROM host_members WHERE channel=? AND member=?", (queue.binding, key))
    require(records and not queue.store.get("inventory_invalid"), "host not in active directory")
    grant, = records
    require(0 <= now - grant["checked"] < min(cfg["max_age"], WINDOW) and grant["since"] <= now)
    if grant["since"]:
        require(issued is not None and grant["since"] <= issued <= now + FUTURE,
                "reissue the reporting certificate after a directory reassignment")
    return key, grant["scope"], grant["since"]


def project(queue, peer, data, now, issued):
    cfg = queue.cfg
    key, scope, since = _system(queue, peer, now, issued)
    body = parse(data, service.FILE_LIMIT)
    require(isinstance(body, list) and len(body) == 1)
    packet = body[0]
    exact(packet, {"protocol", "tenant", "group", "profile", "platform", "at", "nonce", "gap", "channels"})
    require(packet["protocol"] == host_agent.PROTOCOL and packet["tenant"] == queue.tenant
            and packet["group"] == cfg["id"] and packet["profile"] == digest(cfg["streams"]))
    when = packet["at"]
    require(type(when) is int and now - WINDOW < when <= now + FUTURE)
    require(type(packet["gap"]) is bool and HEX.fullmatch(packet["nonce"]))
    platform = packet["platform"]
    expected = {k: v for k, v in cfg["streams"].items() if v["os"] == platform}
    require(expected)
    exact(packet["channels"], expected)
    collected, channels = [], {}
    seen = set()
    for alias, rule in expected.items():
        one = packet["channels"][alias]
        exact(one, {"events", "status"})
        events = one["events"]
        require(isinstance(events, list) and len(events) <= host_logs.MAX_RECORDS // len(expected))
        require(one["status"] in ("ready", "gap", "unavailable"))
        codes = {"info", "error", "warning"} | {"id-" + str(n) for n in rule.get("event_ids", [])}
        channel = {"status": one["status"], "events": 0, "last_event": 0, "errors": 0, "prior_events": 0}
        for row in events:
            exact(row, {"id", "time", "code"})
            stamp = row["time"]
            require(type(stamp) is int and when - WINDOW < stamp <= min(when, now) + FUTURE)
            require(row["code"] in codes and HEX.fullmatch(row["id"]) and row["id"] not in seen)
            seen.add(row["id"])
            if stamp < since:
                channel["prior_events"] += 1
                continue
            channel["events"] += 1
            channel["last_event"] = max(stamp, channel["last_event"])
            channel["errors"] += int(row["code"] == "error")
            collected.append({"time": stamp, "event": alias+"."+row["code"], "asset": key,
                              "id": mac(queue.key, [key, scope, row["id"]])})
        channels[alias] = channel
    summary = {"channels": channels, "at": when, "platform": platform, "gap": packet["gap"]}
    stored = {"summary": summary, "events": collected, "scope": scope}
    return [(queue.binding, mac(queue.key, [queue.tenant, peer]), key, mac(queue.key, [key, packet["nonce"]]),
             when, canonical(stored))]


def merge(batch, root, entries, now):
    """Match durable submissions again against the current generation before releasing any evidence."""
    managed = "roster" in batch.cfg
    if managed:
        fleet.load(batch, root, now, catalogs._reader, catalogs._otel, directory_only=True)
        batch.cursor["directory_at"] = now
    else:
        batch.retain()
        for peer in batch.cfg["source"].get("peers", []):
            key = catalogs.identifier(batch.tenant, batch.group, [peer])
            batch.members.setdefault(key, catalogs.Member())
    previous = batch.prior.get("cursor", {}).get("hosts", {})
    states = {}
    for key, member in batch.members.items():
        old = previous.get(key, {})
        if not member.stage and old.get("scope") == member.scope:
            states[key] = old
    for entry in entries:
        key = entry["member"]
        packet = parse(entry["body"], service.FILE_LIMIT)
        summary = packet["summary"]
        if not managed:
            batch.members.setdefault(key, catalogs.Member())
        member = batch.members.get(key)
        if (member is None or member.stage or member.scope != packet["scope"]
                or summary["at"] < member.since or summary["at"] < states.get(key, {}).get("at", 0)):
            batch.rejected += 1
            batch.pending.append((entry["seq"], None))
            continue
        batch.pending.append((entry["seq"], key))
        old = states.get(key, {})
        if old.get("seq", 0) < entry["seq"]:
            for alias, item in summary["channels"].items():
                prior = old.get("channels", {}).get(alias, {})
                item["last_event"] = max(prior.get("last_event", 0), item["last_event"])
                item["received"] = prior.get("received", 0) + item["events"]
                item["errors"] += prior.get("errors", 0)
            states[key] = dict(summary, scope=member.scope, seq=entry["seq"])
        member.rows.extend(row for row in packet["events"] if row["time"] >= member.since)
    require(len(batch.members) <= batch.cfg.get("member_limit", 512))
    batch.cursor["hosts"] = states
    for key, member in batch.members.items():
        if member.stage:
            continue
        state = states.get(key)
        if not state:
            member.stage = "awaiting_agent"
            member.level = "metadata"
            continue
        channels = state["channels"]
        latest = max(v["last_event"] for v in channels.values())
        member.level = "audit" if now-WINDOW < latest <= now+FUTURE else "metric"
        member.host = {"at": state["at"], "platform": state["platform"], "channels": channels,
                       "gap": state["gap"], "last_event": latest or None}
        if not now-batch.cfg["max_age"] < state["at"] <= now+FUTURE:
            member.stage = "agent_stale"
        elif any(v["status"] == "unavailable" for v in channels.values()):
            member.stage = "reader_unavailable"
        elif state["gap"] or any(v["status"] == "gap" for v in channels.values()):
            member.stage = "audit_gap"
