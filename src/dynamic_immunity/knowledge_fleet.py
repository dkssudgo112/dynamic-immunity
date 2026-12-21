"""Opt-in distribution of *untrusted* defense suggestions inside one administrative fleet.

Uses Fleet's authenticated transport with a different token and a dedicated hub.
Only a bounded rule from the closed vocabulary travels. No events, prompts, decisions
about principals, approval authority, service names, executable code or pass flags.
"""
from __future__ import annotations

import json
import sqlite3

from . import config, knowledge
from .control.model import HEX, digest, exact, name, require
from .immune import gap_rules
from .outbox import Outbox

FORMAT = "di.knowledge.v1"
LEASE = 300


def _mapping(engine, direction):
    cfg = engine.config.get("knowledge", {})
    require(knowledge.enabled(engine), "knowledge disabled")
    entries = cfg.get(direction, {})
    require(isinstance(entries, dict) and 0 < len(entries) <= 32,
            "configure explicit knowledge channels")
    try:
        current = config.load(engine.home)
    except SystemExit:
        raise ValueError("reload knowledge settings") from None
    require(current.get("knowledge") == cfg, "reload knowledge settings")
    routes = {}
    for service, channel in entries.items():
        require(isinstance(channel, str) and HEX.fullmatch(channel) and channel not in routes,
                "use unique channel IDs")
        routes[channel] = name(service)
    return routes


def _key(service):
    return "knowledge:received:" + name(service)


def _offer(engine, service, channel):
    """Recheck the actual local decision. Never forward a received proposal."""
    from .immune import adapt
    state = adapt._read(engine.store, service)
    active = state["active"]
    if not active or state["paused"] or active["record"].get("transfer"):
        return None
    plan, context = adapt._plan(engine, service)
    ticket = active["approval"]
    rows = engine.store._all("SELECT * FROM outbox_approvals WHERE id=?", (ticket,))
    require(len(rows) == 1)
    grant = Outbox._public(rows[0])
    record = active["record"]
    title, body, payload = adapt._ticket(record)
    require(grant["kind"] == adapt.KIND and Outbox.verify(grant) and grant["payload"] == payload
            and grant["title"] == title and grant["body"] == body and grant["decision"] == "approved"
            and grant["by"] and grant["created"] <= grant["resolved_at"] < grant["expires"])
    require(context == record["context"] and service == record["service"] and not record["reasons"])
    require(0 <= engine.clock() - grant["resolved_at"] < 90 * knowledge.DAY, "review has aged out")
    adapt._inputs(plan, len(state["rounds"]), engine.clock(), state["rounds"])
    require(adapt._read(engine.store, service) == state)
    rule = adapt._rule(record).export()
    return dict(channel=channel, receipt=digest([channel, ticket, payload]), rule=rule)


class Publisher:
    """No fallback to the ordinary Fleet synchronization protocol."""
    def __init__(self, engine):
        self.engine = engine

    def handle(self, node, message):
        from .immune import adapt
        exact(message, ("node", "format", "channels"))
        channels = message["channels"]
        require(message["format"] == FORMAT and message["node"] == node and isinstance(channels, list))
        require(0 < len(channels) <= 32 and all(type(k) is str and HEX.fullmatch(k) for k in channels))
        mapping = _mapping(self.engine, "publish")
        require(len(set(channels)) == len(channels) and set(channels) <= mapping.keys())
        offers = []
        for channel in channels:
            try:
                offer = _offer(self.engine, mapping[channel], channel)
                if offer:
                    offers.append(offer)
            except adapt.ERRORS + (sqlite3.Error,):
                # A stale source cannot renew a lease. No raw errors leave this machine.
                continue
        return dict(format=FORMAT, at=int(self.engine.clock()), offers=offers)


def _withdraw(engine, service, old, box):
    receipt = old["receipt"]
    store = engine.store
    store.put("knowledge:revoked:" + digest([service, receipt]), True)
    store.put(_key(service), None)
    from .immune import adapt
    state = adapt._locked(store, service)
    affected = False
    for field in ("pending", "active"):
        item = state.get(field)
        if item and item["record"].get("transfer", {}).get("receipt") == receipt:
            record, ticket = item["record"], item["approval"]
            state["rounds"][record["number"]-1]["state"] = "source_withdrawn"
            if field == "active":
                state["paused"] = True
            else:
                # Close the human inbox too. An already queued decision is independently rechecked.
                box.withdraw(ticket)
                state["pending"] = None
                state["last"]["state"] = "source_withdrawn"
            affected = True
            knowledge.record(engine, knowledge.defense, service, record, "source_withdrawn", ticket)
    if affected:
        store.put(adapt._key(service), state)
    knowledge.record(engine, _project, service, old, "withdrawn")


def _project(engine, service, item, state):
    g = knowledge._service(engine, service)
    source = g.node("transfer", item["receipt"], state, valid_until=item["expires"])
    g.link(g.node("service", service), "received", source)


def pull(engine, send, node):
    """Replace a complete authorized snapshot atomically. Ignore no malformed or extra rows."""
    from .immune import adapt
    channels = _mapping(engine, "subscribe")
    store = engine.store
    start = engine.clock()
    prior = {s: store.get(_key(s)) for s in channels.values()}
    request = dict(format=FORMAT, node=node, channels=sorted(channels))
    data = send(json.dumps(request).encode())
    exact(data, ("format", "at", "offers"))
    now = engine.clock()
    require(data["format"] == FORMAT and type(data["at"]) is int and start-60 <= data["at"] <= now+30
            and 0 <= now-start < 60, "stale response")
    require(type(data["offers"]) is list and len(data["offers"]) <= len(channels))
    incoming = {}
    for item in data["offers"]:
        exact(item, ("channel", "receipt", "rule"))
        channel, receipt = item["channel"], item["receipt"]
        require(type(channel) is str and channel in channels and channel not in incoming)
        require(type(receipt) is str and HEX.fullmatch(receipt))
        plan, context = adapt._plan(engine, channels[channel])
        rule = gap_rules.Rule.read(item["rule"], days=plan.get("history_days"))
        require(rule.when in context["targets"], "target not mapped here")
        incoming[channel] = dict(channel=channel, receipt=receipt, rule=rule.export(), binding=context["binding"],
                                 received=now, expires=min(now, data["at"])+LEASE)
    withdrawing = {service for channel, service in channels.items() if prior[service]
                   and prior[service]["receipt"] != incoming.get(channel, {}).get("receipt")}
    # Outbox initialization can migrate its schema. Keep it outside the write transaction.
    box = Outbox(engine.home, engine.config, store, clock=engine.clock) if withdrawing else None
    with store.atomic():
        store._run("UPDATE kv SET value=value WHERE key='knowledge:revision'")
        require(channels == _mapping(engine, "subscribe"))
        for channel, service in channels.items():
            old, new = prior[service], incoming.get(channel)
            require(store.get(_key(service)) == old, "concurrent knowledge refresh")
            if service in withdrawing:
                _withdraw(engine, service, old, box)
            elif old:
                require(old["rule"] == new["rule"] and old["binding"] == new["binding"]
                        and old["channel"] == channel, "source changed under the same receipt")
            if new:
                require(not store.get("knowledge:revoked:"+digest([service, new["receipt"]])), "withdrawn receipt")
                store.put(_key(service), new)
                if not old or old["receipt"] != new["receipt"]:
                    knowledge.record(engine, _project, service, new, "received")
        store.put("knowledge:revision", now)
    return {"received": len(incoming), "absent": len(channels)-len(incoming), "enforcement": False}


def suggestion(engine, service, context):
    cfg = engine.config.get("knowledge", {})
    if not knowledge.enabled(engine) or service not in (cfg.get("subscribe") or {}):
        return None
    item = engine.store.get(_key(service))
    if not item or not item["received"] <= engine.clock() < item["expires"]:
        return None
    if (_mapping(engine, "subscribe").get(item["channel"]) != service
            or item["binding"] != context["binding"]
            or engine.store.get("knowledge:revoked:"+digest([service, item["receipt"]]))):
        return None
    rule = gap_rules.Rule.read(item["rule"], days=context.get("history_days"))
    require(rule.when in context["targets"])
    return dict(receipt=item["receipt"], channel=item["channel"], rule=rule.export())


def require_current(engine, record):
    if "transfer" in record:
        require(suggestion(engine, record["service"], record["context"]) == record["transfer"],
                "knowledge source expired, withdrawn or changed")
