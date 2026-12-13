"""Outbound-only site collector. Advance an append cursor only after authenticated acknowledgements."""
from __future__ import annotations

import os
import secrets
import ssl
from contextlib import closing
from http.client import HTTPSConnection
from pathlib import Path

from ..control import adapters, service
from ..control.model import FUTURE, WINDOW, canonical, digest, exact, mac, name, parse, require, secret
from . import discovery, oauth, receiver, sources


def _project(fields, raw, key, now):
    action = discovery.get(raw, fields["event"])
    require(type(action) in (str, int) and (type(action) is int or receiver.CODE.fullmatch(action)))
    stamp = adapters._time(discovery.get(raw, fields["time"]), fields.get("milliseconds", False))
    require(0 < stamp <= now + FUTURE)
    if stamp <= now - WINDOW:
        return None
    if action not in fields.get("codes", []):
        action = "code." + mac(key, ["action", action])[:24]
    event = {"id": mac(key, ["id", raw]), "event": action, "time": stamp}
    if "actor" in fields:
        actor = discovery.get(raw, fields["actor"])
        require(type(actor) in (str, int) and 0 < len(str(actor)) <= 256)
        identity = secret(fields["actor_env"]) if "actor_env" in fields else key
        event["actor"] = mac(identity, ["actor", actor])
    for flag, path in fields.get("flags", {}).items():
        value = discovery.get(raw, path)
        require(type(value) is bool)
        event[flag] = value
    return event


def _deliver(host, context, events, *, route="/v1/events"):
    payload = canonical(events)
    require(len(payload) <= service.FILE_LIMIT)
    with closing(HTTPSConnection(host.hostname, host.port, context=context, timeout=8)) as client:
        client.request("POST", route, payload, {"Content-Type": "application/json"})
        with client.getresponse() as response:
            require(response.status == 200 and response.headers.get_content_type() == "application/json",
                    "receiver did not acknowledge delivery")
            ack = parse(response.read(1025), 1024)
    exact(ack, ("accepted", "duplicates"))
    require(all(type(n) is int and 0 <= n for n in ack.values()) and sum(ack.values()) == len(events))
    return ack


def ship(engine, path):
    location = Path(path).resolve(strict=True)
    root, cfg = location.parent, service.read(location)
    if cfg.get("protocol") == "di.host.v1":
        from .host_agent import ship as host_ship
        return host_ship(engine, root, cfg)
    exact(cfg, ("id", "origin", "cert", "key", "ca", "source", "fields"))
    host = oauth.origin(cfg["origin"])
    require(host.scheme == "https", "shipping requires HTTPS")
    source, fields = cfg["source"], cfg["fields"]
    require(isinstance(source, dict) and ("file" in source or "sqlite" in source))
    require(isinstance(fields, dict) and {"event", "time"} <= set(fields)
            <= {"event", "time", "actor", "actor_env", "milliseconds", "flags", "codes"})
    if "actor_env" in fields:
        require("actor" in fields and receiver.SUBJECT_KEY.fullmatch(fields["actor_env"]))
        secret(fields["actor_env"])
    require(type(fields.get("milliseconds", False)) is bool)
    require(isinstance(fields.get("codes", []), list) and len(fields.get("codes", [])) <= 256)
    flags = fields.get("flags", {})
    require(isinstance(flags, dict) and len(flags) <= 12)
    for flag in flags:
        require(receiver.CODE.fullmatch(flag) and flag not in {"actor", "time", "event", "id", "session", "asset"}
                and not discovery.PRIVATE.search(flag))
    for ref in [fields["event"], fields["time"], *flags.values(), *([fields["actor"]] if "actor" in fields else [])]:
        discovery.pointer(ref)
        require(not discovery.PRIVATE.search(ref), "do not select sensitive or outcome fields")
    cert, key, ca = (sources.local(root, cfg[k]) for k in ("cert", "key", "ca"))
    require(os.name == "nt" or key.stat().st_mode & 0o077 == 0)
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key, password=lambda: b"")
    slot = "shipping_" + digest([name(cfg["id"]), str(root), source, cfg["origin"]])
    with engine.store.atomic():
        state = engine.store.get(slot)
        if not state:
            state = {"key": secrets.token_hex(32), "cursor": {}}
            engine.store.put(slot, state)
    rows, cursor, rejected = sources.read(root, source, "local", cfg["id"], state["cursor"])
    events, expired = [], 0
    now = int(engine.clock())
    for row in rows:
        try:
            event = _project(fields, row, bytes.fromhex(state["key"]), now)
            if event is None:
                expired += 1
            else:
                events.append(event)
        except discovery.UNSAFE:
            rejected += 1
    result = {"stage": "delivered" if events else "idle", "accepted": 0,
              "duplicates": 0, "rejected": rejected, "expired": expired}
    if events:
        result.update(_deliver(host, context, events))
    if rejected or expired:
        result["stage"] = "delivery_gap"
    with engine.store.atomic():
        require(engine.store.get(slot) == state, "concurrent shipping pass")
        state["cursor"] = cursor
        state["last"] = {**result, "at": now}
        engine.store.put(slot, state)
    return result
