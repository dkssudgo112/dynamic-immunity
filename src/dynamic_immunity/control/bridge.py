"""Pull-based, site-owned product integration. The caller supplies a single expiring-deny primitive."""
from __future__ import annotations

import hmac

from .model import (HEX, IMMUTABLE, RECOVERY, TARGETS, digest, exact, mac, name, require, secret, subject)
from .node import scope


def reconcile(store, config, packet, now, replace):
    """Atomically replace only this bridge's restrictions. Product callbacks must enforce native expiry.

    The private product inventory never enters the packet. A driver receives only local asset handles,
    operation names and deadlines. False or an exception leaves the cursor unchanged for retry. Drivers
    must be idempotent and must never delete or loosen another product's own permissions.
    """
    exact(packet, ("data", "mac"))
    body = packet["data"]
    expected = mac(secret(config["bridge_env"]), ["bridge-v1", body])
    require(type(packet["mac"]) is str and hmac.compare_digest(expected, packet["mac"]), "bad bridge signature")
    exact(body, ("issued", "expires", "node", "tenant", "revision", "scopes", "leases", "sequence"))
    tenant, site = name(config["tenant"]), name(config["node"])
    require(body["tenant"] == tenant and body["node"] == site and type(body["sequence"]) is int,
            "bridge destination mismatch")
    require(type(body["issued"]) is int and body["issued"] <= now < body["expires"] == body["issued"] + 30,
            "stale desired state")
    require(isinstance(body["leases"], list) and len(body["leases"]) <= 10000)
    key = secret(config["identity_env"])
    require(key != secret(config["bridge_env"]), "separate bridge and identity keys required")
    handles = {}
    for kind, mapping in config["inventory"].items():
        for label, handle in mapping.items():
            handles[kind, subject(key, tenant, kind, label)] = handle
    allowed = set(config["targets"])
    require(allowed and allowed <= set(TARGETS) - set(IMMUTABLE + RECOVERY), "invalid local bridge scope")
    actions = {}
    for row in body["leases"]:
        exact(row, ("id", "target", "kind", "subject", "until_ts"))
        target, kind = row["target"], row["kind"]
        if target not in allowed:
            continue
        require(kind == scope(target) and HEX.fullmatch(row["id"]) and HEX.fullmatch(row["subject"]))
        until = row["until_ts"]
        require(type(until) is int and until <= body["issued"] + min(900, config.get("max_ttl", 300)),
                "bridge lifetime exceeds local cap")
        if until <= now:
            continue
        handle = handles.get((kind, row["subject"]))
        require(handle is not None, "unknown local subject")
        key = (target, handle)
        if key not in actions or actions[key]["until"] < until:
            actions[key] = {"target": target, "handle": handle, "until": until, "lease": row["id"]}
    require(len(actions) <= config.get("max_actions", 32), "local containment budget exceeded")
    cursor = "control_bridge_" + digest([tenant, site, sorted(allowed)])
    with store.atomic():
        require(body["sequence"] > store.get(cursor, 0), "bridge replay")
        require(replace(list(actions.values())) is True, "product did not acknowledge desired state")
        store.put(cursor, body["sequence"])
    return {"sequence": body["sequence"], "applied": [value["lease"] for value in actions.values()]}
