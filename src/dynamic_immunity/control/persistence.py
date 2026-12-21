"""An independently authenticated inventory compared to a pinned, operator-reviewed baseline."""
from __future__ import annotations

import hmac
from pathlib import Path

from .gaps import alias, read_object
from .long_cases import DAY, horizon
from .model import PERSISTENCE, WINDOW, digest, exact, mac, name, require, secret, subject

ACCESS = ("account", "credential", "privilege", "startup")
KINDS = (*ACCESS, "agent", "logging", "configuration", "integrity", "deployment")
LIMIT = 4096
SIZE = 2 * 1024 * 1024
KEY = "control-inventory"
ERRORS = (ValueError, OSError, TypeError, KeyError, AttributeError, OverflowError, RecursionError)


def _binding(config):
    spec = config["inventory"]
    source, zone = name(spec["source"]), name(spec["zone"])
    others = config.get("sources", {})
    require(source not in others and all(v["zone"] != zone for v in others.values()),
            "inventory needs its own source and trust zone")
    return dict(tenant=name(config["tenant"]), source=source, zone=zone)


def _key(config):
    key = secret(config["inventory"]["key_env"])
    require(key != secret(config["identity_env"]) and
            all(key != secret(s["key_env"]) for s in config.get("sources", {}).values()),
            "inventory needs a separate key")
    return key


def policy_binding(config):
    """Pinned by the independent validator, approver and publisher, including the trust zone."""
    return digest([_binding(config), alias(config["inventory"]["fingerprint"]),
                   horizon(config.get("history_days", 14))])


def _rows(config, data):
    """Transform stable local identifiers once. Never accept passwords or credential material."""
    require(type(data) is list and len(data) <= LIMIT, "invalid inventory size")
    key, tenant = secret(config["identity_env"]), config["tenant"]
    result = {}
    for item in data:
        exact(item, ("actor", "kind", "object", "state"))
        actor = subject(key, tenant, "actor", item["actor"])
        kind, obj, state = item["kind"], item["object"], item["state"]
        require(actor and kind in KINDS and isinstance(obj, str) and obj.isprintable()
                and obj.strip() == obj and 0 < len(obj) <= 256, "invalid inventory identity")
        if state not in ("present", "enabled", "disabled"):
            alias(state)
        ref = mac(key, ["inventory-object-v1", tenant, actor, kind, obj])
        require(ref not in result, "duplicate inventory object")
        result[ref] = dict(actor=actor, kind=kind, value=mac(key, ["inventory-state-v1", ref, state]),
                           enabled=state in ("present", "enabled"))
    return result


def baseline(config, rows):
    """The operator pins this digest out of band. Runtime observations never replace it."""
    body = dict(format="di.inventory.baseline.v1", **_binding(config), items=_rows(config, rows))
    require(body["items"], "empty reference inventory")
    return dict(body=body, fingerprint=digest(body))


def attest(config, data, now):
    exact(data, ("observed", "complete", "items"))
    at = data["observed"]
    require(data["complete"] is True and type(at) is int and now - WINDOW < at <= now, "stale or incomplete inventory")
    body = dict(format="di.inventory.v1", **_binding(config), audience=name(config["audience"]),
                baseline=alias(config["inventory"]["fingerprint"]), observed=at, items=_rows(config, data["items"]))
    return dict(body=body, mac=mac(_key(config), body))


def _checked(config, now):
    binding = _binding(config)
    spec = config["inventory"]
    exact(spec, ("source", "zone", "key_env", "baseline", "fingerprint", "snapshot"))
    require(all(Path(spec[k]).is_absolute() for k in ("baseline", "snapshot")))
    base = read_object(spec["baseline"], SIZE)
    exact(base, ("body", "fingerprint"))
    require(digest(base["body"]) == base["fingerprint"] == alias(spec["fingerprint"]), "baseline changed")
    current = read_object(spec["snapshot"], SIZE)
    exact(current, ("body", "mac"))
    body = current["body"]
    require(hmac.compare_digest(alias(current["mac"]), mac(_key(config), body)), "invalid inventory signature")
    exact(base["body"], ("format", *binding, "items"))
    exact(body, ("format", *binding, "audience", "baseline", "observed", "items"))
    require(body["format"] == "di.inventory.v1" and base["body"]["format"] == "di.inventory.baseline.v1")
    require(body["baseline"] == base["fingerprint"] and body["audience"] == config["audience"])
    require(type(body["observed"]) is int and now - WINDOW < body["observed"] <= now, "expired inventory")
    for doc in (base["body"], body):
        require(all(doc[k] == v for k, v in binding.items()), "wrong inventory scope")
        require(type(doc["items"]) is dict and len(doc["items"]) <= LIMIT)
        for ref, row in doc["items"].items():
            exact(row, ("actor", "kind", "value", "enabled"))
            alias(ref)
            alias(row["actor"])
            alias(row["value"])
            require(row["kind"] in KINDS and type(row["enabled"]) is bool)
    require(base["body"]["items"], "empty reference inventory")
    return base["body"]["items"], body


def _differences(base, current, previous, at, retention):
    changes = {}
    for ref in sorted(set(base) | set(current)):
        if base.get(ref) == current.get(ref):
            continue
        item = current.get(ref) or base[ref]
        change = "added" if ref not in base else "removed" if ref not in current else "changed"
        marker = digest([ref, change, item])
        prior = previous.get(marker)
        first = prior["first"] if prior and 0 <= at - prior["first"] <= retention else at
        # A deletion, a disabled right or an unclassified hash can only prompt review.
        eligible = (change == "added" and item["enabled"] and item["kind"] in ACCESS
                    and DAY <= at - first <= retention)
        changes[marker] = dict(actor=item["actor"], object_ref=ref, kind=item["kind"], change=change,
                               first=first, confirmed=eligible)
    return changes


def refresh(store, config, now):
    """Fail closed for new evidence. Report collection failure separately from a clean state."""
    try:
        base, body = _checked(config, now)
        at, fingerprint = body["observed"], digest(body)
        age = horizon(config.get("history_days", 14))
        with store.atomic():
            store._run("UPDATE kv SET value=value WHERE key=?", (KEY,))
            old = store.get(KEY, {})
            prior = old.get("changes", {}) if old.get("baseline") == body["baseline"] else {}
            require(at > old.get("observed", 0) or fingerprint == old.get("fingerprint"), "inventory replay")
            changes = _differences(base, body["items"], prior, at, age)
            added = set(changes) - set(prior)
            confirmed = {k for k, item in changes.items() if item["confirmed"]}
            new = confirmed - {k for k, item in prior.items() if item["confirmed"]}
            if fingerprint != old.get("fingerprint") or changes != prior:
                store.put(KEY, dict(baseline=body["baseline"], fingerprint=fingerprint, observed=at, changes=changes))
            report = dict(state="drift" if changes else "clean", observed=at, differences=len(changes),
                          added=len(added), confirmed=len(confirmed), newly_confirmed=len(new),
                          cleared=len(set(prior) - set(changes)))
            events = {}
            for ref in sorted(confirmed):
                actor = changes[ref]["actor"]
                events[actor] = dict(id=digest([fingerprint, actor]), **_binding(config), time=at,
                                     fact=PERSISTENCE, actor=actor, session="", asset="")
            return report, events, {changes[k]["actor"] for k in new}
    except ERRORS:
        return dict(state="unavailable"), {}, set()


def status(store, config, now):
    """Read-only view. Do not consume changes before the periodic worker can notify."""
    old = store.get(KEY, {})
    if not old:
        return dict(state="unobserved")
    state = "drift" if old["changes"] else "clean"
    try:
        _, body = _checked(config, now)
        if digest(body) != old["fingerprint"]:
            state = "pending"
    except ERRORS:
        state = "unavailable"
    return dict(state=state, observed=old["observed"], count=len(old["changes"]),
                changes=[dict(reference=key, **item) for key, item in list(old["changes"].items())[:100]])
