"""The shared contract. No command, path, arbitrary predicate or opaque vendor payload crosses it."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any

# Domain -> operations an independently installed local guard can mediate.
OPERATIONS = {
    "web": ("request", "admin"), "agent": ("tool",), "mcp": ("call",),
    "vdi": ("connect", "session"), "iam": ("login", "grant", "session"),
    "pam": ("checkout", "elevate", "session"), "host": ("execute", "file", "syscall", "egress"),
    "network": ("connect", "egress"), "database": ("read", "write", "admin", "export"),
    "virtualization": ("console", "configure", "snapshot", "delete"),
    "gerrit": ("read", "push", "merge", "permissions", "plugin", "delete"),
    "jenkins": ("build", "configure", "deploy", "credentials"),
    "cloud": ("read", "write", "grant", "delete"),
    "backup": ("write", "delete", "retention", "restore"),
    "recovery": ("configure", "failover", "restore", "delete"),
    "service": ("access", "read", "write", "admin", "export"),  # additional site-specific products
}
TARGETS = tuple(f"{d}.{a}" for d, actions in OPERATIONS.items() for a in actions)
# Facts are evidence, never commands. Only a configured sensor can assert a fact of its own domain.
SIGNALS = {
    "web": ("anomaly", "sensitive"), "agent": ("violation",), "mcp": ("drift",),
    "vdi": ("risk", "new_session", "active"), "iam": ("risk", "privilege", "active"),
    "pam": ("risk", "privilege", "active"),
    "host": ("process", "file", "syscall", "egress", "module"), "network": ("unusual", "alert", "egress"),
    "database": ("bulk", "sensitive", "admin"), "virtualization": ("console", "configuration", "snapshot"),
    "gerrit": ("ref", "permission", "merge", "plugin", "access", "delete"),
    "jenkins": ("build", "configuration", "deploy", "credential"),
    "cloud": ("policy", "resource", "access"), "backup": ("retention", "delete", "access"),
    "recovery": ("change", "restore", "delete"),
    "service": ("anomaly", "privilege", "access", "change", "bulk"),
}
# Existing learner bit positions must remain stable when adding session evidence.
PRESENCE = ("iam.active", "vdi.active", "pam.active")
# Only the local inventory verifier may assert this fact. Keep previous bit positions stable.
PERSISTENCE = "service.persistence"
FACTS = tuple(f"{d}.{s}" for d, signals in SIGNALS.items() for s in signals if s != "active") + PRESENCE + (PERSISTENCE,)
WINDOW = 300
FUTURE = 5
MAX_BODY = 65536
HEX = re.compile("[0-9a-f]{64}")
NAME = re.compile("[a-z][a-z0-9_.-]{0,63}")
SUBJECTS = ("actor", "session", "asset")
IMMUTABLE = ("backup.delete", "backup.retention", "recovery.delete")
RECOVERY = ("backup.restore", "recovery.failover", "recovery.restore", "recovery.configure")


class Refused(ValueError):
    pass


def require(test, message="invalid control data"):
    if not test:
        raise Refused(message)


def exact(data, names):
    require(isinstance(data, dict) and set(data) == set(names), "unexpected or missing fields")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def parse(raw: bytes, limit=MAX_BODY):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj
    require(0 < len(raw) <= limit, "invalid message size")
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))
    except (RecursionError, UnicodeError, ValueError) as exc:
        raise Refused("invalid JSON") from exc


def name(value):
    require(isinstance(value, str) and NAME.fullmatch(value), "invalid local name")
    return value


def secret(env):
    require(isinstance(env, str) and re.fullmatch("[A-Z][A-Z_0-9]{1,80}", env), "invalid key reference")
    key = os.environ.get(env, "").encode()
    require(len(key) >= 32, "missing or short control key")
    return key


def mac(key, data):
    return hmac.new(key, canonical(data), hashlib.sha256).hexdigest()


def subject(key, tenant, kind, value):
    if value is None or value == "":
        return ""
    require(kind in SUBJECTS and type(value) in (str, int), "invalid identity")
    raw = str(value)
    require(raw == raw.strip() and raw.isprintable() and len(raw) <= 256, "invalid identity")
    return mac(key, ["subject-v1", tenant, kind, raw])


def check_event(event, now=None):
    exact(event, ("id", "time", "tenant", "source", "zone", "fact", *SUBJECTS))
    for k in ("tenant", "source", "zone"):
        name(event[k])
    require(event["fact"] in FACTS and event["fact"] != PERSISTENCE
            and type(event["time"]) is int and event["time"] > 0)
    require(isinstance(event["id"], str) and HEX.fullmatch(event["id"]))
    require(any(event[k] for k in SUBJECTS), "missing trusted identity")
    require(all(isinstance(event[k], str) and (not event[k] or HEX.fullmatch(event[k])) for k in SUBJECTS))
    if now is not None:
        require(now - WINDOW < event["time"] <= now + FUTURE, "stale or future evidence")
    return event


def supports_inventory(clause, targets):
    return PERSISTENCE not in clause or (
        all(not target.startswith("host.") and not target.endswith(".session") for target in targets)
        and all(not f.startswith("service.") and f not in PRESENCE for f in clause if f != PERSISTENCE)
    )


def check_policy(policy):
    exact(policy, ("format", "tenant", "revision", "clauses", "targets", "ttl", "parent"))
    require(policy["format"] == "di.control.v1")
    name(policy["tenant"])
    require(type(policy["revision"]) is int and 1 <= policy["revision"] < 2**53)
    require(type(policy["ttl"]) is int and 15 <= policy["ttl"] <= 900)
    require(isinstance(policy["parent"], str) and (HEX.fullmatch(policy["parent"]) or not policy["parent"]))
    require(not policy["parent"] or policy["revision"] > 1, "invalid lineage")
    targets = policy["targets"]
    require(isinstance(targets, list) and 1 <= len(targets) <= len(TARGETS))
    require(all(t in TARGETS and t not in IMMUTABLE + RECOVERY for t in targets), "unsupported target")
    require(targets == sorted(set(targets)))
    clauses = policy["clauses"]
    require(isinstance(clauses, list) and 1 <= len(clauses) <= 16)
    for c in clauses:
        require(isinstance(c, list) and 2 <= len(c) <= 6)
        require(all(f in FACTS for f in c) and c == sorted(set(c)))
        require(len({f.split(".")[0] for f in c}) >= 2, "two domains required")
        require(set(c) - set(PRESENCE), "session presence alone cannot justify containment")
        require(supports_inventory(c, targets), "inventory needs independent signals and actor-scoped targets")
    require(clauses == sorted(clauses) and len(set(map(tuple, clauses))) == len(clauses))
    return policy


def follows(policy, prior):
    """A normal rollout is additive. Only the local rollback path can restore a previous snapshot."""
    check_policy(policy)
    if prior is None:
        require(not policy["parent"], "missing parent")
        return
    check_policy(prior)
    require(policy["tenant"] == prior["tenant"] and policy["revision"] > prior["revision"]
            and policy["parent"] == digest(prior), "policy lineage mismatch")
    require(all(c in policy["clauses"] for c in prior["clauses"])
            and set(prior["targets"]) <= set(policy["targets"]) and policy["ttl"] >= prior["ttl"],
            "weakening not permitted")
