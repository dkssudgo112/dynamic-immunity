"""Reviewed command contracts for authenticated sessions. Keep all wire data local."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .model import HEX, exact, name, require

READ = "service.read"
WRITE = "service.write"
EXPORT = "service.export"
ADMIN = "service.admin"
TARGETS = (READ, WRITE, EXPORT, ADMIN)
MAX_FRAME = 1024 * 1024
MAX_ARGS = 1024
MAX_HANDLES = 256

# Each entry has one key at position 1 except the explicitly enumerated multi-key forms.
# Commands with dynamic key positions or executable arguments require separate review.
SINGLE = {
    READ: "GET GETRANGE GETBIT STRLEN TTL PTTL TYPE HEXISTS HGET HLEN HSTRLEN LLEN LINDEX "
          "SCARD SISMEMBER ZCARD ZRANK ZSCORE XLEN",
    WRITE: "SET SETEX PSETEX SETNX SETRANGE APPEND INCR INCRBY INCRBYFLOAT DECR DECRBY "
           "EXPIRE EXPIREAT PEXPIRE PEXPIREAT PERSIST HSET HSETNX HMSET HDEL HINCRBY HINCRBYFLOAT "
           "LPUSH RPUSH LSET LTRIM LREM SADD SREM ZADD ZREM ZINCRBY",
    EXPORT: "HGETALL HKEYS HVALS SMEMBERS LRANGE ZRANGE XRANGE XREVRANGE HSCAN SSCAN ZSCAN",
}
REDIS = {op: target for target, words in SINGLE.items() for op in words.split()}
REDIS.update(MGET=READ, EXISTS=READ, HMGET=READ, DEL=WRITE, UNLINK=WRITE, MSET=WRITE, MSETNX=WRITE)
ALL_KEYS = {"MGET", "DEL", "UNLINK", "EXISTS"}
PAIRS = {"MSET", "MSETNX"}
BULK = {"SCAN", "KEYS", "RANDOMKEY", "DUMP"}
CONTROL = {b"AUTH", b"HELLO", b"PING", b"QUIT", b"ECHO"}
FINDINGS = {"burst": "service.bulk", "unusual": "service.anomaly"}


@dataclass(frozen=True)
class Command:
    """An operation name from our vocabulary, a local resource alias and a bounded unit count."""
    verb: str
    target: str
    resource: str
    units: int = 1
    approved: bool = True


def validate(policy):
    require(isinstance(policy, dict) and policy.get("mode") in ("observe", "gate"))
    kind = policy["protocol"]
    require(kind in ("redis", "postgresql", "mysql"))
    table = "namespaces" if kind == "redis" else "statements"
    require(set(policy) <= {"protocol", "mode", table, "max_batch", "reads_per_second", "adapter", "share_findings"})
    require(type(policy.get("share_findings", False)) is bool)
    for field in ("max_batch", "reads_per_second"):
        require(type(policy[field]) is int and 1 <= policy[field] <= 1_000_000)
    rules = policy[table]
    require(isinstance(rules, dict) and 1 <= len(rules) <= (64 if kind == "redis" else 1024))
    if kind == "redis":
        prefixes = []
        for alias, entry in rules.items():
            require(name(alias) != "other")
            exact(entry, ("prefix", "commands"))
            prefix = entry["prefix"]
            require(type(prefix) is str and 1 <= len(prefix.encode()) <= 128 and prefix.isprintable())
            require(not any(prefix.startswith(p) or p.startswith(prefix) for p in prefixes),
                    "choose distinct, non-overlapping Redis key prefixes")
            prefixes.append(prefix)
            verbs = entry["commands"]
            require(isinstance(verbs, list) and verbs and all(v in REDIS for v in verbs)
                    and len(verbs) == len(set(verbs)), "unsupported Redis command")
    else:
        for fingerprint, entry in rules.items():
            require(HEX.fullmatch(fingerprint), "use a statement SHA-256")
            exact(entry, ("resource", "target", "units"))
            require(name(entry["resource"]) != "other")
            require(entry["target"] in TARGETS and type(entry["units"]) is int and 1 <= entry["units"] <= 1_000_000)
    if "adapter" in policy:
        adapter = policy["adapter"]
        exact(adapter, ("system", "contract", "key_env", "port", "targets"))
        name(adapter["system"])
        require(HEX.fullmatch(adapter["contract"]) and re.fullmatch(r"DI_COMMAND_[A-Z0-9_]{1,62}", adapter["key_env"]))
        require(type(adapter["port"]) is int and 0 < adapter["port"] < 65536)
        targets = adapter["targets"]
        require(isinstance(targets, list) and targets and set(targets) <= set(TARGETS)
                and len(set(targets)) == len(targets))
        require(policy["mode"] == "gate", "attach an approved product gate only during enforcement")
        require(set(targets) <= set(operation_scope(policy)))


def operation_scope(policy):
    """A separate signed operation scope is mandatory for every operation we can enforce."""
    active = {"service.access"}
    if policy and policy["mode"] == "gate":
        if policy["protocol"] == "redis":
            active.update(REDIS[v] for item in policy["namespaces"].values() for v in item["commands"])
        else:
            active.update(item["target"] for item in policy["statements"].values())
    return sorted(active)


def summary(policy):
    """Expose the reviewed scope without publishing local prefixes or statement hashes."""
    return {"protocol": policy["protocol"], "mode": policy["mode"], "targets": operation_scope(policy)}


def facts(policy):
    return {"access": "service.access", **(FINDINGS if policy else {})}


def redis_command(policy, args):
    # AUTH and HELLO retain native Redis authentication. No credential argument is a feature.
    op = args[0].upper() if 0 < len(args[0]) <= 32 else b""
    if op in CONTROL or (op == b"CLIENT" and len(args) >= 2 and len(args[1]) <= 16
                         and args[1].upper() in (b"SETNAME", b"SETINFO", b"GETNAME")):
        return None
    verb = op.decode("ascii") if op.isascii() else ""
    if verb not in REDIS:
        return Command(verb if verb in BULK else "OTHER", EXPORT if verb in BULK else ADMIN, "other", approved=False)
    require(len(args) > 1, "missing key")
    if verb == "SET" and any(len(v) == 3 and v.upper() == b"GET" for v in args[3:]):
        # SET GET also discloses an old value. A write grant alone cannot authorize that.
        return Command(verb, WRITE, "other", approved=False)
    if verb in ALL_KEYS:
        keys = args[1:]
    elif verb in PAIRS:
        require(len(args) >= 3 and len(args) % 2 == 1)
        keys = args[1::2]
    else:
        keys = args[1:2]
    units = max(1, len(args) - 2) if verb == "HMGET" else len(keys)
    # Every key in a batch must belong to the same approved namespace.
    for alias, item in policy["namespaces"].items():
        prefix = item["prefix"].encode()
        if keys[0].startswith(prefix):
            if all(key.startswith(prefix) for key in keys):
                return Command(verb, REDIS[verb], alias, units, verb in item["commands"])
            break
    return Command(verb, REDIS[verb], "other", units, False)


def sql_command(policy, sql, *, prepared=False):
    """Match exact application bytes. Never infer authority from a leading SQL keyword."""
    fingerprint = hashlib.sha256(sql).hexdigest()
    entry = policy["statements"].get(fingerprint)
    if not entry or not sql or b"\x00" in sql:
        return Command("OTHER", ADMIN, "other", approved=False)
    return Command("EXECUTE" if prepared else "QUERY", entry["target"], entry["resource"], entry["units"])
