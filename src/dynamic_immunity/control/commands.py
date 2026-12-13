"""Reviewed command contracts for authenticated sessions. Keep all wire data local."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace

from .command_values import MAX_ARGS, MAX_FRAME, accepts, validate_parameters, validate_responses
from .model import HEX, exact, name, require

READ = "service.read"
WRITE = "service.write"
EXPORT = "service.export"
ADMIN = "service.admin"
TARGETS = (READ, WRITE, EXPORT, ADMIN)
RESP = ("redis", "valkey")
CACHES = (*RESP, "memcached")
MEMCACHED = {"GET": READ, "GETS": READ, "SET": WRITE, "ADD": WRITE, "REPLACE": WRITE,
             "CAS": WRITE, "DELETE": WRITE, "TOUCH": WRITE, "INCR": WRITE, "DECR": WRITE}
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
REDIS.update(WATCH=READ, MGET=READ, EXISTS=READ, HMGET=READ, DEL=WRITE, UNLINK=WRITE, MSET=WRITE, MSETNX=WRITE)
ALL_KEYS = {"WATCH", "MGET", "DEL", "UNLINK", "EXISTS"}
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
    statement: str = field(default="", repr=False)
    parameters: bool = False
    issue: str = ""

    @property
    def refused(self):
        return not self.approved or bool(self.issue)


def validate(policy):
    require(isinstance(policy, dict) and policy.get("mode") in ("observe", "gate"))
    kind = policy["protocol"]
    require(kind in (*CACHES, "postgresql", "mysql"))
    table = "namespaces" if kind in CACHES else "statements"
    fields = {"protocol", "mode", table, "max_batch", "reads_per_second", "adapter", "share_findings", "responses"}
    if kind in RESP:
        fields.update(("scripts", "max_transaction"))
    require(set(policy) <= fields)
    if "responses" in policy:
        validate_responses(policy["responses"])
    if "max_transaction" in policy:
        require(type(policy["max_transaction"]) is int and 1 <= policy["max_transaction"] <= 128)
    require(type(policy.get("share_findings", False)) is bool)
    for field in ("max_batch", "reads_per_second"):
        require(type(policy[field]) is int and 1 <= policy[field] <= 1_000_000)
    rules = policy[table]
    require(isinstance(rules, dict) and 1 <= len(rules) <= (64 if kind in CACHES else 1024))
    if kind in CACHES:
        prefixes = []
        for alias, entry in rules.items():
            require(name(alias) != "other")
            exact(entry, ("prefix", "commands"))
            prefix = entry["prefix"]
            require(type(prefix) is str and 1 <= len(prefix.encode()) <= 128 and prefix.isprintable())
            require(not any(prefix.startswith(p) or p.startswith(prefix) for p in prefixes),
                    "choose distinct, non-overlapping cache key prefixes")
            prefixes.append(prefix)
            verbs = entry["commands"]
            vocabulary = MEMCACHED if kind == "memcached" else REDIS
            require(isinstance(verbs, list) and verbs and all(v in vocabulary for v in verbs)
                    and len(verbs) == len(set(verbs)), "unsupported cache command")
            if "WATCH" in verbs:
                require("max_transaction" in policy)
        scripts = policy.get("scripts", {})
        require(isinstance(scripts, dict) and len(scripts) <= 128)
        for fingerprint, spec in scripts.items():
            require(HEX.fullmatch(fingerprint))
            exact(spec, ("namespace", "target", "keys", "parameters"))
            require(spec["namespace"] in rules and spec["target"] in (READ, WRITE, EXPORT))
            require(type(spec["keys"]) is int and 1 <= spec["keys"] <= MAX_ARGS)
            validate_parameters(spec["parameters"])
    else:
        for fingerprint, entry in rules.items():
            require(HEX.fullmatch(fingerprint), "use a statement SHA-256")
            if "parameters" in entry:
                exact(entry, ("resource", "target", "units", "parameters"))
                validate_parameters(entry["parameters"])
            else:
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
        if policy["protocol"] in CACHES:
            vocabulary = MEMCACHED if policy["protocol"] == "memcached" else REDIS
            active.update(vocabulary[v] for item in policy["namespaces"].values() for v in item["commands"])
            if policy.get("scripts"):
                active.add(ADMIN)  # SCRIPT LOAD can only cache an approved body
                active.update(rule["target"] for rule in policy["scripts"].values())
        else:
            active.update(item["target"] for item in policy["statements"].values())
    return sorted(active)


def summary(policy):
    """Expose the reviewed scope without publishing local prefixes or statement hashes."""
    return {"protocol": policy["protocol"], "mode": policy["mode"], "targets": operation_scope(policy)}


def facts(policy):
    return {"access": "service.access", **(FINDINGS if policy else {})}


def _script(policy, verb, args, cached):
    if len(args) >= 3:
        if verb in ("EVAL", "EVAL_RO"):
            fingerprint = hashlib.sha256(args[1]).hexdigest()
        else:
            fingerprint = cached.get(args[1].lower()) if len(args[1]) == 40 else None
        spec = policy.get("scripts", {}).get(fingerprint)
        if spec and verb.endswith("_RO") == (spec["target"] != WRITE):
            alias, n = spec["namespace"], spec["keys"]
            prefix = policy["namespaces"][alias]["prefix"].encode()
            if args[2] == str(n).encode() and len(args) >= 3+n and all(
                    key.startswith(prefix) for key in args[3:3+n]):
                valid = accepts(spec["parameters"], args[3+n:])
                return Command(verb, spec["target"], alias, n, parameters=True,
                               issue="" if valid else "parameter")
    return Command(verb, ADMIN, "other", approved=False)


def redis_command(policy, args, cached=None):
    # AUTH and HELLO retain native Redis authentication. No credential argument is a feature.
    op = args[0].upper() if 0 < len(args[0]) <= 32 else b""
    if op in CONTROL or (op == b"CLIENT" and len(args) >= 2 and len(args[1]) <= 16
                         and args[1].upper() in (b"SETNAME", b"SETINFO", b"GETNAME")):
        return None
    verb = op.decode("ascii") if op.isascii() else ""
    if verb == "SCRIPT" and len(args) == 3 and args[1].upper() == b"LOAD":
        rule = policy.get("scripts", {}).get(hashlib.sha256(args[2]).hexdigest())
        if rule:
            return Command("LOAD", ADMIN, rule["namespace"])
    if verb in ("EVAL", "EVAL_RO", "EVALSHA", "EVALSHA_RO"):
        return _script(policy, verb, args, cached or {})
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
    return key_command(policy, verb, REDIS[verb], keys, units)


def key_command(policy, verb, target, keys, units):
    # Every key in a batch must belong to the same approved namespace.
    for alias, item in policy["namespaces"].items():
        prefix = item["prefix"].encode()
        if keys[0].startswith(prefix):
            if all(key.startswith(prefix) for key in keys):
                return Command(verb, target, alias, units, verb in item["commands"])
            break
    return Command(verb, target, "other", units, False)


def sql_command(policy, sql, *, prepared=False):
    """Match exact application bytes. Never infer authority from a leading SQL keyword."""
    fingerprint = hashlib.sha256(sql).hexdigest()
    entry = policy["statements"].get(fingerprint)
    if not entry or not sql or b"\x00" in sql:
        return Command("OTHER", ADMIN, "other", approved=False)
    missing = not prepared and bool(entry.get("parameters"))
    return Command("EXECUTE" if prepared else "QUERY", entry["target"], entry["resource"], entry["units"],
                   statement=fingerprint, parameters=missing, issue="parameter" if missing else "")


def bound(op, accepted):
    return replace(op, parameters=True, issue="" if accepted else "parameter")


def acl_preview(policy, user):
    """Offline native Redis/Valkey selectors for a disabled account without login credentials."""
    validate(policy)
    require(policy["protocol"] in RESP and policy["mode"] == "gate")
    require(name(user) != "default")
    selectors = []
    for rule in policy["namespaces"].values():
        prefix = rule["prefix"]
        require(re.fullmatch(r"[a-zA-Z0-9:._/-]+", prefix), "ACL prefixes must be literal")
        verbs = set(rule["commands"]) - {"WATCH"}
        # Native ACLs cannot distinguish SET from SET GET or inspection-only suboptions.
        require("SET" not in verbs or "GET" in verbs, "a native SET grant also allows SET GET")
        if verbs:
            selectors.append("(~" + prefix + "* " + " ".join("+" + v.lower() for v in sorted(verbs)) + ")")
    require(selectors)
    return {"active": False, "protocol": policy["protocol"], "user": user,
            "acl": " ".join(["user", user, "reset", "off", "-@all", "+ping", *selectors]),
            "scope": "native command and key permissions only",
            "excluded": ["scripts", "transactions", "rate", "batch", "responses", "adapter"]}


def cache_stats(policy, data):
    """Project only native INFO commandstats counters. These are server totals, never gateway evidence."""
    validate(policy)
    require(policy["protocol"] in RESP and 0 < len(data) <= MAX_FRAME)
    known = set(REDIS) | BULK | {"EVAL", "EVAL_RO", "EVALSHA", "EVALSHA_RO", "MULTI", "EXEC", "DISCARD"}
    declared = {v for group in policy["namespaces"].values() for v in group["commands"]}
    if policy.get("max_transaction"):
        declared.update(("MULTI", "EXEC", "DISCARD"))
    for spec in policy.get("scripts", {}).values():
        suffix = "" if spec["target"] == WRITE else "_RO"
        declared.update(("EVAL"+suffix, "EVALSHA"+suffix))
    counters = {}
    for line in data.splitlines():
        if not line or line.lower() == b"# commandstats":
            continue
        raw, sep, fields = line.partition(b":")
        require(sep and raw.startswith(b"cmdstat_") and len(line) <= 4096)
        verb = raw[8:].decode("ascii").upper()
        if verb not in known:
            verb = "OTHER"
        values = {}
        for field in fields.split(b","):
            key, eq, value = field.partition(b"=")
            if key in (b"calls", b"rejected_calls", b"failed_calls"):
                require(eq and value.isdigit() and len(value) <= 20 and key not in values)
                values[key] = int(value)
        require(b"calls" in values)
        counts = counters.setdefault(verb, {})
        for key, value in values.items():
            label = key.decode("ascii")
            counts[label] = counts.get(label, 0) + value
    require(counters, "supply an INFO commandstats snapshot")
    return {"scope": "server totals", "verified_operations": 0, "commands": counters,
            "outside_contract": sorted(v for v in counters if v != "OTHER" and v not in declared)}
