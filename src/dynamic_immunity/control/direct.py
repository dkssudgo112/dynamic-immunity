"""In-process protection for trusted applications using native connections without a session gateway."""
from __future__ import annotations

import threading
import time
from collections import Counter
from copy import deepcopy

from . import client, commands
from .command_values import MAX_ARGS, MAX_FRAME, Response, accepts
from .model import mac, name, require, secret


def _value(value):
    if type(value) is str:
        value = value.encode()
    require(value is None or type(value) in (int, bytes), "unsupported native value")
    return value


def _bytes(value):
    data = _value(value)
    require(data is not None)
    return str(data).encode() if type(data) is int else data


def _append(result, value, depth=0):
    require(depth <= 24)
    if type(value) in (tuple, list, set, dict):
        result.append(b"[")
        for item in value:
            _append(result, item, depth+1)
            if type(value) is dict:
                _append(result, value[item], depth+1)
        result.append(b"]")
    else:
        data = b"" if value is None else str(value).encode() if type(value) is bool else _bytes(value)
        result.append(data + b"\0", 1)


class Direct:
    """One persistent guard per authenticated principal and service. Supply a dedicated, trusted driver."""

    def __init__(self, connection, policy, *, tenant, actor):
        rule = deepcopy(policy)
        commands.validate(rule)
        require(rule["mode"] == "gate" and "responses" in rule)
        require(rule["protocol"] in (*commands.CACHES, "postgresql", "mysql"))
        self._policy, self._connection = rule, connection
        self._tenant, self._actor = name(tenant), name(actor)
        self._lock = threading.Lock()
        self._rates, self._counts = {}, Counter()

    def status(self):
        with self._lock:
            return {"protocol": self._policy["protocol"], "path": "application", **self._counts}

    def _permit(self, op):
        rule = self._policy
        self._counts["checks"] += 1
        allowed = op is not None and not op.refused and op.units <= rule["max_batch"]
        if allowed and op.target in (commands.READ, commands.EXPORT):
            now = int(time.monotonic()*10)
            self._rates = {key: n for key, n in self._rates.items() if now-10 <= key <= now}
            self._rates[now] = self._rates.get(now, 0) + op.units
            allowed = sum(self._rates.values()) <= rule["reads_per_second"]
        adapter = rule.get("adapter")
        if allowed and adapter and op.target in adapter["targets"]:
            subject = mac(secret(adapter["key_env"]), ["direct-v1", self._tenant, adapter["system"], self._actor])
            event = {"actor": subject, "time": int(time.time()), "event": op.target, "resource": op.resource,
                     "verb": op.verb, "protocol": rule["protocol"], "batch": "one" if op.units == 1 else "several"}
            verdict = client.command_verdict(adapter, self._tenant, event)
            allowed = bool(verdict and not verdict["denied"])
        if not allowed:
            self._counts["denied"] += 1
            raise PermissionError("direct operation refused")

    def _inspect(self, result):
        self._counts["response_checks"] += 1
        if result.verdict().blocked:
            self._counts["response_denied"] += 1
            raise PermissionError("direct result withheld")

    def _memcached(self, args):
        verb = args[0].upper()
        require(verb in (b"GET", b"SET", b"DELETE") and len(args) == (3 if verb == b"SET" else 2))
        key = args[1]
        require(1 <= len(key) <= 250 and all(32 < byte < 127 for byte in key))
        code = verb.decode("ascii")
        op = commands.key_command(self._policy, code, commands.MEMCACHED[code], [key], 1)
        self._permit(commands.cache_request(self._policy, op, args[1:], direct=True))
        try:
            if verb == b"GET":
                return self._connection.get(key)
            if verb == b"SET":
                return self._connection.set(key, args[2], noreply=False)
            return self._connection.delete(key, noreply=False)
        except Exception:
            raise PermissionError("native cache operation failed") from None

    def command(self, *args):
        """Use a byte-preserving redis-py or pymemcache connection. No authentication or transaction control here."""
        with self._lock:
            require(self._policy["protocol"] in commands.CACHES and 1 <= len(args) <= MAX_ARGS)
            frozen = tuple(_bytes(v) for v in args)
            require(sum(map(len, frozen)) <= MAX_FRAME and len(frozen[0]) <= 32)
            if self._policy["protocol"] == "memcached":
                reply = self._memcached(frozen)
            else:
                op = commands.redis_command(self._policy, frozen, direct=True)
                require(op is None or op.verb not in ("WATCH", "LOAD"), "use reviewed EVAL bodies and single commands")
                self._permit(op)
                try:
                    reply = self._connection.execute_command(frozen[0].decode("ascii").upper(), *frozen[1:])
                except Exception:
                    raise PermissionError("native cache operation failed") from None
            result = Response(self._policy["responses"])
            _append(result, reply)
            self._inspect(result)
            return reply

    def query(self, statement, parameters=()):
        """Own one explicit transaction. Pin the application template with its original %s placeholders."""
        with self._lock:
            protocol = self._policy["protocol"]
            require(protocol in ("postgresql", "mysql") and type(statement) is str)
            require(type(parameters) in (tuple, list) and len(parameters) <= 256)
            frozen = tuple(parameters)
            values = tuple(_value(value) for value in frozen)
            require(len(statement.encode()) + sum(len(_bytes(v)) for v in values if v is not None) <= MAX_FRAME)
            op = commands.sql_command(self._policy, statement.encode(), prepared=True)
            if op.approved:
                rules = self._policy["statements"][op.statement].get("parameters", [])
                op = commands.bound(op, accepts(rules, values))
            self._permit(op)
            db = self._connection
            require(db.autocommit is False, "use a dedicated transactional connection")
            postgres = protocol == "postgresql"
            idle = db.info.transaction_status == 0 if postgres else db.in_transaction is False
            require(idle, "refusing to take over an existing transaction")
            try:
                rows, result = [], Response(self._policy["responses"])
                cursor = db.cursor(**({} if postgres else {"prepared": True}))
                try:
                    cursor.execute(statement, frozen, **({"prepare": True} if postgres else {}))
                    if cursor.description:
                        for row in cursor:
                            _append(result, row)
                            rows.append(row)
                    if op.action == "dml":
                        limit = self._policy.get("max_affected_rows", self._policy["max_batch"])
                        require(0 <= cursor.rowcount <= limit, "transaction row limit")
                        require(db.info.transaction_status == 2 if postgres else db.in_transaction is True,
                                "expected an open native transaction")
                    require(not cursor.nextset(), "multiple results are unsupported")
                    self._inspect(result)
                finally:
                    cursor.close()
                db.commit()
                return rows
            except Exception:
                try:
                    db.rollback()
                    self._counts["rolled_back"] += 1
                except Exception:
                    db.close()
                raise PermissionError("direct database operation refused or failed") from None
