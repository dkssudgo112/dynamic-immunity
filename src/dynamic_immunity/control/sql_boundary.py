"""Keep reviewed DML provisional until the server confirms a transaction and its results pass."""
from __future__ import annotations

import re
from dataclasses import replace

from .command_values import Result, _Input
from .model import require


def operation(sql, target, prepared):
    """Further restrict exact reviewed bytes. Classification alone never grants a statement."""
    text = sql.strip().upper()
    if not text or any(token in text for token in (b";", b"/*", b"--", b"#", b"\0")):
        return ""
    if target == "service.write":
        if not prepared:
            if text in (b"BEGIN", b"START TRANSACTION"):
                return "begin"
            if text in (b"COMMIT", b"ROLLBACK"):
                return text.lower().decode()
        if re.match(rb"(?:UPDATE|INSERT|DELETE)[ \t\r\n]", text):
            return "dml"
    elif target in ("service.read", "service.export") and re.match(rb"SELECT[ \t\r\n]", text):
        return "read"
    elif target == "service.admin" and not prepared and (
            re.fullmatch(rb"SET NAMES '[A-Z0-9_]+'(?: COLLATE '[A-Z0-9_]+')?", text)
            or text in (b"DEALLOCATE ALL", b"SET @@SESSION.AUTOCOMMIT = ON", b"SET AUTOCOMMIT=1")):
        return "setup"
    return ""


class Boundary:
    """One outstanding execution. A withheld result closes the backend without forwarding COMMIT."""
    def __init__(self, policy):
        self.limit = policy.get("max_affected_rows", policy["max_batch"])
        self.active = False
        self.pending = ""
        self.affected = 0

    def start(self, op):
        require(not self.pending, "finish the previous transaction cycle")
        action = op.action
        if op.refused:
            return op
        if ((action in ("dml", "commit", "rollback") and not self.active)
                or (action in ("begin", "setup") and self.active) or not action):
            return replace(op, issue="preflight")
        self.pending = action
        return op

    def finish(self, active, failed=False):
        if not failed:
            expected = self.active
            if self.pending in ("commit", "rollback"):
                expected = False
            elif self.pending == "begin":
                expected = True
            require(active == expected, "native transaction state changed unexpectedly")
        self.active = active
        if not active:
            self.affected = 0
        self.pending = ""

    def decision(self, result, count):
        require(self.pending == "dml" and self.active and type(count) is int and count >= 0)
        self.affected += count
        flags = result.verdict()
        return Result(flags.excess or self.affected > self.limit, flags.sensitive, provisional=True)

    def pg_decision(self, result, body):
        match = re.fullmatch(rb"(?:UPDATE|DELETE|INSERT [0-9]+) ([0-9]{1,20})\x00", body)
        require(match, "missing affected row count")
        return self.decision(result, int(match[1]))

    def mysql_status(self, packet):
        src = _Input(packet[1:])
        count = src.packed()
        src.packed()  # Last insert ID.
        status = src.number(2)
        require(not status & 8, "multiple results are unsupported")
        return count, bool(status & 1)
