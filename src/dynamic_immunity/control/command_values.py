"""Local predicates for reviewed positional values and bounded response data."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .model import exact, require

MAX_FRAME = 1024 * 1024
MAX_ARGS = 1024
MAX_ITEMS = 16384


def validate_parameters(rules):
    require(isinstance(rules, list) and len(rules) <= 256)
    for rule in rules:
        require(isinstance(rule, dict) and type(rule.get("nullable", False)) is bool)
        if rule["kind"] == "integer":
            require(set(rule) <= {"kind", "min", "max", "nullable"})
            require(type(rule["min"]) is type(rule["max"]) is int)
            require(-(2**63) <= rule["min"] <= rule["max"] < 2**64)
        else:
            require(rule["kind"] in ("text", "bytes"))
            require(set(rule) <= {"kind", "max_bytes", "prefix", "nullable"})
            require(type(rule["max_bytes"]) is int and 1 <= rule["max_bytes"] <= MAX_FRAME)
            if "prefix" in rule:
                require(type(rule["prefix"]) is str and 0 < len(rule["prefix"].encode()) <= rule["max_bytes"])


def matches(rule, value):
    if value is None:
        return rule.get("nullable", False)
    if rule["kind"] == "integer":
        if type(value) is bytes:
            if not re.fullmatch(rb"-?(?:0|[1-9][0-9]{0,19})", value):
                return False
            value = int(value)
        return type(value) is int and rule["min"] <= value <= rule["max"]
    if type(value) is not bytes or len(value) > rule["max_bytes"]:
        return False
    if rule["kind"] == "text":
        try:
            value.decode("utf-8")
        except UnicodeError:
            return False
        if b"\0" in value:
            return False
    return value.startswith(rule.get("prefix", "").encode())


def accepts(rules, values):
    return len(rules) == len(values) and all(matches(rule, value) for rule, value in zip(rules, values))


def validate_responses(config):
    exact(config, ("max_bytes", "max_items", "deny_contains"))
    for key, ceiling in (("max_bytes", MAX_FRAME), ("max_items", MAX_ITEMS)):
        require(type(config[key]) is int and 1 <= config[key] <= ceiling)
    markers = config["deny_contains"]
    require(isinstance(markers, list) and len(markers) <= 32)
    require(all(type(m) is str and 1 <= len(m.encode()) <= 128 for m in markers))


@dataclass(frozen=True)
class Result:
    """Only these booleans can reach the site. Never persist a result or a matched substring."""
    excess: bool
    sensitive: bool
    provisional: bool = False

    @property
    def blocked(self):
        return self.excess or self.sensitive


class Response:
    """Hold a complete result before releasing any of its values to the client."""
    def __init__(self, rule):
        self.rule = rule
        self.buffer = bytearray()
        self.items = 0

    def append(self, frame, items=0):
        self.items += items
        require(self.items <= MAX_ITEMS and len(self.buffer) + len(frame) <= MAX_FRAME, "response buffer limit")
        self.buffer.extend(frame)

    def verdict(self, provisional=False):
        rule = self.rule
        excess = self.items > rule["max_items"] or len(self.buffer) > rule["max_bytes"]
        return Result(excess, any(marker.encode() in self.buffer for marker in rule["deny_contains"]), provisional)


async def write_frame(writer, frame, allowed):
    # The session can be withdrawn during a read or an asynchronous policy check.
    require(allowed())
    writer.write(frame)
    await writer.drain()


async def release(response, writer, allowed, check, *, provisional=False):
    require(await check(response.verdict(provisional)))
    await write_frame(writer, response.buffer, allowed)


class _Input:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, size):
        require(0 <= size <= len(self.data) - self.pos, "incomplete parameter")
        start = self.pos
        self.pos += size
        return bytes(self.data[start:self.pos])

    def number(self, width, order="little", signed=False):
        return int.from_bytes(self.take(width), order, signed=signed)

    def packed(self):
        first = self.number(1)
        if first < 251:
            return first
        require(first in (252, 253, 254))
        return self.number({252: 2, 253: 3, 254: 8}[first])

    def finish(self):
        require(self.pos == len(self.data), "unexpected parameter data")


def pg_bind(data, rules, oids):
    """Check the Bind body after the portal and statement names, including binary formats."""
    src = _Input(data)
    formats = src.number(2, "big")
    require(formats in (0, 1, len(rules)))
    codes = [src.number(2, "big") for _ in range(formats)]
    require(all(code in (0, 1) for code in codes))
    count = src.number(2, "big")
    if count != len(rules) or len(oids) > count:
        return False
    for index, rule in enumerate(rules):
        length = src.number(4, "big", signed=True)
        binary = codes[index if formats > 1 else 0] if formats else False
        oid = oids[index] if index < len(oids) else 0
        if length == -1:
            value = None
        else:
            value = src.take(length)
            if binary and rule["kind"] == "integer":
                if {21: 2, 23: 4, 20: 8}.get(oid) != length:
                    return False
                value = int.from_bytes(value, "big", signed=True)
            elif binary and rule["kind"] == "text" and oid not in (25, 1042, 1043):
                return False
            elif not binary and rule["kind"] == "bytes":
                return False  # bytea text has a different escaping grammar
        if not matches(rule, value):
            return False
    results = src.number(2, "big")
    require(results <= 4096 and all(src.number(2, "big") in (0, 1) for _ in range(results)))
    src.finish()
    return True


def mysql_execute(data, rules, attributes, previous):
    """Consume all parameters. Reused types are scoped to a server-assigned handle."""
    src = _Input(data)
    count = len(rules)
    if attributes and (count or data):
        require(src.packed() == count, "extra query attributes")
    if not count:
        src.finish()
        return True, ()
    nulls = src.take((count + 7) // 8)
    changed = src.number(1)
    require(changed in (0, 1))
    types = previous
    if changed:
        types = []
        for _ in range(count):
            kind, flags = src.number(1), src.number(1)
            require(flags in (0, 128))
            if attributes:
                require(src.packed() == 0, "named query attributes")
            types.append((kind, flags))
    require(len(types) == count)
    allowed = True
    widths = {1: 1, 2: 2, 3: 4, 8: 8, 9: 4}
    for index, (kind, flags) in enumerate(types):
        rule = rules[index]
        if nulls[index // 8] & (1 << (index % 8)):
            value = None
        elif kind in widths:
            value = src.number(widths[kind], signed=not flags)
        else:
            require(kind in (15, 249, 250, 251, 252, 253, 254), "unsupported parameter type")
            value = src.take(src.packed())
        allowed &= matches(rule, value)
    src.finish()
    return allowed, tuple(types)
