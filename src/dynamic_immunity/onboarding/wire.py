"""Bounded binary protocol for reviewed product adapters and separately operated vendor bridges."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..control.model import exact, require, secret

MAX_FRAME = 65535
SIZES = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}
FIELD = re.compile("[A-Za-z][A-Za-z0-9_]{0,47}")


def validate(layout):
    exact(layout, ("magic", "order", "length"))
    require(re.fullmatch("(?:[0-9a-f]{2}){2,8}", layout["magic"]) and layout["order"] in ("big", "little")
            and type(layout["length"]) is int and layout["length"] in (2, 4))


def schema(fields):
    require(isinstance(fields, list) and len(fields) <= 32)
    used = set()
    for entry in fields:
        require(isinstance(entry, list) and len(entry) == 2)
        name, kind = entry
        require(FIELD.fullmatch(name) and name not in used and kind in (*SIZES, "bool", "text", "hex"))
        used.add(name)


def origin(value):
    require(isinstance(value, str) and re.fullmatch(r"(?:tls|tcp)://[a-zA-Z0-9.-]{1,250}:[0-9]{1,5}", value),
            "supply a fixed TLS endpoint and port")
    target = urlsplit(value)
    require(target.port and (target.scheme == "tls" or target.hostname == "127.0.0.1"),
            "plain TCP is restricted to the loopback lab")
    return target


def _number(n, count, order):
    require(type(n) is int and 0 <= n < 1 << (count * 8))
    return n.to_bytes(count, order)


def encode(fields, row, order):
    exact(row, [key for key, _ in fields])
    data = bytearray()
    for key, kind in fields:
        value = row[key]
        if kind in SIZES:
            data.extend(_number(value, SIZES[kind], order))
        elif kind == "bool":
            require(type(value) is bool)
            data.append(int(value))
        else:
            require(type(value) is str and len(value) <= 2048)
            if kind == "hex":
                require(re.fullmatch("(?:[a-f0-9]{2})*", value))
            raw = bytes.fromhex(value) if kind == "hex" else value.encode("utf-8")
            require(len(raw) <= 1024)
            data.extend(_number(len(raw), 2, order))
            data.extend(raw)
    return bytes(data)


class Reader:
    def __init__(self, raw, order):
        self.raw = memoryview(raw)
        self.order = order

    def take(self, size):
        require(0 <= size <= len(self.raw), "truncated product frame")
        value, self.raw = self.raw[:size], self.raw[size:]
        return bytes(value)

    def number(self, size):
        return int.from_bytes(self.take(size), self.order)

    def row(self, fields):
        result = {}
        for key, kind in fields:
            if kind in SIZES:
                value = self.number(SIZES[kind])
            elif kind == "bool":
                n = self.number(1)
                require(n in (0, 1))
                value = bool(n)
            else:
                size = self.number(2)
                require(size <= 1024)
                data = self.take(size)
                value = data.hex() if kind == "hex" else data.decode("utf-8")
            result[key] = value
        return result


def frame(binding, endpoint, nonce, rows, key, *, response=False):
    layout = binding["interface"]["transport"]
    order = layout["order"]
    require(type(nonce) is bytes and len(nonce) == 16 and type(rows) is list and len(rows) <= 512)
    require(len(rows) == 1 or (response and endpoint["method"] == "STREAM"))
    fields = endpoint["reply"] if response else endpoint["fields"]
    data = bytearray(bytes.fromhex(layout["magic"]))
    data.extend(bytes((int(response), endpoint["opcode"])))
    data.extend(nonce)
    data.extend(_number(int(time.time()), 8, order))
    data.extend(_number(len(rows), 2, order))
    for row in rows:
        data.extend(encode(fields, row, order))
        require(len(data) + 32 <= MAX_FRAME)
    signature = hmac.digest(key, b"di-frame-v1" + bytes.fromhex(binding["contract"]) + data, "sha256")
    return _number(len(data) + 32, layout["length"], order) + data + signature


def decode(binding, endpoint, packet, key, *, reply_to=None):
    """A bridge must claim the returned nonce atomically before any side effects."""
    layout = binding["interface"]["transport"]
    order, size = layout["order"], layout["length"]
    require(32 < len(packet) - size <= MAX_FRAME and int.from_bytes(packet[:size], order) == len(packet) - size)
    raw, signature = packet[size:-32], packet[-32:]
    expected = hmac.digest(key, b"di-frame-v1" + bytes.fromhex(binding["contract"]) + raw, "sha256")
    require(hmac.compare_digest(signature, expected), "invalid frame signature")
    reader = Reader(raw, order)
    prefix = bytes.fromhex(layout["magic"])
    require(reader.take(len(prefix)) == prefix and reader.number(1) == int(reply_to is not None)
            and reader.number(1) == endpoint["opcode"], "wrong direction or operation")
    nonce = reader.take(16)
    require(reply_to is None or hmac.compare_digest(nonce, reply_to), "unrelated response")
    require(abs(reader.number(8) - int(time.time())) <= 15, "stale frame")
    count = reader.number(2)
    require(count == 1 or (reply_to is not None and endpoint["method"] == "STREAM" and count <= 512))
    fields = endpoint["fields"] if reply_to is None else endpoint["reply"]
    records = [reader.row(fields) for _ in range(count)]
    require(not reader.raw, "trailing frame data")
    return nonce, records


def receive(conn, layout):
    deadline = time.monotonic() + 5
    def read(n):
        block = bytearray()
        while len(block) < n:
            left = deadline - time.monotonic()
            require(left > 0, "product frame deadline exceeded")
            conn.settimeout(left)
            chunk = conn.recv(n - len(block))
            require(chunk, "truncated product frame")
            block.extend(chunk)
        return bytes(block)
    header = read(layout["length"])
    length = int.from_bytes(header, layout["order"])
    require(32 < length <= MAX_FRAME)
    return header + read(length)


def exchange(binding, endpoint, address, key_env, body):
    target = origin(address)
    nonce, key = secrets.token_bytes(16), secret(key_env)
    outgoing = frame(binding, endpoint, nonce, [body], key)
    with socket.create_connection((target.hostname, target.port), timeout=5) as tcp:
        sock = (ssl.create_default_context().wrap_socket(tcp, server_hostname=target.hostname)
                if target.scheme == "tls" else tcp)
        with sock:
            sock.sendall(outgoing)
            reply = receive(sock, binding["interface"]["transport"])
    _, rows = decode(binding, endpoint, reply, key, reply_to=nonce)
    return rows if endpoint["method"] == "STREAM" else rows[0]


def accept(store, binding, endpoint, packet, key_env):
    """Vendor-side admission. A durable nonce claim must precede a bridge action."""
    nonce, (record,) = decode(binding, endpoint, packet, secret(key_env))
    slot = "frame_seen_" + binding["contract"]
    now = int(time.time())
    identifier = hashlib.sha256(nonce).hexdigest()
    with store.atomic():
        claims = {k: v for k, v in store.get(slot, {}).items() if now - v <= 32}
        require(identifier not in claims and len(claims) < 4096, "duplicate frame or full replay window")
        claims[identifier] = now
        store.put(slot, claims)
    return nonce, record


def respond(connection, store, binding, operation, key_env, handler):
    """Vendor-owned endpoint for one fixed operation, with authenticated, replay-checked admission."""
    interface = binding["interface"]
    collector = interface["collector"]
    if operation == collector["operation"]:
        endpoint = collector
    else:
        endpoint = interface["operations"][operation]
    packet = receive(connection, interface["transport"])
    nonce, data = accept(store, binding, endpoint, packet, key_env)
    # The host explicitly supplies the handler and its privileges. There is no module lookup from a manifest.
    result = handler(data)
    rows = result if endpoint["method"] == "STREAM" else [result]
    connection.sendall(frame(binding, endpoint, nonce, rows, secret(key_env), response=True))
