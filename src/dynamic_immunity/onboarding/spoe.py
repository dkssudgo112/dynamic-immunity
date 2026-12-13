"""Narrow HAProxy SPOP 2.0 agent for local, authenticated connection admission.

One message, two fields. The HAProxy process owns TLS and application traffic.
"""
from __future__ import annotations

import os
import socket
import socketserver
import stat
import struct
import threading
from contextlib import contextmanager

from ..control.model import require

LIMIT = 16384


def number(value):
    require(type(value) is int and 0 <= value <= 0xffffffff)
    if value < 240:
        return bytes([value])
    parts = bytearray([240 | (value & 15)])
    value = (value - 240) >> 4
    while value >= 128:
        parts.append(128 | (value & 127))
        value = (value - 128) >> 7
    parts.append(value)
    return bytes(parts)


def string(value):
    data = value.encode("ascii")
    return number(len(data)) + data


def frame(kind, stream, seq, payload):
    content = struct.pack("!BI", kind, 1) + number(stream) + number(seq) + payload
    return struct.pack("!I", len(content)) + content


class Reader:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def more(self):
        return self.position < len(self.data)

    def read(self, size):
        end = self.position + size
        require(0 <= size and end <= len(self.data))
        raw = self.data[self.position:end]
        self.position = end
        return raw

    def byte(self):
        return self.read(1)[0]

    def number(self):
        value, shift = self.byte(), 4
        if value >= 240:
            while True:
                require(shift <= 32)
                item = self.byte()
                value += item << shift
                if item < 128:
                    break
                shift += 7
        require(value <= 0xffffffff)
        return value

    def string(self):
        return self.read(self.number()).decode("ascii")

    def fields(self):
        result = {}
        while self.more():
            key = self.string()
            require(key and key not in result and len(result) < 8)
            kind = self.byte()
            if kind == 8:
                value = self.string()
            elif kind in (2, 3):
                value = self.number()
            elif kind in (1, 17):
                value = kind == 17
            else:
                raise ValueError("unsupported SPOP field type")
            result[key] = value
        return result


def handshake(items):
    versions = items["supported-versions"].replace(" ", "").split(",")
    require("2.0" in versions and isinstance(items["capabilities"], str))
    require(type(items["max-frame-size"]) is int and items["max-frame-size"] >= 256)
    limit = min(LIMIT, items["max-frame-size"])
    payload = (string("version") + b"\x08" + string("2.0") +
               string("max-frame-size") + b"\x03" + number(limit) +
               string("capabilities") + b"\x08" + string(""))
    return limit, frame(101, 0, 0, payload)


def serve(source, write, authorize):
    bound, connected = LIMIT, False
    while True:
        prefix = source.read(4)
        if not prefix:
            return
        require(len(prefix) == 4)
        size, = struct.unpack("!I", prefix)
        require(7 <= size <= bound)
        raw = source.read(size)
        require(len(raw) == size)
        reader = Reader(raw)
        kind, flags = struct.unpack("!BI", reader.read(5))
        require(flags == 1, "require unfragmented SPOP messages")
        stream, seq = reader.number(), reader.number()
        if not connected:
            require(kind == 1 and stream == seq == 0)
            items = reader.fields()
            bound, answer = handshake(items)
            write(answer)
            if items.get("healthcheck"):
                return
            connected = True
        elif kind == 2:
            return
        else:
            require(kind == 3 and stream and seq and reader.string() == "authorize" and reader.byte() == 2)
            fields = reader.fields()
            require(set(fields) == {"route", "cert"} and all(isinstance(v, str) for v in fields.values()))
            permit = authorize(fields["route"], fields["cert"]) is True
            payload = bytes([1, 3, 1]) + string("permit") + bytes([17 if permit else 1])
            write(frame(103, stream, seq, payload))


class Handler(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self):
        try:
            serve(self.rfile, self.wfile.write, self.server.authorize)
        except (ValueError, TypeError, OSError, KeyError, AttributeError):
            # The generated frontend requires a true response. Any protocol error closes the connection.
            pass


@contextmanager
def server(path, authorize):
    require(os.name == "posix" and not path.exists() and not path.is_symlink())
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and parent.st_mode & 0o077 == 0, "private socket directory required")

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 32

    opened = set()
    lock = threading.Lock()
    class Tracked(Handler):
        def handle(self):
            with lock:
                opened.add(self.connection)
            try:
                super().handle()
            finally:
                with lock:
                    opened.discard(self.connection)

    with Server(str(path), Tracked) as node:
        path.chmod(0o600)
        original = path.stat()
        node.authorize = authorize
        try:
            yield node
        finally:
            with lock:
                for connection in opened:
                    try:
                        connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            if path.exists() and stat.S_ISSOCK(path.lstat().st_mode) and path.stat().st_ino == original.st_ino:
                path.unlink()
