"""Bounded cache exchanges. Native transaction acknowledgments come from the server."""
from __future__ import annotations

import asyncio
import hashlib
import re
import time
from dataclasses import replace

from .command_values import MAX_ARGS, MAX_FRAME, MAX_ITEMS, Response, release, write_frame
from .commands import ADMIN, MEMCACHED, WRITE, Command, cache_request, key_command, redis_command
from .model import require


async def _line(reader):
    line = await reader.readuntil(b"\r\n")
    require(2 < len(line) <= 4096 and b"\n" not in line[:-2] and b"\r" not in line[:-2])
    return line[:-2]


def _decimal(value):
    require(0 < len(value) <= 8 and value.isdigit())
    return int(value)


async def redis_frame(reader):
    """Decode one request and re-encode it unambiguously. Values remain binary."""
    first = await _line(reader)
    args = []
    if first.startswith(b"*"):
        count = _decimal(first[1:])
        require(1 <= count <= MAX_ARGS)
        size = len(first) + 2
        for _ in range(count):
            header = await _line(reader)
            require(header.startswith(b"$"))
            length = _decimal(header[1:])
            size += len(header) + length + 4
            require(size <= MAX_FRAME)
            data = await reader.readexactly(length + 2)
            require(data.endswith(b"\r\n"))
            args.append(data[:-2])
    else:
        # Restrict inline syntax to plain tokens. Quoting and escapes require RESP arrays.
        require(re.fullmatch(rb"[!-~]+(?: +[!-~]+)*", first))
        require(not any(x in first for x in (b"'", b'"', b"\\")))
        args = first.split()
        require(1 <= len(args) <= MAX_ARGS)
    require(args[0])
    return args


def encode_redis(args):
    return b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n" % len(a) + a + b"\r\n" for a in args)


async def relay_requests(reader, writer, allowed, policy, check):
    while True:
        args = await redis_frame(reader)
        request = redis_command(policy, args)
        if request is not None:
            require(await check(request))
        await write_frame(writer, encode_redis(args), allowed)
        await asyncio.sleep(0)


async def _resp(reader, result, depth=0):
    """Read a single bounded RESP2/RESP3 reply. No push, streaming or out-of-band frames."""
    require(depth <= 24)
    head = await _line(reader)
    kind, data = head[:1], head[1:]
    if kind in (b"*", b"~", b"%"):
        result.append(head+b"\r\n")
        if data != b"-1":
            count = _decimal(data) * (2 if kind == b"%" else 1)
            require(count <= MAX_ITEMS)
            for _ in range(count):
                await _resp(reader, result, depth+1)
        return
    require(kind in (b"+", b"-", b":", b"_", b"#", b",", b"(", b"$", b"!", b"="))
    result.append(head+b"\r\n", 1)
    if kind in (b"$", b"!", b"=") and data != b"-1":
        length = _decimal(data)
        require(length + len(result.buffer) + 2 <= MAX_FRAME)
        body = await reader.readexactly(length+2)
        require(body.endswith(b"\r\n"))
        result.append(body)


async def _reply(result, writer, allowed, check, *, inspect=True):
    if inspect and result.rule:
        await release(result, writer, allowed, check)
    else:
        await write_frame(writer, result.buffer, allowed)


async def redis_exchange(front, back, allowed, policy, check):
    # Each connection owns its native MULTI state and reviewed script handles.
    queued, cached = None, {}
    projected = []
    queued_bytes = 0
    while True:
        args = await redis_frame(front[0])
        op = args[0].upper()
        wire = encode_redis(args)
        inspect = True
        transaction = "max_transaction" in policy
        if transaction and op == b"MULTI":
            require(queued is None and len(args) == 1)
            queued, queued_bytes = [], 0
            projected.clear()
            inspect = False
        elif transaction and op in (b"DISCARD", b"EXEC"):
            require(queued is not None and len(args) == 1)
            if op == b"EXEC":
                # Nothing queued executes until this frame. Re-evaluate the complete set at commit.
                if projected and not _predict_transaction(projected, policy["responses"]):
                    await check(replace(queued[-1], issue="preflight"))
                    return
                started = time.monotonic()
                for command in queued:
                    require(await check(command))
                    require(time.monotonic()-started < 5, "transaction decision window elapsed")
            else:
                inspect = False
            queued = None
            projected.clear()
        elif transaction and op == b"UNWATCH":
            require(queued is None and len(args) == 1)
            inspect = False
        else:
            command = redis_command(policy, args, cached)
            if queued is not None:
                require(command is not None and command.verb not in ("LOAD", "WATCH"))
                queued_bytes += len(wire)
                require(queued_bytes <= MAX_FRAME and len(queued) < 128)
                if (not command.refused and (len(queued) >= policy["max_transaction"]
                        or sum(c.units for c in queued) + command.units > policy["max_batch"]
                        or (queued and queued[0].resource != command.resource))):
                    command = replace(command, issue="transaction")
                if policy["mode"] == "gate" and command.refused:
                    await check(command)
                    return  # Closing the native connection drops the queue without EXEC.
                queued.append(command)
                if policy.get("protect_writes"):
                    projected.append((command, args))
                inspect = False
            elif command is None:
                inspect = False
            else:
                require(await check(command))
        await write_frame(back[1], wire, allowed)
        result = Response(policy.get("responses"))
        await _resp(back[0], result)
        if queued is not None:
            require(result.buffer == (b"+OK\r\n" if op == b"MULTI" else b"+QUEUED\r\n"))
        elif op == b"DISCARD" and transaction:
            require(result.buffer == b"+OK\r\n")
        elif op in (b"EVAL", b"EVAL_RO", b"SCRIPT") and result.buffer[:1] not in (b"-", b"!"):
            if command and command.script and not command.refused:
                body = args[2] if command.verb == "LOAD" else args[1]
                # SHA-1 is just the native handle, never the source of authority.
                handle = hashlib.sha1(body, usedforsecurity=False).hexdigest().encode()
                if command.verb == "LOAD":
                    require(result.buffer == b"$40\r\n" + handle + b"\r\n")
                cached[handle] = command.script
        await _reply(result, front[1], allowed, check, inspect=inspect)
        if op == b"QUIT":
            return
        await asyncio.sleep(0)


async def memcached(front, back, allowed, policy, check):
    """Basic text protocol with responses. Never forward a partial storage command."""
    while True:
        line = await _line(front[0])
        require(re.fullmatch(rb"[!-~]+(?: [!-~]+)*", line))
        parts = line.split(b" ")
        require(2 <= len(parts) <= MAX_ARGS and parts[0].islower())
        verb = parts[0].decode("ascii").upper()
        if verb not in MEMCACHED:
            await check(Command("OTHER", ADMIN, "other", approved=False))
            return
        read = verb in ("GET", "GETS")
        keys = parts[1:] if read else parts[1:2]
        require(all(1 <= len(key) <= 250 for key in keys))
        packet = line+b"\r\n"
        inspected = keys
        if not read:
            count = {"DELETE": 2, "TOUCH": 3, "INCR": 3, "DECR": 3, "CAS": 6}.get(verb, 5)
            require(len(parts) == count and all(len(n) <= 20 and n.isdigit() for n in parts[2:]))
            if count >= 5:
                length = _decimal(parts[4])
                require(len(packet) + length + 2 <= MAX_FRAME)
                body = await front[0].readexactly(length+2)
                require(body.endswith(b"\r\n"))
                packet += body
                inspected = [keys[0], body[:-2]]
        command = key_command(policy, verb, MEMCACHED[verb], keys, len(keys))
        require(await check(cache_request(policy, command, inspected)))
        await write_frame(back[1], packet, allowed)
        result = Response(policy.get("responses"))
        while True:
            line = await _line(back[0])
            result.append(line+b"\r\n")
            if not read or line == b"END" or line.startswith((b"CLIENT_ERROR ", b"SERVER_ERROR ", b"ERROR")):
                break
            fields = line.split()
            require(len(fields) == (5 if verb == "GETS" else 4) and fields[0] == b"VALUE" and fields[1] in keys)
            length = _decimal(fields[3])
            require(len(result.buffer) + length + 2 <= MAX_FRAME)
            body = await back[0].readexactly(length+2)
            require(body.endswith(b"\r\n"))
            result.append(body, 1)
        await _reply(result, front[1], allowed, check)
        await asyncio.sleep(0)


def _predict_transaction(entries, rule):
    """Only stage a mutable queue when the entire normal reply is known without touching server data."""
    if not any(op.target == WRITE for op, _ in entries):
        return True
    known = {}
    result = Response(rule)
    result.append(b"*%d\r\n" % len(entries))
    for op, args in entries:
        if op.verb == "SET" and len(args) == 3:
            known[args[1]] = args[2]
            reply = b"+OK\r\n"
        elif op.verb == "GET" and len(args) == 2 and args[1] in known:
            value = known[args[1]]
            reply = b"$%d\r\n" % len(value) + value + b"\r\n"
        else:
            return False
        if len(reply) + len(result.buffer) > rule["max_bytes"]:
            return False
        result.append(reply, 1)
    return not result.verdict().blocked
