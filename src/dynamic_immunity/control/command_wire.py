"""Bounded, opt-in stream inspection. A rejected frame never reaches the native service."""
from __future__ import annotations

import asyncio
import re

from .commands import MAX_ARGS, MAX_FRAME, MAX_HANDLES, redis_command, sql_command
from .model import require

# MySQL Classic client capability flags relevant to the packet format.
PROTOCOL_41 = 0x200
QUERY_ATTRIBUTES = 0x8000000
UNSUPPORTED_CAPABILITIES = (
    0x20       # compression
    | 0x800    # TLS upgrade
    | 0x1000000  # omitted EOF packets
    | 0x2000000  # optional result metadata
    | 0x4000000  # zstd compression
)


async def _write(writer, frame, allowed):
    # The session can be withdrawn during a read or an asynchronous policy check.
    require(allowed())
    writer.write(frame)
    await writer.drain()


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


async def _redis(reader, writer, allowed, policy, check):
    while True:
        args = await redis_frame(reader)
        request = redis_command(policy, args)
        if request is not None:
            require(await check(request))
        await _write(writer, encode_redis(args), allowed)
        await asyncio.sleep(0)


def _string(body):
    head, sep, tail = body.partition(b"\0")
    require(sep)
    return head, tail


def _bind(table, name, command):
    require(len(name) <= 128 and (name in table or len(table) < MAX_HANDLES))
    # Never attribute an old prepared handle to different text after a failed redefinition.
    if name:
        require(name not in table or table[name] == command)
    table[name] = command


async def _pg_responses(reader, writer, allowed, ready):
    """A server error can skip Parse/Bind/Close until Sync. Acknowledge whole cycles in order."""
    failed = False
    while True:
        head = await reader.readexactly(5)
        kind, length = head[:1], int.from_bytes(head[1:], "big")
        require(4 <= length <= MAX_FRAME and kind not in (b"G", b"H", b"W"))  # no COPY streams
        body = await reader.readexactly(length - 4)
        await _write(writer, head + body, allowed)
        if kind == b"E":
            failed = True
        if kind == b"Z":
            require(len(body) == 1 and ready.empty())
            ready.put_nowait(failed)
            failed = False


async def _postgres(reader, writer, allowed, policy, check, ready):
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    require(8 <= length <= 10000)
    startup = await reader.readexactly(length - 4)
    # Inner TLS/GSS encryption and cancel packets cannot be inspected. Never negotiate them away.
    require(startup[:4] in (b"\0\x03\0\0", b"\0\x03\0\x02") and startup.endswith(b"\0"))
    await _write(writer, header + startup, allowed)
    statements, portals = {}, {}
    startup_pending = True
    while True:
        head = await reader.readexactly(5)
        kind, length = head[:1], int.from_bytes(head[1:], "big")
        require(4 <= length <= MAX_FRAME)
        body = await reader.readexactly(length - 4)
        if kind == b"p":
            require(startup_pending)
            await _write(writer, head + body, allowed)
            continue
        if startup_pending:
            require(not await ready.get())
            startup_pending = False
        if kind == b"Q":
            sql, rest = _string(body)
            require(not rest)
            statements.pop(b"", None)
            portals.pop(b"", None)
            require(await check(sql_command(policy, sql)))
        elif kind == b"P":
            statement, tail = _string(body)
            sql, params = _string(tail)
            require(len(params) == 2 + 4 * int.from_bytes(params[:2], "big"))
            op = sql_command(policy, sql, prepared=True)
            if not op.approved and policy["mode"] == "gate":
                await check(op)
                return
            _bind(statements, statement, op)
        elif kind == b"B":
            portal, tail = _string(body)
            statement, _ = _string(tail)
            require(statement in statements)
            _bind(portals, portal, statements[statement])
        elif kind == b"E":
            portal, rest = _string(body)
            require(portal in portals and len(rest) == 4)
            require(await check(portals[portal]))
        elif kind in (b"C", b"D"):
            require(body[:1] in (b"S", b"P"))
            handle, rest = _string(body[1:])
            require(not rest)
            if kind == b"C":
                (statements if body[:1] == b"S" else portals).pop(handle, None)
        else:
            require(kind in (b"S", b"H", b"X") and not body)
        await _write(writer, head + body, allowed)
        if kind in (b"Q", b"S") and await ready.get():
            # Never let a predicted handle survive a failed or partially ignored cycle.
            statements.clear()
            portals.clear()
        await asyncio.sleep(0)


async def _packet(reader, sequence):
    header = await reader.readexactly(4)
    length = int.from_bytes(header[:3], "little")
    require(0 < length <= MAX_FRAME and header[3] == sequence % 256)
    return header + await reader.readexactly(length)


async def _handshake(front, back, allowed):
    client, server = front[0], back[0]
    greeting = await _packet(server, 0)
    require(greeting[4] == 10)
    _, rest = _string(greeting[5:])
    require(len(rest) >= 20)
    flags = int.from_bytes(rest[13:15] + rest[18:20], "little")
    await _write(front[1], greeting, allowed)
    answer = await _packet(client, 1)
    declared = int.from_bytes(answer[4:8], "little")
    # Classic 4.1 without TLS upgrade, compression, optional metadata or deprecated EOF.
    require(len(answer) > 36 and flags & declared & PROTOCOL_41)
    require(not declared & UNSUPPORTED_CAPABILITIES)
    await _write(back[1], answer, allowed)
    sequence = 2
    while sequence <= 20:
        reply = await _packet(server, sequence)
        await _write(front[1], reply, allowed)
        sequence += 1
        if reply[4] == 0:
            return bool(flags & declared & QUERY_ATTRIBUTES)
        require(reply[4] in (0xfe, 0x01, 0x02))
        if reply[4:] == b"\x01\x03":  # caching_sha2 fast authentication, final OK follows
            continue
        await _write(back[1], await _packet(client, sequence), allowed)
        sequence += 1
    raise ValueError("authentication did not finish")


def _columns(data):
    if data[0] < 0xfb:
        return data[0]
    require(data[0] == 0xfc and len(data) >= 3)
    return int.from_bytes(data[1:3], "little")


async def _response(front, back, allowed, prepared, handles):
    """Keep the server-assigned statement ID tied to its exact prepare response."""
    sequence = 1

    async def relay():
        nonlocal sequence
        packet = await _packet(back[0], sequence)
        sequence += 1
        await _write(front[1], packet, allowed)
        return packet[4:]

    first = await relay()
    if first[0] == 0xff:
        return
    if prepared is not None:
        require(len(first) >= 12 and first[0] == 0)
        columns = int.from_bytes(first[5:7], "little")
        params = int.from_bytes(first[7:9], "little")
        for count in (params, columns):
            if count:
                require(count <= 4096)
                for _ in range(count):
                    await relay()
                require((await relay())[0] == 0xfe)
        _bind(handles, first[1:5], prepared)
    elif first[0] != 0:
        count = _columns(first)
        require(0 < count <= 4096)
        for _ in range(count):
            await relay()
        require((await relay())[0] == 0xfe)
        while True:
            row = await relay()
            if row[0] == 0xff or (row[0] == 0xfe and len(row) < 9):
                break


async def _mysql(front, back, allowed, policy, check):
    attributes = await _handshake(front, back, allowed)
    handles = {}
    while True:
        packet = await _packet(front[0], 0)
        code, data = packet[4], packet[5:]
        prepared = None
        if code == 3:  # COM_QUERY
            if attributes:
                require(data.startswith(b"\0\1"))  # no extra query attributes
                data = data[2:]
            require(await check(sql_command(policy, data)))
        elif code == 0x16:  # COM_STMT_PREPARE
            prepared = sql_command(policy, data, prepared=True)
            if not prepared.approved and policy["mode"] == "gate":
                await check(prepared)
                return
        elif code == 0x17:  # COM_STMT_EXECUTE
            require(len(data) >= 9 and data[:4] in handles and not data[4] & 7)
            require(await check(handles[data[:4]]))
        elif code in (0x19, 0x1a):  # CLOSE / RESET
            require(len(data) == 4 and data in handles)
            if code == 0x19:
                del handles[data]
        elif code == 0x1f:  # RESET_CONNECTION
            require(not data)
            handles.clear()
        else:
            require(code in (1, 14) and not data)  # QUIT / PING
        await _write(back[1], packet, allowed)
        if code == 1:
            return
        if code != 0x19:
            await _response(front, back, allowed, prepared, handles)
        await asyncio.sleep(0)


async def exchange(front, back, allowed, policy, check, copy):
    """All client bytes pass one protocol reader. Stop both directions on refusal or framing error."""
    if policy["protocol"] == "mysql":
        return await _mysql(front, back, allowed, policy, check)
    if policy["protocol"] == "postgresql":
        ready = asyncio.Queue(maxsize=1)
        requests = _postgres(front[0], back[1], allowed, policy, check, ready)
        responses = _pg_responses(back[0], front[1], allowed, ready)
    else:
        require(policy["protocol"] == "redis")
        requests = _redis(front[0], back[1], allowed, policy, check)
        responses = copy(back[0], front[1], allowed)
    tasks = [asyncio.create_task(requests), asyncio.create_task(responses)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
