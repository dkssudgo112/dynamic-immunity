"""Bounded, opt-in stream inspection. A rejected frame never reaches the native service."""
from __future__ import annotations

import asyncio

from . import cache_wire
from .command_values import MAX_ARGS, MAX_FRAME, Response, mysql_execute, pg_bind, release, write_frame
from .commands import MAX_HANDLES, RESP, bound, sql_command
from .model import require
from .sql_boundary import Boundary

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


async def _pg_responses(reader, writer, allowed, ready, rule, check, boundary=None):
    """A server error can skip Parse/Bind/Close until Sync. Acknowledge whole cycles in order."""
    failed = False
    result = None
    while True:
        head = await reader.readexactly(5)
        kind, length = head[:1], int.from_bytes(head[1:], "big")
        require(4 <= length <= MAX_FRAME and kind not in (b"G", b"H", b"W"))  # no COPY streams
        body = await reader.readexactly(length - 4)
        writing = boundary and boundary.pending == "dml"
        if rule and (kind in (b"D", b"E") or result is not None or (writing and kind == b"C")):
            if result is None:
                result = Response(rule)
            result.append(head + body, int(kind == b"D"))
            if kind in (b"C", b"s", b"E"):
                if writing and kind == b"C":
                    require(await check(boundary.pg_decision(result, body)))
                    await write_frame(writer, result.buffer, allowed)
                else:
                    await release(result, writer, allowed, check, provisional=bool(boundary and boundary.affected))
                result = None
            else:
                require(kind in (b"D", b"N", b"A", b"S"))
        else:
            await write_frame(writer, head + body, allowed)
        if kind == b"E":
            failed = True
        if kind == b"Z":
            require(len(body) == 1 and ready.empty())
            if boundary:
                require(body in (b"T", b"I", b"E"))
                boundary.finish(body in (b"T", b"E"), failed=failed or body == b"E")
            ready.put_nowait(failed)
            failed = False


async def _postgres(reader, writer, allowed, policy, check, ready, boundary=None):
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    require(8 <= length <= 10000)
    startup = await reader.readexactly(length - 4)
    # Inner TLS/GSS encryption and cancel packets cannot be inspected. Never negotiate them away.
    require(startup[:4] in (b"\0\x03\0\0", b"\0\x03\0\x02") and startup.endswith(b"\0"))
    await write_frame(writer, header + startup, allowed)
    statements, portals = {}, {}
    startup_pending = True
    while True:
        head = await reader.readexactly(5)
        kind, length = head[:1], int.from_bytes(head[1:], "big")
        require(4 <= length <= MAX_FRAME)
        body = await reader.readexactly(length - 4)
        if kind == b"p":
            require(startup_pending)
            await write_frame(writer, head + body, allowed)
            continue
        if startup_pending:
            require(not await ready.get())
            startup_pending = False
        if boundary and boundary.pending:
            require(kind in (b"S", b"H", b"X"), "one execution per protected cycle")
        if kind == b"Q":
            sql, rest = _string(body)
            require(not rest)
            statements.pop(b"", None)
            portals.pop(b"", None)
            op = sql_command(policy, sql)
            if sql.strip().upper() == b"DEALLOCATE ALL":
                statements.clear()
                portals.clear()
            require(await check(boundary.start(op) if boundary else op))
        elif kind == b"P":
            statement, tail = _string(body)
            sql, params = _string(tail)
            require(len(params) == 2 + 4 * int.from_bytes(params[:2], "big"))
            op = sql_command(policy, sql, prepared=True)
            if op.refused and policy["mode"] == "gate":
                await check(op)
                return
            require(len(params) <= 2 + MAX_ARGS*4)
            oids = tuple(int.from_bytes(params[i:i+4], "big") for i in range(2, len(params), 4))
            _bind(statements, statement, (op, oids))
        elif kind == b"B":
            portal, tail = _string(body)
            statement, values = _string(tail)
            require(statement in statements)
            op, oids = statements[statement]
            rules = policy["statements"].get(op.statement, {}).get("parameters")
            if rules is not None:
                op = bound(op, pg_bind(values, rules, oids))
                if op.refused and policy["mode"] == "gate":
                    await check(op)
                    return
            _bind(portals, portal, op)
        elif kind == b"E":
            portal, rest = _string(body)
            require(portal in portals and len(rest) == 4)
            # A suspended portal would split one result over multiple response budgets.
            require("responses" not in policy or rest == bytes(4))
            op = portals[portal]
            require(await check(boundary.start(op) if boundary else op))
        elif kind in (b"C", b"D"):
            require(body[:1] in (b"S", b"P"))
            handle, rest = _string(body[1:])
            require(not rest)
            if kind == b"C":
                (statements if body[:1] == b"S" else portals).pop(handle, None)
        else:
            require(kind in (b"S", b"H", b"X") and not body)
        await write_frame(writer, head + body, allowed)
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
    await write_frame(front[1], greeting, allowed)
    answer = await _packet(client, 1)
    declared = int.from_bytes(answer[4:8], "little")
    # Classic 4.1 without TLS upgrade, compression, optional metadata or deprecated EOF.
    require(len(answer) > 36 and flags & declared & PROTOCOL_41)
    require(not declared & UNSUPPORTED_CAPABILITIES)
    await write_frame(back[1], answer, allowed)
    sequence = 2
    while sequence <= 20:
        reply = await _packet(server, sequence)
        await write_frame(front[1], reply, allowed)
        sequence += 1
        if reply[4] == 0:
            return bool(flags & declared & QUERY_ATTRIBUTES)
        require(reply[4] in (0xfe, 0x01, 0x02))
        if reply[4:] == b"\x01\x03":  # caching_sha2 fast authentication, final OK follows
            continue
        await write_frame(back[1], await _packet(client, sequence), allowed)
        sequence += 1
    raise ValueError("authentication did not finish")


def _columns(data):
    if data[0] < 0xfb:
        return data[0]
    require(data[0] == 0xfc and len(data) >= 3)
    return int.from_bytes(data[1:3], "little")


async def _response(front, back, allowed, prepared, handles, *, policy=None, check=None, boundary=None):
    """Keep the server-assigned statement ID tied to its exact prepare response."""
    sequence = 1

    async def relay(*, hold=False):
        nonlocal sequence
        packet = await _packet(back[0], sequence)
        sequence += 1
        if hold:
            return packet
        await write_frame(front[1], packet, allowed)
        return packet[4:]

    rule = (policy or {}).get("responses")
    first_packet = await relay(hold=True)
    first = first_packet[4:]
    if boundary and boundary.pending:
        if first[0] == 0xff:
            # Native errors may roll back an entire transaction. Never guess the next state.
            raise PermissionError("protected SQL execution failed")
        if first[0] == 0:
            count, active = boundary.mysql_status(first)
            if boundary.pending == "dml":
                require(active, "write requires transactional storage")
                result = Response(rule)
                result.append(first_packet)
                require(await check(boundary.decision(result, count)))
            boundary.finish(active)
        else:
            require(boundary.pending == "read")
    if first[0] == 0xff and rule:
        error = Response(rule)
        error.append(first_packet)
        await release(error, front[1], allowed, check)
        return
    await write_frame(front[1], first_packet, allowed)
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
        return first[1:5], params
    elif first[0] != 0:
        count = _columns(first)
        require(0 < count <= 4096)
        for _ in range(count):
            await relay()
        require((await relay())[0] == 0xfe)
        result = Response(rule) if rule else None
        while True:
            packet = await relay(hold=True)
            row = packet[4:]
            end = row[0] == 0xff or (row[0] == 0xfe and len(row) < 9)
            if result:
                result.append(packet, int(not end))
                if end:
                    await release(result, front[1], allowed, check, provisional=bool(boundary and boundary.affected))
            else:
                await write_frame(front[1], packet, allowed)
            if end:
                if boundary and boundary.pending:
                    require(row[0] == 0xfe and len(row) >= 5)
                    status = int.from_bytes(row[3:5], "little")
                    require(not status & 8)
                    boundary.finish(bool(status & 1))
                break


async def _mysql(front, back, allowed, policy, check):
    attributes = await _handshake(front, back, allowed)
    handles, counts, types = {}, {}, {}
    boundary = Boundary(policy) if policy.get("protect_writes") else None
    while True:
        packet = await _packet(front[0], 0)
        code, data = packet[4], packet[5:]
        prepared = None
        if code == 3:  # COM_QUERY
            if attributes:
                require(data.startswith(b"\0\1"))  # no extra query attributes
                data = data[2:]
            op = sql_command(policy, data)
            require(await check(boundary.start(op) if boundary else op))
        elif code == 0x16:  # COM_STMT_PREPARE
            prepared = sql_command(policy, data, prepared=True)
            if prepared.refused and policy["mode"] == "gate":
                await check(prepared)
                return
        elif code == 0x17:  # COM_STMT_EXECUTE
            handle = data[:4]
            require(len(data) >= 9 and handle in handles and data[4] in (0, 8)
                    and data[5:9] == b"\x01\0\0\0")
            op = handles[handle]
            rules = policy["statements"].get(op.statement, {}).get("parameters")
            if rules is not None:
                require(counts[handle] == len(rules))
                valid, types[handle] = mysql_execute(data[9:], rules, attributes, types.get(handle, ()))
                op = bound(op, valid)
            require(await check(boundary.start(op) if boundary else op))
        elif code in (0x19, 0x1a):  # CLOSE / RESET
            require(len(data) == 4 and data in handles)
            types.pop(data, None)
            if code == 0x19:
                del handles[data]
                counts.pop(data, None)
        elif code == 0x1f:  # RESET_CONNECTION
            require(not data)
            require(not boundary or not boundary.active)
            handles.clear()
            types.clear()
            counts.clear()
        else:
            require(code in (1, 14) and not data)  # QUIT / PING
        await write_frame(back[1], packet, allowed)
        if code == 1:
            return
        if code != 0x19:
            info = await _response(front, back, allowed, prepared, handles, policy=policy, check=check, boundary=boundary)
            if info:
                handle, count = info
                counts[handle] = count
                types.pop(handle, None)
        await asyncio.sleep(0)


async def exchange(front, back, allowed, policy, check, copy):
    """All client bytes pass one protocol reader. Stop both directions on refusal or framing error."""
    if policy["protocol"] == "mysql":
        return await _mysql(front, back, allowed, policy, check)
    if policy["protocol"] == "postgresql":
        ready = asyncio.Queue(maxsize=1)
        boundary = Boundary(policy) if policy.get("protect_writes") else None
        requests = _postgres(front[0], back[1], allowed, policy, check, ready, boundary)
        responses = _pg_responses(back[0], front[1], allowed, ready, policy.get("responses"), check, boundary)
    else:
        if policy["protocol"] == "memcached":
            return await cache_wire.memcached(front, back, allowed, policy, check)
        require(policy["protocol"] in RESP)
        if {"max_transaction", "scripts", "responses"}.intersection(policy):
            return await cache_wire.redis_exchange(front, back, allowed, policy, check)
        requests = cache_wire.relay_requests(front[0], back[1], allowed, policy, check)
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
