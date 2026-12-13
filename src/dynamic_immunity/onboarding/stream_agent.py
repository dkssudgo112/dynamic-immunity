"""Maintain private native endpoints from a certificate-scoped directory. No administrator key on the client."""
from __future__ import annotations

import asyncio
import os
import time
from contextlib import ExitStack, nullcontext, suppress
from functools import partial
from pathlib import Path

from ..control import service, stream_transport
from ..control.model import HEX, digest, exact, parse, require
from . import catalogs, membership, stream_access, virtualization


def validate(profile):
    exact(profile, ("suffix", "port", "client", "loopback", "binding"))
    require(HEX.fullmatch(profile["binding"]) and HEX.fullmatch(profile["client"]))
    require(len(profile["suffix"]) < 190)
    stream_access.validate_profile(endpoint(profile, stream_access.DIRECTORY))


def endpoint(profile, alias):
    return {"server": alias+"."+profile["suffix"], "port": profile["port"], "loopback": profile["loopback"]}


def entries(snapshot, profile, now):
    exact(snapshot, ("client", "binding", "until", "services"))
    require(snapshot["client"] == profile["client"] and snapshot["binding"] == profile["binding"])
    require(type(snapshot["until"]) in (int, float) and now < snapshot["until"] <= now+membership.TTL+1)
    services = snapshot["services"]
    require(isinstance(services, dict) and len(services) <= catalogs.MAX_MEMBERS)
    for alias, pair in services.items():
        require(catalogs.NAMESPACE.fullmatch(alias) and alias != stream_access.DIRECTORY)
        require(isinstance(pair, list) and len(pair) == 2 and pair[0] in ("unix", "postgresql") and HEX.fullmatch(pair[1]))
    return services


async def fetch(profile, context):
    server = endpoint(profile, stream_access.DIRECTORY)["server"]
    address = "127.0.0.1" if profile["loopback"] else server
    reader, writer = await asyncio.open_connection(address, profile["port"], ssl=context, server_hostname=server)
    try:
        require(writer.get_extra_info("ssl_object").selected_alpn_protocol() == stream_access.LIST_PROTOCOL)
        size = int.from_bytes(await reader.readexactly(4), "big")
        require(0 < size <= service.FILE_LIMIT)
        return parse(await reader.readexactly(size), service.FILE_LIMIT)
    finally:
        writer.close()
        with suppress(*stream_transport.FAILURES):
            await writer.wait_closed()


def _remove_if_owned(folder, initial):
    with suppress(OSError):
        if os.path.samestat(initial, folder.lstat()):
            folder.rmdir()


class Binding:
    def __init__(self, root, alias, pair, profile, context, capacity):
        self.pair = pair
        self.pending = set()
        with ExitStack() as stack:
            if pair[0] == "postgresql":
                folder = root/alias
                folder.mkdir(mode=0o700)
                stack.callback(_remove_if_owned, folder, folder.lstat())
                path = folder/".s.PGSQL.5432"
            else:
                path = root/(alias+".sock")
            listener = stack.enter_context(stream_transport.private_socket(path))
            handler = partial(stream_transport._local, endpoint(profile, alias), context, expected=pair[1])
            self.task = asyncio.create_task(stream_transport._accept(listener, None, handler, capacity, self.pending))
            self.stack = stack.pop_all()

    async def close(self):
        self.task.cancel()
        try:
            await asyncio.gather(self.task, return_exceptions=True)
            connections = tuple(self.pending)
            for item in connections:
                item.cancel()
            if connections:
                await asyncio.gather(*connections, return_exceptions=True)
        finally:
            self.stack.close()


async def serve(profile, directory, tls, interval, emit):
    validate(profile)
    require(type(interval) is int and 1 <= interval <= 10)
    if os.name == "nt":
        from . import windows_pipes
        owner = windows_pipes.owner(directory, tls, profile)
    else:
        require(os.name == "posix" and hasattr(os, "geteuid"))
        info = directory.stat()
        require(directory.is_dir() and directory.resolve() == directory and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077, "use an absolute private directory owned by this account")
        owner = nullcontext()
    with owner as windows:
        await _follow(profile, directory, tls, interval, emit, windows)


async def _follow(profile, directory, tls, interval, emit, windows):
    require(virtualization.fingerprint(tls/"client.pem") == profile["client"])
    controls = stream_transport._context(tls, "client", "gateway-ca")
    controls.set_alpn_protocols([stream_access.LIST_PROTOCOL])
    service_tls = stream_transport._context(tls, "client", "gateway-ca")
    service_tls.set_alpn_protocols([stream_access.SESSION_PROTOCOL])
    capacity = asyncio.Semaphore(stream_transport.LIMIT)
    live, last = {}, None
    try:
        while True:
            failed = False
            try:
                packet = await asyncio.wait_for(fetch(profile, controls), stream_transport.CONNECT)
                requested = entries(packet, profile, time.time())
            except stream_transport.FAILURES:
                requested, failed = {}, True
            changed = 0
            for alias, binding in list(live.items()):
                if binding.task.done() or binding.pair != requested.get(alias):
                    await binding.close()
                    del live[alias]
                    changed += 1
            for alias, pair in requested.items():
                if alias in live:
                    continue
                try:
                    if windows:
                        handler = partial(stream_transport._local, endpoint(profile, alias), service_tls,
                                          expected=pair[1])
                        live[alias] = windows.bind(pair, handler, capacity)
                    else:
                        live[alias] = Binding(directory, alias, pair, profile, service_tls, capacity)
                    changed += 1
                except (OSError, ValueError):
                    continue
            if windows:
                await windows.update(live, 0 if failed else packet["until"])
            state = {"listed": len(requested), "pipes" if windows else "sockets": len(live),
                     "unavailable": len(requested)-len(live),
                     "stage": "withdrawn" if failed else "ready" if len(live) == len(requested) else "attention"}
            if state != last or changed:
                emit(state)
                last = state
            delay = interval if failed else max(.1, min(interval, packet["until"]-time.time()))
            await asyncio.sleep(delay)
    finally:
        for binding in live.values():
            await binding.close()


def run(args, emit):
    data = service.read(args.profile)
    require(digest(data) == args.sha256, "review the agent profile before starting")
    try:
        asyncio.run(serve(data, Path(args.directory).absolute(), Path(args.tls_dir).resolve(strict=True),
                          args.interval, emit))
    except KeyboardInterrupt:
        pass
