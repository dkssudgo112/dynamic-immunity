"""Authenticated session ingress and a private, single-service socket for existing local clients."""
from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import sqlite3
import ssl
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from functools import partial
from pathlib import Path

from ..onboarding import catalogs, sources
from ..onboarding.stream_access import DIRECTORY, LIST_PROTOCOL, SESSION_PROTOCOL, validate_profile
from . import command_guard, command_wire, stream_access
from .model import canonical, require

LIMIT = 256  # Includes incomplete handshakes across all listeners in this process.
CONNECT = 3
FAILURES = (ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError, RuntimeError, RecursionError,
            OSError, sqlite3.Error, asyncio.TimeoutError, asyncio.IncompleteReadError)


def _context(root, pair, authority, *, server=False):
    cert, key, ca = (sources.local(root, name) for name in (pair+".pem", pair+".key", authority+".pem"))
    require(os.name == "nt" or not key.stat().st_mode & 0o077, "use an owner-only key")
    if server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_verify_locations(cafile=str(ca))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.num_tickets = 0
        ctx.options |= ssl.OP_NO_TICKET | ssl.OP_NO_RENEGOTIATION
    else:
        ctx = ssl.create_default_context(cafile=str(ca))
        ctx.hostname_checks_common_name = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key, password=lambda: b"")
    return ctx


def _ingress(root, suffix, publish):
    ctx = _context(root, "gateway", "clients-ca", server=True)
    if publish:
        ctx.set_alpn_protocols([LIST_PROTOCOL, SESSION_PROTOCOL])

    def select(connection, hostname, _):
        alias, _, domain = (hostname or "").partition(".")
        if domain != suffix or not catalogs.NAMESPACE.fullmatch(alias):
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        connection.di_member = alias
        return None

    ctx.sni_callback = select
    return ctx


def _identity(tls):
    require(not tls.session_reused)
    cert = tls.getpeercert()
    (kind, actor), = cert["subjectAltName"]
    require(kind == ("URI" if actor.startswith("spiffe://") else "DNS"))
    expiry = ssl.cert_time_to_seconds(cert["notAfter"])
    require(time.time() < expiry)
    return tls.di_member, actor, expiry


async def _backend(destination, alias, tls):
    require(catalogs.NAMESPACE.fullmatch(alias))
    if "windows_pipe" in destination:
        from ..onboarding import windows_pipes
        return await windows_pipes.backend(destination, alias)
    if "socket_dir" in destination or "postgres_dir" in destination:
        if "postgres_dir" in destination:
            folder = Path(destination["postgres_dir"])/alias
            path = folder/(".s.PGSQL."+str(destination["port"]))
        else:
            folder = Path(destination["socket_dir"])
            path = folder/(alias+".sock")
        require(folder.resolve(strict=True) == folder and not folder.stat().st_mode & 0o022)
        require(not path.is_symlink() and path.is_socket())
        return await asyncio.open_unix_connection(path)
    host = alias+"."+destination["suffix"]
    address = "127.0.0.1" if destination["loopback"] else host
    reader, writer = await asyncio.open_connection(address, destination["port"], ssl=tls,
                                                  server_hostname=host, ssl_handshake_timeout=CONNECT)
    try:
        # Reject wildcard certificates even when the TLS library would accept a hostname match.
        require(("DNS", host) in writer.get_extra_info("peercert")["subjectAltName"])
        return reader, writer
    except BaseException:
        writer.transport.abort()
        raise


async def _accepted(sock, tls):
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    options = {"ssl": tls, "ssl_handshake_timeout": CONNECT} if tls else {}
    loop = asyncio.get_running_loop()
    transport, _ = await loop.connect_accepted_socket(lambda: protocol, sock, **options)
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


async def _copy(source, target, allowed):
    while data := await source.read(65536):
        require(allowed())
        target.write(data)
        await target.drain()
        await asyncio.sleep(0)


async def _exchange(front, back, allowed):
    tasks = [asyncio.create_task(_copy(source[0], target[1], allowed))
             for source, target in ((front, back), (back, front))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class _Live:
    """Deadlines are enforced on the I/O loop independently of the policy thread and traffic."""
    def __init__(self, stats, session, expiry, front, back, grant):
        self.stats, self.session, self.expiry = stats, session, expiry
        self.writers = front[1], back[1]
        self.task = asyncio.current_task()
        self.timer = None
        self.closed = False
        self.update(grant)

    def allowed(self):
        return (not self.closed and not self.session.revoked.is_set()
                and time.monotonic() < self.until and time.time() < self.wall)

    def close(self, reason=None):
        if self.closed:
            return
        self.closed = True
        if self.timer:
            self.timer.cancel()
        for writer in self.writers:
            writer.transport.abort()
        if reason:
            self.stats.add(reason)
            self.task.cancel()

    def update(self, grant):
        if self.closed:
            return
        if self.timer:
            self.timer.cancel()
            if not self.allowed():
                self.close("revoked" if self.session.revoked.is_set() else "expired")
                return
        if not grant:
            self.close("revoked")
            return
        self.until, wall = grant
        self.wall = min(wall, self.expiry)
        delay = min(self.until-time.monotonic(), self.wall-time.time())
        if delay <= 0:
            self.close("expired")
            return
        self.timer = asyncio.get_running_loop().call_later(delay, self.close, "expired")


async def _renew(gate, current):
    while True:
        await asyncio.sleep(stream_access.INTERVAL)
        active = tuple(current)
        if not active:
            continue
        try:
            # A stalled transaction cannot hold up the expiry timers or any pending socket closes.
            sessions = {conn.session for conn in active}
            grants = await asyncio.to_thread(stream_access.renew, gate, sessions, active=True)
        except Exception:  # noqa: BLE001 - no continuing grant on any worker failure
            grants = {}
        for conn in active:
            if not conn.closed:
                gate.stream_stats.add("rechecks")
                conn.update(grants.get(conn.session))
                if conn.allowed():
                    gate.stream_stats.confirmed(conn.session, gate.site.clock())


async def _serve_session(gate, current, group, upstream, front):
    stats = gate.stream_stats
    try:
        tls = front[1].get_extra_info("ssl_object")
        alias, actor, expiry = _identity(tls)
        protocol = tls.selected_alpn_protocol()
        cert = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
        if alias == DIRECTORY:
            require(protocol == LIST_PROTOCOL)
            data = await asyncio.wait_for(asyncio.to_thread(
                stream_access.directory, gate, group, actor, cert), CONNECT)
            require(time.time() < expiry and gate.site.clock() < data["until"])
            raw = canonical(data)
            front[1].write(len(raw).to_bytes(4, "big") + raw)
            await asyncio.wait_for(front[1].drain(), CONNECT)
            front[1].close()
            with suppress(*FAILURES):
                await asyncio.wait_for(front[1].wait_closed(), CONNECT)
            return
        require(protocol in (None, SESSION_PROTOCOL))
        expected = None
        if protocol == SESSION_PROTOCOL:
            expected = (await asyncio.wait_for(front[0].readexactly(64), CONNECT)).decode("ascii")
        answer = await asyncio.wait_for(asyncio.to_thread(
            stream_access.admit, gate, group, alias, actor, fingerprint=cert, expected=expected), CONNECT)
        require(answer)
        session, (until, wall) = answer
        remaining = min(until-time.monotonic(), min(wall, expiry)-time.time())
        require(remaining > 0 and not front[0].at_eof() and not session.revoked.is_set())
    except FAILURES:
        stats.add("refused")
        return
    try:
        destination = gate.streams[group]["plan"]["channels"][session.channel]
        back = await asyncio.wait_for(_backend(destination, alias, upstream), remaining)
    except FAILURES:
        stats.backend(session, gate.site.clock(), opened=False)
        return
    try:
        if back[1].get_extra_info("ssl_object"):
            expiry = min(expiry, ssl.cert_time_to_seconds(back[1].get_extra_info("peercert")["notAfter"]))
        # Even an unusually slow backend handshake cannot reuse an old grant to start moving data.
        remaining = min(until-time.monotonic(), min(wall, expiry)-time.time())
        require(remaining > 0)
        checked = await asyncio.wait_for(asyncio.to_thread(stream_access.renew, gate, [session]), remaining)
        if session not in checked or time.monotonic() >= until or time.time() >= min(wall, expiry):
            stats.add("refused")
            return
        live = _Live(stats, session, expiry, front, back, checked[session])
        if live.closed:
            return
        loop = asyncio.get_running_loop()
        try:
            stats.attach(session, partial(loop.call_soon_threadsafe, live.close, "revoked"))
        except ValueError:
            live.close("revoked")
            return
        current.add(live)
        stats.backend(session, gate.site.clock(), opened=True)
        stats.add("active")
        try:
            inspection = gate.inspections.get(session.channel)
            if inspection is None:
                await _exchange(front, back, live.allowed)
            else:
                async def authorize(operation):
                    require(live.allowed())
                    if not await asyncio.to_thread(command_guard.check, gate, session, operation):
                        raise PermissionError("command denied")
                    return True

                try:
                    await command_wire.exchange(front, back, live.allowed, inspection, authorize, _copy)
                except (ValueError, asyncio.LimitOverrunError):
                    if live.allowed():
                        await asyncio.to_thread(command_guard.invalid, gate, session)
        finally:
            stats.detach(session)
            current.discard(live)
            stats.add("active", -1)
            live.close("revoked" if session.revoked.is_set() else None)
    finally:
        back[1].transport.abort()


async def _local(profile, tls, front, *, expected=None):
    host = profile["server"]
    address = "127.0.0.1" if profile["loopback"] else host
    back = await asyncio.wait_for(asyncio.open_connection(
        address, profile["port"], ssl=tls, server_hostname=host, ssl_handshake_timeout=CONNECT), CONNECT)
    try:
        if expected is not None:
            require(back[1].get_extra_info("ssl_object").selected_alpn_protocol() == SESSION_PROTOCOL)
            back[1].write(expected.encode("ascii"))
            await back[1].drain()
        expiry = ssl.cert_time_to_seconds(back[1].get_extra_info("peercert")["notAfter"])
        await _exchange(front, back, lambda: time.time() < expiry)
    finally:
        back[1].transport.abort()


async def _connection(sock, tls, handler, capacity):
    try:
        # No peer certificates, protocol bytes or application errors belong in observer reports.
        with suppress(*FAILURES):
            front = await _accepted(sock, tls)
            try:
                await handler(front)
            finally:
                front[1].transport.abort()
    finally:
        sock.close()
        capacity.release()


async def _accept(listener, tls, handler, capacity, pending):
    loop = asyncio.get_running_loop()
    while True:
        sock, _ = await loop.sock_accept(listener)
        if capacity.locked():
            sock.close()
            continue
        await capacity.acquire()
        task = asyncio.create_task(_connection(sock, tls, handler, capacity))
        pending.add(task)
        task.add_done_callback(pending.discard)


class _Worker:
    def __init__(self, listeners, gate, current):
        self.listeners, self.gate, self.current = listeners, gate, current
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    async def _main(self):
        pending, capacity = set(), asyncio.Semaphore(LIMIT)
        tasks = [asyncio.create_task(_accept(*listener, capacity, pending)) for listener in self.listeners]
        if self.gate:
            tasks.append(asyncio.create_task(_renew(self.gate, self.current)))
        try:
            while not self.stop.is_set():
                ended, _ = await asyncio.wait(tasks, timeout=.1, return_when=asyncio.FIRST_COMPLETED)
                if ended:
                    return
        finally:
            for conn in tuple(self.current):
                conn.close()
            children = [*tasks, *pending]
            for task in children:
                task.cancel()
            await asyncio.gather(*children, return_exceptions=True)

    def _run(self):
        asyncio.run(self._main())

    def check(self):
        require(self.thread.is_alive(), "TCP service worker stopped")

    def wait(self):
        while not self.stop.wait(.5):
            self.check()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(timeout=6)
        require(not self.thread.is_alive(), "TCP service worker did not stop")


@contextmanager
def serving(gate, root):
    """One private key pair and explicit address per reviewed directory. No network discovery."""
    if not gate.streams:
        yield None
        return
    listeners, current = [], set()
    with ExitStack() as stack:
        for group, access in gate.streams.items():
            plan = access["plan"]
            directory = sources.local(Path(root).resolve(strict=True), "stream-"+group, directory=True)
            if any("windows_pipe" in row for row in plan["channels"].values()):
                from ..onboarding import windows_pipes
                private = windows_pipes.Security()
                for entry in (directory, directory/"gateway.pem", directory/"gateway.key", directory/"clients-ca.pem"):
                    private.private(entry)
            ingress = _ingress(directory, access["service_suffix"], "readers" in plan)
            upstream = None
            if any("suffix" in row for row in plan["channels"].values()):
                upstream = _context(directory, "upstream", "upstream-ca")
            listener = stack.enter_context(socket.socket())
            if os.name == "posix":
                # Allow an immediate restart after the TLS endpoint closed established connections.
                # Never set SO_REUSEPORT or permit a second listener on the same address.
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.setblocking(False)
            listener.bind((plan["listen"], plan["port"]))
            listener.listen(64)
            listeners.append((listener, ingress, partial(_serve_session, gate, current, group, upstream)))
        with _Worker(listeners, gate, current) as worker:
            yield worker


@contextmanager
def private_socket(path):
    require(os.name == "posix" and hasattr(socket, "AF_UNIX"), "local client socket requires Unix")
    folder = path.absolute().parent
    mode = folder.stat()
    require(folder.resolve(strict=True) == folder and mode.st_uid == os.geteuid() and not mode.st_mode & 0o077,
            "place the client socket in a private directory owned by this account")
    require(not path.is_symlink() and not path.exists())
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.setblocking(False)
        listener.bind(str(path))
        bound = path.lstat()
        try:
            path.chmod(0o600)
            listener.listen(32)
            yield listener
        finally:
            if path.is_socket() and os.path.samestat(bound, path.lstat()):
                path.unlink()


@contextmanager
def client(profile, directory, path):
    """Expose one destination to one local account, never a plaintext TCP listener."""
    validate_profile(profile)
    context = _context(directory.resolve(strict=True), "client", "gateway-ca")
    with (private_socket(path) as listener,
          _Worker([(listener, None, partial(_local, profile, context))], None, set()) as worker):
        yield worker
