"""Per-logon Windows byte pipes. Only the reviewed stream agent can create a service binding."""
from __future__ import annotations

import asyncio
import ctypes
import os
import re
import secrets
import time
from contextlib import contextmanager, suppress

from ..control import gates, service, stream_transport
from ..control.model import HEX, Refused, canonical, digest, exact, require
from . import catalogs, membership, stream_access

PREFIX = "\\\\.\\pipe\\"
NAME = re.compile(r"di-[a-f0-9]{40}")
FORMAT = "di.windows.pipes.v1"
INDEX = "endpoints.json"
LOCK = ".di-stream.lock"


def lookup_record(record, member, expected, now):
    """Only the authenticated index can choose the opaque pipe name. Never derive a path from the member."""
    exact(record, ("format", "profile", "until", "pipes"))
    require(record["format"] == FORMAT and HEX.fullmatch(expected) and record["profile"] == expected)
    require(type(record["until"]) in (int, float) and now < record["until"] <= now+membership.TTL+1,
            "expired client directory")
    require(catalogs.NAMESPACE.fullmatch(member) and member != stream_access.DIRECTORY)
    pipes = record["pipes"]
    require(isinstance(pipes, dict) and len(pipes) <= catalogs.MAX_MEMBERS and member in pipes,
            "service is not available to this client")
    name = pipes[member]
    require(NAME.fullmatch(name))
    return {"stage": "listed", "name": name, "pipe": PREFIX+name, "until": record["until"]}


def _user(groups):
    # SE_GROUP_LOGON_ID uses the two high bits. A token without one distinct logon SID cannot own a listener.
    ids = [sid for sid, flags in groups if flags & 0xC0000000 == 0xC0000000]
    require(len(ids) == 1, "a Windows logon SID is required")
    return ids[0]


class Security:
    def __init__(self):
        require(os.name == "nt", "run the pipe agent on Windows")
        try:
            import pywintypes
            import win32api
            import win32con
            import win32file
            import win32pipe
            import win32security
        except ImportError:
            raise Refused("install dynamic-immunity[windows] for Windows pipe support") from None
        self.types, self.file, self.pipe, self.security = pywintypes, win32file, win32pipe, win32security
        with self.checked():
            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
            try:
                identity, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
                groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
                self.account = win32security.ConvertSidToStringSid(identity)
                self.logon = win32security.ConvertSidToStringSid(_user(groups))
            finally:
                token.Close()
            require(re.fullmatch(r"S-1-5-5-[0-9]+-[0-9]+", self.logon))
            self.files = self._attributes(f"D:P(A;OICI;FA;;;{self.account})(A;OICI;FA;;;SY)")
            # Limit the owner's implicit DACL rights too, including a second login by the same Windows user.
            self.pipes = self._attributes(f"D:P(A;;GRGW;;;{self.logon})(A;;RC;;;OW)")

    @contextmanager
    def checked(self):
        try:
            yield
        except self.types.error as exc:
            raise OSError("Windows access check failed", exc.winerror) from None

    def _attributes(self, dacl):
        sa = self.types.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = self.security.ConvertStringSecurityDescriptorToSecurityDescriptor(dacl, 1)
        sa.bInheritHandle = False
        return sa

    def private(self, path):
        sec = self.security
        require(path.is_absolute() and not str(path).startswith("\\\\") and path.resolve(strict=True) == path)
        trusted = {self.account, "S-1-5-18", "S-1-5-32-544"}
        with self.checked():
            require(not self.file.GetFileAttributes(str(path)) & 0x400, "reparse points are not permitted")
            flags = sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION
            sd = sec.GetFileSecurity(str(path), flags)
            require(sec.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) in trusted)
            # CPython's Windows mkdir(0700) grants OWNER RIGHTS (OW) to the owner verified above.
            trusted.add("S-1-3-4")
            acl = sd.GetSecurityDescriptorDacl()
            require(acl is not None and acl.GetAceCount() > 0)
            for index in range(acl.GetAceCount()):
                (kind, _), _, sid = acl.GetAce(index)
                require(kind == 0 and sec.ConvertSidToStringSid(sid) in trusted,
                        "restrict the Windows directory and TLS material to this account and system administrators")

    def create(self, name, first):
        from asyncio.windows_utils import PipeHandle

        # FILE_FLAG_OVERLAPPED, FILE_FLAG_FIRST_PIPE_INSTANCE and PIPE_REJECT_REMOTE_CLIENTS.
        flags = self.pipe.PIPE_ACCESS_DUPLEX | 0x40000000 | (0x00080000 if first else 0)
        with self.checked():
            handle = self.pipe.CreateNamedPipe(PREFIX+name, flags, 0x00000008, 255, 16384, 16384, 1000, self.pipes)
            return PipeHandle(handle.Detach())

    @contextmanager
    def lock(self, directory):
        # CREATE_NEW and delete-on-close give one publisher per private directory, including after a crash.
        with self.checked():
            handle = self.file.CreateFile(str(directory/LOCK), 0x00010000, 0, self.files, 1, 0x04000000, None)
        try:
            yield
        finally:
            handle.Close()


def initialize(directory):
    sec = Security()
    require(directory.parent.resolve(strict=True) == directory.parent and not str(directory).startswith("\\\\"))
    require(not directory.exists() and not directory.is_symlink(), "choose a new Windows agent directory")
    with sec.checked():
        sec.file.CreateDirectory(str(directory), sec.files)
        sec.file.CreateDirectory(str(directory/"tls"), sec.files)
    sec.private(directory)
    sec.private(directory/"tls")
    return {"stage": "prepared", "active": False, "files": ["client.pem", "client.key", "gateway-ca.pem"]}


def lookup(directory, member, expected):
    sec = Security()
    sec.private(directory)
    sec.private(directory/INDEX)
    require((directory/LOCK).exists(), "the local agent is not running")
    return lookup_record(service.read(directory/INDEX), member, expected, time.time())


def _image(process):
    from ctypes import wintypes
    query = ctypes.WinDLL("kernel32", use_last_error=True).QueryFullProcessImageNameW
    query.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    query.restype = wintypes.BOOL
    buffer = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(buffer))
    if not query(int(process), 0, buffer, ctypes.byref(length)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.value


def _server_pipe(target, alias):
    """Validate the OS identity of this single local server handle before exchanging application data."""
    stream_access.validate_pipe(target)
    require(catalogs.NAMESPACE.fullmatch(alias) and alias != stream_access.DIRECTORY)
    sec = Security()
    import win32api
    import win32process

    name = target["windows_pipe"].replace("{service}", alias)
    with sec.checked():
        # Read/write data and attributes only. Use anonymous SQOS and overlapped I/O.
        handle = sec.file.CreateFile(PREFIX+name, 0x183, 0, None, 3, 0x40100000, None)
        try:
            pid = sec.pipe.GetNamedPipeServerProcessId(handle)
            proc = win32api.OpenProcess(0x1000, False, pid)
            try:
                token = sec.security.OpenProcessToken(proc, 8)
                try:
                    sid, _ = sec.security.GetTokenInformation(token, sec.security.TokenUser)
                    require(sec.security.ConvertSidToStringSid(sid) == target["server_sid"])
                    require(os.path.normcase(_image(proc)) == os.path.normcase(target["server_image"]))
                    require(win32process.GetExitCodeProcess(proc) == 259 and
                            sec.pipe.GetNamedPipeServerProcessId(handle) == pid)
                finally:
                    token.Close()
            finally:
                proc.Close()
            return handle
        except BaseException:
            handle.Close()
            raise


async def backend(destination, alias):
    require(os.name == "nt")
    from asyncio.windows_utils import PipeHandle
    native = await asyncio.to_thread(_server_pipe, destination, alias)
    return await _duplex(asyncio.get_running_loop(), PipeHandle(native.Detach()))


async def _duplex(loop, handle):
    transport = None
    try:
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        ready = loop.create_future()
        # Use the same IOCP transport as CPython's start_serving_pipe, with an explicit DACL on creation.
        transport = loop._make_duplex_pipe_transport(handle, protocol, ready)
        await ready
        return reader, asyncio.StreamWriter(transport, protocol, reader, loop)
    except BaseException:
        if transport is not None:
            transport.abort()
        else:
            handle.close()
        raise


async def _connection(loop, handle, handler, capacity):
    try:
        with suppress(*stream_transport.FAILURES):
            reader, writer = await _duplex(loop, handle)
            try:
                await handler((reader, writer))
            finally:
                writer.transport.abort()
    finally:
        capacity.release()


class Binding:
    def __init__(self, security, pair, handler, capacity):
        self.pair = pair
        self.name = "di-"+secrets.token_hex(20)
        self.pending = set()
        self.waiting = security.create(self.name, True)
        self.task = asyncio.create_task(self._accept(security, handler, capacity))

    async def _accept(self, security, handler, capacity):
        loop = asyncio.get_running_loop()
        while True:
            accepted = self.waiting
            try:
                await loop._proactor.accept_pipe(accepted)
            except BrokenPipeError:
                self.waiting = security.create(self.name, False)
                accepted.close()
                continue
            # Keep a server handle open while the connected instance changes ownership.
            self.waiting = security.create(self.name, False)
            if capacity.locked():
                accepted.close()
                continue
            await capacity.acquire()
            task = asyncio.create_task(_connection(loop, accepted, handler, capacity))
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)

    async def close(self):
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        self.waiting.close()
        tasks = tuple(self.pending)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


class Index:
    def __init__(self, sec, directory, profile):
        self.security, self.path, self.profile = sec, directory/INDEX, digest(profile)
        if self.path.exists():
            sec.private(self.path)
            previous = service.read(self.path)
            require(previous.get("format") == FORMAT and previous.get("profile") == self.profile,
                    "use a new directory for a different agent profile")
            self.path.unlink()

    def bind(self, pair, handler, capacity):
        return Binding(self.security, pair, handler, capacity)

    def publish(self, live, until):
        record = {"format": FORMAT, "profile": self.profile, "until": until,
                  "pipes": {alias: item.name for alias, item in live.items()}}
        gates.atomic_write(self.path, canonical(record))
        self.security.private(self.path)

    async def update(self, live, until):
        # An application briefly holding the old file without FILE_SHARE_DELETE can block replace.
        for delay in (.01, .02, .04, .08, None):
            try:
                self.publish(live, until)
                return
            except PermissionError as exc:
                if delay is None or getattr(exc, "winerror", None) not in (5, 32, 33):
                    raise
            await asyncio.sleep(delay)


@contextmanager
def owner(directory, tls, profile):
    sec = Security()
    loop = asyncio.get_running_loop()
    require(hasattr(getattr(loop, "_proactor", None), "accept_pipe") and hasattr(loop, "_make_duplex_pipe_transport"),
            "use the default Windows asyncio proactor loop")
    for item in (directory, tls, tls/"client.pem", tls/"client.key", tls/"gateway-ca.pem"):
        sec.private(item)
    with sec.lock(directory):
        index = Index(sec, directory, profile)
        try:
            yield index
        finally:
            index.path.unlink(missing_ok=True)
