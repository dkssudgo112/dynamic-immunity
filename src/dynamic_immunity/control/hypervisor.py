"""A local, single-purpose relay from Linux polkit to a mutually authenticated site."""
from __future__ import annotations

import os
import socket
import socketserver
import stat
import struct
import sys
from contextlib import contextmanager
from pathlib import Path

from ..onboarding import oauth, sources
from ..onboarding import virtualization as vm
from . import managed_client, service
from .model import HEX, digest, exact, name, require


def validate(root, cfg, reviewed):
    exact(cfg, ("tenant", "catalog", "hook", "client"))
    require(sys.platform == "linux" and HEX.fullmatch(reviewed) and digest(cfg) == reviewed)
    require(vm.GROUP.fullmatch(cfg["catalog"]))
    hook, client = cfg["hook"], cfg["client"]
    vm.validate_hook(hook)
    require(name(cfg["tenant"]) == client["tenant"] and client["channel"] == hook["channel"]
            and client["node"] == hook["node"] and oauth.origin(client["origin"]).scheme == "https")
    require(vm.fingerprint(sources.local(root, client["cert"])) == hook["cert_sha256"])


def decision(body, hook, client):
    binding, actor, uid, permission = body.decode("ascii").split("\t")
    require(binding == digest(hook) and vm.ACCOUNT.fullmatch(actor) and vm.UUID.fullmatch(uid))
    require(permission in hook["permissions"])
    return client.hypervisor(binding, actor, uid, permission)["decision"] == "pass"


def from_polkit(conn, trusted_uid, hook, client):
    peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", peer)
    require(uid == trusted_uid, "expected polkit service peer")
    conn.settimeout(.2)
    data = bytearray()
    while len(data) <= 256:
        chunk = conn.recv(257-len(data))
        if not chunk:
            return decision(data, hook, client)
        data.extend(chunk)
    return False


@contextmanager
def server(path, reviewed):
    import fcntl
    import pwd
    from http.client import HTTPException

    path = Path(path).resolve(strict=True)
    root, cfg = path.parent, service.read(path)
    validate(root, cfg, reviewed)
    client = managed_client.Client(root, cfg["client"])
    user = pwd.getpwnam("polkitd")
    require(user.pw_uid > 0)
    files = [path] + [sources.local(root, cfg["client"][k]) for k in ("cert", "key", "ca")]

    def bindings():
        return [(p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size) for p in files]

    pinned = bindings()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            conn = self.request
            try:
                require(pinned == bindings())
                ok = from_polkit(conn, user.pw_uid, cfg["hook"], client)
                require(pinned == bindings())
            except (OSError, ValueError, TypeError, KeyError, AttributeError, HTTPException):
                ok = False
            try:
                conn.sendall(b"1" if ok else b"0")
            except OSError:
                return

    folder = Path("/run") / ("di-libvirt-" + cfg["catalog"])
    if not folder.exists():
        folder.mkdir(mode=0o700)
        os.chown(folder, -1, user.pw_gid)
        folder.chmod(0o750)
    require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid() and not folder.stat().st_mode & 0o022,
            "use a private runtime directory owned by the worker")
    require(folder.stat().st_mode & 0o001 or (folder.stat().st_gid == user.pw_gid and folder.stat().st_mode & 0o010),
            "the polkit service account needs search permission on the socket directory")
    endpoint = folder/"policy.sock"
    with os.fdopen(os.open(folder/"worker.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if endpoint.exists() or endpoint.is_symlink():
            require(stat.S_ISSOCK(endpoint.lstat().st_mode) and endpoint.lstat().st_uid == os.geteuid())
            endpoint.unlink()
        with socketserver.UnixStreamServer(str(endpoint), Handler) as listener:
            try:
                os.chown(endpoint, -1, user.pw_gid)
                endpoint.chmod(0o660)
                yield listener
            finally:
                endpoint.unlink(missing_ok=True)


def serve(path, reviewed, emit):
    with server(path, reviewed) as listener:
        emit({"stage": "listening", "product": "libvirt", "policy_checked": False})
        try:
            listener.serve_forever()
        except KeyboardInterrupt:
            return {"stage": "stopped"}
