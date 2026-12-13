"""Pinned Restic reads. No shell, restore tree, deletion, repository command, or discovered endpoint."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import ssl
import subprocess
import tempfile
import threading
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from ..control.model import HEX, exact, parse, require, secret
from . import oauth, sources

MAX_FILE = 256 * 1024 * 1024
MAX_OUTPUT = 16 * 1024 * 1024
MAX_TRANSFER = 2 * 1024 * 1024 * 1024
OBJECT = re.compile(r"config|(?:keys|index|snapshots|locks|data)/(?:[a-f0-9]{64})?")


def binary():
    program = Path(os.environ["DI_RESTIC_BIN"])
    require(program.is_absolute() and program.name in ("restic", "restic.exe") and program.is_file())
    found = hashlib.sha256()
    with program.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            found.update(chunk)
    require(found.hexdigest() == os.environ["DI_RESTIC_SHA256"], "Restic binary hash mismatch")
    return str(program)


def credential(env):
    require(isinstance(env, str) and oauth.KEY.fullmatch(env))
    data = secret(env)
    require(len(data) <= 4096 and b"\n" not in data and b"\r" not in data and b"\0" not in data)
    return data


class _Reader(BaseHTTPRequestHandler):
    """Restrict the local Restic transport to repository reads under one exact HTTPS origin."""
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.connection.settimeout(5)
        server = self.server
        path = self.path.removeprefix(server.prefix)
        if server.stop.is_set() or not self.path.startswith(server.prefix) or not OBJECT.fullmatch(path):
            self.send_error(403)
            return
        headers = {"Authorization": server.auth}
        interval = self.headers.get("Range")
        if interval:
            if not re.fullmatch(r"bytes=[0-9]{1,20}-[0-9]{0,20}", interval):
                self.send_error(400)
                return
            headers["Range"] = interval
        if self.headers.get("Accept") == "application/vnd.x.restic.rest.v2":
            headers["Accept"] = "application/vnd.x.restic.rest.v2"
        try:
            with closing(HTTPSConnection(server.host.hostname, server.host.port, context=server.tls,
                                         timeout=8)) as request:
                request.request(self.command, server.base + path, headers=headers)
                with request.getresponse() as result:
                    if result.status not in (200, 206):
                        self.send_error(404 if result.status == 404 else 403)
                        return
                    self.send_response(result.status)
                    for key in ("Content-Type", "Content-Length", "Content-Range"):
                        value = result.getheader(key)
                        if value and re.fullmatch(r"[\x20-\x7e]{1,256}", value):
                            self.send_header(key, value)
                    self.end_headers()
                    if self.command == "HEAD":
                        return
                    while not server.stop.is_set() and (block := result.read1(65536)):
                        server.remaining -= len(block)
                        if server.remaining < 0:
                            self.close_connection = True
                            return
                        self.wfile.write(block)
        except (OSError, HTTPException):
            self.close_connection = True

    do_HEAD = do_GET


class _Server(HTTPServer):
    def read_until_stopped(self):
        self.timeout = .05
        while not self.stop.is_set():
            self.handle_request()

    def handle_error(self, *_args):
        pass

    def get_request(self):
        client, address = super().get_request()
        client.settimeout(3)
        return client, address


@contextmanager
def remote(root, cfg):
    host = oauth.origin(cfg["origin"])
    require(host.scheme == "https")
    require(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}){0,7}",
                         cfg["repository"]))
    auth = credential(cfg["key_env"])
    username, separator, password = auth.partition(b":")
    require(separator and username and password and credential(cfg["password_env"]) not in (auth, password))
    ca = sources.local(root, cfg["ca"]) if "ca" in cfg else None
    with _Server(("127.0.0.1", 0), _Reader) as server:
        server.host = host
        server.tls = ssl.create_default_context(cafile=str(ca) if ca else None)
        server.auth = "Basic " + base64.b64encode(auth).decode()
        server.base = "/" + cfg["repository"] + "/"
        server.prefix = "/" + secrets.token_hex(32) + "/"
        server.remaining = MAX_TRANSFER
        server.stop = threading.Event()
        thread = threading.Thread(target=server.read_until_stopped, daemon=True)
        thread.start()
        try:
            yield f"rest:http://127.0.0.1:{server.server_port}" + server.prefix
        finally:
            server.stop.set()
            thread.join(timeout=10)


def _run(program, env, cwd, args, limit):
    """Bound both wall time and output. In particular, never write unverified dump bytes to a path."""
    with subprocess.Popen([program, "--no-cache", "--no-lock", *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=cwd, env=env) as proc:
        alarm = threading.Timer(45, proc.kill)
        alarm.daemon = True
        alarm.start()
        try:
            result = proc.stdout.read(limit + 1)
            require(len(result) <= limit, "backup response exceeds limit")
            require(proc.wait(timeout=5) == 0, "repository read failed")
            return result
        finally:
            alarm.cancel()
            if proc.poll() is None:
                proc.kill()


def file_path(path):
    require(isinstance(path, str) and 1 < len(path) <= 1024 and path.startswith("/")
            and all(s not in ("", ".", "..") for s in path.split("/")[1:])
            and path.isprintable() and "\\" not in path)
    return path


class Repository:
    """Only an operator-supplied, hash-pinned Restic executable and an explicit product grant are used."""

    def __init__(self, root, cfg, *, enroll=False):
        self.root, self.cfg, self.enroll = root, cfg, enroll
        require(isinstance(cfg, dict))
        fields = {"repository", "password_env"}
        if "origin" in cfg:
            fields.update(("origin", "key_env"))
            if "ca" in cfg:
                fields.add("ca")
        if not enroll:
            fields.add("id")
            require(HEX.fullmatch(cfg["id"]))
        exact(cfg, fields)

    def __enter__(self):
        with ExitStack() as stack:
            self.program = binary()
            root, cfg = self.root, self.cfg
            self.cwd = stack.enter_context(tempfile.TemporaryDirectory())
            if "origin" in cfg:
                repo = stack.enter_context(remote(root, cfg))
            else:
                repo = str(sources.local(root, cfg["repository"], directory=True))
            self.env = {k: v for k, v in os.environ.items() if k in ("SYSTEMROOT", "SystemRoot", "WINDIR")}
            self.env.update(HOME=self.cwd, TMPDIR=self.cwd, TMP=self.cwd, TEMP=self.cwd, USERPROFILE=self.cwd,
                            RESTIC_REPOSITORY=repo, RESTIC_PASSWORD=credential(cfg["password_env"]).decode())
            try:
                self.identity = parse(self._json("cat", "config"))["id"]
                require(HEX.fullmatch(self.identity) and (self.enroll or cfg["id"] == self.identity),
                        "unexpected backup repository")
            except BaseException:
                self.env.clear()
                raise
            self.stack = stack.pop_all()
            return self

    def __exit__(self, *exc):
        self.env.clear()
        self.stack.close()

    def _json(self, *args):
        return _run(self.program, self.env, self.cwd, ["--json", *args], MAX_OUTPUT)

    def list(self, tag):
        require(not self.enroll and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", tag))
        rows = parse(self._json("snapshots", "--tag", tag), MAX_OUTPUT)
        require(isinstance(rows, list) and len(rows) <= 16384)
        return rows

    def read(self, snapshot, path, size, expected):
        require(not self.enroll and HEX.fullmatch(snapshot) and HEX.fullmatch(expected))
        require(type(size) is int and 0 <= size <= MAX_FILE)
        file_path(path)
        rows = self._json("ls", snapshot, path).splitlines()
        require(1 <= len(rows) <= 3)
        info = [parse(row, MAX_OUTPUT) for row in rows]
        require(info[0]["id"] == snapshot)
        entries = [row for row in info if row.get("path") == path and row.get("type") == "file"]
        require(len(entries) == 1 and entries[0]["size"] == size, "expected a regular file of known size")
        data = _run(self.program, self.env, self.cwd, ["dump", snapshot, path], size)
        require(len(data) == size and hashlib.sha256(data).hexdigest() == expected,
                "recovery content mismatch")
        return data
