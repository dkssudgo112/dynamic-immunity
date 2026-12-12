"""Reverse proxy: put the guard in front of any HTTP server without changing its code.

    client  ->  immunity proxy  ->  your server

Every request is evaluated before it is forwarded. Blocked requests never
reach the server; decoy paths are answered with bait. If the guard itself
fails, the request is forwarded anyway and an alert is recorded: an outage of
the guard must not become an outage of the service.

This proxy is a reference implementation on the standard library. It handles
HTTP/1.1 and passes WebSocket upgrades through. For large or busy sites, use
the authorization endpoint (``authz``) behind your existing nginx, Envoy or
Traefik instead, so that bulk data never flows through Python.
"""

from __future__ import annotations

import http.client
import json
import select
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .. import notify
from ..engine import Decision, Engine
from ..events import http_event

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "proxy-connection"}
BLOCK_BODY = b'{"error": "request blocked", "reference": "%s"}'
MAX_TARPITS = 32
MAX_CHUNKED = 8 * 1024 * 1024


def client_ip(handler: BaseHTTPRequestHandler, trust_forwarded: bool) -> str:
    if trust_forwarded:
        forwarded = handler.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return handler.client_address[0]


def learn_self(engine: Engine, upstream: str, timeout: float = 3.0) -> list[str]:
    """Ask the operator's own server which decoy paths it really serves, and leave those alone."""
    target = urlsplit(upstream)
    served = []
    for path in sorted(engine._decoy_paths | set(engine.store.get("decoy_excluded", []))):
        try:
            conn = _connect(target, timeout)
            conn.request("GET", path, headers={"Host": target.netloc, "User-Agent": "dynamic-immunity-selfcheck"})
            status = conn.getresponse().status
            conn.close()
        except (OSError, http.client.HTTPException):
            continue
        if status not in (404, 410):
            served.append(path)
    if served:
        merged = sorted(set(engine.store.get("decoy_excluded", [])) | set(served))
        engine.store.put("decoy_excluded", merged)
        engine.bump_rules()
    return served


def _connect(target: Any, timeout: float) -> http.client.HTTPConnection:
    port = target.port or (443 if target.scheme == "https" else 80)
    if target.scheme == "https":
        return http.client.HTTPSConnection(target.hostname, port, timeout=timeout)
    return http.client.HTTPConnection(target.hostname, port, timeout=timeout)


class GuardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # the audit trail is the log
        pass

    def _read_body(self) -> tuple[bytes, bool]:
        """Return (body, ok). Bodies are read whole up to the inspection limit; larger ones are refused."""
        limit = int(self.server.engine.config["server"]["max_inspect_bytes"])  # type: ignore[attr-defined]
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            chunks, total = [], 0
            while True:
                size_line = self.rfile.readline(64).split(b";")[0].strip()
                size = int(size_line or b"0", 16)
                if size == 0:
                    while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass
                    break
                total += size
                if total > MAX_CHUNKED:
                    return b"", False
                chunks.append(self.rfile.read(size))
                self.rfile.readline(8)
            return b"".join(chunks), True
        length = int(self.headers.get("Content-Length") or 0)
        if length > max(limit, MAX_CHUNKED):
            return b"", False
        return (self.rfile.read(length) if length else b""), True

    def _handle(self) -> None:
        server = self.server
        engine: Engine = server.engine  # type: ignore[attr-defined]
        try:
            body, ok = self._read_body()
        except (ValueError, OSError):
            body, ok = b"", False
        if not ok:
            self._reply(413, {"Content-Type": "application/json"}, b'{"error": "request body too large"}')
            self.close_connection = True
            return
        ip = client_ip(self, bool(engine.config["server"].get("trust_forwarded_for")))
        headers = {k: v for k, v in self.headers.items()}
        decision: Decision | None = None
        event = None
        try:
            limit = int(engine.config["server"]["max_inspect_bytes"])
            event = http_event(self.command, self.path, headers, body[:limit], ip)
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open: the service stays up, the operator is told
            if server.failures.once():  # type: ignore[attr-defined]
                notify.emit(engine.home, "guard-failure", {"where": "http_proxy", "error": type(exc).__name__})

        if decision is not None and decision.enforced:
            if decision.delay_ms and server.tarpits.acquire(blocking=False):  # type: ignore[attr-defined]
                try:
                    time.sleep(min(decision.delay_ms, 5000) / 1000.0)
                finally:
                    server.tarpits.release()  # type: ignore[attr-defined]
            if decision.action == "decoy" and decision.decoy:
                bait = decision.decoy
                self._reply(int(bait["status"]), dict(bait["headers"]), bait["body"].encode("utf-8"))
                return
            if decision.blocked:
                self._reply(403, {"Content-Type": "application/json"}, BLOCK_BODY % event.id[:12].encode())
                return

        if "upgrade" in self.headers.get("Connection", "").lower() and self.headers.get("Upgrade"):
            self._tunnel(body)
            return
        status = self._forward(body)
        if event is not None and decision is not None and status and not decision.shed:
            try:
                engine.feedback(event.id, status=status)
            except Exception:
                pass

    def _reply(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _upstream_headers(self) -> dict[str, str]:
        target = self.server.target  # type: ignore[attr-defined]
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP and k.lower() != "host"}
        headers["Host"] = self.headers.get("Host") or target.netloc
        prior = self.headers.get("X-Forwarded-For")
        headers["X-Forwarded-For"] = f"{prior}, {self.client_address[0]}" if prior else self.client_address[0]
        headers["X-Forwarded-Proto"] = "https" if self.server.tls else "http"  # type: ignore[attr-defined]
        return headers

    def _forward(self, body: bytes) -> int:
        target = self.server.target  # type: ignore[attr-defined]
        headers = self._upstream_headers()
        if body:
            headers["Content-Length"] = str(len(body))
        try:
            conn = _connect(target, self.server.upstream_timeout)  # type: ignore[attr-defined]
            conn.request(self.command, self.path, body=body or None, headers=headers)
            response = conn.getresponse()
        except (OSError, http.client.HTTPException):
            self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
            return 0
        try:
            self.send_response(response.status, response.reason)
            length = response.getheader("Content-Length")
            for name, value in response.getheaders():
                if name.lower() not in HOP_BY_HOP and name.lower() != "content-length":
                    self.send_header(name, value)
            bodiless = self.command == "HEAD" or response.status in (204, 304) or 100 <= response.status < 200
            if bodiless:
                if length is not None:
                    self.send_header("Content-Length", length)
                self.end_headers()
            elif length is not None:
                self.send_header("Content-Length", length)
                self.end_headers()
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            else:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.write(b"0\r\n\r\n")
            return response.status
        except OSError:
            self.close_connection = True
            return response.status
        finally:
            conn.close()

    def _tunnel(self, body: bytes) -> None:
        """Pass a protocol upgrade (WebSocket) through as raw bytes once the handshake was allowed."""
        target = self.server.target  # type: ignore[attr-defined]
        port = target.port or (443 if target.scheme == "https" else 80)
        try:
            upstream = socket.create_connection((target.hostname, port), timeout=10)
            if target.scheme == "https":
                upstream = ssl.create_default_context().wrap_socket(upstream, server_hostname=target.hostname)
        except OSError:
            self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
            return
        lines = [f"{self.command} {self.path} HTTP/1.1"]
        headers = self._upstream_headers()
        headers["Connection"] = "Upgrade"
        headers["Upgrade"] = self.headers.get("Upgrade", "")
        lines += [f"{k}: {v}" for k, v in headers.items()]
        upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
        self.close_connection = True
        client = self.connection
        upstream.settimeout(None)
        client.settimeout(None)
        try:
            while True:
                readable, _, _ = select.select([client, upstream], [], [], 300)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle
    do_TRACE = do_CONNECT = do_PROPFIND = _handle


class _Once:
    """True at most once per minute, so a broken guard does not flood the alert file."""

    def __init__(self) -> None:
        self._last = 0.0
        self._lock = threading.Lock()

    def once(self) -> bool:
        with self._lock:
            now = time.time()
            if now - self._last < 60:
                return False
            self._last = now
            return True


class GuardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Clients that disconnect mid-request are normal on the open internet; they are not errors to print.
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def make_server(engine: Engine, listen: tuple[str, int], upstream: str, *, certfile: str = "", keyfile: str = "",
                upstream_timeout: float = 60.0) -> GuardServer:
    target = urlsplit(upstream)
    if target.scheme not in ("http", "https") or not target.hostname:
        raise ValueError("upstream must look like http://host:port")
    server = GuardServer(listen, GuardHandler)
    server.engine = engine  # type: ignore[attr-defined]
    server.target = target  # type: ignore[attr-defined]
    server.upstream_timeout = upstream_timeout  # type: ignore[attr-defined]
    server.tarpits = threading.BoundedSemaphore(MAX_TARPITS)  # type: ignore[attr-defined]
    server.failures = _Once()  # type: ignore[attr-defined]
    server.tls = bool(certfile)  # type: ignore[attr-defined]
    if certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile or None)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def serve(engine: Engine, listen: tuple[str, int], upstream: str, **options: Any) -> None:
    server = make_server(engine, listen, upstream, **options)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


def block_page(decision: Decision) -> bytes:
    return json.dumps({"error": "request blocked", "reference": decision.event_id[:12]}).encode("utf-8")
