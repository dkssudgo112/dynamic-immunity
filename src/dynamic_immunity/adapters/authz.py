"""Authorization endpoint: let an existing proxy ask the guard before it forwards a request.

    client  ->  nginx / Envoy / Traefik  ->  your server
                     |  "may this pass?"
                     v
               immunity authz

The proxy you already run keeps handling TLS, WebSockets and large transfers.
It sends this endpoint only the method, the original address and the headers,
and gets back 204 (forward it) or 403 (refuse it). Request bodies are not
seen in this mode, so rules that look at the body do not apply.

Understood header sets
    nginx auth_request   X-Original-URI, X-Original-Method, X-Real-IP
    Traefik forwardAuth  X-Forwarded-Uri, X-Forwarded-Method, X-Forwarded-For
    Envoy ext_authz      the original method and path of the check request itself

The proxy must be configured to forward to its upstream when this endpoint
cannot be reached within a short timeout. See docs/deployment.md.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .. import decoys, notify
from ..engine import Engine
from ..events import http_event

PASS_THROUGH = {"x-original-uri", "x-original-method", "x-real-ip", "x-forwarded-uri", "x-forwarded-method",
                "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "content-length"}


class AuthzHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity-authz"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _original(self) -> tuple[str, str, str, dict[str, str]]:
        h = self.headers
        method = h.get("X-Original-Method") or h.get("X-Forwarded-Method") or self.command
        target = h.get("X-Original-URI") or h.get("X-Forwarded-Uri") or self.path
        ip = h.get("X-Real-IP") or (h.get("X-Forwarded-For", "").split(",")[0].strip()) or self.client_address[0]
        headers = {k: v for k, v in h.items() if k.lower() not in PASS_THROUGH}
        if h.get("X-Forwarded-Host"):
            headers["Host"] = h["X-Forwarded-Host"]
        return method, target, ip, headers

    def _send(self, status: int, extra: dict[str, str] | None = None, body: bytes = b"") -> None:
        self.send_response(status)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _handle(self) -> None:
        engine: Engine = self.server.engine  # type: ignore[attr-defined]
        if self.path.startswith("/immunity/health"):
            self._send(200, {"Content-Type": "text/plain"}, b"ok\n")
            return
        method, target, ip, headers = self._original()
        if self.path.startswith("/immunity/decoy"):
            # Served by the front proxy as the error page for a refused decoy path.
            bait = decoys.render(target.split("?")[0], engine.config.get("honeytokens") or [])
            self._send(int(bait["status"]), dict(bait["headers"]), bait["body"].encode("utf-8"))
            return
        try:
            event = http_event(method, target, headers, b"", ip)
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open
            if self.server.failures.once():  # type: ignore[attr-defined]
                notify.emit(engine.home, "guard-failure", {"where": "authz", "error": type(exc).__name__})
            self._send(204)
            return
        if decision.enforced and decision.delay_ms and self.server.tarpits.acquire(blocking=False):  # type: ignore[attr-defined]
            try:
                time.sleep(min(decision.delay_ms, 5000) / 1000.0)
            finally:
                self.server.tarpits.release()  # type: ignore[attr-defined]
        if decision.blocked:
            self._send(403, {"X-Immunity-Action": decision.action, "X-Immunity-Reference": event.id[:12]})
            return
        # The response status is not visible from here, so an allowed, unflagged request is taken as normal.
        if not decision.reasons and decision.stage == "normal":
            engine.feedback(event.id, ok=True)
        self._send(204, {"X-Immunity-Action": "allow"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


class _Once:
    def __init__(self) -> None:
        self._last, self._lock = 0.0, threading.Lock()

    def once(self) -> bool:
        with self._lock:
            now = time.time()
            if now - self._last < 60:
                return False
            self._last = now
            return True


class AuthzServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def make_server(engine: Engine, listen: tuple[str, int] = ("127.0.0.1", 9191)) -> ThreadingHTTPServer:
    server = AuthzServer(listen, AuthzHandler)
    server.engine = engine  # type: ignore[attr-defined]
    server.tarpits = threading.BoundedSemaphore(32)  # type: ignore[attr-defined]
    server.failures = _Once()  # type: ignore[attr-defined]
    return server


NGINX_SNIPPET = """\
# Inside the server block that fronts your application.
location = /_immunity_check {
    internal;
    proxy_pass              http://127.0.0.1:9191/check;
    proxy_pass_request_body off;
    proxy_set_header        Content-Length "";
    proxy_set_header        X-Original-URI    $request_uri;
    proxy_set_header        X-Original-Method $request_method;
    proxy_set_header        X-Real-IP         $remote_addr;
    proxy_connect_timeout   200ms;
    proxy_read_timeout      6s;
}
location = /_immunity_decoy {
    internal;
    proxy_pass              http://127.0.0.1:9191/immunity/decoy;
    proxy_set_header        X-Original-URI $request_uri;
}
location / {
    auth_request            /_immunity_check;
    auth_request_set        $immunity_action $upstream_http_x_immunity_action;
    error_page 403 = @immunity_refused;
    error_page 500 502 504 = @immunity_unreachable;   # guard down: keep serving
    proxy_pass              http://your_upstream;
}
location @immunity_refused {
    if ($immunity_action = decoy) { rewrite ^ /_immunity_decoy last; }
    return 403;
}
location @immunity_unreachable {
    proxy_pass              http://your_upstream;
}
"""
