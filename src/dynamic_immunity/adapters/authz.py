"""Authorization endpoint: let an existing proxy ask the guard before it forwards a request.

    client  ->  nginx / Envoy / Traefik  ->  your server
                     |  "may this pass?"
                     v
               immunity authz

The proxy you already run keeps handling TLS, WebSockets and large transfers.
It sends this endpoint only the method, the original address and the headers,
and gets back 204 (200 for Envoy) or 403 (refuse it). Request bodies are not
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
from .common import client_address, combined

PASS_THROUGH = {"x-original-uri", "x-original-method", "x-real-ip", "x-forwarded-uri", "x-forwarded-method",
                "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "content-length", "x-immunity-rate"}


class AuthzHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity-authz"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _original(self) -> tuple[str, str, str, dict[str, str]]:
        h = self.headers
        server = self.server.engine.config["server"]  # type: ignore[attr-defined]
        proxy = server["authz_proxy"]
        original = ("x-original-method", "x-original-uri", "x-real-ip")
        forwarded = ("x-forwarded-method", "x-forwarded-uri")
        single = original + forwarded + ("x-forwarded-host",)
        if any(len(h.get_all(k) or []) > 1 for k in single):
            raise ValueError("ambiguous proxy header")
        peer = self.client_address[0]
        if proxy == "nginx":
            if any(k in h for k in (*forwarded, "x-forwarded-host")):
                raise ValueError("mixed proxy headers")
            target = h.get("X-Original-URI")
            method = h.get("X-Original-Method")
            ip = h.get("X-Real-IP")
            if self.path == "/immunity/decoy":
                method, ip = self.command, peer
        elif proxy in ("traefik", "envoy"):
            if any(k in h for k in original):
                raise ValueError("mixed proxy headers")
            if proxy == "traefik":
                method, target = h.get("X-Forwarded-Method"), h.get("X-Forwarded-Uri")
            else:
                if any(k in h for k in forwarded + ("x-forwarded-host",)):
                    raise ValueError("unexpected forwarded request")
                method, target = self.command, self.path
            hops = {"trust_forwarded_for": True, "forwarded_hops": server.get("forwarded_hops")}
            ip = client_address(peer, ", ".join(h.get_all("X-Forwarded-For") or []), hops) or peer
        else:
            raise ValueError("unknown authorization proxy")
        if not (method and target and ip) or "#" in target:
            raise ValueError("invalid proxy request")
        # One value a name: the application gets every line of a header that came twice.
        headers = combined((k, v) for k, v in h.items() if k.lower() not in PASS_THROUGH)
        if h.get("X-Forwarded-Host"):
            headers = {k: v for k, v in headers.items() if k.lower() != "host"}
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
        internal = engine.config["server"]["authz_proxy"] != "envoy"
        allowed = 204 if internal else 200
        if internal and self.path == "/immunity/health":
            self._send(200, {"Content-Type": "text/plain"}, b"ok\n")
            return
        try:
            method, target, ip, headers = self._original()
        except ValueError:
            self._send(403, {"X-Immunity-Action": "deny"})
            return
        if internal and self.path == "/immunity/decoy":
            # Served by the front proxy as the error page for a refused decoy path.
            bait = decoys.render(target.split("?")[0], engine.config.get("honeytokens") or [])
            self._send(int(bait["status"]), dict(bait["headers"]), bait["body"].encode("utf-8"))
            return
        try:
            event = http_event(method, target, headers, b"", ip)
            rate = self.headers.get("X-Immunity-Rate", "")
            if rate.isascii() and rate.isdigit():
                # From an edge that passes most requests itself: how many this client sent in the rate
                # window, the ones the engine was not asked about included.
                event.view["_rate"] = int(rate[:9])
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open
            if self.server.failures.once():  # type: ignore[attr-defined]
                notify.emit(engine.home, "guard-failure", {"where": "authz", "error": type(exc).__name__})
            self._send(allowed)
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
        if not decision.reasons and decision.stage == "normal" and not decision.shed:
            engine.feedback(event.id, ok=True)
        self._send(allowed, {"X-Immunity-Action": "allow"})

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    def __getattr__(self, name: str) -> Any:
        # The client's method is in a header. Whatever method the check itself arrives with, it is a check.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """A check the endpoint cannot read is refused.

        The base class answers 400, 414 or 431 when the head is not HTTP, a line is too long or there
        are a hundred header lines or more. A front proxy takes any answer but 2xx, 401 and 403 for
        "the guard is down" and forwards the request, so a client could get past the guard by sending
        a hundred headers. What cannot be read does not pass.
        """
        self.close_connection = True
        if getattr(self, "request_version", "") == "HTTP/0.9":
            self.request_version = "HTTP/1.1"       # or the answer would be written without a status line
        try:
            if self.server.failures.once():  # type: ignore[attr-defined]
                notify.emit(self.server.engine.home, "guard-failure",  # type: ignore[attr-defined]
                            {"where": "authz", "error": f"a check that could not be read ({code}) was refused"})
            self._send(403, {"X-Immunity-Action": "deny", "X-Immunity-Reference": "unreadable", "Connection": "close"})
        except OSError:
            pass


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
    # A front proxy that does not keep its connections open makes one per request. The default of 5
    # waiting connections is too few for that.
    request_queue_size = 128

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
# In the http block. "keepalive" lets nginx reuse its connections to the guard; without it every
# check opens a new one, which about halves what the guard can answer per second.
upstream immunity_authz {
    server    127.0.0.1:9191;
    keepalive 32;
}

# Inside the server block that fronts your application.
location = /_immunity_check {
    internal;
    proxy_pass              http://immunity_authz/check;
    proxy_http_version      1.1;
    proxy_set_header        Connection "";
    proxy_pass_request_body off;
    proxy_set_header        Content-Length "";
    proxy_set_header        X-Forwarded-Uri "";
    proxy_set_header        X-Forwarded-Method "";
    proxy_set_header        X-Forwarded-For "";
    proxy_set_header        X-Forwarded-Host "";
    proxy_set_header        X-Immunity-Rate "";
    proxy_set_header        X-Original-URI    $request_uri;
    proxy_set_header        X-Original-Method $request_method;
    proxy_set_header        X-Real-IP         $remote_addr;
    proxy_connect_timeout   200ms;
    proxy_read_timeout      6s;
}
location = /_immunity_decoy {
    internal;
    proxy_pass              http://immunity_authz/immunity/decoy;
    proxy_http_version      1.1;
    proxy_set_header        Connection "";
    proxy_set_header        X-Forwarded-Uri "";
    proxy_set_header        X-Forwarded-Method "";
    proxy_set_header        X-Forwarded-For "";
    proxy_set_header        X-Forwarded-Host "";
    proxy_set_header        X-Immunity-Rate "";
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
