"""WSGI middleware: guard a Python web application from inside its own process.

    from dynamic_immunity.adapters.wsgi import ImmunityMiddleware
    app.wsgi_app = ImmunityMiddleware(app.wsgi_app)          # Flask
    application = ImmunityMiddleware(get_wsgi_application()) # Django
"""

from __future__ import annotations

import io
import threading
import time
from typing import Any, Callable, Iterable

from .. import notify
from ..engine import Engine
from ..events import INSPECTED_BYTES, http_event
from .common import client_address

MAX_TARPITS = 32


class _Replay(io.RawIOBase):
    """Replay inspected bytes, then stream the remaining request without reading past its boundary."""

    def __init__(self, prefix: bytes, original: Any, remaining: int | None) -> None:
        self.prefix = io.BytesIO(prefix)
        self.original = original
        self.remaining = remaining

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        count = self.prefix.readinto(buffer)
        if count or self.remaining == 0:
            return count
        size = len(buffer) if self.remaining is None else min(len(buffer), self.remaining)
        data = self.original.read(size)
        if self.remaining is not None:
            self.remaining -= len(data)
        buffer[:len(data)] = data
        return len(data)


def _inspect(environ: dict[str, Any], limit: int) -> bytes:
    # Without either boundary, reading from the WSGI socket can block indefinitely.
    value = environ.get("CONTENT_LENGTH")
    length = None
    if value:
        try:
            length = int(value)
        except (ValueError, TypeError):
            raise ValueError("invalid content length") from None
        if length < 0:
            raise ValueError("invalid content length")
    if length is None and not environ.get("wsgi.input_terminated"):
        return b""
    size = limit if length is None else min(length, limit)
    if size <= 0:
        return b""
    stream = environ["wsgi.input"]
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not isinstance(chunk, bytes) or len(chunk) > size - len(chunks):
            raise ValueError("invalid body stream")
        if not chunk:
            if length is not None:
                raise ValueError("truncated body")
            break
        chunks.extend(chunk)
    prefix = bytes(chunks)
    remaining = None if length is None else length - len(prefix)
    if prefix:
        environ["wsgi.input"] = (io.BytesIO(prefix) if remaining == 0 else
                                 io.BufferedReader(_Replay(prefix, stream, remaining)))
    return prefix


class ImmunityMiddleware:
    def __init__(self, app: Callable[..., Iterable[bytes]], engine: Engine | None = None, home: str | None = None,
                 *, authenticated_user: Callable[[dict], tuple[str, str] | None] | None = None,
                 workflow: Callable[[dict], tuple[str, str, str | None] | None] | None = None):
        self.workflow = workflow
        self.app = app
        self.authenticated_user = authenticated_user
        self.engine = engine or Engine.open(home)
        # A slowed response holds a worker. Only so many at a time, or the clients being slowed
        # down would decide how many workers are left for everyone else.
        self._tarpits = threading.BoundedSemaphore(MAX_TARPITS)

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        engine = self.engine
        try:
            limit = min(INSPECTED_BYTES, int(engine.config["server"]["max_inspect_bytes"]))
            body = _inspect(environ, limit)
        except Exception:
            start_response("400 Bad Request", [("Content-Length", "0")])
            return []
        try:
            headers = {key[5:].replace("_", "-").title(): value for key, value in environ.items()
                       if key.startswith("HTTP_")}
            if environ.get("CONTENT_TYPE"):
                headers["Content-Type"] = environ["CONTENT_TYPE"]
            target = environ.get("PATH_INFO", "/")
            ip = client_address(environ.get("REMOTE_ADDR", "0.0.0.0"), environ.get("HTTP_X_FORWARDED_FOR", ""),
                                engine.config["server"])
            event = http_event(environ.get("REQUEST_METHOD", "GET"), target, headers, body, ip,
                               query_string=environ.get("QUERY_STRING", ""))
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open
            notify.emit(engine.home, "guard-failure", {"where": "wsgi", "error": type(exc).__name__})
            return self.app(environ, start_response)

        if self.authenticated_user:
            try:
                identity = self.authenticated_user(environ)
                engine.record_identity(event, decision, identity)
                if identity and self.workflow:
                    engine.record_workflow(event, decision, identity, self.workflow(environ))
            except Exception as exc:
                notify.emit(engine.home, "guard-failure", {"where": "wsgi-account", "error": type(exc).__name__})
        if decision.enforced:
            if decision.delay_ms and self._tarpits.acquire(blocking=False):
                try:
                    time.sleep(min(decision.delay_ms, 5000) / 1000.0)
                finally:
                    self._tarpits.release()
            if decision.action == "decoy" and decision.decoy:
                bait = decision.decoy
                data = bait["body"].encode("utf-8")
                start_response(f"{bait['status']} OK", [*bait["headers"].items(), ("Content-Length", str(len(data)))])
                return [data]
            if decision.blocked:
                data = b'{"error": "request blocked", "reference": "%s"}' % event.id[:12].encode()
                start_response("403 Forbidden", [("Content-Type", "application/json"),
                                                 ("Content-Length", str(len(data)))])
                return [data]

        def recording_start(status: str, response_headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
            try:
                if not decision.shed:
                    engine.feedback(event.id, status=int(status.split(" ", 1)[0]), size=next(
                        (int(v) for k, v in response_headers if k.lower() == "content-length" and v.isdigit()), None))
            except Exception:
                pass
            return start_response(status, response_headers, exc_info) if exc_info else \
                start_response(status, response_headers)

        return self.app(environ, recording_start)
