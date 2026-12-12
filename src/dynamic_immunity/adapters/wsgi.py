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
from ..events import http_event

MAX_TARPITS = 32


class ImmunityMiddleware:
    def __init__(self, app: Callable[..., Iterable[bytes]], engine: Engine | None = None, home: str | None = None):
        self.app = app
        self.engine = engine or Engine.open(home)
        # A slowed response holds a worker. Only so many at a time, or the clients being slowed
        # down would decide how many workers are left for everyone else.
        self._tarpits = threading.BoundedSemaphore(MAX_TARPITS)

    def __call__(self, environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        engine = self.engine
        try:
            limit = int(engine.config["server"]["max_inspect_bytes"])
            length = int(environ.get("CONTENT_LENGTH") or 0)
            body = environ["wsgi.input"].read(length) if 0 < length <= limit else b""
            if body:
                environ["wsgi.input"] = io.BytesIO(body)  # hand the application an unread stream
            headers = {key[5:].replace("_", "-").title(): value for key, value in environ.items()
                       if key.startswith("HTTP_")}
            if environ.get("CONTENT_TYPE"):
                headers["Content-Type"] = environ["CONTENT_TYPE"]
            target = environ.get("PATH_INFO", "/")
            if environ.get("QUERY_STRING"):
                target += "?" + environ["QUERY_STRING"]
            ip = environ.get("REMOTE_ADDR", "0.0.0.0")
            if engine.config["server"].get("trust_forwarded_for") and environ.get("HTTP_X_FORWARDED_FOR"):
                ip = environ["HTTP_X_FORWARDED_FOR"].split(",")[0].strip()
            event = http_event(environ.get("REQUEST_METHOD", "GET"), target, headers, body, ip)
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open
            notify.emit(engine.home, "guard-failure", {"where": "wsgi", "error": type(exc).__name__})
            return self.app(environ, start_response)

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
                    engine.feedback(event.id, status=int(status.split(" ", 1)[0]))
            except Exception:
                pass
            return start_response(status, response_headers, exc_info) if exc_info else \
                start_response(status, response_headers)

        return self.app(environ, recording_start)
