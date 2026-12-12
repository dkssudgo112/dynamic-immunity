"""ASGI middleware: guard FastAPI, Starlette, Django-ASGI and similar applications in process.

    from dynamic_immunity.adapters.asgi import ImmunityMiddleware
    app.add_middleware(ImmunityMiddleware)      # FastAPI / Starlette
    application = ImmunityMiddleware(application)

The engine is synchronous and fast; it is called in a worker thread so the
event loop is never blocked by a database write.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

from .. import notify
from ..engine import Engine
from ..events import http_event

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
MAX_TARPITS = 32


class ImmunityMiddleware:
    def __init__(self, app: Any, engine: Engine | None = None, home: str | None = None) -> None:
        self.app = app
        self.engine = engine or Engine.open(home)
        self._tarpits = 0       # responses being slowed down right now; see MAX_TARPITS in the WSGI adapter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        engine = self.engine
        limit = int(engine.config["server"]["max_inspect_bytes"])
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", [])}
        length = int(headers.get("content-length") or 0)

        # Read the body once (when it is small enough to inspect), then replay it to the application.
        messages: list[dict[str, Any]] = []
        body = b""
        if 0 < length <= limit:
            while True:
                message = await receive()
                messages.append(message)
                if message["type"] != "http.request":
                    break
                body += message.get("body", b"")
                if not message.get("more_body"):
                    break

        async def replay() -> dict[str, Any]:
            return messages.pop(0) if messages else await receive()

        loop = asyncio.get_running_loop()
        try:
            target = scope.get("path", "/")
            if scope.get("query_string"):
                target += "?" + scope["query_string"].decode("latin-1")
            client = scope.get("client") or ("0.0.0.0", 0)
            ip = client[0]
            if engine.config["server"].get("trust_forwarded_for") and headers.get("x-forwarded-for"):
                ip = headers["x-forwarded-for"].split(",")[0].strip()
            event = http_event(scope.get("method", "GET"), target, headers, body, ip)
            decision = await loop.run_in_executor(None, engine.evaluate, event)
        except Exception as exc:  # fail open
            notify.emit(engine.home, "guard-failure", {"where": "asgi", "error": type(exc).__name__})
            await self.app(scope, replay, send)
            return

        if decision.enforced:
            if decision.delay_ms and self._tarpits < MAX_TARPITS:
                self._tarpits += 1
                try:
                    await asyncio.sleep(min(decision.delay_ms, 5000) / 1000.0)
                finally:
                    self._tarpits -= 1
            if decision.action == "decoy" and decision.decoy:
                bait = decision.decoy
                await _respond(send, int(bait["status"]), bait["headers"], bait["body"].encode("utf-8"))
                return
            if decision.blocked:
                data = b'{"error": "request blocked", "reference": "%s"}' % event.id[:12].encode()
                await _respond(send, 403, {"Content-Type": "application/json"}, data)
                return

        async def recording_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start" and not decision.shed:
                try:
                    await loop.run_in_executor(None, lambda: engine.feedback(event.id, status=int(message["status"])))
                except Exception:
                    pass
            await send(message)

        await self.app(scope, replay, recording_send)


async def _respond(send: Send, status: int, headers: dict[str, str], body: bytes) -> None:
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    raw.append((b"content-length", str(len(body)).encode()))
    await send({"type": "http.response.start", "status": status, "headers": raw})
    await send({"type": "http.response.body", "body": body})
