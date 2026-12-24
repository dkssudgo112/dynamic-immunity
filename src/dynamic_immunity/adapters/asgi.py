"""ASGI middleware: guard FastAPI, Starlette, Django-ASGI and similar applications in process.

    from dynamic_immunity.adapters.asgi import ImmunityMiddleware
    app.add_middleware(ImmunityMiddleware)      # FastAPI / Starlette
    application = ImmunityMiddleware(application)

The engine is synchronous and fast; it is called in a worker thread so the
event loop is never blocked by a database write.
"""

from __future__ import annotations

import asyncio
from collections import deque
from typing import Any, Awaitable, Callable

from .. import notify
from ..engine import Engine
from ..events import INSPECTED_BYTES, http_event
from .common import client_address, combined

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
MAX_TARPITS = 32


class ImmunityMiddleware:
    def __init__(self, app: Any, engine: Engine | None = None, home: str | None = None, *,
                 authenticated_user: Callable[[Scope], tuple[str, str] | None] | None = None,
                 workflow: Callable[[Scope], tuple[str, str, str | None] | None] | None = None) -> None:
        self.workflow = workflow
        self.app = app
        self.authenticated_user = authenticated_user
        self.engine = engine or Engine.open(home)
        self._tarpits = 0       # responses being slowed down right now; see MAX_TARPITS in the WSGI adapter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        websocket = scope.get("type") == "websocket"
        if not websocket and scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        engine = self.engine
        limit = min(INSPECTED_BYTES, int(engine.config["server"]["max_inspect_bytes"]))
        headers = combined((k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in scope.get("headers", []))

        # ASGI frames the decoded body even when there is no Content-Length.
        # Keep the entire crossing message for replay, but inspect only its prefix.
        messages: deque[dict[str, Any]] = deque()
        body = bytearray()
        while not websocket and len(body) < limit:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                break
            body.extend(message.get("body", b"")[:limit - len(body)])
            if not message.get("more_body") or len(body) >= limit:
                break
            if len(messages) >= 128:
                # Bound retained frames even for a stream of empty chunks.
                messages.clear()
                messages.append({"type": "http.request", "body": bytes(body), "more_body": True})

        async def replay() -> dict[str, Any]:
            return messages.popleft() if messages else await receive()

        loop = asyncio.get_running_loop()
        try:
            target = scope.get("path", "/")
            client = scope.get("client") or ("0.0.0.0", 0)
            ip = client_address(client[0], headers.get("x-forwarded-for", ""), engine.config["server"])
            event = http_event(scope.get("method", "GET"), target, headers, bytes(body), ip,
                               query_string=scope.get("query_string", b"").decode("latin-1"))
            decision = await loop.run_in_executor(None, engine.evaluate, event)
        except Exception as exc:  # fail open
            notify.emit(engine.home, "guard-failure", {"where": "asgi", "error": type(exc).__name__})
            await self.app(scope, replay, send)
            return

        if websocket and decision.blocked:
            if (await receive())["type"] == "websocket.connect":
                await send({"type": "websocket.close", "code": 1008})
            return
        if self.authenticated_user:
            try:
                identity = self.authenticated_user(scope)
                await loop.run_in_executor(None, engine.record_identity, event, decision, identity)
                if identity and self.workflow:
                    await loop.run_in_executor(None, engine.record_workflow, event, decision, identity, self.workflow(scope))
            except Exception as exc:
                notify.emit(engine.home, "guard-failure", {"where": "asgi-account", "error": type(exc).__name__})
        if decision.enforced and not websocket:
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
                # The headers may be any iterable, also one that can be read only once.
                headers = list(message.get("headers") or ())
                message = {**message, "headers": headers}
                try:
                    size = next((int(v) for k, v in headers if k.lower() == b"content-length" and v.isdigit()), None)
                    await loop.run_in_executor(None, lambda: engine.feedback(event.id, status=int(message["status"]), size=size))
                except Exception:
                    pass
            await send(message)

        await self.app(scope, replay, recording_send)


async def _respond(send: Send, status: int, headers: dict[str, str], body: bytes) -> None:
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
    raw.append((b"content-length", str(len(body)).encode()))
    await send({"type": "http.response.start", "status": status, "headers": raw})
    await send({"type": "http.response.body", "body": body})
