"""Exercise the application-facing boundaries with local, synthetic traffic only."""
import asyncio
import http.client
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import AsyncMock, Mock

from dynamic_immunity import config
from dynamic_immunity.adapters import asgi, authz, http_proxy, wsgi
from dynamic_immunity.engine import Engine


class Requests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        config.init_home(home, dict(server=dict(tarpit_ms=0)))
        self.engine = Engine.open(home)
        self.addCleanup(self.engine.store.close)

    def test_wsgi_stream_errors_never_reach_application(self):
        app = Mock(side_effect=AssertionError)
        middleware = wsgi.ImmunityMiddleware(app, self.engine)
        bad = Mock()
        bad.read.side_effect = OSError
        for stream in (bad, io.BytesIO(b"short")):
            response = Mock()
            middleware(dict(CONTENT_LENGTH="10", **{"wsgi.input": stream}), response)
            self.assertEqual(response.call_args.args[0], "400 Bad Request")
        app.assert_not_called()

    def test_decoded_path_is_not_split_again(self):
        def check(event):
            self.assertEqual(event.view["path"], "/alpha?#omega")
            self.assertEqual(event.view["query"], "key=val")
            return Mock(enforced=True, blocked=True, action="deny", delay_ms=0)
        self.engine.evaluate = Mock(side_effect=check)
        app = Mock(side_effect=AssertionError)
        wsgi.ImmunityMiddleware(app, self.engine)(dict(PATH_INFO="/alpha?#omega", QUERY_STRING="key=val"), Mock())
        scope = dict(type="http", path="/alpha?#omega", query_string=b"key=val")
        asyncio.run(asgi.ImmunityMiddleware(app, self.engine)(
            scope, AsyncMock(return_value=dict(type="http.request")), AsyncMock()))
        app.assert_not_called()
        self.assertEqual(self.engine.evaluate.call_count, 2)

    def test_websocket_checks_connection_and_keeps_first_message(self):
        async def run():
            received, sent = [], []

            async def app(scope, receive, send):
                received.append(await receive())

            async def send(message):
                sent.append(message)

            middleware = asgi.ImmunityMiddleware(app, self.engine)
            connect = {"type": "websocket.connect"}
            for path in ("/stream", "/.env"):
                receive = AsyncMock(return_value=connect)
                await middleware(dict(type="websocket", path=path), receive, send)
                receive.assert_awaited_once()
            self.assertEqual(received, [connect])
            self.assertEqual(sent, [dict(type="websocket.close", code=1008)])
        asyncio.run(run())

    def test_reverse_proxy_rejects_fragment_before_forwarding(self):
        request = Mock(raw_requestline=b"GET /resource#section HTTP/1.1\r\n")
        self.assertEqual(http_proxy.GuardHandler._read_head(request)[0], 400)

    def test_select_one_contract_at_a_time(self):
        server = authz.make_server(self.engine, ("localhost", 0))
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(server.shutdown)

        def check(path, *fields):
            connection = http.client.HTTPConnection(*server.server_address, timeout=3)
            try:
                connection.putrequest("GET", path)
                for key, value in fields:
                    connection.putheader(key, value)
                connection.endheaders()
                result = connection.getresponse()
                result.read()
                return result.status
            finally:
                connection.close()

        first = [("X-Original-URI", "/sample"), ("X-Original-Method", "GET"), ("X-Real-IP", "client")]
        second = [("X-Forwarded-Uri", "/sample"), ("X-Forwarded-Method", "GET")]
        for kind, expected, status in (("nginx", first, 204), ("traefik", second, 204), ("envoy", [], 200)):
            self.engine.config["server"]["authz_proxy"] = kind
            self.assertEqual(check("/check", *expected), status)
            self.assertEqual(check("/check", *first, *second), 403)
            if expected:
                self.assertEqual(check("/check", *expected, expected[0]), 403)
                self.assertEqual(check("/check"), 403)
        self.assertEqual(check("/immunity/health", *first), 403)
        self.assertEqual(check("/.env"), 403)
