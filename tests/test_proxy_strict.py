"""The reverse proxy takes a request apart in one way only, and so does what stands behind it.

Each case here was a way past the proxy: a request that the proxy read one way and the application
another, a connection that went on unread after an upgrade nobody agreed to, a header that came
twice, an address the client chose for itself.
"""

import json
import re
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dynamic_immunity.adapters import authz, http_proxy
from dynamic_immunity.adapters.common import client_address, combined

from test_engine import make_engine

ATTACK = "/search?q=1'+union+select+password+from+users--"
HEAD = "Host: app.test\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0\r\nAccept: text/html\r\n"


def tearDownModule():
    import test_engine
    test_engine.tearDownModule()


class Application(BaseHTTPRequestHandler):
    """Records what reaches it. ``/short`` promises fifty bytes and sends nine."""

    protocol_version = "HTTP/1.1"
    seen: list = []

    def log_message(self, *args):
        pass

    def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).seen.append({"method": self.command, "path": self.path, "body": body, "headers": list(self.headers.items())})
        raw = {"/short": b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nnine byte",
               "/hints": b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody",
               "/split": b"HTTP/1.1 200 OK\r\nX-A: b\rSet-Cookie: admin=1\r\nContent-Length: 2\r\n\r\nok",
               "/folded": b"HTTP/1.1 200 OK\r\nX-A: b\r\n Set-Cookie: admin=1\r\nContent-Length: 2\r\n\r\nok",
               "/coded": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"}.get(self.path)
        if raw is not None:
            self.wfile.write(raw)
            self.wfile.flush()
            self.close_connection = True
            return
        payload = json.dumps({"path": self.path}).encode()
        self.send_response(404 if self.path.startswith("/missing") else 200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_OPTIONS = _serve


class Quiet(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def start(server):
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server.server_address[1]


def talk(port, sent, wait=3.0):
    """Send bytes on one connection and return everything that comes back until it closes or falls silent."""
    with socket.create_connection(("127.0.0.1", port), timeout=wait) as client:
        client.sendall(sent if isinstance(sent, bytes) else sent.encode("latin-1"))
        got = b""
        try:
            while True:
                data = client.recv(65536)
                if not data:
                    return got, True
                got += data
        except socket.timeout:
            return got, False
        except OSError:         # closed while this side was still sending
            return got, True


def statuses(answer):
    """The status of every answer on the connection. An answer's body may be followed by the next status line at once."""
    return [int(status) for status in re.findall(rb"HTTP/1\.[01] (\d{3}) ", answer)]


class Case(unittest.TestCase):
    overrides: dict = {}

    def setUp(self):
        Application.seen = []
        self.application = Quiet(("127.0.0.1", 0), Application)
        self.engine, self.clock = make_engine(**self.overrides)
        self.proxy = http_proxy.make_server(self.engine, ("127.0.0.1", 0), f"http://127.0.0.1:{start(self.application)}")
        self.port = start(self.proxy)

    def tearDown(self):
        for server in (self.proxy, self.application):
            server.shutdown()
            server.server_close()

    def paths(self):
        return [seen["path"] for seen in Application.seen]


class OneReading(Case):
    def test_a_request_that_reads_two_ways_is_refused(self):
        cases = {
            "a length and chunks": f"POST /a HTTP/1.1\r\n{HEAD}Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "two lengths": f"POST /a HTTP/1.1\r\n{HEAD}Content-Length: 4\r\nContent-Length: 4\r\n\r\nabcd",
            "a length below zero": f"POST /a HTTP/1.1\r\n{HEAD}Content-Length: -1\r\n\r\nabcd",
            "a length with a sign": f"POST /a HTTP/1.1\r\n{HEAD}Content-Length: +4\r\n\r\nabcd",
            "a blank before the colon": f"POST /a HTTP/1.1\r\n{HEAD}Content-Length : 5\r\n\r\nGET /"
                                        f"smuggled HTTP/1.1\r\n{HEAD}\r\n",
            "a line without a colon": f"GET /a HTTP/1.1\r\n{HEAD}no colon here\r\nX-After: 1\r\n\r\n",
            "a continued line": f"GET /a HTTP/1.1\r\n{HEAD}X-A: 1\r\n continued\r\n\r\n",
            "a carriage return in a value": f"GET /a HTTP/1.1\r\n{HEAD}X-A: 1\rX-B: 2\r\n\r\n",
            "lines that end in LF": f"GET /a HTTP/1.1\n{HEAD}\n".replace("\r\n", "\n"),
            "two codings": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "a coding that is nearly chunked": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
            "chunks under HTTP/1.0": f"POST /a HTTP/1.0\r\n{HEAD}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "a chunk size with a prefix": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: chunked\r\n\r\n0x4\r\nabcd\r\n0\r\n\r\n",
            "a chunk size with a sign": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: chunked\r\n\r\n+4\r\nabcd\r\n0\r\n\r\n",
            "a chunk size after a blank": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: chunked\r\n\r\n 4\r\nabcd\r\n0\r\n\r\n",
            "a chunk longer than its size": f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: chunked\r\n\r\n4\r\nabcdef\r\n0\r\n\r\n",
            "a request line with a tab": f"GET\t/a HTTP/1.1\r\n{HEAD}\r\n",
            "a request line of two words": "GET /a\r\n\r\n",
            "a version nobody speaks": f"GET /a HTTP/1.2\r\n{HEAD}\r\n",
            "two hosts": f"GET /a HTTP/1.1\r\n{HEAD}host: other.test\r\n\r\n",
            "two content types": f"POST /a HTTP/1.1\r\n{HEAD}Content-Type: application/x-www-form-urlencoded\r\ncontent-type: text/plain\r\n"
                                 f"Content-Length: 3\r\n\r\nq=1",
            "a target with a scheme": f"GET http://app.test/admin/config.json HTTP/1.1\r\n{HEAD}\r\n",
            "a target with another scheme": f"GET ws://x/admin/config.json HTTP/1.1\r\n{HEAD}\r\n",
            "a target that is an authority": f"CONNECT app.test:443 HTTP/1.1\r\n{HEAD}\r\n",
        }
        for what, sent in cases.items():
            answer, closed = talk(self.port, sent)
            self.assertEqual((statuses(answer)[:1], closed), ([400], True), what)
        self.assertEqual(Application.seen, [])

    def test_what_is_written_the_plain_way_passes(self):
        answer, _ = talk(self.port, f"POST /a HTTP/1.1\r\n{HEAD}Transfer-Encoding: Chunked\r\nConnection: close\r\n\r\n"
                                    "4;note=1\r\nabcd\r\n2\r\nef\r\n0\r\nX-Trailer: 1\r\n\r\n")
        self.assertEqual(statuses(answer), [200])
        self.assertEqual((Application.seen[0]["body"], dict(Application.seen[0]["headers"]).get("Content-Length")), (b"abcdef", "6"))
        answer, _ = talk(self.port, f"OPTIONS * HTTP/1.1\r\n{HEAD}Connection: close\r\n\r\n")
        self.assertEqual(statuses(answer), [200])
        answer, _ = talk(self.port, f"GET /one HTTP/1.1\r\n{HEAD}\r\nGET /two HTTP/1.0\r\n{HEAD}\r\n")
        self.assertEqual((statuses(answer), self.paths()[-2:]), ([200, 200], ["/one", "/two"]))

    def test_a_head_that_is_too_long_is_refused(self):
        answer, closed = talk(self.port, f"GET /a HTTP/1.1\r\n{HEAD}" + "".join(f"X-{n}: 1\r\n" for n in range(120)) + "\r\n")
        self.assertEqual((statuses(answer), closed, Application.seen), ([431], True, []))
        answer, closed = talk(self.port, f"GET /a HTTP/1.1\r\n{HEAD}X-Long: " + "a" * 70000 + "\r\n\r\n")
        self.assertEqual((statuses(answer), closed, Application.seen), ([431], True, []))


class AfterAnUpgrade(Case):
    def test_what_follows_an_upgrade_nobody_agreed_to_is_judged(self):
        # The application answers 200 to both. Bytes were passed both ways from the first request
        # on, so the second reached the application unread.
        for upgrade in ("x", "h2c", "websocket"):
            Application.seen = []
            answer, _ = talk(self.port, f"GET /anything HTTP/1.1\r\n{HEAD}Connection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
                                        f"GET {ATTACK} HTTP/1.1\r\n{HEAD}Connection: close\r\n\r\n")
            self.assertEqual((statuses(answer), self.paths()), ([200, 403], ["/anything"]), upgrade)
    def test_no_other_switch_is_asked_for(self):
        # Only a WebSocket is asked for at all. After h2c the connection would speak HTTP/2, which nobody here reads.
        answer, _ = talk(self.port, f"GET /anything HTTP/1.1\r\n{HEAD}Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
                                    "HTTP2-Settings: AAMAAABkAAQAAP__\r\nConnection: close\r\n\r\n")
        sent = {name.lower() for name, _ in Application.seen[-1]["headers"]}
        self.assertEqual((statuses(answer), "upgrade" in sent), ([200], False))

    def test_probing_counts_whatever_headers_come_with_it(self):
        # Sent on as bytes, the answers were never seen, and twenty-five paths that do not exist counted for nothing.
        for n in range(25):
            talk(self.port, f"GET /missing/{n} HTTP/1.1\r\n{HEAD}Connection: Upgrade, close\r\nUpgrade: x\r\n\r\n")
        deadline = time.time() + 3
        while time.time() < deadline and not (self.engine.store.principal("ip:127.0.0.1") or {}).get("danger"):
            time.sleep(0.02)
        self.assertGreater(self.engine.store.principal("ip:127.0.0.1")["danger"], 0)


class AHeaderThatComesTwice(Case):
    def test_the_guard_reads_every_line_of_it(self):
        # The guard read the last line, the application got both: a decoy credential in the first went unnoticed.
        token = self.engine.config["honeytokens"][0]
        again, _ = talk(self.port, f"GET /api/me HTTP/1.1\r\n{HEAD}Authorization: Bearer {token}\r\nauthorization: Bearer x\r\n"
                                   "Connection: close\r\n\r\n")
        self.assertEqual((statuses(again), Application.seen), ([403], []))

    def test_the_application_gets_one_line(self):
        talk(self.port, f"GET /a HTTP/1.1\r\n{HEAD}X-Tag: one\r\nx-tag: two\r\nCookie: a=1\r\ncookie: b=2\r\nConnection: close\r\n\r\n")
        sent = [(name.lower(), value) for name, value in Application.seen[0]["headers"]]
        self.assertEqual([value for name, value in sent if name == "x-tag"], ["one, two"])
        self.assertEqual([value for name, value in sent if name == "cookie"], ["a=1; b=2"])

    def test_combined(self):
        self.assertEqual(combined([("A", "1"), ("b", "2"), ("a", "3"), ("Cookie", "x"), ("COOKIE", "y")]),
                         {"A": "1, 3", "b": "2", "Cookie": "x; y"})

    def test_the_check_endpoint_reads_every_line_too(self):
        server = authz.make_server(self.engine, ("127.0.0.1", 0))
        port = start(server)
        try:
            token = self.engine.config["honeytokens"][0]
            check = ("GET /check HTTP/1.1\r\nHost: guard\r\nX-Original-URI: /api/me\r\nX-Original-Method: GET\r\nX-Real-IP: 203.0.113.80\r\n"
                     f"User-Agent: Mozilla/5.0\r\nAuthorization: Bearer {token}\r\nauthorization: Bearer x\r\nConnection: close\r\n\r\n")
            self.assertEqual(statuses(talk(port, check)[0]), [403])
        finally:
            server.shutdown()
            server.server_close()


class WhoseRequestItIs(unittest.TestCase):
    def test_the_address_the_nearest_proxy_added(self):
        trusting = {"trust_forwarded_for": True}
        self.assertEqual(client_address("10.0.0.1", "203.0.113.9", trusting), "203.0.113.9")
        # What stands before it came with the request: the client wrote it.
        self.assertEqual(client_address("10.0.0.1", "198.51.100.1, 203.0.113.9", trusting), "203.0.113.9")
        self.assertEqual(client_address("10.0.0.1", "a, b,  203.0.113.9 ", trusting), "203.0.113.9")
        self.assertEqual(client_address("10.0.0.1", "", trusting), "10.0.0.1")
        self.assertEqual(client_address("10.0.0.1", "203.0.113.9, ", trusting), "10.0.0.1")
        self.assertEqual(client_address("10.0.0.1", "203.0.113.9", {}), "10.0.0.1")
        two = {"trust_forwarded_for": True, "forwarded_hops": 2}
        self.assertEqual(client_address("10.0.0.1", "198.51.100.1, 203.0.113.9, 10.0.0.2", two), "203.0.113.9")
        self.assertEqual(client_address("10.0.0.1", "203.0.113.9", two), "203.0.113.9")       # fewer than there should be
        for nonsense in (0, -3, "x", None):
            self.assertEqual(client_address("10.0.0.1", "a, b", {"trust_forwarded_for": True, "forwarded_hops": nonsense}), "b")


class BehindAnotherProxy(Case):
    overrides = {"server": {"trust_forwarded_for": True, "tarpit_ms": 0}}

    def test_a_client_cannot_name_itself(self):
        # nginx appends the address it saw. A client that sends a header of its own was a new client with every request.
        for n in range(3):
            talk(self.port, f"GET /page/{n} HTTP/1.1\r\n{HEAD}X-Forwarded-For: 198.51.100.{n}, 203.0.113.9\r\n"
                            "Connection: close\r\n\r\n")
        self.assertGreater(self.engine.store.principal("ip:203.0.113.9")["hits"], 0)
        for n in range(3):
            self.assertEqual(self.engine.store.principal(f"ip:198.51.100.{n}")["hits"], 0)

    def test_the_scheme_the_proxy_in_front_names_is_passed_on(self):
        talk(self.port, f"GET /a HTTP/1.1\r\n{HEAD}X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")
        sent = dict((name.lower(), value) for name, value in Application.seen[0]["headers"])
        self.assertEqual((sent["x-forwarded-proto"], sent["x-forwarded-for"]), ("https", "203.0.113.9, 127.0.0.1"))


class AnAnswerCutShort(Case):
    def test_the_client_is_not_left_waiting(self):
        answer, closed = talk(self.port, f"GET /short HTTP/1.1\r\n{HEAD}\r\n", wait=5.0)
        self.assertTrue(closed)
        self.assertTrue(answer.endswith(b"nine byte"), answer[-40:])


class WhatTheApplicationAnswers(Case):
    def test_an_answer_before_the_answer_is_not_the_answer(self):
        answer, _ = talk(self.port, f"GET /hints HTTP/1.1\r\n{HEAD}Connection: close\r\n\r\n")
        self.assertEqual(statuses(answer)[-1:], [200])
        self.assertTrue(answer.endswith(b"body"), answer[-40:])

    def test_an_answer_that_reads_two_ways_is_not_passed_on(self):
        for path in ("/split", "/folded", "/coded"):
            answer, _ = talk(self.port, f"GET {path} HTTP/1.1\r\n{HEAD}Connection: close\r\n\r\n", wait=8.0)
            self.assertEqual(statuses(answer), [502], path)
            self.assertNotIn(b"admin=1", answer, path)

    def test_the_application_is_told_one_length(self):
        talk(self.port, f"POST /a HTTP/1.1\r\n{HEAD}content-LENGTH: 5\r\nConnection: close\r\n\r\nhello")
        lengths = [value for name, value in Application.seen[0]["headers"] if name.lower() == "content-length"]
        self.assertEqual((lengths, Application.seen[0]["body"]), (["5"], b"hello"))


class NobodyInFront(Case):
    def test_the_scheme_is_the_proxy_s_own(self):
        talk(self.port, f"GET /a HTTP/1.1\r\n{HEAD}X-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")
        sent = dict((name.lower(), value) for name, value in Application.seen[0]["headers"])
        self.assertEqual(sent["x-forwarded-proto"], "http")


if __name__ == "__main__":
    unittest.main()
