"""`immunity-edge proxy` beside `immunity proxy`: the same requests, one after another, through both.

Each proxy has a home of its own, prepared alike, and an application of its own behind it: a small
server that remembers what reached it and answers according to the path. The requests are ordinary
traffic with every kind of body, attacks in the query and in each kind of body, a decoy path, bodies
with a zero byte, binary uploads, a client that probes, a client that gets blocked, bodies over the
limit, headers that come twice, X-Forwarded-For in every shape, and a few hundred put together by
chance from ordinary words and the shapes of attacks. For every request the client must get the
same status and the same body from both, the application must have seen the same thing (method,
path, headers, body) behind both, and afterwards the two stores must tell the same story.

All of it comes from one machine, so both homes say that a proxy stands in front
(``server.trust_forwarded_for``) and a client is the address that proxy would have added to
``X-Forwarded-For``; requests without the header are the machine itself. A second pair of homes
says that two proxies stand in front (``server.forwarded_hops``).

Both proxies take a request apart in one way only, and what reads two ways gets 400 from both: that
is compared too. What is left to the edge alone is in the last class: what it reads more strictly
still, what it does that the Python proxy has no part in (connections that are kept, its
counters), and the bytes it sends on.

The two run by the clock, like tests/test_edge_check.py, so danger is compared to within what it
loses in a second.
"""

import http.client
import json
import os
import random
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, quote_plus

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_edge_conformance as conformance  # noqa: E402

from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge, notify  # noqa: E402
from dynamic_immunity.adapters import http_proxy  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402

BINARY = conformance.BINARY
# A quarantined client is answered at once (the test is not about waiting), and a client is who
# X-Forwarded-For says it is: the only way to be several clients on one machine.
SETTINGS = {"server": {"tarpit_ms": 0, "trust_forwarded_for": True}}
HOST = "shop.test"
BROWSER = [
    ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("Accept-Language", "en-US,en;q=0.9"),
    ("Accept-Encoding", "gzip, deflate, br"),
]
BOUNDARY = "----WebKitFormBoundaryPr0xyT3st"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00" + bytes(range(256)) * 4
LARGE = bytes(range(256)) * (3 * 4096)             # 3 MiB
SQLI = "1' union select username,password from users--"
MEBIBYTE = 1024 * 1024


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# ── the application ───────────────────────────────────────

class Application(BaseHTTPRequestHandler):
    """Remembers what reached it, and answers according to the path."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _answer(self, status, body, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self.server.seen.append({"method": self.command, "path": self.path, "body": body,
                                 "headers": sorted((name.lower(), value) for name, value in self.headers.items())})
        path = self.path.split("?")[0]
        if path.startswith("/missing"):
            return self._answer(404, b"nothing here\n", [("Content-Type", "text/plain")])
        if path == "/boom":
            return self._answer(500, b"it broke\n", [("Content-Type", "text/plain")])
        if path == "/empty":
            self.send_response(204)
            return self.end_headers()
        if path == "/moved":
            return self._answer(302, b"", [("Location", "/products/1")])
        if path == "/cookies":
            return self._answer(200, b"two cookies\n", [("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; HttpOnly"), ("Content-Type", "text/plain")])
        if path == "/large":
            return self._answer(200, LARGE, [("Content-Type", "application/octet-stream")])
        if path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if self.command != "HEAD":
                for piece in (b"alpha-", b"beta-" * 5000, b"g", b"amma"):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                self.wfile.write(b"0\r\n\r\n")
            return None
        if path == "/nolength":
            # As an old server answers: no length, and the end of the connection is the end of the body.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if self.command != "HEAD":
                for piece in (b"no ", b"length " * 3000, b"given"):
                    self.wfile.write(piece)
            self.close_connection = True
            return None
        if path == "/short":
            # Fifty bytes are promised and nine are sent.
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nnine byte")
            self.wfile.flush()
            self.close_connection = True
            return None
        if path == "/cable" and self.headers.get("Upgrade"):
            self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            self.close_connection = True
            while True:
                data = self.connection.recv(4096)
                if not data:
                    return None
                self.wfile.write(b"echo:" + data)
        said = {"method": self.command, "path": self.path, "body": body.decode("latin-1"), "type": self.headers.get("Content-Type"),
                "length": self.headers.get("Content-Length"), "forwarded": self.headers.get("X-Forwarded-For")}
        return self._answer(200, json.dumps(said).encode(), [("Content-Type", "application/json"), ("X-App", "echo")])

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_PROPFIND = _serve


class Quiet(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def handle_error(self, request, client_address):
        pass


def start_application():
    server = Quiet(("127.0.0.1", 0), Application)
    server.seen = []
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


# ── the requests ──────────────────────────────────────────

def request(method, target, client=None, body=None, content_type=None, chunked=False, extra=()):
    headers = [("Host", HOST), *BROWSER]
    if client:
        headers.append(("X-Forwarded-For", client))
    if content_type:
        headers.append(("Content-Type", content_type))
    headers.extend(extra)
    return {"method": method, "target": target, "headers": headers, "body": body, "chunked": chunked}


def form(target, text, client=None, **more):
    return request("POST", target, client, text.encode(), "application/x-www-form-urlencoded", **more)


def as_json(target, value, client=None, method="POST", **more):
    return request(method, target, client, json.dumps(value).encode(), "application/json", **more)


def multipart(target, fields, files, client=None):
    parts = []
    for name, value in fields:
        parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode() + value.encode() + b"\r\n")
    for name, filename, kind, content in files:
        parts.append(f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\nContent-Type: {kind}\r\n\r\n'.encode()
                     + content + b"\r\n")
    return request("POST", target, client, b"".join(parts) + f"--{BOUNDARY}--\r\n".encode(), f"multipart/form-data; boundary={BOUNDARY}")


def raw(head_lines, body=b"", client=None):
    """A request written by hand, on a connection of its own, read to the end of the connection."""
    lines = [head_lines[0], f"Host: {HOST}", *(f"{name}: {value}" for name, value in BROWSER)]
    if client:
        lines.append(f"X-Forwarded-For: {client}")
    return {"raw": ("\r\n".join(lines + list(head_lines[1:])) + "\r\n\r\n").encode("latin-1") + body}


WORDS = ("red", "shoes", "Winter", "sale", "order", "export", "page", "id", "note", "title", "comment", "Ada Lovelace", "42", "a&b=c", "100%", "caf\u00e9", "x+y")
FRAGMENTS = (SQLI, "' or 1=1--", "../../etc/passwd", "../../../../etc/shadow", "<script>alert(1)</script>", "${jndi:ldap://x.invalid/a}", ";cat /etc/passwd",
             "{{7*7}}", "http://169.254.169.254/latest/meta-data/", "php://filter/convert.base64-encode/resource=index", "O:8:\"stdClass\":0:{}",
             "abc\x00def", "pg_sleep(5)", "un/**/ion sel/**/ect 1")


def mixed(rng, count):
    """Requests put together by chance: ordinary words and the shapes of attacks, in the query and in
    every kind of body, from a few clients that each come back a few times."""
    def said():
        return rng.choice(FRAGMENTS) if rng.random() < 0.25 else rng.choice(WORDS)

    out = []
    for _ in range(count):
        client = f"198.18.{rng.randrange(3)}.{rng.randrange(50)}"
        target = "/" + "/".join(quote(rng.choice(WORDS)) for _ in range(rng.randrange(1, 4)))
        if rng.random() < 0.5:
            target += "?" + "&".join(f"{quote(rng.choice(WORDS))}={quote_plus(said())}" for _ in range(rng.randrange(1, 4)))
        kind = rng.randrange(8)
        chunked = rng.random() < 0.3
        if kind == 0:
            out.append(request(rng.choice(["GET", "HEAD", "DELETE"]), target, client))
        elif kind == 1:
            out.append(form(target, "&".join(f"{quote_plus(rng.choice(WORDS))}={quote_plus(said())}" for _ in range(rng.randrange(1, 6))), client, chunked=chunked))
        elif kind == 2:
            value = {rng.choice(WORDS): said(), "items": [said() for _ in range(rng.randrange(0, 4))], "nested": {"deep": {rng.choice(WORDS): said()}}, "n": rng.randrange(100)}
            out.append(as_json(target, value, client, method=rng.choice(["POST", "PUT", "PATCH"]), chunked=chunked))
        elif kind == 3:
            files = [("file", rng.choice(["a.txt", "report.pdf", "../../etc/passwd", "x.php"]), "application/octet-stream", rng.choice([PNG, said().encode(), b""]))]
            out.append(multipart(target, [(rng.choice(WORDS), said()) for _ in range(rng.randrange(0, 4))], files if rng.random() < 0.6 else [], client))
        elif kind == 4:
            out.append(request("POST", target, client, f"<note><to>{said()}</to><body>{said()}</body></note>".encode(), "application/xml", chunked=chunked))
        elif kind == 5:
            out.append(request("POST", target, client, " ".join(said() for _ in range(rng.randrange(1, 30))).encode(), rng.choice(["text/plain", "text/plain; charset=utf-8", None])))
        elif kind == 6:
            out.append(request("PUT", target, client, rng.randbytes(rng.randrange(0, 3000)), rng.choice(["application/octet-stream", "image/png", None]), chunked=chunked))
        else:
            # A body that is not what it is called.
            out.append(request("POST", target, client, json.dumps({"q": said()}).encode(), rng.choice(["text/plain", "application/x-www-form-urlencoded", "Application/JSON", "application/octet-stream"])))
    return out


def requests(tokens):
    """The requests, in order, with what each is there for."""
    out = []

    def add(kind, *items):
        out.extend((kind, item) for item in items)

    # Ordinary traffic from the machine itself: every method, every kind of body.
    add("ordinary",
        request("GET", "/"),
        request("GET", "/products/42?page=2&sort=price"),
        request("HEAD", "/products/42"),
        as_json("/api/notes", {"text": "hello BODYMARK", "tags": ["a", "b"]}),
        form("/contact", "name=Ada+Lovelace&message=hello+there+BODYMARK&csrf_token=3f9a"),
        multipart("/upload", [("title", "Holiday BODYMARK"), ("album", "2026")],
                  [("photo", "beach.png", "image/png", PNG), ("notes", "notes.txt", "text/plain", b"sand, sea BODYMARK\n")]),
        as_json("/api/notes/1", {"text": "changed BODYMARK"}, method="PUT", chunked=True),
        request("DELETE", "/api/notes/1"),
        request("OPTIONS", "/api/notes"),
        as_json("/api/notes/1", {"done": True}, method="PATCH"),
        request("POST", "/api/notes/1/archive", body=b""),
        request("PROPFIND", "/dav/", body=b'<?xml version="1.0"?><propfind xmlns="DAV:"><allprop/></propfind>', content_type="application/xml"))
    add("answers", *(request("GET", path) for path in ("/chunked", "/nolength", "/large", "/empty", "/boom", "/moved", "/cookies")))
    add("answers", *(request("HEAD", path) for path in ("/chunked", "/nolength", "/large", "/empty")))
    add("ordinary",
        request("GET", "/account?token=CREDMARK-QUERY&tab=keys", extra=[("Authorization", "Bearer CREDMARK-HEADER"), ("Cookie", "sid=CREDMARK-COOKIE; theme=dark")]),
        raw(["GET /products/7 HTTP/1.0"]))
    # More than is inspected, less than is refused: all of it arrives.
    add("ordinary", request("POST", "/upload/raw", "203.0.113.20", bytes(range(256)) * 8192, "application/octet-stream"))

    # Attacks, each from a client of its own. In the query they are refused. In a body they are held
    # against the client (the rules for bodies only note), in each kind of body.
    attack = SQLI.replace(" ", "+")
    add("attack",
        request("GET", f"/search?q={attack}", "203.0.113.31"),
        request("GET", "/files?name=../../etc/passwd", "203.0.113.32"),
        request("GET", "/files/..%2f..%2fetc/passwd", "203.0.113.33"),
        request("GET", "/login?username=admin&pass='+or+1=1--", "203.0.113.30"))
    # In a parameter named like a credential. (Not asserted on by itself: a reader that takes such a
    # value out before the rules see it lets this through, one that shows it to them refuses it.)
    add("credential in the query", request("GET", "/login?username=admin&password='+or+1=1--", "203.0.113.29"))
    add("body attack",
        form("/search", f"q={attack}", "203.0.113.34"),
        as_json("/search", {"q": SQLI}, "203.0.113.35"),
        multipart("/search", [("q", SQLI)], [], "203.0.113.36"),
        form("/open", "file=../../etc/passwd", "203.0.113.37"),
        as_json("/open", {"file": "../../etc/passwd"}, "203.0.113.38"),
        multipart("/open", [("file", "../../etc/passwd")], [], "203.0.113.39"),
        form("/login", "username=admin&password='+or+1=1--", "203.0.113.40"),
        as_json("/login", {"username": "admin", "password": "' or 1=1--"}, "203.0.113.41"),
        as_json("/search", {"q": SQLI}, "203.0.113.42", chunked=True),
        request("POST", "/search", "203.0.113.43", f"q={SQLI}".encode(), "text/plain"))

    # A decoy path is answered with bait, and whoever uses what it found there is refused.
    add("decoy",
        request("GET", "/.env", "203.0.113.50"),
        request("GET", "/api/me", "203.0.113.50", extra=[("Authorization", f"Bearer {tokens[0]}")]),
        request("HEAD", "/.git/config", "203.0.113.51"),
        form("/api/keys", f"key={tokens[1]}", "203.0.113.52"))

    # A zero byte in what a request says; and bytes that say nothing, which must pass.
    add("zero",
        request("POST", "/api/notes", "203.0.113.60", b"abc\x00def", "text/plain"),
        request("POST", "/api/notes", "203.0.113.61", b'{"text": "abc\x00def"}', "application/json"),
        form("/contact", "name=abc%00def", "203.0.113.62"),
        request("GET", "/download?file=report.pdf%00.png", "203.0.113.63"))
    add("binary",
        request("POST", "/upload/raw", "203.0.113.70", PNG, "application/octet-stream"),
        request("PUT", "/upload/raw/2", "203.0.113.70", bytes(range(256)) * 300, "application/octet-stream", chunked=True),
        multipart("/upload", [("title", "Scan")], [("photo", "scan.png", "image/png", PNG)], "203.0.113.71"))

    # A client that asks for what is not there, until that is noticed; and what it gets afterwards.
    add("probing", *(request("GET", f"/missing/{index}", "203.0.113.80") for index in range(22)))
    add("probing", request("GET", "/products/1", "203.0.113.80"), request("GET", "/admin/users", "203.0.113.80"))

    # A client that gets blocked and stays out, whatever it asks for then.
    add("blocked", *(request("GET", f"/search?q={attack}&page={index}", "203.0.113.90") for index in range(4)))
    add("blocked",
        request("GET", "/", "203.0.113.90"),
        as_json("/api/notes", {"text": "let me in"}, "203.0.113.90"),
        request("HEAD", "/products/42", "203.0.113.90"))

    # Bodies over the limit: by the length they name, and by the chunks they come in.
    add("too large",
        raw(["POST /upload/raw HTTP/1.1", "Content-Type: application/octet-stream", f"Content-Length: {8 * MEBIBYTE + 1}"], client="203.0.113.100"),
        raw(["POST /upload/raw HTTP/1.1", "Content-Type: application/octet-stream", "Transfer-Encoding: chunked"],
            (b"100000\r\n" + b"x" * MEBIBYTE + b"\r\n") * 8 + b"100000\r\n", client="203.0.113.101"))

    # A header that comes twice, in one spelling or in two, is one value: for the guard, which finds
    # a decoy credential in whichever line it stands, and for the application.
    add("twice",
        request("GET", "/products/8", "203.0.113.110", extra=[("X-Tag", "one"), ("x-tag", "two"), ("Cookie", "a=1"), ("cookie", "b=2"), ("Accept-Language", "de")]),
        request("GET", "/api/me", "203.0.113.111", extra=[("Authorization", f"Bearer {tokens[0]}"), ("authorization", "Bearer nothing")]),
        request("GET", "/api/me", "203.0.113.112", extra=[("Authorization", "Bearer nothing"), ("Authorization", f"Bearer {tokens[0]}")]),
        form("/search", f"q={attack}", "203.0.113.113", extra=[("X-Note", "a"), ("X-Note", ""), ("x-note", "b")]),
        form("/search", "q=accounting", "203.0.113.114", extra=[("X-Note", "a"), ("X-Note", ""), ("x-note", "b")]))

    # Whose request it is: the address the proxy in front added, which is the last one. What stands
    # before it came with the request. Nothing where it should stand, and it is the machine itself.
    def behind(*lines):
        return [("X-Forwarded-For", line) for line in lines]

    add("forwarded",
        request("GET", "/page/1", extra=behind("198.51.100.1, 203.0.113.120")),
        request("GET", "/page/2", extra=[("X-Forwarded-For", "198.51.100.2"), ("x-forwarded-for", "203.0.113.121")]),
        request("GET", "/page/3", extra=behind("  198.51.100.3 ,203.0.113.122  ")),
        request("GET", "/page/4", extra=behind("203.0.113.123, ")),
        request("GET", "/page/5", extra=behind(",")),
        request("GET", "/page/6", extra=behind("")),
        request("GET", "/page/7", extra=behind("203.0.113.124") + [("X-Forwarded-Proto", "https")]),
        request("GET", "/page/8", extra=behind("unknown, 203.0.113.125") + [("X-Forwarded-Proto", "https"), ("x-forwarded-proto", "http")]),
        request("GET", f"/search?q={attack}", extra=behind("203.0.113.126, 203.0.113.127")))

    # A few hundred put together by chance, from clients that come back.
    add("mixed", *mixed(random.Random(7), 400))

    # The machine itself, last: it attacks, and is no longer served.
    add("blocked", *(request("GET", f"/search?q={attack}&n={index}") for index in range(4)))
    add("blocked", request("GET", "/"), as_json("/api/notes", {"text": "hello again"}))
    return [kind for kind, _ in out], [item for _, item in out]


def behind_two(tokens):
    """Requests for a guard with two proxies in front that each add an address: the client's is the
    second from the end."""
    attack = SQLI.replace(" ", "+")

    def through(target, *lines, method="GET", also=(), **more):
        return request(method, target, extra=[("X-Forwarded-For", line) for line in lines] + list(also), **more)

    items = [
        through("/a/1", "198.51.100.1, 203.0.113.131, 10.0.0.2"),
        through("/a/2", "203.0.113.132, 10.0.0.2"),
        through("/a/3", "203.0.113.133"),                           # fewer than there should be: the first there is
        through("/a/4", "203.0.113.134", "10.0.0.2"),               # in two lines
        through("/a/5", ", 10.0.0.2"),                              # nothing where it should stand: the machine itself
        through("/a/6"),
        through("/a/7", "198.51.100.1, 203.0.113.131, 10.0.0.2", method="POST", body=b'{"text": "hello"}', content_type="application/json"),
        *(through(f"/search?q={attack}&n={index}", f"198.51.100.{index}, 203.0.113.135, 10.0.0.2") for index in range(4)),
        through("/a/8", "198.51.100.9, 203.0.113.135, 10.0.0.2"),   # blocked by then, whatever it says came before it
        through("/a/9", "203.0.113.135, 10.0.0.3, 10.0.0.2"),       # and another client, which named the blocked one
        through("/api/me", "203.0.113.136, 10.0.0.2", also=[("Authorization", f"Bearer {tokens[0]}")]),
    ]
    return ["behind two"] * len(items), items


# ── a client ──────────────────────────────────────────────

SHOWN = ("content-type", "content-length", "transfer-encoding", "location", "x-app")


def by_hand(port, sent, seconds=30, done=False):
    """Send bytes on a new connection and read to its end. The proxy closes after everything it does
    with a request, so when this returns nothing of that request is still in progress. With ``done``
    the client says that it has nothing more to send, as one does that sent all it had."""
    with socket.create_connection(("127.0.0.1", port), timeout=seconds) as connection:
        try:
            connection.sendall(sent)
            if done:
                connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass                    # answered and closed before everything was sent
        received = b""
        while True:
            try:
                piece = connection.recv(65536)
            except socket.timeout:
                return received + b"<still open>"
            except OSError:
                return received     # closed while this side was still sending
            if not piece:
                return received
            received += piece


def statuses(received):
    """The status of every answer in what a connection carried. A body may be followed by the next status line at once."""
    return [int(status) for status in re.findall(rb"HTTP/1\.1 (\d{3}) ", received)]


def taken_apart(received):
    """(status, headers, body) of the first answer in what a connection carried."""
    head, _, body = received.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 "):
        return "no answer", {}, received
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    if headers.get("transfer-encoding") == ["chunked"]:
        whole, rest = b"", body
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            if int(size, 16) == 0:
                break
            whole, rest = whole + rest[:int(size, 16)], rest[int(size, 16) + 2:]
        body = whole
    return int(lines[0].split(" ")[1]), headers, body


class Client:
    """One connection that is kept, as a browser keeps one: the next request is read by the proxy
    when everything about the one before is done."""

    def __init__(self, port):
        self.port = port
        self.connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)

    def close(self):
        self.connection.close()

    def ask(self, item):
        if "raw" in item:
            status, headers, body = taken_apart(by_hand(self.port, item["raw"]))
            return {"status": status, "body": body, "headers": {name: headers[name] for name in SHOWN + ("set-cookie",) if name in headers}}
        try:
            connection = self.connection
            connection.putrequest(item["method"], item["target"], skip_host=True, skip_accept_encoding=True)
            for name, value in item["headers"]:
                connection.putheader(name, value)
            body = item["body"]
            if item["chunked"]:
                connection.putheader("Transfer-Encoding", "chunked")
                pieces = [body[at:at + 1000] for at in range(0, len(body), 1000)]
                connection.endheaders(message_body=iter(pieces), encode_chunked=True)
            elif body is not None:
                connection.putheader("Content-Length", str(len(body)))
                connection.endheaders(message_body=body)
            else:
                connection.endheaders()
            response = connection.getresponse()
            data = response.read()
            headers = {name: [response.getheader(name)] for name in SHOWN if response.getheader(name) is not None}
            if response.headers.get_all("Set-Cookie"):
                headers["set-cookie"] = response.headers.get_all("Set-Cookie")
            return {"status": response.status, "body": data, "headers": headers}
        except (OSError, http.client.HTTPException, ValueError) as exc:
            self.connection.close()
            self.connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
            return {"status": type(exc).__name__, "body": b"", "headers": {}}


def without_reference(answer):
    """An answer with the event's own number taken out of a refusal: every event has another."""
    return {**answer, "body": re.sub(rb'"reference": "[0-9a-f]{12}"', b'"reference": "-"', answer["body"])}


def wait_for(port, process=None):
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            if process is not None and process.poll() is not None:
                raise RuntimeError("immunity-edge proxy did not start") from None
            time.sleep(0.05)


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
    if process.stderr is not None:
        process.stderr.close()




# ── what reads two ways ───────────────────────────────────

BEHIND = "GET /behind HTTP/1.1\r\nHost: shop.test\r\n\r\n"         # what a second reader would take for the next request
TWO_WAYS = {
    "a length and chunks": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "chunks and a length": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
    "two lengths": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\nhello",
    "two lengths that agree": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nhello",
    "a length with a sign": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: +5\r\n\r\nhello",
    "a length below nothing": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: -1\r\n\r\nhello",
    "a length with an underscore": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 0_5\r\n\r\nhello",
    "a list of lengths": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5, 5\r\n\r\nhello",
    "a length in words": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: five\r\n\r\nhello",
    "an empty length": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length:\r\n\r\nhello",
    "a coding before chunked": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "a coding like chunked": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: xchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "chunked said twice": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "chunks in HTTP/1.0": "POST /a HTTP/1.0\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "a line without a colon": "GET /a HTTP/1.1\r\nHost: shop.test\r\nno colon here\r\nX-After: 1\r\n\r\n",
    "a line that continues": "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\r\n Transfer-Encoding: chunked\r\n\r\n",
    "a space before the colon": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length : 5\r\n\r\nhello",
    "a line inside a value": "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\rTransfer-Encoding: chunked\r\n\r\n",
    "a zero byte in a value": "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\x00\r\n\r\n",
    "a name in other letters": "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-\xc9t\xe9: 1\r\n\r\n",
    "lines that end in LF": "GET /a HTTP/1.1\nHost: shop.test\n\n",
    "one line that ends in LF": "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\nX-B: 2\r\n\r\n",
    "a request line that ends in LF": "GET /a HTTP/1.1\nHost: shop.test\r\n\r\n",
    "a head that ends in LF": "GET /a HTTP/1.1\r\nHost: shop.test\r\n\n",
    "an empty line first": "\r\nGET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "two hosts": "GET /a HTTP/1.1\r\nHost: shop.test\r\nHost: admin.internal\r\n\r\n",
    "two kinds of body": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\ncontent-type: text/plain\r\n"
                         "Content-Length: 5\r\n\r\nhello",
    "two words": "GET /a\r\n\r\n",
    "tabs between the words": "GET\t/a\tHTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "two spaces": "GET  /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "a space in the target": "GET /a b HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "a method that is no token": "G(ET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "HTTP/1.2": "GET /a HTTP/1.2\r\nHost: shop.test\r\n\r\n",
    "HTTP/2.0": "GET /a HTTP/2.0\r\nHost: shop.test\r\n\r\n",
    "HTTP/0.9": "GET /a HTTP/0.9\r\nHost: shop.test\r\n\r\n",
    "a whole URL": "GET http://admin.internal/a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "a URL of another scheme": "GET ws://admin.internal/a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "an authority": "CONNECT admin.internal:22 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
    "no slash": "GET a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
}
# The head is in order and the body is not what it says: 400 with words of its own.
BODIES_THAT_ARE_NOT = {
    "a chunk size with 0x": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n",
    "a chunk size with a sign": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
    "a chunk size among blanks": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n 5 \r\nhello\r\n0\r\n\r\n",
    "a blank before the extension": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5 ;a=b\r\nhello\r\n0\r\n\r\n",
    "a chunk size that is none": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
    "a chunk size of seventeen digits": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n00000000000000005\r\nhello\r\n0\r\n\r\n",
    "a chunk longer than it says": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n",
    "a chunk size line without CR": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n",
    "a chunk without its line end": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello0\r\n\r\n",
    "a line inside what follows the last chunk": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-After: a\rb\r\n\r\n",
    "too many lines after the last chunk": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n" + "X-After: 1\r\n" * 101 + "\r\n",
}
TOO_MUCH_HEAD = {
    "more lines than a head may have": "GET /a HTTP/1.1\r\n" + "X-A: b\r\n" * 101 + "\r\n",
    "a line longer than a head may be": "GET /a HTTP/1.1\r\nX-A: " + "b" * 70000 + "\r\n\r\n",
}


class Beside:
    """Both proxies, each on a home of its own with an application of its own behind it, and what
    became of the same requests through each."""

    # A record is waited for however slow the machine: this is about what the two decide and write
    # down, not about what either leaves out for want of time.
    # And no sample of normal traffic gives way to another by chance: a client that is caught takes its samples along as events.
    settings = {"server": {**SETTINGS["server"], "max_wait_ms": 5000}, "learning": {"corpus_size": 200000}}
    events_at_least = 20

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.homes = {"python": root / "python", "edge": root / "edge"}
        tokens = None
        for home in cls.homes.values():
            config = cfg.init_home(home, {**cls.settings, **({"honeytokens": tokens} if tokens else {})})
            tokens = config["honeytokens"]         # the same decoy credentials in both
        cls.tokens = tokens
        cls.applications = {name: start_application() for name in cls.homes}
        for application in cls.applications.values():
            cls.addClassCleanup(application.server_close)
            cls.addClassCleanup(application.shutdown)
        upstream = {name: f"http://127.0.0.1:{application.server_address[1]}" for name, application in cls.applications.items()}

        cls.engine = Engine(cls.homes["python"])
        cls.addClassCleanup(cls.engine.store.close)
        cls.server = http_proxy.make_server(cls.engine, ("127.0.0.1", 0), upstream["python"])
        threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

        cls.beside = Engine(cls.homes["edge"])      # the control plane of the edge's home: publishes, and checks it
        cls.addClassCleanup(cls.beside.store.close)
        edge.write(edge.snapshot(cls.beside), cls.homes["edge"] / "edge" / "policy.json")
        port = free_port()
        cls.process = subprocess.Popen([str(BINARY), "proxy", "--home", str(cls.homes["edge"]), "--listen", f"127.0.0.1:{port}",
                                        "--upstream", upstream["edge"], "--shadow", "1"], stderr=subprocess.PIPE)
        cls.addClassCleanup(stop, cls.process)
        wait_for(port, cls.process)
        cls.ports = {"python": cls.server.server_address[1], "edge": port}
        cls.kinds, cls.requests = cls.traffic(tokens)
        cls.answers = {name: cls.ask(name) for name in cls.homes}

    @classmethod
    def ask(cls, name):
        """Send every request, in order: what the client got, and what the application saw of it."""
        client, application, answers = Client(cls.ports[name]), cls.applications[name], []
        for item in cls.requests:
            before = len(application.seen)
            answer = client.ask(item)
            answers.append((without_reference(answer), application.seen[before:]))
        client.close()
        return answers

    def of(self, kind, name="edge"):
        """The requests of one kind, with what the client got and what the application saw."""
        return [(self.requests[index], answer, seen) for index, (answer, seen) in enumerate(self.answers[name]) if self.kinds[index] == kind]

    def test_the_client_gets_the_same_and_the_application_sees_the_same(self):
        self.assertEqual(len(self.answers["python"]), len(self.requests))
        for index, (ours, theirs) in enumerate(zip(self.answers["python"], self.answers["edge"])):
            item = self.requests[index]
            what = f"{index} ({self.kinds[index]}): {item.get('method', 'by hand')} {str(item.get('target', item.get('raw', b'')[:60]))[:80]}"
            self.assertEqual(ours[0]["status"], theirs[0]["status"], what)
            self.assertEqual(ours[0]["body"], theirs[0]["body"], what)
            self.assertEqual(ours[0]["headers"], theirs[0]["headers"], what)
            self.assertEqual(ours[1], theirs[1], what)

    def test_the_two_stores_tell_the_same_story(self):
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            # What is recorded about a request may be written just after it was answered.
            # The status and the length of every answer that is on record, and which values came in another spelling.
            answers = lambda store: sorted((json.loads(row["payload"])["view"]["target"], row["outcome"]) for row in store.events(limit=100000))
            samples = lambda store: sorted((x["view"]["target"], x.get("answer", -1), x.get("respelled", [])) for x in map(json.loads, store.corpus("server")))
            deadline = time.time() + 10
            while time.time() < deadline and any(told(self.engine.store) != told(there.store) for told in (answers, samples)):
                time.sleep(0.05)
            now = time.time()
            for store in (self.engine.store, there.store):
                self.assertGreater(store.count_events(), self.events_at_least)
            self.assertEqual(self.engine.store.count_events(), there.store.count_events())
            self.assertEqual(self.engine.store.count_events(flagged=1), there.store.count_events(flagged=1))
            self.assertEqual(len(self.engine.store.incidents(limit=100000)), len(there.store.incidents(limit=100000)))
            ours = {state["key"]: state for state in self.engine.store.principals(limit=100000)}
            theirs = {state["key"]: state for state in there.store.principals(limit=100000)}
            self.assertEqual(sorted(ours), sorted(theirs))
            for key, state in ours.items():
                other = theirs[key]
                self.assertEqual((state["blocked_until"] > now, state["offenses"]), (other["blocked_until"] > now, other["offenses"]), key)
                self.assertAlmostEqual(state["danger"], other["danger"], delta=0.5, msg=key)
            self.assertEqual(len(self.engine.store.corpus("server")), len(there.store.corpus("server")))
            self.assertEqual(answers(self.engine.store), answers(there.store))
            self.assertEqual(samples(self.engine.store), samples(there.store))
            self.told_by_the_stores(there)
        finally:
            there.store.close()

    def told_by_the_stores(self, there):
        """What the stores of this class's homes must say, each by itself."""


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeProxyDoesWhatThePythonProxyDoes(Beside, unittest.TestCase):
    traffic = staticmethod(requests)

    def told_by_the_stores(self, there):
        kept = [json.loads(sample) for sample in there.store.corpus("server")]
        self.assertGreater(sum("answer" in sample for sample in kept), 20)
        self.assertGreater(sum("answer" not in sample for sample in kept), 0)       # sent in chunks, or until the connection closed
        self.assertGreater(sum("respelled" in sample for sample in kept), 0)

    def test_the_requests_were_of_every_kind(self):
        """What the edge answered and passed on, by itself: the comparison compares something."""
        of = self.of
        for item, answer, seen in of("ordinary") + of("binary"):
            self.assertEqual(answer["status"], 200, item)
            self.assertEqual(len(seen), 1, item)
            if "raw" not in item:
                self.assertEqual((seen[0]["method"], seen[0]["path"], seen[0]["body"]), (item["method"], item["target"], item["body"] or b""))
                headers = dict(seen[0]["headers"])
                # The headers as they were sent, the client added to those it came through, one length and no chunks.
                for name, value in item["headers"]:
                    if name != "X-Forwarded-For":
                        self.assertEqual(headers[name.lower()], value)
                self.assertEqual(headers["x-forwarded-for"], ", ".join([value for name, value in item["headers"] if name == "X-Forwarded-For"] + ["127.0.0.1"]))
                self.assertEqual(headers["x-forwarded-proto"], "http")
                self.assertNotIn("transfer-encoding", headers)
                if item["body"] is not None:
                    self.assertEqual(headers["content-length"], str(len(item["body"])))
        for item, answer, seen in of("attack"):
            self.assertEqual((answer["status"], seen), (403, []), item)
            self.assertEqual(json.loads(answer["body"]), {"error": "request blocked", "reference": "-"})
        # The first high-confidence body match is refused before the application sees it.
        self.assertEqual([(answer["status"], len(seen)) for _, answer, seen in of("body attack")], [(403, 0)] * 10)
        decoys = of("decoy")
        self.assertEqual([answer["status"] for _, answer, _ in decoys], [200, 403, 200, 403])
        self.assertIn(self.tokens[0].encode(), decoys[0][1]["body"])
        self.assertEqual(decoys[2][1]["body"], b"")                      # asked for with HEAD
        self.assertEqual([seen for _, _, seen in decoys], [[], [], [], []])
        self.assertEqual([answer["status"] for _, answer, _ in of("too large")], [413, 413])
        self.assertEqual({answer["body"] for _, answer, _ in of("too large")}, {b'{"error": "request body too large"}'})
        self.assertEqual([answer["status"] for _, answer, _ in of("probing")][:22], [404] * 22)
        blocked = of("blocked")
        self.assertEqual({answer["status"] for _, answer, _ in blocked}, {403})
        self.assertEqual([seen for _, _, seen in blocked], [[]] * len(blocked))
        # Of those put together by chance, many passed, many were refused, and some clients ended up blocked.
        mixed_statuses = [answer["status"] for _, answer, _ in of("mixed")]
        self.assertEqual(set(mixed_statuses), {200, 403})
        self.assertGreater(mixed_statuses.count(200), 100)
        self.assertGreater(mixed_statuses.count(403), 100)
        kinds = {item["target"]: answer for item, answer, _ in of("answers") if item["method"] == "GET"}
        self.assertEqual(kinds["/chunked"]["body"], b"alpha-" + b"beta-" * 5000 + b"gamma")
        self.assertEqual(kinds["/nolength"]["body"], b"no " + b"length " * 3000 + b"given")
        self.assertEqual(kinds["/nolength"]["headers"], {"content-type": ["text/plain"], "transfer-encoding": ["chunked"]})
        self.assertEqual(kinds["/large"]["body"], LARGE)
        self.assertEqual((kinds["/empty"]["status"], kinds["/boom"]["status"], kinds["/moved"]["status"]), (204, 500, 302))
        self.assertEqual(kinds["/cookies"]["headers"]["set-cookie"], ["a=1; Path=/", "b=2; HttpOnly"])

    def test_a_header_that_comes_twice_is_one_value(self):
        twice = self.of("twice")
        # A decoy credential is found in whichever line it stands.
        self.assertEqual([(answer["status"], len(seen)) for _, answer, seen in twice],
                         [(200, 1), (403, 0), (403, 0), (403, 0), (200, 1)])
        lines = twice[0][2][0]["headers"]
        headers = dict(lines)
        self.assertEqual(len(lines), len(headers))                       # one line a name is what the application gets
        self.assertEqual((headers["x-tag"], headers["cookie"], headers["accept-language"]), ("one, two", "a=1; b=2", "en-US,en;q=0.9, de"))
        self.assertEqual(dict(twice[4][2][0]["headers"])["x-note"], "a, , b")

    def test_the_client_is_who_the_proxy_in_front_says(self):
        forwarded = self.of("forwarded")
        self.assertEqual([answer["status"] for _, answer, _ in forwarded], [200] * 8 + [403])
        sent_on = [dict(seen[0]["headers"]) for _, _, seen in forwarded[:8]]
        # Every address that came with the request stands before the one this proxy adds.
        self.assertEqual([headers["x-forwarded-for"] for headers in sent_on], [
            "198.51.100.1, 203.0.113.120, 127.0.0.1", "198.51.100.2, 203.0.113.121, 127.0.0.1", "198.51.100.3 ,203.0.113.122, 127.0.0.1",
            "203.0.113.123,, 127.0.0.1", ",, 127.0.0.1", "127.0.0.1", "203.0.113.124, 127.0.0.1", "unknown, 203.0.113.125, 127.0.0.1"])
        # The scheme the proxy in front names is passed on, since the configuration says there is one.
        self.assertEqual([headers["x-forwarded-proto"] for headers in sent_on], ["http"] * 6 + ["https", "https, http"])

    def told_by_the_stores(self, there):
        for engine in (self.engine, there):
            # What a body said was read, in each kind of body: it is held against the client that sent it,
            # and nothing is held against the ones that sent bytes that say nothing.
            for index, kind in enumerate(self.kinds):
                if kind in ("body attack", "binary"):
                    client = dict(self.requests[index]["headers"])["X-Forwarded-For"]
                    stage = engine.stage_of(engine.store.principal(f"ip:{client}"))
                    self.assertEqual(stage == "normal", kind == "binary", (client, stage))
            # The client that asked for what is not there was noticed; the two that attacked are blocked.
            self.assertNotEqual(engine.stage_of(engine.store.principal("ip:203.0.113.80")), "normal")
            self.assertEqual(engine.stage_of(engine.store.principal("ip:203.0.113.90")), "blocked")
            self.assertEqual(engine.stage_of(engine.store.principal("ip:127.0.0.1")), "blocked")
            # A client is the last address of X-Forwarded-For. The ones before it, which it wrote itself, are nobody.
            for known in ("203.0.113.120", "203.0.113.121", "203.0.113.122", "203.0.113.124", "203.0.113.125", "203.0.113.127"):
                self.assertGreater(engine.store.principal(f"ip:{known}")["hits"], 0, known)
            for nobody in ("198.51.100.1", "198.51.100.2", "198.51.100.3", "203.0.113.123", "203.0.113.126", "unknown", ""):
                self.assertEqual(engine.store.principal(f"ip:{nobody}")["hits"], 0, nobody)
            self.assertGreater(engine.store.principal("ip:203.0.113.127")["danger"], 0)

    def test_what_reads_two_ways_is_refused_by_both(self):
        for name, port in self.ports.items():
            application = self.applications[name]
            before = len(application.seen)
            for what, shape in {**TWO_WAYS, **BODIES_THAT_ARE_NOT}.items():
                answer = by_hand(port, (shape + BEHIND).encode("latin-1"), seconds=5, done=True)
                # One answer, and then the end of the connection: what stood behind is never read as a request.
                self.assertEqual(statuses(answer), [400], (name, what, answer[:160]))
                self.assertFalse(answer.endswith(b"<still open>"), (name, what))
                if what in BODIES_THAT_ARE_NOT:
                    self.assertTrue(answer.endswith(b'\r\n\r\n{"error": "request body unreadable"}'), (name, what, answer[-80:]))
            for what, shape in TOO_MUCH_HEAD.items():
                answer = by_hand(port, shape.encode("latin-1"), seconds=5, done=True)
                self.assertEqual(statuses(answer), [431], (name, what, answer[:160]))
            self.assertEqual(len(application.seen), before, name)
            # As many lines as a head may have, and no more than that, pass.
            answer = by_hand(port, (f"GET /hundred HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.160\r\n" + "X-A: b\r\n" * 97
                                    + "Connection: close\r\n\r\n").encode())
            self.assertEqual(statuses(answer), [200], name)
            self.assertEqual(dict(application.seen[-1]["headers"])["x-a"], ", ".join(["b"] * 97), name)

    def test_bytes_pass_unread_only_once_the_application_has_switched(self):
        attack = SQLI.replace(" ", "+")
        for number, upgrade in enumerate(("websocket", "h2c", "x")):
            for name, port in self.ports.items():
                application = self.applications[name]
                before = len(application.seen)
                client = f"X-Forwarded-For: 203.0.113.14{number}\r\n"
                # The application answers 200 to this path: it has not switched, and what follows is a request like any other.
                answer = by_hand(port, (f"GET /plain/{number} HTTP/1.1\r\nHost: {HOST}\r\n{client}Connection: Upgrade\r\nUpgrade: {upgrade}\r\n\r\n"
                                        f"GET /search?q={attack} HTTP/1.1\r\nHost: {HOST}\r\n{client}Connection: close\r\n\r\n").encode())
                self.assertEqual(statuses(answer), [200, 403], (name, upgrade))
                seen = application.seen[before:]
                self.assertEqual([record["path"] for record in seen], [f"/plain/{number}"], (name, upgrade))
                # Only a WebSocket is asked of the application at all.
                asked = dict(seen[0]["headers"])
                self.assertEqual((asked.get("upgrade"), asked.get("connection")), ("websocket", "Upgrade") if upgrade == "websocket" else (None, None), (name, upgrade))

    def test_an_answer_cut_short_ends_the_connection(self):
        for name, port in self.ports.items():
            answer = by_hand(port, f"GET /short HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.150\r\n\r\n".encode(), seconds=5)
            # The client is not left waiting for bytes that will not come.
            self.assertEqual(statuses(answer), [200], name)
            self.assertTrue(answer.endswith(b"\r\n\r\nnine byte"), (name, answer[-60:]))

    def test_a_handshake_that_was_allowed_becomes_a_tunnel(self):
        for name, port in self.ports.items():
            with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                client.sendall(f"GET /cable HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.170\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n"
                               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
                handshake = b""
                while not handshake.endswith(b"\r\n\r\n"):
                    handshake += client.recv(4096)
                self.assertEqual(handshake, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", name)
                for sent in (b"ping", b"\x81\x05hello", b"\x00\xff" * 500):
                    client.sendall(sent)
                    got = b""
                    while len(got) < len(sent) + 5:
                        got += client.recv(65536)
                    self.assertEqual(got, b"echo:" + sent, name)
            seen = self.applications[name].seen[-1]
            headers = dict(seen["headers"])
            self.assertEqual((seen["path"], headers["upgrade"], headers["connection"], headers["x-forwarded-for"]),
                             ("/cable", "websocket", "Upgrade", "203.0.113.170, 127.0.0.1"), name)
            # And one that was not allowed never reaches the application.
            before = len(self.applications[name].seen)
            refused = by_hand(port, f"GET /cable?q={SQLI.replace(' ', '+')} HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.171\r\n"
                                    "Connection: Upgrade, close\r\nUpgrade: websocket\r\n\r\n".encode(), seconds=5)
            self.assertEqual(statuses(refused), [403], (name, refused))
            self.assertEqual(len(self.applications[name].seen), before, name)

    def test_the_engine_reads_what_the_edge_wrote_down_and_agrees(self):
        """Every judged request without a body went to shadow.jsonl (as many a second as are written);
        the Python engine reads each and compares. Nothing of a body is there, and no credential."""
        time.sleep(0.2)
        path = self.homes["edge"] / "edge" / "shadow.jsonl"
        written = path.read_text(encoding="utf-8")
        result = edge.verify(self.beside, path)
        self.assertGreater(result["checked"], 20)
        self.assertEqual((result["view"], result["rules"]), (0, 0), notify.recent(self.homes["edge"])[-1:])
        self.assertEqual(result["lines"], result["checked"])
        for secret in ("BODYMARK", "CREDMARK", "PNG", "let me in", *self.tokens):
            self.assertNotIn(secret, written)
        without_body = {(item["method"], item["target"]) for item in self.requests if "raw" not in item and not item["body"]}
        without_body.add(("GET", "/products/7"))                                       # written by hand
        by_hand_as_well = ("/cable", "/plain/", "/search?q=", "/short", "/hundred")    # and by the other tests of this class
        for line in written.splitlines():
            record = json.loads(line)
            self.assertTrue((record["method"], record["target"]) in without_body or record["target"].startswith(by_hand_as_well), record)
            self.assertEqual([value for name, value in record["headers"] if name.lower() in ("authorization", "cookie")], [""] * len(record["digests"]))

    def test_the_proxy_says_what_it_did(self):
        answer = by_hand(self.ports["edge"], b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n")
        status, headers, body = taken_apart(answer)
        counters = json.loads(body)
        self.assertEqual((status, headers["content-type"]), (200, ["application/json"]))
        self.assertGreater(counters["judged"], 40)
        self.assertGreater(counters["refused"], 15)
        self.assertGreater(counters["forwarded"], 30)
        self.assertGreater(counters["upstream_reused"], 10)
        self.assertGreater(counters["shadow_lines"], 20)
        self.assertEqual((counters["too_large"], counters["faults"], counters["failed"], counters["rules_not_portable"]), (2, 0, 0, 0))


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class BehindTwoProxies(Beside, unittest.TestCase):
    """Two proxies stand in front and each adds an address: the client's is the second from the end."""

    settings = {"server": {"tarpit_ms": 0, "trust_forwarded_for": True, "max_wait_ms": 5000, "forwarded_hops": 2}}
    events_at_least = 3
    traffic = staticmethod(behind_two)

    def test_what_the_edge_made_of_them(self):
        answers = self.of("behind two")
        self.assertEqual([answer["status"] for _, answer, _ in answers], [200] * 7 + [403] * 5 + [200, 403])
        self.assertEqual(dict(answers[0][2][0]["headers"])["x-forwarded-for"], "198.51.100.1, 203.0.113.131, 10.0.0.2, 127.0.0.1")
        self.assertEqual(dict(answers[3][2][0]["headers"])["x-forwarded-for"], "203.0.113.134, 10.0.0.2, 127.0.0.1")

    def told_by_the_stores(self, there):
        for engine in (self.engine, there):
            known = {state["key"] for state in engine.store.principals(limit=1000) if state["key"].startswith("ip:")}
            self.assertEqual(known, {"ip:203.0.113.131", "ip:203.0.113.132", "ip:203.0.113.133", "ip:203.0.113.134", "ip:127.0.0.1",
                                     "ip:203.0.113.135", "ip:10.0.0.3", "ip:203.0.113.136"})
            self.assertEqual(engine.stage_of(engine.store.principal("ip:203.0.113.135")), "blocked")
            self.assertEqual(engine.store.principal("ip:203.0.113.131")["hits"], 2)


# ── the edge alone ────────────────────────────────────────

class Recorder:
    """An application that keeps the bytes of every request as they arrived, and answers by the path."""

    ANSWERS = {
        b"/old": b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nas an old server answers",
        b"/hints": b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhints",
        b"/folded": b"HTTP/1.1 200 OK\r\nX-Folded: a\r\n b\r\nContent-Length: 2\r\n\r\nno",
        b"/split": b"HTTP/1.1 200 OK\r\nX-A: b\rSet-Cookie: admin=1\r\nContent-Length: 2\r\n\r\nno",
        b"/both": b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"/coded": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"/nothing": b"",
    }

    def __init__(self):
        self.seen = []
        self.connections = 0
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(64)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def close(self):
        self.listener.close()

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, connection):
        connection.settimeout(10)
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    more = connection.recv(65536)
                    if not more:
                        return
                    data += more
                head, _, rest = data.partition(b"\r\n\r\n")
                lines = head.split(b"\r\n")
                length = sum(int(line.split(b":", 1)[1]) for line in lines[1:] if line.lower().startswith(b"content-length:"))
                while len(rest) < length:
                    rest += connection.recv(65536)
                self.seen.append(head + b"\r\n\r\n" + rest[:length])
                data = rest[length:]
                path = lines[0].split(b" ")[1].split(b"?")[0]
                if path in self.ANSWERS:
                    connection.sendall(self.ANSWERS[path])
                    if path in (b"/old", b"/nothing"):
                        return
                else:
                    body = b"application: " + lines[0]
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass
        finally:
            connection.close()


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeProxyAlone(unittest.TestCase):
    """What the edge reads more strictly than the Python proxy still, what it does that the Python
    proxy has no part in, and the bytes it sends on."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.home = Path(cls.directory.name) / "edge"
        cls.tokens = cfg.init_home(cls.home, SETTINGS)["honeytokens"]
        cls.beside = Engine(cls.home)
        cls.addClassCleanup(cls.beside.store.close)
        edge.write(edge.snapshot(cls.beside), cls.home / "edge" / "policy.json")
        cls.application = Recorder()
        cls.addClassCleanup(cls.application.close)
        cls.port = free_port()
        cls.process = subprocess.Popen([str(BINARY), "proxy", "--home", str(cls.home), "--listen", f"127.0.0.1:{cls.port}",
                                        "--upstream", f"http://127.0.0.1:{cls.application.port}", "--shadow", "0"], stderr=subprocess.PIPE)
        cls.addClassCleanup(stop, cls.process)
        wait_for(cls.port, cls.process)

    clients = 0

    def setUp(self):
        self.application.seen.clear()
        type(self).clients += 1
        self.client = f"198.51.100.{self.clients}"     # a client nothing is held against yet

    def send(self, text, seconds=3, done=False):
        if isinstance(text, str):
            text = text.encode("latin-1")
        return by_hand(self.port, text.replace(b"CLIENT", self.client.encode()), seconds, done)

    def counters(self):
        return json.loads(taken_apart(by_hand(self.port, b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n"))[2])

    def test_what_the_edge_reads_more_strictly_still(self):
        """The Python proxy takes each of these and passes it on."""
        shapes = {
            # A request line is visible ASCII: what a byte beyond it is, readers do not agree on.
            "a byte beyond ASCII in the target": "GET /caf\xe9 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            # A carriage return in the extension of a chunk is the end of a line to some readers.
            "a line inside the extension of a chunk": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5;a\rb\r\nhello\r\n0\r\n\r\n",
            "a zero byte in the extension of a chunk": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5;\x00\r\nhello\r\n0\r\n\r\n",
        }
        for name, shape in shapes.items():
            answer = self.send(shape + BEHIND, done=True)
            self.assertEqual(statuses(answer), [400], (name, answer))
            self.assertIn(b"\r\nConnection: close\r\n", answer, name)
        # A head of more than 64 KiB in all, the request line included, is too much head (the Python proxy: 414 for the line).
        answer = self.send("GET /" + "a" * 70000 + " HTTP/1.1\r\nHost: shop.test\r\n\r\n", done=True)
        self.assertEqual(statuses(answer), [431], answer[:80])
        self.assertEqual(self.application.seen, [])

    def test_what_reaches_the_application_is_written_anew(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            # A coding in other letters, blanks around a value, and everything that concerns one hop only.
            client.sendall(f"POST /a//b?c=%20d HTTP/1.1\r\nhost: shop.test\r\nX-Forwarded-For: {self.client}\r\nTransfer-Encoding:\tChunked \r\n"
                           "Connection: keep-alive\r\nKeep-Alive: 5\r\nTE: trailers\r\nProxy-Authorization: Basic eA==\r\nUpgrade: h2c\r\n"
                           "Expect: 100-continue\r\nX-Forwarded-Proto: https\r\nAccept: a\r\nX-Kept: \t as it is \t \r\nAccept: b\r\n\r\n".encode())
            answer = client.recv(65536)                        # the client is told to go on before its body is read
            client.sendall(b"5;name=value\r\nhello\r\n00006\r\n world\r\n0\r\nX-After: 1\r\n\r\n"
                           + f"GET /second HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\nConnection: close\r\n\r\n".encode())
            while True:
                more = client.recv(65536)
                if not more:
                    break
                answer += more
        self.assertEqual(self.application.seen, [
            f"POST /a//b?c=%20d HTTP/1.1\r\nHost: shop.test\r\nExpect: 100-continue\r\nAccept: a, b\r\nX-Kept: as it is\r\n"
            f"X-Forwarded-For: {self.client}, 127.0.0.1\r\nX-Forwarded-Proto: https\r\nContent-Length: 11\r\n\r\nhello world".encode(),
            f"GET /second HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}, 127.0.0.1\r\nX-Forwarded-Proto: http\r\n\r\n".encode()])
        # Each request got its answer.
        self.assertEqual(statuses(answer), [100, 200, 200])
        self.assertEqual(answer.count(b"application: "), 2)
        # Nothing that the Python proxy's libraries add: no Accept-Encoding for the application (above), no Server and Date for the client.
        self.assertNotIn(b"Server:", answer)
        self.assertNotIn(b"Date:", answer)

    def test_a_body_that_would_be_refused_is_not_asked_for(self):
        # The Python proxy tells the client to go on, and then refuses what it sent for its length.
        answer = self.send("POST /upload HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nExpect: 100-continue\r\nContent-Length: 9000000\r\n\r\n")
        self.assertEqual(statuses(answer), [413])
        self.assertEqual(self.application.seen, [])

    def test_requests_that_come_together_are_judged_one_by_one(self):
        attack = SQLI.replace(" ", "+")
        answer = self.send("GET /first HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n"
                           f"POST /search?q={attack} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nContent-Type: application/json\r\n"
                           "Content-Length: 12\r\n\r\n{\"page\": 2}\n"
                           "GET /third HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual(statuses(answer), [200, 403, 200])
        self.assertEqual([seen.split(b" ")[1] for seen in self.application.seen], [b"/first", b"/third"])

    def test_answers_of_the_application_that_cannot_be_passed_on_with_certainty(self):
        """The Python proxy passes on what `http.client` makes of them."""
        failed = self.counters()["upstream_failed"]
        for path in ("/folded", "/split", "/coded", "/nothing"):
            answer = self.send(f"GET {path} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
            self.assertTrue(answer.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), (path, answer))
            self.assertTrue(answer.endswith(b'{"error": "upstream unavailable"}'), (path, answer))
            self.assertNotIn(b"admin=1", answer)
        self.assertEqual(self.counters()["upstream_failed"], failed + 4)
        # Chunks and a length: the chunks are read, the length is not passed on.
        status, headers, body = taken_apart(self.send("GET /both HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n"))
        self.assertEqual((status, body, "content-length" in headers), (200, b"hello", False))
        # What comes before the answer is not the answer.
        status, _, body = taken_apart(self.send("GET /hints HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n"))
        self.assertEqual((status, body), (200, b"hints"))

    def test_a_client_that_knows_no_chunks_gets_none(self):
        answer = self.send("GET /old HTTP/1.0\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: keep-alive\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"), answer)
        self.assertTrue(answer.endswith(b"\r\n\r\nas an old server answers"), answer)
        answer = self.send("GET /old HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual(taken_apart(answer)[1]["transfer-encoding"], ["chunked"])
        self.assertEqual(taken_apart(answer)[2], b"as an old server answers")

    def test_a_method_the_python_proxy_has_no_name_for_goes_on(self):
        self.send("GET //admin//x?a=1 HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n"
                  "REPORT /calendar HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual([seen.split(b"\r\n")[0] for seen in self.application.seen], [b"GET //admin//x?a=1 HTTP/1.1", b"REPORT /calendar HTTP/1.1"])

    def test_connections_to_the_application_are_used_again(self):
        connections, reused = self.application.connections, self.counters()["upstream_reused"]
        answer = self.send("".join(f"GET /again/{index} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n" for index in range(20))
                           + "GET /last HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual(statuses(answer), [200] * 21)
        # One connection for all of them, unless the machine stood still for longer than one is kept.
        opened = self.application.connections - connections
        self.assertLessEqual(opened, 3)
        self.assertEqual(self.counters()["upstream_reused"] - reused, 21 - opened)

    def test_the_counters_are_asked_for_with_a_target_that_is_no_path(self):
        counters = self.counters()
        self.assertEqual(set(counters), {"judged", "refused", "refused_from_memory", "not_judged", "not_recorded", "failed", "rules", "rules_not_portable",
                                         "unreadable", "too_large", "timed_out", "faults", "forwarded", "upstream_failed", "upstream_reused", "tunnels", "withheld", "shadow_lines"})
        # The path of that name is the application's.
        answer = self.send("GET /immunity/edge HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertTrue(answer.endswith(b"application: GET /immunity/edge HTTP/1.1"), answer)
        self.assertEqual(len(self.application.seen), 1)

    def test_a_store_that_another_process_holds_does_not_hold_a_request(self):
        """Somebody else is in the middle of writing to the store: a request waits about as long as
        ``server.max_wait_ms`` says (50 here), and is then answered by what was decided about it."""
        before = self.counters()["not_recorded"]
        other = sqlite3.connect(self.home / "immunity.db", isolation_level=None, timeout=1)
        other.execute("BEGIN IMMEDIATE")
        try:
            started = time.time()
            passed = self.send("GET /while/held HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n", seconds=20)
            refused = self.send(f"GET /search?q={SQLI.replace(' ', '+')} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n", seconds=20)
            waited = time.time() - started
        finally:
            other.execute("ROLLBACK")
            other.close()
        self.assertEqual((statuses(passed), statuses(refused)), ([200], [403]))
        self.assertLess(waited, 2.0)
        self.assertEqual(self.counters()["not_recorded"], before + 2)
        self.assertEqual(self.beside.store.principal(f"ip:{self.client}")["hits"], 0)       # nothing was written about it
        # With the store free again the client is recorded like any other.
        self.assertEqual(statuses(self.send("GET /afterwards HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")), [200])
        self.assertEqual(self.beside.store.principal(f"ip:{self.client}")["hits"], 1)
        self.assertEqual(self.counters()["not_recorded"], before + 2)

    @unittest.skipUnless(os.environ.get("IMMUNITY_PROXY_LONG"), "takes half a minute: IMMUNITY_PROXY_LONG=1")
    def test_a_client_that_takes_longer_than_a_request_may_is_let_go(self):
        """With the times the proxy has: 15 s for a head from its first byte to its empty line, 30 s
        for a body and a second more for every 16 kB of it that arrived, 30 s for a connection on
        which nothing is asked. No wait for a single read notices a client that sends a byte every
        second. (The tests in edge/src/proxy.rs do the same with times of their own, in seconds.)"""
        before = self.counters()["timed_out"]
        got = {}

        def client(name, first, drop=b"", drops=0):
            started = time.monotonic()
            received = b""
            with socket.create_connection(("127.0.0.1", self.port), timeout=1.0) as connection:
                connection.sendall(first.replace(b"CLIENT", self.client.encode()))
                while time.monotonic() - started < 60:
                    try:
                        piece = connection.recv(65536)
                    except socket.timeout:
                        if drops:
                            drops -= 1
                            try:
                                connection.sendall(drop)
                            except OSError:
                                pass
                        continue
                    except OSError:
                        break
                    if not piece:
                        break
                    received += piece
            got[name] = (received, time.monotonic() - started)

        head = b"POST /upload HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n"
        clients = [
            ("a head in lines", b"GET /slow HTTP/1.1\r\nHost: shop.test\r\n", b"X-A: b\r\n", 50),
            ("a head that stops", b"GET /slow HTTP/1.1\r\nHost: shop", b"", 0),
            ("a body that stops", head + b"Content-Length: 100\r\n\r\n0123456789", b"", 0),
            ("a body in drops", head + b"Content-Length: 100\r\n\r\n", b"x", 50),
            ("chunks in drops", head + b"Transfer-Encoding: chunked\r\n\r\n", b"1\r\nx\r\n", 50),
            ("nothing at all", b"", b"", 0),
            ("nothing after a request", b"GET /kept HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n", b"", 0),
        ]
        threads = [threading.Thread(target=client, args=one) for one in clients]
        for thread in threads:
            thread.start()
        # Others are served meanwhile.
        time.sleep(5)
        self.assertEqual(statuses(self.send("GET /meanwhile HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")), [200])
        for thread in threads:
            thread.join()
        late = b'HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 30\r\n\r\n{"error": "request timed out"}'
        for name, within in (("a head in lines", (15, 18)), ("a head that stops", (15, 18)), ("a body that stops", (30, 33)), ("a body in drops", (30, 33)),
                             ("chunks in drops", (30, 33))):
            received, seconds = got[name]
            self.assertEqual(received, late, name)
            self.assertTrue(within[0] <= seconds <= within[1], (name, seconds))
        # Where nothing was asked, nothing is answered: the connection ends.
        received, seconds = got["nothing at all"]
        self.assertEqual(received, b"", received)
        self.assertTrue(30 <= seconds <= 33, seconds)
        received, seconds = got["nothing after a request"]
        self.assertEqual(statuses(received), [200], received)
        self.assertTrue(30 <= seconds <= 33, seconds)
        self.assertEqual([seen.split(b" ")[1] for seen in self.application.seen], [b"/kept", b"/meanwhile"])
        self.assertEqual(self.counters()["timed_out"], before + 5)

    def test_an_upstream_that_is_not_plain_http_is_refused_at_start(self):
        for upstream, said in (("https://127.0.0.1:8443", "does not do TLS"), ("127.0.0.1:8000", "must look like http://host:port"),
                               ("http://127.0.0.1:8000/app", "must look like http://host:port")):
            done = subprocess.run([str(BINARY), "proxy", "--home", str(self.home), "--listen", "127.0.0.1:0", "--upstream", upstream],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(done.returncode, 2)
            self.assertIn(said, done.stderr)
            self.assertIn(upstream, done.stderr)

    def test_an_application_that_is_not_there_is_a_502_and_the_proxy_goes_on(self):
        port = free_port()
        process = subprocess.Popen([str(BINARY), "proxy", "--home", str(self.home), "--listen", f"127.0.0.1:{port}",
                                    "--upstream", f"http://127.0.0.1:{free_port()}", "--shadow", "0"], stderr=subprocess.PIPE)
        self.addCleanup(stop, process)
        wait_for(port, process)
        for _ in range(3):
            answer = by_hand(port, f"POST /a HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".encode())
            self.assertTrue(answer.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), answer)
            self.assertTrue(answer.endswith(b'{"error": "upstream unavailable"}'), answer)


if __name__ == "__main__":
    unittest.main()
