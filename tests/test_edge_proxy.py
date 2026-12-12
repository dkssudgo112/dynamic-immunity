"""`immunity-edge proxy` beside `immunity proxy`: the same requests, one after another, through both.

Each proxy has a home of its own, prepared alike, and an application of its own behind it: a small
server that remembers what reached it and answers according to the path. The requests are ordinary
traffic with every kind of body, attacks in the query and in each kind of body, a decoy path, bodies
with a zero byte, binary uploads, a client that probes, a client that gets blocked, bodies over the
limit, and a few hundred put together by chance from ordinary words and the shapes of attacks. For
every request the client must get the same status and the same body from both, the
application must have seen the same thing (method, path, headers, body) behind both, and afterwards
the two stores must tell the same story.

All of it comes from one machine, so a client is named by ``X-Forwarded-For`` and both homes trust
that header; requests without it are the machine itself.

Where the edge is stricter than the Python proxy on purpose (a request that two servers could read
differently is answered 400), it is tested alone, in the second class.

The two run by the clock, like tests/test_edge_check.py, so danger is compared to within what it
loses in a second.
"""

import http.client
import json
import random
import re
import socket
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
    # The value of a parameter named like a credential is taken out of the query before the rules
    # read it, by both engines: this one is let through, by both.
    add("unseen", request("GET", "/login?username=admin&password='+or+1=1--", "203.0.113.29"))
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

    # A few hundred put together by chance, from clients that come back.
    add("mixed", *mixed(random.Random(7), 400))

    # The machine itself, last: it attacks, and is no longer served.
    add("blocked", *(request("GET", f"/search?q={attack}&n={index}") for index in range(4)))
    add("blocked", request("GET", "/"), as_json("/api/notes", {"text": "hello again"}))
    return [kind for kind, _ in out], [item for _, item in out]


# ── a client ──────────────────────────────────────────────

SHOWN = ("content-type", "content-length", "transfer-encoding", "location", "x-app")


def by_hand(port, sent, seconds=30):
    """Send bytes on a new connection and read to its end. The proxy closes after everything it does
    with a request, so when this returns nothing of that request is still in progress."""
    with socket.create_connection(("127.0.0.1", port), timeout=seconds) as connection:
        connection.sendall(sent)
        received = b""
        while True:
            try:
                piece = connection.recv(65536)
            except socket.timeout:
                return received + b"<still open>"
            if not piece:
                return received
            received += piece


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


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class TheEdgeProxyDoesWhatThePythonProxyDoes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        root = Path(cls.directory.name)
        cls.homes = {"python": root / "python", "edge": root / "edge"}
        tokens = None
        for home in cls.homes.values():
            config = cfg.init_home(home, {**SETTINGS, **({"honeytokens": tokens} if tokens else {})})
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
        cls.kinds, cls.requests = requests(tokens)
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

    def test_the_client_gets_the_same_and_the_application_sees_the_same(self):
        self.assertEqual(len(self.answers["python"]), len(self.requests))
        for index, (ours, theirs) in enumerate(zip(self.answers["python"], self.answers["edge"])):
            item = self.requests[index]
            what = f"{index} ({self.kinds[index]}): {item.get('method', 'by hand')} {str(item.get('target', item.get('raw', b'')[:60]))[:80]}"
            self.assertEqual(ours[0]["status"], theirs[0]["status"], what)
            self.assertEqual(ours[0]["body"], theirs[0]["body"], what)
            self.assertEqual(ours[0]["headers"], theirs[0]["headers"], what)
            self.assertEqual(ours[1], theirs[1], what)

    def test_the_requests_were_of_every_kind(self):
        """What the edge answered and passed on, by itself: the comparison above compares something."""
        answers = self.answers["edge"]

        def of(kind):
            return [(self.requests[index], answer, seen) for index, (answer, seen) in enumerate(answers) if self.kinds[index] == kind]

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
        # Noted, not refused: the first such body from a client still arrives. (What was noted shows in the stores.)
        self.assertEqual([(answer["status"], len(seen)) for _, answer, seen in of("body attack")], [(200, 1)] * 10)
        self.assertEqual([(answer["status"], len(seen)) for _, answer, seen in of("unseen")], [(200, 1)])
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

    def test_the_two_stores_tell_the_same_story(self):
        time.sleep(0.2)
        there = Engine(self.homes["edge"])
        try:
            now = time.time()
            for store in (self.engine.store, there.store):
                self.assertGreater(store.count_events(), 20)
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
            # What a body said was read, in each kind of body: it is held against the client that sent it,
            # and nothing is held against the ones that sent bytes that say nothing.
            for index, kind in enumerate(self.kinds):
                if kind in ("body attack", "binary"):
                    client = dict(self.requests[index]["headers"])["X-Forwarded-For"]
                    for engine in (self.engine, there):
                        stage = engine.stage_of(engine.store.principal(f"ip:{client}"))
                        self.assertEqual(stage == "normal", kind == "binary", (client, stage))
            # The client that asked for what is not there was noticed, by both; the two that attacked are blocked.
            for engine in (self.engine, there):
                self.assertNotEqual(engine.stage_of(engine.store.principal("ip:203.0.113.80")), "normal")
                self.assertEqual(engine.stage_of(engine.store.principal("ip:203.0.113.90")), "blocked")
                self.assertEqual(engine.stage_of(engine.store.principal("ip:127.0.0.1")), "blocked")
            self.assertEqual(len(self.engine.store.corpus("server")), len(there.store.corpus("server")))
        finally:
            there.store.close()

    def test_a_handshake_that_was_allowed_becomes_a_tunnel(self):
        for name, port in self.ports.items():
            with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                client.sendall(f"GET /cable HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.110\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
                handshake = b""
                while not handshake.endswith(b"\r\n\r\n"):
                    handshake += client.recv(4096)
                self.assertTrue(handshake.startswith(b"HTTP/1.1 101 "), (name, handshake))
                for sent in (b"ping", b"\x81\x05hello", b"\x00\xff" * 500):
                    client.sendall(sent)
                    got = b""
                    while len(got) < len(sent) + 5:
                        got += client.recv(65536)
                    self.assertEqual(got, b"echo:" + sent, name)
            seen = self.applications[name].seen[-1]
            headers = dict(seen["headers"])
            self.assertEqual((seen["path"], headers["upgrade"], headers["connection"], headers["x-forwarded-for"]),
                             ("/cable", "websocket", "Upgrade", "203.0.113.110, 127.0.0.1"), name)
            # And one that was not allowed never reaches the application.
            before = len(self.applications[name].seen)
            refused = by_hand(port, f"GET /cable?q={SQLI.replace(' ', '+')} HTTP/1.1\r\nHost: {HOST}\r\nX-Forwarded-For: 203.0.113.111\r\n"
                                    "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode(), seconds=1)
            self.assertTrue(refused.startswith(b"HTTP/1.1 403 "), (name, refused))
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
        for line in written.splitlines():
            record = json.loads(line)
            self.assertTrue((record["method"], record["target"]) in without_body or record["target"].startswith("/cable"), record)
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


# ── where the edge is stricter ────────────────────────────

class Recorder:
    """An application that keeps the bytes of every request as they arrived, and answers by the path."""

    ANSWERS = {
        b"/old": b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nas an old server answers",
        b"/hints": b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhints",
        b"/folded": b"HTTP/1.1 200 OK\r\nX-Folded: a\r\n b\r\nContent-Length: 2\r\n\r\nno",
        b"/split": b"HTTP/1.1 200 OK\r\nX-A: b\rSet-Cookie: admin=1\r\nContent-Length: 2\r\n\r\nno",
        b"/both": b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"/short": b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nonly this",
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
                    if path in (b"/old", b"/nothing", b"/short"):
                        return
                elif path == b"/cable" and any(line.lower().startswith(b"upgrade:") for line in lines):
                    connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    while True:
                        more = connection.recv(4096)
                        if not more:
                            return
                        connection.sendall(b"echo:" + more)
                else:
                    body = b"application: " + lines[0]
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass
        finally:
            connection.close()


@unittest.skipUnless(BINARY.exists(), "the edge is not built (cargo build --release in edge/)")
class WhereTheEdgeProxyIsStricter(unittest.TestCase):
    """The edge alone. The Python proxy takes most of these requests and passes them on."""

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

    def send(self, text, seconds=3):
        if isinstance(text, str):
            text = text.encode("latin-1")
        return by_hand(self.port, text.replace(b"CLIENT", self.client.encode()), seconds)

    def counters(self):
        return json.loads(taken_apart(by_hand(self.port, b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n"))[2])

    def test_a_request_two_servers_could_read_differently_is_answered_400(self):
        after = "GET /behind HTTP/1.1\r\nHost: shop.test\r\n\r\n"         # what a second reader would take for the next request
        shapes = {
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
            "two hosts": "GET /a HTTP/1.1\r\nHost: shop.test\r\nHost: admin.internal\r\n\r\n",
            "two kinds of body": "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\ncontent-type: text/plain\r\n"
                                 "Content-Length: 5\r\n\r\nhello",
            "a chunk size with 0x": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n",
            "a chunk size with a sign": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            "a chunk size among blanks": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n 5 \r\nhello\r\n0\r\n\r\n",
            "a chunk size that is none": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
            "a chunk longer than it says": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n",
            "a chunk size line without CR": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n",
            "a chunk without its line end": "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello0\r\n\r\n",
            "two words": "GET /a\r\n\r\n",
            "tabs between the words": "GET\t/a\tHTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "two spaces": "GET  /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "a space in the target": "GET /a b HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "a byte beyond ASCII": "GET /caf\xe9 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "HTTP/1.2": "GET /a HTTP/1.2\r\nHost: shop.test\r\n\r\n",
            "HTTP/2.0": "GET /a HTTP/2.0\r\nHost: shop.test\r\n\r\n",
            "HTTP/0.9": "GET /a HTTP/0.9\r\nHost: shop.test\r\n\r\n",
            "a whole URL": "GET http://admin.internal/a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "an authority": "CONNECT admin.internal:22 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "no slash": "GET a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        }
        refused_before = self.counters()["unreadable"]
        for name, shape in shapes.items():
            answer = self.send(shape + after)
            self.assertTrue(answer.startswith(b"HTTP/1.1 400 Bad Request\r\n"), (name, answer))
            self.assertIn(b"\r\nConnection: close\r\n", answer, name)
            self.assertTrue(answer.endswith(b'\r\n\r\n{"error": "bad request"}'), (name, answer))      # one answer, and then the end
            self.assertEqual(self.application.seen, [], name)
        self.assertEqual(self.counters()["unreadable"], refused_before + len(shapes))
        # A head with too many lines, or one that does not end.
        for shape in ("GET /a HTTP/1.1\r\n" + "X-A: b\r\n" * 100 + "\r\n", "GET /a HTTP/1.1\r\nX-A: " + "b" * 70000):
            answer = self.send(shape)
            self.assertTrue(answer.startswith(b"HTTP/1.1 431 "), answer[:80])
        self.assertEqual(self.application.seen, [])

    def test_what_reaches_the_application_is_written_anew(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            # Line ends without CR, a coding in other letters, and everything that concerns one hop only.
            client.sendall(f"POST /a//b?c=%20d HTTP/1.1\nhost: shop.test\nX-Forwarded-For: {self.client}\nTransfer-Encoding:\tChunked \n"
                           "Connection: keep-alive\nKeep-Alive: 5\nTE: trailers\nTrailer: X-After\nUpgrade: h2c\nExpect: 100-continue\n"
                           "X-Forwarded-Proto: https\nAccept: a\nAccept: b\n\n".encode())
            answer = client.recv(65536)                        # the client is told to go on before its body is read
            client.sendall(b"5;name=value\r\nhello\r\n00006\r\n world\r\n0\r\nX-After: 1\r\n\r\n"
                           + f"GET /second HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\nConnection: close\r\n\r\n".encode())
            while True:
                more = client.recv(65536)
                if not more:
                    break
                answer += more
        self.assertEqual(self.application.seen, [
            f"POST /a//b?c=%20d HTTP/1.1\r\nHost: shop.test\r\nAccept: a, b\r\nX-Forwarded-For: {self.client}, 127.0.0.1\r\nX-Forwarded-Proto: http\r\n"
            "Content-Length: 11\r\n\r\nhello world".encode(),
            f"GET /second HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}, 127.0.0.1\r\nX-Forwarded-Proto: http\r\n\r\n".encode()])
        # Each request got its answer.
        self.assertTrue(answer.startswith(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"), answer)
        self.assertEqual(answer.count(b"application: "), 2)
        # Nothing of the Python proxy's own: no Accept-Encoding for the application, no Server and Date for the client.
        self.assertNotIn(b"Server:", answer)
        self.assertNotIn(b"Date:", answer)

    def test_a_name_that_comes_twice_is_one_line_for_the_guard_and_for_the_application(self):
        # The reader takes the last value under a name, a server may take the first.
        answer = self.send(f"GET /api/me HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nAuthorization: Bearer {self.tokens[0]}\r\n"
                           "Authorization: Bearer nothing\r\nConnection: close\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertEqual(self.application.seen, [])
        self.client = "198.51.100.200"
        self.send("GET /api/me HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nCookie: a=1\r\ncookie: b=2\r\nX-Tag: one\r\nX-Tag: two\r\n"
                  "Connection: close\r\n\r\n")
        self.assertEqual(len(self.application.seen), 1)
        self.assertIn(b"\r\nCookie: a=1; b=2\r\nX-Tag: one, two\r\n", self.application.seen[0])

    def test_requests_that_come_together_are_judged_one_by_one(self):
        attack = SQLI.replace(" ", "+")
        answer = self.send("GET /first HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n"
                           f"POST /search?q={attack} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nContent-Type: application/json\r\n"
                           "Content-Length: 12\r\n\r\n{\"page\": 2}\n"
                           "GET /third HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual(re.findall(rb"HTTP/1\.1 (\d{3}) ", answer), [b"200", b"403", b"200"])
        self.assertEqual([seen.split(b" ")[1] for seen in self.application.seen], [b"/first", b"/third"])

    def test_bytes_pass_unread_only_once_the_application_has_switched(self):
        attack = SQLI.replace(" ", "+")
        # An application that does not switch has answered a request like any other: the next one on
        # the connection is read and judged. (Through the Python proxy it reaches the application unread.)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            client.sendall(f"GET /plain HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode())
            first = client.recv(65536)
            self.assertTrue(first.startswith(b"HTTP/1.1 200 OK\r\n"), first)
            client.sendall(f"GET /search?q={attack} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\n\r\n".encode())
            second = client.recv(65536)
            self.assertTrue(second.startswith(b"HTTP/1.1 403 "), second)
        self.assertEqual(len(self.application.seen), 1)
        self.assertIn(b"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n", self.application.seen[0])
        # One that does switch gets a tunnel.
        tunnels = self.counters()["tunnels"]
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            client.sendall(f"GET /cable HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: {self.client}\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n\r\n".encode())
            self.assertEqual(client.recv(65536), b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            client.sendall(b"ping")
            self.assertEqual(client.recv(65536), b"echo:ping")
        self.assertEqual(self.counters()["tunnels"], tunnels + 1)
        # A switch to anything else is not asked of the application: behind HTTP/2 in clear text
        # come requests nobody here would read.
        self.application.seen.clear()
        answer = self.send("GET /cable HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
                           "HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 OK\r\n"), answer)
        self.assertIn(b"HTTP/1.1 400 ", answer)                              # what followed is no request
        self.assertEqual(len(self.application.seen), 1)
        self.assertNotIn(b"pgrade", self.application.seen[0])

    def test_answers_of_the_application_that_cannot_be_passed_on_with_certainty(self):
        failed = self.counters()["upstream_failed"]
        for path in ("/folded", "/split", "/coded", "/nothing"):
            answer = self.send(f"GET {path} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
            self.assertTrue(answer.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), (path, answer))
            self.assertTrue(answer.endswith(b'{"error": "upstream unavailable"}'), (path, answer))
            self.assertNotIn(b"admin=1", answer)
        # Chunks and a length: the chunks are read, the length is not passed on.
        status, headers, body = taken_apart(self.send("GET /both HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n"))
        self.assertEqual((status, body, "content-length" in headers), (200, b"hello", False))
        # Fewer bytes than promised: the client sees the connection end, and is not left waiting on one that stays open.
        answer = self.send("GET /short HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n")
        self.assertTrue(answer.endswith(b"Content-Length: 50\r\n\r\nonly this"), answer)
        self.assertEqual(self.counters()["upstream_failed"], failed + 5)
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

    def test_the_request_line_goes_on_as_it_came(self):
        # Python's http.server makes one slash of several at the start of a path, and knows ten methods.
        self.send("GET //admin//x?a=1 HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n"
                  "REPORT /calendar HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual([seen.split(b"\r\n")[0] for seen in self.application.seen], [b"GET //admin//x?a=1 HTTP/1.1", b"REPORT /calendar HTTP/1.1"])

    def test_connections_to_the_application_are_used_again(self):
        connections, reused = self.application.connections, self.counters()["upstream_reused"]
        answer = self.send("".join(f"GET /again/{index} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\n\r\n" for index in range(20))
                           + "GET /last HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertEqual(answer.count(b"HTTP/1.1 200 OK"), 21)
        # One connection for all of them, unless the machine stood still for longer than one is kept.
        opened = self.application.connections - connections
        self.assertLessEqual(opened, 3)
        self.assertEqual(self.counters()["upstream_reused"] - reused, 21 - opened)

    def test_the_counters_are_asked_for_with_a_target_that_is_no_path(self):
        counters = self.counters()
        self.assertEqual(set(counters), {"judged", "refused", "refused_from_memory", "not_judged", "not_recorded", "failed", "rules", "rules_not_portable",
                                         "unreadable", "too_large", "faults", "forwarded", "upstream_failed", "upstream_reused", "tunnels", "shadow_lines"})
        # The path of that name is the application's.
        answer = self.send("GET /immunity/edge HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: CLIENT\r\nConnection: close\r\n\r\n")
        self.assertTrue(answer.endswith(b"application: GET /immunity/edge HTTP/1.1"), answer)
        self.assertEqual(len(self.application.seen), 1)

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
