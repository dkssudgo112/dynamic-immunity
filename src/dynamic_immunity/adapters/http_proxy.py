"""Reverse proxy: put the guard in front of any HTTP server without changing its code.

    client  ->  immunity proxy  ->  your server

Every request is evaluated before it is forwarded. Blocked requests never
reach the server; decoy paths are answered with bait. If the guard itself
fails, the request is forwarded anyway and an alert is recorded: an outage of
the guard must not become an outage of the service.

A request that could be taken apart in more than one way (two lengths, a
length and chunks, a header line that is not ``Name: value``) is answered
400: what the application would read differently from this proxy would
reach it unjudged.

This proxy is a reference implementation on the standard library. It handles
HTTP/1.1 and passes WebSocket upgrades through. For large or busy sites use
``immunity-edge proxy``, which does the same in Rust, or the authorization
endpoint (``authz``) behind your existing nginx.
"""

from __future__ import annotations

import http.client
import io
import json
import re
import select
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .. import notify, owners
from ..engine import Decision, Engine
from ..events import http_event
from .common import client_address, combined

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "proxy-connection"}
BLOCK_BODY = b'{"error": "request blocked", "reference": "%s"}'
_JSON = re.compile(r"\s*application/(?:[\w.-]+\+)?json\s*(?:;.*)?", re.I)
MAX_TARPITS = 32
MAX_CHUNKED = 8 * 1024 * 1024
MAX_HEAD = 65536        # bytes of header lines
MAX_HEADERS = 100
_TOKEN = frozenset(b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_CONTROL = frozenset((*range(9), *range(10, 32), 127))      # control bytes other than the tab
_HEX = frozenset(b"0123456789abcdefABCDEF")


def learn_self(engine: Engine, upstream: str, timeout: float = 3.0) -> list[str]:
    """Ask the operator's own server which decoy paths it really serves, and leave those alone."""
    target = urlsplit(upstream)
    served = []
    for path in sorted(engine._decoy_paths | set(engine.store.get("decoy_excluded", []))):
        try:
            conn = _connect(target, timeout)
            conn.request("GET", path, headers={"Host": target.netloc, "User-Agent": "dynamic-immunity-selfcheck"})
            status = conn.getresponse().status
            conn.close()
        except (OSError, http.client.HTTPException):
            continue
        if status not in (404, 410):
            served.append(path)
    if served:
        merged = sorted(set(engine.store.get("decoy_excluded", [])) | set(served))
        engine.store.put("decoy_excluded", merged)
        engine.bump_rules()
    return served


def _connect(target: Any, timeout: float, answer: Any = http.client.HTTPResponse) -> http.client.HTTPConnection:
    port = target.port or (443 if target.scheme == "https" else 80)
    kind = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    conn = kind(target.hostname, port, timeout=timeout)
    conn.response_class = answer
    return conn


class _HeadThenSocket(io.RawIOBase):
    """A response whose head was already read from the socket, as one stream again."""

    def __init__(self, head: bytes, sock: socket.socket) -> None:
        self._head = head
        self._sock = sock

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self._head:
            count = min(len(buffer), len(self._head))
            buffer[:count] = self._head[:count]
            self._head = self._head[count:]
            return count
        return self._sock.recv_into(buffer)


class _Replayed:
    """What ``http.client.HTTPResponse`` asks of a socket."""

    def __init__(self, head: bytes, sock: socket.socket) -> None:
        self._stream = _HeadThenSocket(head, sock)

    def makefile(self, *args: Any, **kwargs: Any) -> io.BufferedReader:
        return io.BufferedReader(self._stream)


class _Lines:
    """The stream an answer is read from, with a look at each line of its head as the bytes it is.

    The parser of http.client takes a carriage return alone for the end of a line, so
    ``X-A: b\\rSet-Cookie: admin=1`` is two headers to it and would be sent on as two. To the
    application that wrote it, and to others who read it, it was one. A head with such a line, with a
    continued line or with a line that does not end in CR LF is not passed on.
    """

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self.head = True
        self.unclean = False

    def readline(self, limit: int = -1) -> bytes:
        line = self._stream.readline(limit)
        if self.head:
            if line in (b"\r\n", b"\n", b""):
                self.head = False
            elif line[-2:] != b"\r\n" or b"\r" in line[:-2] or line[:1] in (b" ", b"\t"):
                self.unclean = True
        return line

    def flush(self) -> None:
        # An answer before the answer shares this stream with the one after it, and is closed last.
        if not self._stream.closed:
            self._stream.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


class _Answer(http.client.HTTPResponse):
    """An answer of the application, read as http.client reads it, that remembers whether its head was written plainly."""

    def __init__(self, sock: Any, *args: Any, **kwargs: Any) -> None:
        super().__init__(sock, *args, **kwargs)
        self.lines = self.fp if isinstance(self.fp, _Lines) else _Lines(self.fp)
        self.lines.head = True
        self.fp = self.lines  # type: ignore[assignment]


class _Same:
    """The stream an answer was read from, for the answer that follows on it."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def makefile(self, *args: Any, **kwargs: Any) -> Any:
        return self._stream


class GuardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "immunity"
    sys_version = ""
    # A client that sends nothing, or reads nothing, for this long is let go. Without it one that
    # opens connections and says nothing keeps a thread each for as long as it likes.
    timeout = 30

    owners: Any = None      # reads the answers of this request, if anybody does
    event: Any = None
    ordinary = withheld = False

    def log_message(self, fmt: str, *args: Any) -> None:  # the audit trail is the log
        pass

    def parse_request(self) -> bool:
        """Read the head of a request, and refuse one that two readers could take apart differently.

        The base class reads a head the forgiving way: a line without a colon ends the headers and
        the lines after it are dropped, a second Content-Length is ignored, a length of -1 reads
        until the connection ends. The application behind reads the same bytes its own way. Where
        the two differ, part of one request is another request to one of them, and that one was
        never judged. So this proxy takes only what can be read in one way, and answers 400 to the
        rest.
        """
        self.command = None  # type: ignore[assignment]
        self.request_version = "HTTP/1.1"
        self.close_connection = True
        problem = self._read_head()
        if problem is not None:
            self.send_error(*problem)
            self._drain()
            return False
        tokens = [token.strip().lower() for token in ", ".join(self.headers.get_all("Connection") or []).split(",")]
        self.close_connection = "close" in tokens or (self.request_version == "HTTP/1.0" and "keep-alive" not in tokens)
        if self.headers.get("Expect", "").lower() == "100-continue" and self.request_version == "HTTP/1.1":
            return self.handle_expect_100()
        return True

    def _drain(self) -> None:
        """Read a little of what the client is still sending before the connection is closed. Closed
        with input unread, the answer just written may never reach the client."""
        try:
            self.wfile.flush()
            self.connection.settimeout(0.2)
            for _ in range(16):
                if not self.connection.recv(65536):
                    break
        except OSError:
            pass

    def _read_head(self) -> tuple[int, str] | None:
        """Take the request line and the header lines apart. Returns what is wrong, if anything."""
        raw = self.raw_requestline
        self.requestline = raw.decode("latin-1").rstrip("\r\n")
        if raw[-2:] != b"\r\n":
            return 400, "The request line does not end in CR LF"
        words = self.requestline.split(" ")
        if len(words) != 3:
            return 400, "The request line is not three words"
        method, target, version = words
        if not method or not _TOKEN.issuperset(method.encode("latin-1")):
            return 400, "The method is not a token"
        if version not in ("HTTP/1.1", "HTTP/1.0"):
            return 400, "The version is neither HTTP/1.1 nor HTTP/1.0"
        if any(ord(char) < 33 or ord(char) == 127 for char in target):
            return 400, "The target has a control character in it"
        if "#" in target:
            return 400, "Fragments are not valid request targets"
        if not target.startswith("/") and not (target == "*" and method == "OPTIONS"):
            # ``http://host/path``, ``ws://host/path``: servers differ in what they take for the path.
            return 400, "The target is not a path"
        headers = http.client.HTTPMessage()
        total = count = 0
        while True:
            line = self.rfile.readline(MAX_HEAD + 1)
            total += len(line)
            if total > MAX_HEAD:
                return 431, "The header is too long"
            if line[-2:] != b"\r\n":
                return 400, "A header line does not end in CR LF"
            if line == b"\r\n":
                break
            count += 1
            if count > MAX_HEADERS:
                return 431, "Too many header lines"
            name, colon, value = line[:-2].partition(b":")
            if not colon or not name or not _TOKEN.issuperset(name):
                return 400, "A header line is not 'Name: value'"       # also a continued line
            value = value.strip(b" \t")
            if not _CONTROL.isdisjoint(value):
                return 400, "A header value has a control character in it"
            headers[name.decode("latin-1")] = value.decode("latin-1")
        self.headers = headers
        lengths = headers.get_all("Content-Length") or []
        codings = headers.get_all("Transfer-Encoding") or []
        if len(lengths) > 1 or (lengths and codings) or (lengths and not (lengths[0].isascii() and lengths[0].isdigit())):
            return 400, "The length of the body can be read in more than one way"
        if codings and (len(codings) > 1 or codings[0].lower() != "chunked" or version == "HTTP/1.0"):
            return 400, "The transfer coding is not exactly chunked"
        if len(headers.get_all("Host") or []) > 1 or len(headers.get_all("Content-Type") or []) > 1:
            return 400, "Host or Content-Type is given more than once"
        self.command, self.path, self.request_version = method, target, version
        return None

    def _read_body(self) -> tuple[bytes, int]:
        """Return (body, 0), or (b"", the status to answer with): 413 for a body over the limit, 400
        for one that cannot be read in one way. Bodies are read whole."""
        limit = int(self.server.engine.config["server"]["max_inspect_bytes"])  # type: ignore[attr-defined]
        if self.headers.get("Transfer-Encoding"):
            chunks, total = [], 0
            while True:
                line = self.rfile.readline(1026)
                size_text = line[:-2].split(b";", 1)[0]
                if line[-2:] != b"\r\n" or not size_text or len(size_text) > 16 or not _HEX.issuperset(size_text):
                    return b"", 400
                size = int(size_text, 16)
                if size == 0:
                    for _ in range(MAX_HEADERS + 1):
                        trailer = self.rfile.readline(MAX_HEAD + 1)
                        if trailer == b"\r\n":
                            return b"".join(chunks), 0
                        if trailer[-2:] != b"\r\n" or not _CONTROL.isdisjoint(trailer[:-2]):
                            break
                    return b"", 400
                total += size
                if total > MAX_CHUNKED:
                    return b"", 413
                data = self.rfile.read(size)
                if len(data) != size or self.rfile.read(2) != b"\r\n":
                    return b"", 400
                chunks.append(data)
        length = int(self.headers.get("Content-Length") or 0)
        if length > max(limit, MAX_CHUNKED):
            return b"", 413
        body = self.rfile.read(length) if length else b""
        return (body, 0) if len(body) == length else (b"", 400)

    def _handle(self) -> None:
        server = self.server
        engine: Engine = server.engine  # type: ignore[attr-defined]
        try:
            body, problem = self._read_body()
        except OSError:
            body, problem = b"", 400
        if problem:
            self._reply(problem, {"Content-Type": "application/json"},
                        b'{"error": "request body too large"}' if problem == 413 else b'{"error": "request body unreadable"}')
            self._drain()
            self.close_connection = True
            return
        # One value a name, for the guard and for the application alike.
        self.sent = combined(self.headers.items())
        ip = client_address(self.client_address[0], ", ".join(self.headers.get_all("X-Forwarded-For") or []),
                            engine.config["server"])
        decision: Decision | None = None
        event = None
        limit = 0
        try:
            limit = int(engine.config["server"]["max_inspect_bytes"])
            event = http_event(self.command, self.path, self.sent, body[:limit], ip)
            decision = engine.evaluate(event)
        except Exception as exc:  # fail open: the service stays up, the operator is told
            if server.failures.once():  # type: ignore[attr-defined]
                notify.emit(engine.home, "guard-failure", {"where": "http_proxy", "error": type(exc).__name__})

        waf_status = self.answered = None
        observer = getattr(server, "waf_shadow", None)
        if observer is not None:
            verdict = None if decision is None or decision.shed else decision.action in ("deny", "decoy")
            try:
                waf_status = observer.submit(self.command, self.path, self.request_version, self.sent, body,
                                             verdict, limit=limit, reference=event.id if event else "")
            except Exception:
                # A failed observer never grants permission over a DI denial.
                if getattr(observer, "enforcing", False) is True:
                    waf_status = observer.fallback
        if decision is not None and decision.enforced:
            if decision.delay_ms and server.tarpits.acquire(blocking=False):  # type: ignore[attr-defined]
                try:
                    time.sleep(min(decision.delay_ms, 5000) / 1000.0)
                finally:
                    server.tarpits.release()  # type: ignore[attr-defined]
            if decision.action == "decoy" and decision.decoy:
                bait = decision.decoy
                self._reply(int(bait["status"]), dict(bait["headers"]), bait["body"].encode("utf-8"))
                return
            if decision.blocked:
                self._reply(403, {"Content-Type": "application/json"}, BLOCK_BODY % event.id[:12].encode())
                return

        if waf_status in (403, 503) and engine.config["mode"] != "observe":
            if event is not None:
                try:
                    engine.not_forwarded(event.id)
                except Exception:       # the refusal stands, whatever became of its record
                    pass
            ref = event.id[:12] if event is not None else ""
            error = "request blocked" if waf_status == 403 else "inspection unavailable"
            self._reply(waf_status, {"Content-Type": "application/json"},
                        json.dumps({"error": error, "reference": ref}).encode())
            return

        # Only a WebSocket is passed through as bytes. After any other upgrade (h2c, for one) the
        # connection would carry requests nobody judges, so such a request is sent on as an
        # ordinary one, without the headers that ask for the switch.
        connection = [token.strip().lower() for token in self.headers.get("Connection", "").split(",")]
        upgrade = "upgrade" in connection and self.headers.get("Upgrade", "").strip().lower() == "websocket"
        # An application that knows no WebSocket answers a handshake like any other request, so what
        # follows is for both.
        self.event, self.withheld = event, False
        self.ordinary = decision is not None and decision.action == "allow" and not decision.reasons and not decision.observed
        self.owners = server.owners if event is not None and not getattr(decision, "shed", True) else None  # type: ignore[attr-defined]
        stopped = ""
        if self.owners is not None:
            try:
                stopped = self.owners.entry(event, self._ask)
                if stopped and self.owners.mode == "enforce":
                    self.owners.entered(event, stopped, False)
            except Exception as exc:    # fail open, as everywhere in the request path, and say so
                stopped = ""
                if server.failures.once():  # type: ignore[attr-defined]
                    notify.emit(engine.home, "guard-failure", {"where": "owners", "error": type(exc).__name__})
            if stopped and self.owners.mode == "enforce":
                engine.not_forwarded(event.id)
                self._reply(403, {"Content-Type": "application/json"}, BLOCK_BODY % event.id[:12].encode())
                return
        status = self._tunnel(body) if upgrade else self._forward(body)
        if stopped and 200 <= status < 300:
            self.owners.entered(event, stopped, True)
        if self.withheld:
            engine.not_forwarded(event.id)
            return
        if self.owners is not None and self.ordinary and status == 200:
            try:        # the client has its answer, and nobody waits for this
                self.owners.study(event, self._ask)
            except Exception:
                pass
        if event is not None and decision is not None and status and not decision.shed:
            try:
                engine.feedback(event.id, status=status, size=self.answered)
            except Exception:
                pass

    def _reply(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _upstream_headers(self) -> dict[str, str]:
        server = self.server
        target = server.target  # type: ignore[attr-defined]
        headers = {k: v for k, v in self.sent.items() if k.lower() not in HOP_BY_HOP and k.lower() not in ("host", "content-length")}
        lowered = {k.lower(): k for k in headers}
        headers["Host"] = self.headers.get("Host") or target.netloc
        prior = headers.pop(lowered.get("x-forwarded-for", ""), None)
        headers["X-Forwarded-For"] = f"{prior}, {self.client_address[0]}" if prior else self.client_address[0]
        # What scheme the client used is known to the proxy in front, if the configuration says there is one.
        said = headers.pop(lowered.get("x-forwarded-proto", ""), None)
        trusted = bool(server.engine.config["server"].get("trust_forwarded_for"))  # type: ignore[attr-defined]
        if self.owners is not None:     # an answer in another coding, or a piece of one, could not be read
            for name in ("accept-encoding", "range", "if-range"):
                headers.pop(lowered.get(name, ""), None)
            headers["Accept-Encoding"] = "identity"
        headers["X-Forwarded-Proto"] = said if said and trusted else "https" if server.tls else "http"  # type: ignore[attr-defined]
        return headers

    def _forward(self, body: bytes) -> int:
        target = self.server.target  # type: ignore[attr-defined]
        headers = self._upstream_headers()
        if body:
            headers["Content-Length"] = str(len(body))
        try:
            conn = _connect(target, self.server.upstream_timeout, _Answer)  # type: ignore[attr-defined]
            conn.request(self.command, self.path, body=body or None, headers=headers)
            response = conn.getresponse()
            # An answer before the answer (103 Early Hints): the one that counts comes after it.
            for _ in range(8):
                if not 100 < response.status < 200 or response.status == 101:
                    break
                response = _Answer(_Same(response.fp), method=self.command)  # type: ignore[arg-type]
                response.begin()
        except (OSError, http.client.HTTPException, ValueError):
            self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
            return 0
        try:
            return self._relay(response)
        finally:
            conn.close()

    def _ask(self, target: str) -> str | None:
        """One question to the application in the client's name, to learn who the client is there. Nobody else sees the answer."""
        try:
            conn = _connect(self.server.target, self.server.upstream_timeout)  # type: ignore[attr-defined]
        except (OSError, ValueError):
            return None
        try:
            conn.request("GET", target, headers={k: v for k, v in self._upstream_headers().items()
                                                 if k.lower() != "content-type" and not k.lower().startswith("if-")})
            response = conn.getresponse()
            return response.read(owners.MOST).decode("utf-8", "replace") if response.status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            conn.close()

    def _relay(self, response: http.client.HTTPResponse) -> int:
        """Pass the application's answer on. Returns its status, or 0 if it could not be passed on."""
        lengths = {text.strip() for text in (response.getheader("Content-Length") or "").split(",")} - {""}
        coding = response.getheader("Transfer-Encoding")
        # A line end inside a value would be a header line of its own to the client; a coding other
        # than chunked is one nobody here can end.
        split = getattr(getattr(response, "lines", None), "unclean", False) or any(
            not _TOKEN.issuperset(name.encode("latin-1", "replace")) or not _CONTROL.isdisjoint(value.encode("latin-1", "replace"))
            for name, value in response.getheaders())
        if (len(lengths) > 1 or any(not (text.isascii() and text.isdigit()) for text in lengths) or split
                or (coding is not None and coding.strip().lower() != "chunked")):
            self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
            self.close_connection = True
            return 0
        length = lengths.pop() if lengths and not response.chunked else None
        self.answered = int(length) if length is not None else None
        ahead = b""
        if self.owners is not None and response.status in (401, 403) and self.ordinary:
            try:
                self.owners.turned_away(self.event)
            except Exception:       # it only counts
                pass
        if self.owners is not None and self.command != "HEAD" and response.status == 200 and _JSON.fullmatch(response.getheader("Content-Type") or ""):
            try:
                ahead = response.read(owners.MOST + 1)
                why = self.owners.judge(self.event, self.ordinary, ahead, self._ask) if len(ahead) <= owners.MOST else ""
            except (OSError, http.client.HTTPException):
                self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
                self.close_connection = True
                return 0
            except Exception as exc:    # fail open, as everywhere in the request path, and say so
                why = ""
                if self.server.failures.once():  # type: ignore[attr-defined]
                    notify.emit(self.server.engine.home, "guard-failure", {"where": "owners", "error": type(exc).__name__})  # type: ignore[attr-defined]
            if why:
                self.withheld = True
                self._reply(403, {"Content-Type": "application/json"}, BLOCK_BODY % self.event.id[:12].encode())
                return 403
        try:
            # The answer is the application's: its own Server and Date, not a second pair from here.
            self.send_response_only(response.status, response.reason)
            for name, value in response.getheaders():
                if name.lower() not in HOP_BY_HOP and name.lower() != "content-length":
                    self.send_header(name, value)
            bodiless = self.command == "HEAD" or response.status in (204, 304) or 100 <= response.status < 200
            if bodiless:
                if length is not None:
                    self.send_header("Content-Length", length)
                self.end_headers()
            elif length is not None:
                self.send_header("Content-Length", length)
                self.end_headers()
                self.wfile.write(ahead)
                sent = len(ahead)
                while chunk := response.read(65536):
                    self.wfile.write(chunk)
                    sent += len(chunk)
                if sent < int(length):
                    self.close_connection = True    # the application stopped short: the client must not wait for the rest
            else:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                if ahead:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(ahead), ahead))
                while chunk := response.read(65536):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.write(b"0\r\n\r\n")
            return response.status
        except (OSError, http.client.HTTPException):
            self.close_connection = True
            return response.status

    def _tunnel(self, body: bytes) -> int:
        """Send a WebSocket handshake on, and pass bytes both ways once the application has agreed.

        Agreed means it answered 101. With any other answer the connection is still HTTP: the
        answer is passed on as one, and the next request on the connection is read and judged
        like any other. Passing bytes after an answer that was not 101 let every later request
        on the connection through unread. Returns the status of an ordinary answer, 0 otherwise.
        """
        target = self.server.target  # type: ignore[attr-defined]
        port = target.port or (443 if target.scheme == "https" else 80)
        try:
            upstream = socket.create_connection((target.hostname, port), timeout=10)
            if target.scheme == "https":
                upstream = ssl.create_default_context().wrap_socket(upstream, server_hostname=target.hostname)
        except OSError:
            self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
            return 0
        try:
            headers = self._upstream_headers()
            headers["Connection"] = "Upgrade"
            headers["Upgrade"] = "websocket"
            if body:
                headers["Content-Length"] = str(len(body))
            lines = [f"{self.command} {self.path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()]
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
            upstream.settimeout(self.server.upstream_timeout)  # type: ignore[attr-defined]
            head = b""
            while not head.endswith(b"\r\n\r\n"):       # byte by byte: what follows the head belongs to the tunnel
                byte = upstream.recv(1)
                if not byte or len(head) >= MAX_HEAD:
                    self._reply(502, {"Content-Type": "application/json"}, b'{"error": "upstream unavailable"}')
                    return 0
                head += byte
            if head.split(b" ", 2)[1:2] != [b"101"]:
                response = _Answer(_Replayed(head, upstream), method=self.command)  # type: ignore[arg-type]
                response.begin()
                return self._relay(response)
            self.close_connection = True
            client = self.connection
            client.sendall(head)
            upstream.settimeout(None)
            client.settimeout(None)
            while True:
                readable, _, _ = select.select([client, upstream], [], [], 300)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return 0
                    (upstream if sock is client else client).sendall(data)
            return 0
        except (OSError, http.client.HTTPException, ValueError):
            self.close_connection = True
            return 0
        finally:
            upstream.close()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle
    do_TRACE = do_CONNECT = do_PROPFIND = _handle


class _Once:
    """True at most once per minute, so a broken guard does not flood the alert file."""

    def __init__(self) -> None:
        self._last = 0.0
        self._lock = threading.Lock()

    def once(self) -> bool:
        with self._lock:
            now = time.time()
            if now - self._last < 60:
                return False
            self._last = now
            return True


class GuardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Clients that disconnect mid-request are normal on the open internet; they are not errors to print.
        import sys
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def make_server(engine: Engine, listen: tuple[str, int], upstream: str, *, certfile: str = "", keyfile: str = "",
                upstream_timeout: float = 60.0, waf_shadow=None) -> GuardServer:
    target = urlsplit(upstream)
    if target.scheme not in ("http", "https") or not target.hostname:
        raise ValueError("upstream must look like http://host:port")
    server = GuardServer(listen, GuardHandler)
    server.engine = engine  # type: ignore[attr-defined]
    server.waf_shadow = waf_shadow
    server.owners = sense if (sense := owners.Owners(engine)).mode in ("observe", "enforce") else None  # type: ignore[attr-defined]
    server.target = target  # type: ignore[attr-defined]
    server.upstream_timeout = upstream_timeout  # type: ignore[attr-defined]
    server.tarpits = threading.BoundedSemaphore(MAX_TARPITS)  # type: ignore[attr-defined]
    server.failures = _Once()  # type: ignore[attr-defined]
    server.tls = bool(certfile)  # type: ignore[attr-defined]
    if certfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile or None)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def serve(engine: Engine, listen: tuple[str, int], upstream: str, **options: Any) -> None:
    server = make_server(engine, listen, upstream, **options)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


def block_page(decision: Decision) -> bytes:
    return json.dumps({"error": "request blocked", "reference": decision.event_id[:12]}).encode("utf-8")
