"""Malformed and random requests at `immunity-edge proxy`: it must answer or close every connection, and stay up.

    cargo build --release                                  (in edge/)
    PYTHONPATH=../src python3 tools/fuzz_proxy.py [--count 100000] [--threads 24] [--seed 1] [--resets 3000] [--stalls 400]

Starts the proxy on a home of its own, in front of an application that answers in every way an
application can, well formed or not. Every request goes on a connection of its own; the client
sends it, says that it has nothing more to send, and reads until the proxy ends the connection.
What must hold for each: the proxy answers (bytes that begin like an HTTP answer) or closes without
a word, within the time allowed. Then, for a smaller number of connections, the client goes away
in the middle (of its request, or of the answer). Then a number of clients, all at once, stop in
the middle of a request and say nothing more, or go on with a byte a second: the proxy must end
each of them within the time a request may take (15 s for a head, 30 s for a body that does not
move, the two one after the other for a client that ends its head just in time; 30 s for a
connection on which nothing is asked), and serve other clients meanwhile. At the
end the proxy must still be running, must still serve a request, must have counted no fault of its
own, and must have said nothing about a panic.

The requests: bytes of no shape at all; lines of text; well-formed requests of every kind with a
few changes made to them (bytes changed, removed, repeated, inserted; line ends respelled; the end
cut off); requests put together from parts, each part chosen among well-formed and broken spellings
(methods, targets, versions, lengths, codings, chunk sizes, header lines); and very large ones.

Prints one line of JSON. Exits with 1 when something did not hold.
"""

from __future__ import annotations

import argparse
import errno
import json
import random
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from dynamic_immunity import config as cfg  # noqa: E402
from dynamic_immunity import edge  # noqa: E402
from dynamic_immunity.engine import Engine  # noqa: E402

BINARY = ROOT / "edge" / "target" / "release" / "immunity-edge"
HUNG_AFTER = 20.0          # seconds without a byte and without an end, after which a connection counts as left hanging
ENDED_WITHIN = 50.0        # seconds within which a client that stops in the middle of a request must be let go: 15 + 30, and some

# ── an application that answers in every way ──────────────

BIG = b"x" * 200_000
ANSWERS = {
    b"/ok": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
    b"/missing": b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    b"/empty": b"HTTP/1.1 204 No Content\r\n\r\n",
    b"/chunked": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\nX-After: 1\r\n\r\n",
    b"/big": b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(BIG), BIG),
    b"/interim": b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    b"/switch": b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nfirst bytes of another protocol",
    # ... and what ends the connection, or is not an answer an application should give.
    b"/close": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the end",
    b"/old": b"HTTP/1.0 200 OK\r\n\r\nold",
    b"/nothing": b"",
    b"/half-head": b"HTTP/1.1 200 OK\r\nContent-Le",
    b"/short": b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nshort",
    b"/long": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok and then some more that nobody asked for",
    b"/huge-length": b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999\r\n\r\nx",
    b"/too-long-length": b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\nx",
    b"/negative-length": b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhello",
    b"/two-lengths": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello",
    b"/both": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    b"/bad-chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\nmore\r\n0\r\n\r\n",
    b"/cut-chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n500\r\nhello",
    b"/endless-chunk-line": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5" + b";" * 5000,
    b"/huge-chunk": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\nhello",
    b"/coded": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
    b"/folded": b"HTTP/1.1 200 OK\r\nX-A: b\r\n c\r\nContent-Length: 2\r\n\r\nok",
    b"/no-colon": b"HTTP/1.1 200 OK\r\nthis is no header\r\nContent-Length: 2\r\n\r\nok",
    b"/split": b"HTTP/1.1 200 OK\r\nX-A: b\rSet-Cookie: admin=1\r\nContent-Length: 2\r\n\r\nok",
    b"/zero": b"HTTP/1.1 200 OK\r\nX-A: b\x00c\r\nContent-Length: 2\r\n\r\nok",
    b"/odd-status": b"HTTP/1.1 999 Never Heard Of It\r\nContent-Length: 2\r\n\r\nok",
    b"/low-status": b"HTTP/1.1 020 Low\r\nContent-Length: 2\r\n\r\nok",
    b"/no-status": b"HTTP/1.1 OK\r\nContent-Length: 2\r\n\r\nok",
    b"/other-protocol": b"HTTP/2 200\r\ncontent-length: 2\r\n\r\nok",
    b"/not-http": b"SSH-2.0-OpenSSH_9.9\r\n",
    b"/many-headers": b"HTTP/1.1 200 OK\r\n" + b"X-A: b\r\n" * 5000 + b"Content-Length: 2\r\n\r\nok",
    b"/long-head": b"HTTP/1.1 200 OK\r\nX-A: " + b"b" * 100_000 + b"\r\nContent-Length: 2\r\n\r\nok",
    b"/unasked-switch": b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    b"/only-interim": b"HTTP/1.1 100 Continue\r\n\r\n",
}
ENDING = {b"/close", b"/old", b"/nothing", b"/half-head", b"/short", b"/long", b"/huge-length", b"/cut-chunk", b"/endless-chunk-line", b"/huge-chunk",
          b"/switch", b"/unasked-switch", b"/only-interim", b"/not-http"}
PATHS = sorted(ANSWERS)


def application(listener: socket.socket, noise: random.Random) -> None:
    while True:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(connection, noise), daemon=True).start()


def serve(connection: socket.socket, noise: random.Random) -> None:
    connection.settimeout(15)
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
            length = 0
            for line in lines[1:]:
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            while len(rest) < length:
                more = connection.recv(65536)
                if not more:
                    return
                rest += more
            data = rest[length:]
            words = lines[0].split(b" ")
            path = words[1].split(b"?")[0] if len(words) > 1 else b""
            if path == b"/random":
                connection.sendall(noise.randbytes(noise.randrange(0, 600)))
                return
            connection.sendall(ANSWERS.get(path, ANSWERS[b"/ok"]))
            if path in ENDING:
                return
    except (OSError, ValueError):
        pass
    finally:
        connection.close()


# ── requests ──────────────────────────────────────────────

AGENT = b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/144.0\r\nAccept: */*\r\n"


def client(rng: random.Random) -> bytes:
    return b"X-Forwarded-For: 10.%d.%d.%d\r\n" % (rng.randrange(256), rng.randrange(256), rng.randrange(256))


def path(rng: random.Random) -> bytes:
    return rng.choice(PATHS + [b"/random"]) if rng.random() < 0.8 else b"/shop/%d?page=%d" % (rng.randrange(1000), rng.randrange(9))


def chunked(body: bytes, rng: random.Random) -> bytes:
    out, at = b"", 0
    while at < len(body):
        size = rng.randrange(1, 40)
        out += b"%x\r\n%s\r\n" % (len(body[at:at + size]), body[at:at + size])
        at += size
    return out + b"0\r\n\r\n"


def well_formed(rng: random.Random) -> bytes:
    """A request of one of the kinds the proxy handles, as a client writes it."""
    start = b"Host: shop.test\r\n" + client(rng) + AGENT
    body = rng.choice([b'{"note": "hello"}', b"name=Ada+Lovelace&message=hi", b"x" * rng.randrange(0, 3000), bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))])
    kind = rng.randrange(10)
    if kind == 0:
        return b"GET %s HTTP/1.1\r\n%s\r\n" % (path(rng), start)
    if kind == 1:
        return b"POST %s HTTP/1.1\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (path(rng), start, len(body), body)
    if kind == 2:
        return b"PUT %s HTTP/1.1\r\n%sTransfer-Encoding: chunked\r\n\r\n%s" % (path(rng), start, chunked(body, rng))
    if kind == 3:
        return b"GET %s HTTP/1.1\r\n%sConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a2V5\r\n\r\n%s" % (rng.choice([b"/switch", b"/ok", b"/random"]), start, body)
    if kind == 4:
        return b"".join(b"GET %s HTTP/1.1\r\n%s\r\n" % (path(rng), start) for _ in range(rng.randrange(2, 6)))
    if kind == 5:
        boundary = b"----fuzz%d" % rng.randrange(10 ** 6)
        form = b'--%s\r\nContent-Disposition: form-data; name="a"\r\n\r\n%s\r\n--%s\r\nContent-Disposition: form-data; name="f"; filename="f.bin"\r\n\r\n%s\r\n--%s--\r\n' % (
            boundary, b"value", boundary, body, boundary)
        return b"POST %s HTTP/1.1\r\n%sContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n%s" % (path(rng), start, boundary, len(form), form)
    if kind == 6:
        return b"HEAD %s HTTP/1.1\r\n%s\r\n" % (path(rng), start)
    if kind == 7:
        return b"GET %s HTTP/1.0\r\n%s%s\r\n" % (path(rng), start, rng.choice([b"", b"Connection: keep-alive\r\n"]))
    if kind == 8:
        return b"POST %s HTTP/1.1\r\n%sExpect: 100-continue\r\nContent-Length: %d\r\n\r\n%s" % (path(rng), start, len(body), body)
    return rng.choice([b"OPTIONS * HTTP/1.1\r\n%s\r\n" % start, b"GET immunity:edge HTTP/1.1\r\n\r\n",
                       b"GET /search?q=1'+union+select+password+from+users-- HTTP/1.1\r\n%s\r\n" % start, b"GET /.env HTTP/1.1\r\n%s\r\n" % start])


def changed(rng: random.Random) -> bytes:
    """A well-formed request with a few changes made to its bytes."""
    data = bytearray(well_formed(rng))
    for _ in range(rng.randrange(1, 4)):
        if not data:
            break
        at = rng.randrange(len(data))
        change = rng.randrange(9)
        if change == 0:
            data[at] = rng.randrange(256)
        elif change == 1:
            del data[at:at + rng.randrange(1, 20)]
        elif change == 2:
            data[at:at] = data[at:at + rng.randrange(1, 40)]
        elif change == 3:
            data[at:at] = rng.randbytes(rng.randrange(1, 10))
        elif change == 4:
            data = bytearray(bytes(data).replace(b"\r\n", rng.choice([b"\n", b"\r", b"\r\r\n", b"\n\r", b"\r\n "]), rng.randrange(1, 4)))
        elif change == 5:
            data[at:at] = rng.choice([b"\x00", b"\r", b"\n", b" ", b"\t", b":", b"\r\n", b"\x0b", b"\x85", b"\xff"])
        elif change == 6:
            del data[at:]
        elif change == 7:
            data = bytearray(bytes(data).replace(b": ", rng.choice([b" : ", b":", b"\t:\t", b"::"]), 1))
        else:
            data = bytearray(bytes(data).replace(rng.choice([b"Content-Length", b"Transfer-Encoding", b"Host", b"HTTP/1.1"]),
                                                 rng.choice([b"Content-Length", b"Transfer-Encoding", b"content-length ", b"HTTP/1.2", b"HTTP/9.9", b"Host"]), 1))
    return bytes(data)


METHODS = [b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT", b"PROPFIND", b"get", b"G\x00T", b"", b"G(T", b"A" * 300, b"GET\t", b"\xff\xfe"]
TARGETS = [b"/", b"/ok", b"/a b", b"*", b"http://other.test/ok", b"other.test:443", b"ok", b"/\xe9", b"/%00", b"/" + b"a" * 9000, b"", b"/ok?" + b"x=1&" * 500, b"//ok//", b"/\x7f",
           b"immunity:edge", b"/.env", b"/..%2f..%2fetc/passwd", b"/ok#fragment", b"https://shop.test/ok"]
VERSIONS = [b"HTTP/1.1", b"HTTP/1.0", b"HTTP/1.1", b"HTTP/1.1", b"HTTP/2.0", b"HTTP/0.9", b"HTTP/1.2", b"http/1.1", b"HTTP/1.1 ", b"", b"HTTP/11", b"HTTP/1.1\r", b"FTP/1.1", b"HTTP/1.10"]
LENGTHS = [b"0", b"5", b"-1", b"+5", b"5 ", b" 5", b"0x5", b"5,5", b"", b"five", b"99999999999999999999999", b"8388608", b"8388609", b"1_0", b"\xd9\xa5", b"5\x00", b"05", b"5.0", b"1e3"]
CODINGS = [b"chunked", b"Chunked", b"chunked ", b"gzip, chunked", b"chunked, chunked", b"identity", b"xchunked", b"", b"chunked;q=1", b"\tchunked", b"chunked\x00", b"chunked, gzip"]
SIZES = [b"5", b"05", b"5;ext=1", b"0x5", b"+5", b"-5", b" 5", b"5 ", b"", b"g", b"FFFFFFFFFFFFFFFF", b"FFFFFFFFFFFFFFFFF", b"800001", b"5\r", b"5;" + b"e" * 400, b"1_0", b"5;\x00"]
LINE_ENDS = [b"\r\n"] * 8 + [b"\n", b"\r", b"\r\r\n", b"\n\r", b""]
HEADERS = [b"Host: shop.test", b"Host: other.test", b"Host:", b"X-A: b", b"X-A : b", b" X-A: b", b"X-A", b": b", b"X-A: b\rX-B: c", b"X-A: \x00", b"X\xe9: b", b"X-A: " + b"b" * 5000,
           b"Connection: close", b"Connection: keep-alive, Upgrade", b"Upgrade: websocket", b"Upgrade: h2c", b"Expect: 100-continue", b"Expect: 200-ok", b"Content-Type: text/plain",
           b"Content-Type: multipart/form-data; boundary=", b"Cookie: a=1", b"Authorization: Basic eDp5", b"X-Forwarded-For: , ,", b"X-Forwarded-For: \xff", b"TE: trailers", b"Trailer: X-A",
           b"Transfer-Encoding : chunked", b"Content-Length : 5", b"Proxy-Connection: keep-alive", b"Keep-Alive: timeout=5"]


def assembled(rng: random.Random) -> bytes:
    """A request put together from parts, each chosen among well-formed and broken spellings."""
    end = lambda: rng.choice(LINE_ENDS)  # noqa: E731
    out = rng.choice(METHODS) + rng.choice([b" ", b" ", b" ", b"  ", b"\t", b""]) + rng.choice(TARGETS) + rng.choice([b" ", b" ", b" ", b"  ", b""]) + rng.choice(VERSIONS) + end()
    if rng.random() < 0.7:
        out += client(rng)
    for _ in range(rng.randrange(0, 6)):
        out += rng.choice(HEADERS) + end()
    body = rng.choice([b"", b"hello", b"x" * rng.randrange(0, 2000), rng.randbytes(rng.randrange(0, 100))])
    framing = rng.randrange(6)
    if framing in (1, 3, 4):
        out += rng.choice([b"Content-Length", b"content-length", b"Content-length"]) + b": " + (rng.choice(LENGTHS) if rng.random() < 0.6 else b"%d" % len(body)) + end()
    if framing in (2, 3, 5):
        out += b"Transfer-Encoding: " + rng.choice(CODINGS) + end()
    if framing == 4:
        out += b"Content-Length: " + rng.choice(LENGTHS) + end()
    out += end()
    if framing in (2, 3, 5):
        for _ in range(rng.randrange(0, 4)):
            out += (rng.choice(SIZES) if rng.random() < 0.5 else b"%x" % len(body)) + end() + body + end()
        out += rng.choice([b"0", b"0", b"00", b"0;x", b""]) + end() + rng.choice([b"", b"X-After: 1" + end(), b"no colon" + end()]) + end()
    else:
        out += body
    if rng.random() < 0.2:
        out += b"GET /ok HTTP/1.1\r\nHost: shop.test\r\n\r\n"
    return out


def shapeless(rng: random.Random) -> bytes:
    if rng.random() < 0.5:
        return rng.randbytes(rng.randrange(0, 3000))
    alphabet = b"abcXYZ019 /:;=,.-_*?&%\r\n\t\"'\\<>(){}"
    return bytes(rng.choice(alphabet) for _ in range(rng.randrange(1, 800)))


def very_large(rng: random.Random) -> bytes:
    start = b"Host: shop.test\r\n" + client(rng)
    return rng.choice([
        lambda: b"GET /ok HTTP/1.1\r\n" + start + b"X-A: " + b"b" * rng.randrange(60_000, 200_000) + b"\r\n\r\n",
        lambda: b"GET /ok HTTP/1.1\r\n" + start + b"X-A: b\r\n" * rng.randrange(90, 400) + b"\r\n",
        lambda: b"GET /" + b"a" * rng.randrange(60_000, 100_000) + b" HTTP/1.1\r\n" + start + b"\r\n",
        lambda: b"POST /ok HTTP/1.1\r\n" + start + b"Content-Length: 9000000\r\n\r\n" + b"x" * rng.randrange(0, 300_000),
        lambda: b"POST /ok HTTP/1.1\r\n" + start + b"Content-Length: %d\r\n\r\n" % (size := rng.randrange(200_000, 1_500_000)) + b"x" * size,
        lambda: b"POST /ok HTTP/1.1\r\n" + start + b"Transfer-Encoding: chunked\r\n\r\n" + (b"10000\r\n" + b"y" * 65536 + b"\r\n") * rng.randrange(1, 12) + b"0\r\n\r\n",
        lambda: b"POST /ok HTTP/1.1\r\n" + start + b"Transfer-Encoding: chunked\r\n\r\n" + b"1\r\nz\r\n" * rng.randrange(1000, 20000) + b"0\r\n\r\n",
        lambda: b"POST /ok HTTP/1.1\r\n" + start + b"Transfer-Encoding: chunked\r\n\r\n0\r\n" + b"X-After: 1\r\n" * rng.randrange(100, 3000) + b"\r\n",
        lambda: b"\r\n" * rng.randrange(1, 50_000),
        lambda: b"GET /big HTTP/1.1\r\n" + start + b"\r\n",
    ])()


KINDS = [("changed", changed, 34), ("assembled", assembled, 34), ("shapeless", shapeless, 14), ("well formed", well_formed, 14), ("very large", very_large, 4)]


def request_of(rng: random.Random) -> tuple[str, bytes]:
    roll = rng.randrange(100)
    for name, make, share in KINDS:
        if roll < share:
            return name, make(rng)
        roll -= share
    return "changed", changed(rng)


# ── a client ──────────────────────────────────────────────

def exchange(port: int, payload: bytes, rng: random.Random) -> tuple[str, bytes]:
    """Send, say that nothing more comes, and read to the end. What the proxy did, and the first bytes of what it said."""
    connection = socket.socket()
    connection.settimeout(HUNG_AFTER)
    try:
        for attempt in range(200):
            try:
                connection.connect(("127.0.0.1", port))
                break
            except OSError as error:
                # This machine has no port left to come from (the ones of earlier connections are
                # not free again yet): that says nothing about the proxy. Wait, and come again.
                if error.errno != errno.EADDRNOTAVAIL or attempt == 199:
                    raise
                connection.close()
                time.sleep(0.25)
                connection = socket.socket()
                connection.settimeout(HUNG_AFTER)
        # Closed without the wait that follows a normal close: a hundred thousand connections from
        # one machine would otherwise run out of ports to come from.
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            cut = rng.randrange(len(payload) + 1) if rng.random() < 0.15 else len(payload)
            connection.sendall(payload[:cut])
            connection.sendall(payload[cut:])
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass        # answered and closed before everything was sent
        first, total = b"", 0
        while True:
            try:
                piece = connection.recv(65536)
            except socket.timeout:
                return "left hanging", first
            except OSError:
                break   # closed while bytes were still on their way to it
            if not piece:
                break
            total += len(piece)
            if len(first) < 64:
                first += piece[:64]
        if not total:
            return "closed", first
        return ("answered" if first.startswith(b"HTTP/1.1 ") else "not an answer"), first
    except OSError as error:
        return f"could not connect: {errno.errorcode.get(error.errno, error.errno)}", b""
    finally:
        connection.close()


def gone_in_the_middle(port: int, rng: random.Random) -> None:
    """A client that goes away: after part of its request, or after part of the answer."""
    payload = rng.choice([well_formed, very_large, lambda rng: b"GET /big HTTP/1.1\r\nHost: shop.test\r\n" + client(rng) + b"\r\n"])(rng)
    connection = socket.socket()
    connection.settimeout(5)
    try:
        connection.connect(("127.0.0.1", port))
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if rng.random() < 0.5:
            connection.sendall(payload[:rng.randrange(len(payload) + 1)])
        else:
            connection.sendall(payload)
            connection.recv(rng.choice([1, 10, 1000]))
    except OSError:
        pass
    finally:
        connection.close()


def stalled(port: int, rng: random.Random) -> tuple[str, float]:
    """A client that stops in the middle of a request, or of nothing, and waits; or that goes on
    with a byte a second. How the proxy ended it, and after how many seconds."""
    start = b"Host: shop.test\r\n" + client(rng) + AGENT
    body = bytes(rng.randrange(32, 127) for _ in range(rng.randrange(200, 4000)))
    payload = rng.choice([
        b"GET /ok HTTP/1.1\r\n" + start + b"X-A: " + b"b" * rng.randrange(1, 3000) + b"\r\n\r\n",
        b"POST /ok HTTP/1.1\r\n" + start + b"Content-Length: %d\r\n\r\n%s" % (len(body), body),
        b"POST /ok HTTP/1.1\r\n" + start + b"Expect: 100-continue\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body),
        b"PUT /ok HTTP/1.1\r\n" + start + b"Transfer-Encoding: chunked\r\n\r\n" + chunked(body, rng),
        b"GET /ok HTTP/1.1\r\n" + start + b"\r\n" + b"GET /ok HTTP/1.1\r\n" + start + b"\r\n",     # one whole request, and part of the next
    ])
    cut = rng.choice([0, rng.randrange(1, len(payload)), rng.randrange(1, len(payload))])
    drips = rng.random() < 0.4
    began = time.time()
    try:
        connection = socket.create_connection(("127.0.0.1", port), timeout=1.0)
    except OSError as error:
        return f"could not connect: {errno.errorcode.get(error.errno, error.errno)}", 0.0
    received = b""
    try:
        connection.sendall(payload[:cut])
        at = cut
        while time.time() - began < ENDED_WITHIN + 20:
            try:
                piece = connection.recv(65536)
            except socket.timeout:
                if drips and cut and at < len(payload) - 1:        # never the last byte: the request stays unfinished
                    try:
                        connection.sendall(payload[at:at + 1])
                    except OSError:
                        pass
                    at += 1
                continue
            except OSError:
                break
            if not piece:
                break
            received += piece
        else:
            return "left hanging", time.time() - began
    finally:
        connection.close()
    taken = time.time() - began
    answers = [received[at + 9:at + 12].decode("latin-1") for at in range(len(received)) if received.startswith(b"HTTP/1.1 ", at)]
    return (answers[-1] if answers else "closed"), taken


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=100_000)
    parser.add_argument("--threads", type=int, default=24)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--resets", type=int, default=3000)
    parser.add_argument("--stalls", type=int, default=400)
    parser.add_argument("--binary", default=str(BINARY))
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory) / "home"
        cfg.init_home(home, {"server": {"tarpit_ms": 0, "trust_forwarded_for": True}})
        engine = Engine(home)
        edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
        engine.store.close()

        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(256)
        threading.Thread(target=application, args=(listener, random.Random(args.seed)), daemon=True).start()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        said = open(Path(directory) / "stderr.txt", "w+")
        proxy = subprocess.Popen([args.binary, "proxy", "--home", str(home), "--listen", f"127.0.0.1:{port}", "--upstream",
                                  f"http://127.0.0.1:{listener.getsockname()[1]}", "--shadow", "7"], stderr=said)
        try:
            deadline = time.time() + 10
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    if time.time() > deadline or proxy.poll() is not None:
                        raise SystemExit("the proxy did not start") from None
                    time.sleep(0.05)

            outcomes: Counter = Counter()
            by_kind: Counter = Counter()
            statuses: Counter = Counter()
            wrong: list = []
            lock = threading.Lock()
            started = time.time()

            def work(index: int) -> None:
                rng = random.Random(args.seed * 1_000_003 + index)
                share = args.count // args.threads + (1 if index < args.count % args.threads else 0)
                for _ in range(share):
                    kind, payload = request_of(rng)
                    outcome, first = exchange(port, payload, rng)
                    with lock:
                        outcomes[outcome] += 1
                        by_kind[kind] += 1
                        if outcome == "answered":
                            statuses[first[9:12].decode("latin-1")] += 1
                        elif outcome != "closed" and len(wrong) < 5:
                            wrong.append({"kind": kind, "outcome": outcome, "sent": repr(payload[:300]), "got": repr(first)})

            workers = [threading.Thread(target=work, args=(index,)) for index in range(args.threads)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()
            seconds = time.time() - started

            def leave(index: int) -> None:
                rng = random.Random(args.seed * 7_000_003 + index)
                for _ in range(args.resets // args.threads):
                    gone_in_the_middle(port, rng)

            workers = [threading.Thread(target=leave, args=(index,)) for index in range(args.threads)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join()

            # Clients that stop in the middle, all at once; and another one that is served meanwhile.
            ends: Counter = Counter()
            times: list = []

            def stall(index: int) -> None:
                outcome, taken = stalled(port, random.Random(args.seed * 9_000_011 + index))
                with lock:
                    ends[outcome] += 1
                    times.append(taken)

            workers = [threading.Thread(target=stall, args=(index,)) for index in range(args.stalls)]
            for worker in workers:
                worker.start()
            time.sleep(5)
            asked = time.time()
            meanwhile, _ = exchange(port, b"GET /ok HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 192.0.2.76\r\n\r\n", random.Random(0))
            meanwhile_took = time.time() - asked
            for worker in workers:
                worker.join()

            # Still there, and still what it was.
            time.sleep(0.5)
            running = proxy.poll() is None
            last, _ = exchange(port, b"GET /ok HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 192.0.2.77\r\n\r\n", random.Random(0))
            counters = {}
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                    connection.sendall(b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n")
                    answer = b""
                    while piece := connection.recv(65536):
                        answer += piece
                counters = json.loads(answer.partition(b"\r\n\r\n")[2])
            except (OSError, ValueError):
                pass
            said.seek(0)
            panics = said.read().count("panicked")
        finally:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
            said.close()
            listener.close()

    let_go = (sum(ends.values()) == args.stalls and not any(end == "left hanging" or end.startswith("could not") for end in ends)
              and max(times, default=0.0) <= ENDED_WITHIN and (not args.stalls or (meanwhile == "answered" and meanwhile_took < 2.0)))
    holds = (running and last == "answered" and panics == 0 and counters.get("faults") == 0 and let_go
             and set(outcomes) <= {"answered", "closed"} and sum(outcomes.values()) == args.count)
    print(json.dumps({
        "requests": sum(outcomes.values()), "seconds": round(seconds, 1), "outcomes": dict(outcomes), "kinds": dict(by_kind),
        "statuses": dict(sorted(statuses.items())), "left_in_the_middle": args.resets // args.threads * args.threads,
        "stopped_in_the_middle": {"clients": args.stalls, "ended": dict(sorted(ends.items())), "longest_seconds": round(max(times, default=0.0), 1),
                                  "another_client_meanwhile": meanwhile if args.stalls else None},
        "still_running": running, "served_afterwards": last == "answered", "panics_said": panics, "counters": counters,
        "not_as_it_should_be": wrong, "holds": holds,
    }))
    return 0 if holds else 1


if __name__ == "__main__":
    raise SystemExit(main())
