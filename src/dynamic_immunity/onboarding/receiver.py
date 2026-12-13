"""Client-authenticated inbound catalogs for environments where a central poller cannot reach products."""
from __future__ import annotations

import gzip
import io
import ipaddress
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import ssl
import threading
import time
import zlib
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler

from ..control import adapters, service
from ..control.model import FUTURE, MAX_BODY, OPERATIONS, WINDOW, canonical, digest, mac, name, parse, require, secret
from . import catalogs, discovery, host_receiver, sources, telemetry

KINDS = ("syslog-tls", "otlp-http", "events-http", "telemetry", "host-audit")
MAX_ROWS = 512
CAPACITY = 32768
PER_PEER = 4096
DNS = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                 r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
SUBJECT_KEY = re.compile(r"DI_SUBJECT_[A-Z][A-Z_0-9]{0,55}")
SYSLOG_HEADER = re.compile(rb"<([0-9]{1,3})>1 ([!-~]{1,40}) ([!-~]{1,255}) ([!-~]{1,48}) "
                           rb"([!-~]{1,128}) ([!-~]{1,32}) ")
BAD = discovery.UNSAFE + (RecursionError, UnicodeError, EOFError, zlib.error)
SCHEMA = (
    host_receiver.SCHEMA,
    """CREATE TABLE IF NOT EXISTS incoming_events(
       seq INTEGER PRIMARY KEY AUTOINCREMENT, channel TEXT NOT NULL, peer TEXT NOT NULL, member TEXT NOT NULL,
       fingerprint TEXT NOT NULL, ts INTEGER NOT NULL, body BLOB, attempts INTEGER NOT NULL DEFAULT 0,
       UNIQUE(channel,fingerprint))""",
    "CREATE INDEX IF NOT EXISTS incoming_peer ON incoming_events(channel,peer)",
    "CREATE INDEX IF NOT EXISTS incoming_member ON incoming_events(channel,member)",
    "CREATE INDEX IF NOT EXISTS incoming_time ON incoming_events(channel,ts)",
    "CREATE INDEX IF NOT EXISTS incoming_pending ON incoming_events(channel,attempts,seq) WHERE body IS NOT NULL",
    """CREATE TABLE IF NOT EXISTS telemetry_receipts(
       channel TEXT NOT NULL, peer TEXT NOT NULL, digest TEXT NOT NULL, ts INTEGER NOT NULL,
       PRIMARY KEY(channel,peer,digest))""",
    "CREATE INDEX IF NOT EXISTS telemetry_expiry ON telemetry_receipts(channel,ts)",
)


class Busy(Exception):
    """Reject a full request before acknowledging it."""


def _peer(certificate, source):
    # Use a dedicated, operator-trusted client CA. The sender cannot select its identity in a log entry.
    names = [value.lower().rstrip(".") for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"]
    require(len(names) == 1, "expected one client DNS identity")
    return _allowed(names[0], source)


def _allowed(host, source):
    require(DNS.fullmatch(host) and host.endswith("." + source["dns_suffix"])
            and ("peers" not in source or host in source["peers"]))
    return host


def _trust(root, source):
    require(set(source) <= {"cert", "key", "client_ca", "listen", "port", "dns_suffix", "peers"})
    require(type(source["port"]) is int and 1 <= source["port"] <= 65535)
    require(isinstance(source.get("listen", "127.0.0.1"), str))
    address = ipaddress.IPv4Address(source.get("listen", "127.0.0.1"))
    require(not address.is_multicast)
    require(DNS.fullmatch(source["dns_suffix"]), "provide a dedicated client DNS suffix")
    if "peers" in source:
        require(isinstance(source["peers"], list) and 1 <= len(source["peers"]) <= 4096)
        for host in source["peers"]:
            require(DNS.fullmatch(host) and host.endswith("." + source["dns_suffix"]))
    cert, key, ca = (sources.local(root, source[field]) for field in ("cert", "key", "client_ca"))
    require(os.name == "nt" or key.stat().st_mode & 0o077 == 0, "private key must be owner-only")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key, password=lambda: b"")
    ctx.load_verify_locations(cafile=ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx, (str(address), source["port"])


def _syslog(data):
    """Read RFC 5424 header fields. Discard message text, structured data and claimed host identities."""
    match = SYSLOG_HEADER.match(data)
    require(match and match.end() < len(data))
    priority, stamp, _, _, _, event = match.groups()
    require((len(priority) == 1 or priority[0] != 48) and int(priority) <= 191)
    require(data[match.end():match.end()+1] in (b"-", b"["))
    require(re.fullmatch(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)", stamp))
    return {"time": adapters._time(stamp.decode("ascii")), "event": event.decode("ascii"),
            "facility": int(priority) // 8, "severity": int(priority) % 8}


def frames(stream):
    """Octet counting only. A newline inside the message cannot start a separate record."""
    for _ in range(4096):
        prefix = stream.read(1)
        if not prefix:
            return
        require(b"1" <= prefix <= b"9")
        while True:
            digit = stream.read(1)
            if digit == b" ":
                break
            require(len(prefix) < 5 and b"0" <= digit <= b"9")
            prefix += digit
        length = int(prefix)
        require(0 < length <= MAX_BODY)
        data = stream.read(length)
        require(len(data) == length)
        yield data


def _records(kind, cfg, data):
    if kind == "syslog-tls":
        yield [], _syslog(data), data.hex()
        return
    packet = parse(data, service.FILE_LIMIT)
    if kind == "otlp-http":
        records = []
        class Projection:
            tenant = "local"
            group = "otlp"
            def put(self, parts, row):
                require(len(records) < MAX_ROWS)
                records.append((parts, row, row))
        projection = Projection()
        projection.cfg = cfg
        catalogs._otel(projection, packet)
        yield from records
        return
    require(isinstance(packet, list) and 1 <= len(packet) <= MAX_ROWS)
    for item in packet:
        discovery.check_record(item)
        require("time" in item and "event" in item, "missing event metadata")
        yield [], item, item


class Queue:
    def __init__(self, engine, tenant, cfg, binding, *, root=None):
        self.root = root
        self.store, self.clock = engine.store, engine.clock
        self.tenant, self.cfg, self.binding = name(tenant), cfg, binding
        require(catalogs.GROUP.fullmatch(cfg["id"]) and cfg["kind"] in KINDS)
        require(cfg.get("domain", "service") in OPERATIONS)
        if cfg["kind"] == "telemetry":
            telemetry.validate(cfg)
        elif cfg["kind"] == "host-audit":
            host_receiver.validate(cfg)
            require(len(cfg["source"].get("peers", [])) <= cfg.get("member_limit", 512))
        else:
            require(set(cfg) <= catalogs.COMMON | {"codes", "flags", "instances", "member_limit", "trusted_actor_env"})
        self.identity = None
        if "trusted_actor_env" in cfg:
            require(cfg["kind"] != "syslog-tls" and cfg["source"].get("peers")
                    and SUBJECT_KEY.fullmatch(cfg["trusted_actor_env"]), "pin trusted identity senders")
            self.identity = secret(cfg["trusted_actor_env"])
        self.member_limit = cfg.get("member_limit", 512)
        require(type(self.member_limit) is int and 1 <= self.member_limit <= catalogs.MAX_MEMBERS)
        require(isinstance(cfg.get("bindings", {}), dict))
        require(type(cfg.get("max_age", WINDOW)) is int and 10 <= cfg.get("max_age", WINDOW) <= 31536000)
        require(type(cfg.get("instances", False)) is bool)
        require(not cfg.get("instances") or cfg["kind"] in ("otlp-http", "telemetry"))
        for key, limit in (("codes", 256), ("flags", 12)):
            choices = cfg.get(key, [])
            require(isinstance(choices, list) and len(choices) <= limit and all(CODE.fullmatch(x) for x in choices))
        require(not set(cfg.get("flags", [])).intersection({"event", "id", "time", "actor", "asset", "session"}))
        require(not cfg.get("flags") or cfg["kind"] == "events-http")
        require(all(not discovery.PRIVATE.search(k) for k in cfg.get("flags", [])))
        self.counts = {"accepted": 0, "duplicates": 0, "rejected": 0, "full": 0}
        self.lock = threading.Lock()
        with self.store.atomic():
            for statement in SCHEMA:
                self.store._run(statement)
            salt = self.store.get("inbound_salt")
            if not salt:
                salt = secrets.token_hex(32)
                self.store.put("inbound_salt", salt)
        self.key = bytes.fromhex(salt)

    def add(self, field, amount=1):
        with self.lock:
            self.counts[field] += amount

    def project(self, peer, data, signal=None, content_type="application/json", *, issued=None):
        cfg, now = self.cfg, int(self.clock())
        _allowed(peer, cfg["source"])
        if cfg["kind"] == "telemetry":
            return telemetry.project(self, peer, data, signal, content_type, now)
        if cfg["kind"] == "host-audit":
            return host_receiver.project(self, peer, data, now, issued)
        identity = mac(self.key, [self.tenant, cfg["id"], peer])
        rows = []
        for parts, item, source in _records(cfg["kind"], cfg, data):
            system = catalogs.identifier(self.tenant, cfg["id"], [peer, *parts])
            stamp = adapters._time(item["time"])
            require(now - WINDOW < stamp <= now + FUTURE, "outside event window")
            event = item["event"]
            require(type(event) in (str, int) and 1 <= len(str(event)) <= 256)
            if event in cfg.get("codes", []):
                action = event
            elif cfg["kind"] == "syslog-tls":
                action = f'syslog.{item["facility"]}.{item["severity"]}'
            else:
                action = "observed." + mac(self.key, [system, "code", event])[:24]
            unique = mac(self.key, [system, "event", source])
            row = {"event": action, "asset": system, "time": stamp, "id": unique}
            if cfg["kind"] == "syslog-tls":
                row.update(facility=item["facility"], severity=item["severity"])
            if "actor" in item:
                require(type(item["actor"]) in (int, str) and 0 < len(str(item["actor"])) <= 256)
                require(str(item["actor"]).isprintable() and str(item["actor"]).strip() == str(item["actor"]))
                if self.identity:
                    row["actor"] = mac(self.identity, [self.tenant, "trusted-actor-v1", item["actor"]])
                else:
                    row["actor"] = mac(self.key, [system, "actor", item["actor"]])
            for field in cfg.get("flags", []):
                require(type(item[field]) is bool)
                row[field] = item[field]
            rows.append((self.binding, identity, system, unique, stamp, canonical(row)))
        require(0 < len(rows) <= MAX_ROWS)
        return rows

    def _reserve(self, rows):
        # Keep one replay marker for an entire OTLP request, even when it contains hundreds of resources.
        marker = (self.binding, rows[0][1], rows.receipt, max(r[4] for r in rows))
        self.store._run("DELETE FROM telemetry_receipts WHERE channel=? AND ts<=?",
                        (self.binding, int(self.clock()) - WINDOW))
        fresh = self.store._run("INSERT OR IGNORE INTO telemetry_receipts VALUES (?,?,?,?)", marker).rowcount
        if fresh:
            count = self.store._all("SELECT count(*) AS total, sum(peer=?) AS own FROM telemetry_receipts "
                                    "WHERE channel=?", (marker[1], self.binding))[0]
            if count["total"] > CAPACITY or count["own"] > PER_PEER:
                raise Busy()
        return fresh

    def accept(self, peer, data, signal=None, content_type="application/json", *, issued=None):
        rows = self.project(peer, data, signal, content_type, issued=issued)
        if not rows:
            return {"accepted": 0, "duplicates": 0}
        if self.cfg["kind"] == "host-audit":
            return host_receiver.enqueue(self, rows[0], int(self.clock()))
        store = self.store
        grouped = self.cfg["kind"] == "telemetry"
        with store.atomic():
            replay = grouped and not self._reserve(rows)
            if not grouped:
                store._run("DELETE FROM incoming_events WHERE channel=? AND ts<=? AND body IS NULL",
                           (self.binding, int(self.clock()) - WINDOW))
            added = 0
            for record in (() if replay else rows):
                added += store._run("INSERT OR IGNORE INTO incoming_events"
                                    "(channel,peer,member,fingerprint,ts,body) VALUES(?,?,?,?,?,?)", record).rowcount
            if added:
                total = store._all("SELECT count(*) AS n FROM incoming_events WHERE channel=?", (self.binding,))[0]
                own = store._all("SELECT count(*) AS n FROM incoming_events WHERE channel=? AND peer=?",
                                 (self.binding, rows[0][1]))[0]
                per_peer = max(PER_PEER, self.member_limit * 3) if grouped else PER_PEER
                if total["n"] > CAPACITY or own["n"] > per_peer:
                    raise Busy()
                members = {v["member"] for v in store._all(
                    "SELECT DISTINCT member FROM incoming_events WHERE channel=?", (self.binding,))}
                prior = store.get("catalog_" + digest([self.tenant, self.cfg["id"]]), {})
                if prior.get("binding") == self.binding:
                    members.update(prior["members"])
                if self.cfg["kind"] == "telemetry":
                    members.update(self.cfg.get("bindings", {}))
                if len(members) > self.member_limit:
                    raise Busy()
        self.add("accepted", added)
        self.add("duplicates", len(rows) - added)
        if getattr(rows, "rejected", 0):
            self.add("rejected", rows.rejected)
            return {"accepted": added, "duplicates": len(rows) - added, "rejected": rows.rejected}
        return {"accepted": added, "duplicates": len(rows) - added}

    def fetch(self, batch):
        require(batch.binding == self.binding, "listener configuration changed")
        if self.cfg["kind"] == "host-audit":
            # One frame per member, in order. A failing device cannot starve unrelated peers.
            entries = self.store._all(
                "SELECT seq,member,body FROM incoming_events WHERE seq IN (SELECT min(seq) FROM incoming_events "
                "WHERE channel=? AND body IS NOT NULL GROUP BY member) ORDER BY attempts,seq LIMIT 128",
                (self.binding,))
            batch.pending = []
            host_receiver.merge(batch, self.root, entries, int(self.clock()))
            return self._stats(batch)
        batch.retain()
        entries = self.store._all("SELECT seq,member,body FROM incoming_events WHERE channel=? AND body IS NOT NULL "
                                  "ORDER BY attempts,seq LIMIT ?", (self.binding, MAX_ROWS))
        batch.pending = []
        for entry in entries:
            member = entry["member"]
            batch.members.setdefault(member, catalogs.Member()).rows.append(parse(entry["body"]))
            batch.pending.append((entry["seq"], member))
        require(len(batch.members) <= catalogs.MAX_MEMBERS)
        batch.cursor = {"file": self.binding, "offset": max([batch.prior.get("cursor", {}).get("offset", 0),
                                                         *(entry["seq"] for entry in entries)])}
        if self.cfg["kind"] == "telemetry":
            telemetry.merge(batch, int(self.clock()))
        self._stats(batch)

    def _stats(self, batch):
        with self.lock:
            batch.stats = dict(self.counts)
        batch.stats["pending"] = self.store._all("SELECT count(*) AS n FROM incoming_events "
                                                 "WHERE channel=? AND body IS NOT NULL", (self.binding,))[0]["n"]

    def finish(self, batch, retry):
        committed = 0
        for seq, member in batch.pending:
            if self.cfg["kind"] == "telemetry":
                self.store._run("DELETE FROM incoming_events WHERE channel=? AND seq=?", (self.binding, seq))
                committed += 1
            elif self.cfg["kind"] == "host-audit" and member not in getattr(batch, "delivery_retry", set()):
                self.store._run("UPDATE incoming_events SET body=NULL WHERE channel=? AND seq=?", (self.binding, seq))
                committed += 1
            elif member in retry:
                self.store._run("UPDATE incoming_events SET attempts=attempts+1 WHERE channel=? AND seq=?",
                                (self.binding, seq))
            else:
                self.store._run("UPDATE incoming_events SET body=NULL WHERE channel=? AND seq=?",
                                (self.binding, seq))
                committed += 1
        batch.stats["committed"] = committed
        batch.stats["pending"] = self.store._all("SELECT count(*) AS n FROM incoming_events "
                                                 "WHERE channel=? AND body IS NOT NULL", (self.binding,))[0]["n"]


class Web(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _reply(self, code, value):
        otlp = self.server.queue.cfg["kind"] in ("otlp-http", "telemetry")
        binary = otlp and self.headers.get_content_type() == telemetry.PROTO
        if code == 200 and otlp and value.get("rejected"):
            payload = telemetry.partial(telemetry.ROUTES[self.path], value["rejected"], binary)
        elif code != 200 and otlp:
            status = {400: 3, 415: 12, 429: 8, 503: 14}[code]
            # google.rpc.Status with just field 1 (code). Do not echo rejected data to the sender.
            payload = bytes((8, status)) if binary else canonical({"code": status, "message": value["error"]})
        else:
            payload = b"" if binary else canonical(value)
        self.send_response(code)
        self.send_header("Content-Type", telemetry.PROTO if binary else "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if code == 429:
            self.send_header("Retry-After", "10")
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        queue = self.server.queue
        otlp = queue.cfg["kind"] in ("otlp-http", "telemetry")
        try:
            signal = None
            require(len(self.headers.get_all("Content-Type", [])) == 1)
            content_type = self.headers.get_content_type()
            if queue.cfg["kind"] == "telemetry":
                signal = telemetry.ROUTES[self.path]
            else:
                path = {"otlp-http": "/v1/logs", "host-audit": "/v1/host"}.get(queue.cfg["kind"], "/v1/events")
                require(self.path == path)
                require(content_type == "application/json")
            lengths = self.headers.get_all("Content-Length", [])
            encodings = self.headers.get_all("Content-Encoding", ["identity"])
            require("Transfer-Encoding" not in self.headers and len(lengths) == len(encodings) == 1)
            minimum = 0 if signal and content_type == telemetry.PROTO else 1
            require(lengths[0].isdecimal() and minimum <= int(lengths[0]) <= service.FILE_LIMIT)
            size = int(lengths[0])
            data = self.rfile.read(size)
            require(len(data) == size)
            if encodings[0] == "gzip":
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                    data = stream.read(service.FILE_LIMIT + 1)
                require(len(data) <= service.FILE_LIMIT)
            else:
                require(encodings == ["identity"])
            result = queue.accept(self.connection.peer_name, data, signal, content_type,
                                  issued=self.connection.valid_from)
        except telemetry.Unsupported:
            queue.add("rejected")
            return self._reply(415, {"error": "unsupported encoding"})
        except Busy:
            queue.add("full")
            return self._reply(429, {"error": "capacity"})
        except sqlite3.Error:
            queue.add("rejected")
            return self._reply(503, {"error": "storage"})
        except BAD:
            queue.add("rejected")
            return self._reply(400, {"error": "invalid batch"})
        self._reply(200, {} if otlp and not result.get("rejected") else result)


class Syslog(socketserver.StreamRequestHandler):
    def handle(self):
        queue = self.server.queue
        try:
            for data in frames(self.rfile):
                require(time.time() < self.connection.valid_until)
                queue.accept(self.connection.peer_name, data)
        except Busy:
            queue.add("full")
        except BAD:
            queue.add("rejected")


class Listener(socketserver.ThreadingTCPServer):
    """Bound workers before TLS handshakes. Closing the server interrupts idle syslog streams."""
    allow_reuse_address = os.name != "nt"
    daemon_threads = False
    request_queue_size = 32

    def __init__(self, queue, root, *, handler=None):
        self.queue = queue
        self.slots = threading.BoundedSemaphore(32)
        self.lock = threading.Lock()
        self.opened = set()
        self.context, address = _trust(root, queue.cfg["source"])
        super().__init__(address, handler or (Syslog if queue.cfg["kind"] == "syslog-tls" else Web))

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.queue.add("full")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address):
        request.settimeout(5)
        with self.context.wrap_socket(request, server_side=True) as conn:
            cert = conn.getpeercert()
            conn.peer_name = _peer(cert, self.queue.cfg["source"])
            conn.valid_from = ssl.cert_time_to_seconds(cert["notBefore"])
            conn.valid_until = ssl.cert_time_to_seconds(cert["notAfter"])
            if self.queue.cfg["kind"] == "syslog-tls":
                conn.settimeout(60)
            with self.lock:
                self.opened.add(conn)
            try:
                super().finish_request(conn, client_address)
            finally:
                with self.lock:
                    self.opened.discard(conn)

    def handle_error(self, request, client_address):
        self.queue.add("rejected")

    def server_close(self):
        with self.lock:
            for conn in self.opened:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        super().server_close()


@contextmanager
def serving(engine, path, tenant=None):
    """An explicit command owns these listeners. Read-only inventory checks never open a port."""
    root, settings = sources.inventory(path, tenant)
    tenant = name(settings["tenant"])
    specs = settings.get("catalogs", [])
    require(isinstance(specs, list) and 0 < len(specs) <= 64)
    require(len({name(c["id"]) for c in specs}) == len(specs), "duplicate listener ID")
    with engine.store.atomic():
        previous = engine.store.get("connections", {"tenant": tenant, "systems": []})
        require(previous["tenant"] == tenant and engine.store.get("adapter_home_role") in (None, "designer"))
        engine.store.put("connections", previous)
    with ExitStack() as stack:
        queues, nodes = {}, []
        for cfg in specs:
            if cfg["kind"] in KINDS:
                route = catalogs.source_binding(root, tenant, cfg)
                queue = Queue(engine, tenant, cfg, route, root=root)
                server = stack.enter_context(Listener(queue, root))
                queues[cfg["id"]] = queue
                nodes.append(server)
        require(0 < len(nodes) <= 8, "configure one to eight inbound sources")
        for node in nodes:
            thread = threading.Thread(target=node.serve_forever, args=(.05,), daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(node.shutdown)
        try:
            yield queues
        finally:
            engine.store.put("receiver_stopped", True)
