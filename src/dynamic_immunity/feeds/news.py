"""Untrusted bulletin discovery. Never fetch embedded links or interpret XML, markup or commands."""
from __future__ import annotations

from contextlib import closing
from http.client import HTTPException, HTTPSConnection
import ipaddress
from pathlib import Path
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..control.model import digest, exact, name, require
from .response import IDENTIFIER, PACKAGE, TOKEN

LIMIT = 4 * 1024 * 1024
MAX_IDS = 8192
HOST = re.compile(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}")
NETWORK_ERRORS = (HTTPException, OSError, UnicodeError, ValueError, TypeError, OverflowError)


def coordinates(row):
    """Drop free text from old queued jobs and ordinary feed polling as well."""
    result = {}
    for key, grammar in (("id", IDENTIFIER), ("package", PACKAGE), ("ecosystem", TOKEN),
                         ("version", TOKEN), ("fixed", TOKEN)):
        value = row.get(key)
        if isinstance(value, str) and grammar.fullmatch(value):
            result[key] = value
    if row.get("severity") in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        result["severity"] = row["severity"]
    return result


def _addresses(host):
    addresses = []
    for _, _, _, _, peer in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(peer[0])
        require(ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_link_local))
        if ip.version == 6:
            require(not (ip.ipv4_mapped or ip.sixtofour or ip.teredo or
                         ip in ipaddress.ip_network("64:ff9b::/96")))
        addresses.append(str(ip))
    require(addresses)
    return addresses


def download(url, *, timeout=8):
    """Pin this connection to a checked public address. Retain hostname verification and SNI."""
    require(type(url) is str and url.isascii() and 0 < len(url) <= 2048 and
            all(32 < ord(ch) < 127 for ch in url) and "\\" not in url)
    dest = urlsplit(url)
    host = dest.hostname
    require(dest.scheme == "https" and host and HOST.fullmatch(host) and
            dest.netloc.lower() in (host, host + ":443") and not dest.fragment)
    target = (dest.path or "/") + ("?" + dest.query if dest.query else "")
    deadline = time.monotonic() + timeout
    tls = ssl.create_default_context()
    with closing(HTTPSConnection(host, timeout=timeout, context=tls)) as client:
        for address in _addresses(host)[:4]:
            remaining = deadline - time.monotonic()
            require(remaining > 0)
            try:
                conn = socket.create_connection((address, 443), timeout=remaining)
            except OSError:
                continue
            with conn:
                client.sock = tls.wrap_socket(conn, server_hostname=host)
            break
        require(client.sock is not None)
        client.request("GET", target, headers={"User-Agent": "dynamic-immunity/watch", "Accept-Encoding": "identity"})
        with client.getresponse() as reply:
            require(reply.status == 200 and reply.getheader("Content-Encoding", "identity").lower() == "identity")
            size = reply.length
            require(size is None or 0 < size <= LIMIT)
            data = bytearray()
            while len(data) <= LIMIT and time.monotonic() < deadline:
                part = reply.read1(min(65536, LIMIT + 1 - len(data)))
                if not part:
                    require(data and (size is None or len(data) == size))
                    return bytes(data)
                data.extend(part)
    raise ValueError("bulletin unavailable")


def identifiers(source):
    # Authenticated APIs can export a snapshot via a site-managed, regular file.
    if isinstance(source, dict) and "file" in source:
        exact(source, ("file",))
        path = Path(source["file"])
        require(path.is_absolute() and not path.is_symlink() and path.is_file())
        with path.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
    else:
        exact(source, ("url",))
        raw = download(source["url"])
    require(0 < len(raw) <= LIMIT and b"\0" not in raw)
    # Even DTDs, instructions and forged links can supply at most a public identifier.
    found = set()
    for match in IDENTIFIER.finditer(raw.decode("utf-8")):
        found.add(match[0].upper())
        require(len(found) <= MAX_IDS)
    return found


def fetch(engine, sources):
    require(isinstance(sources, dict) and len(sources) <= 12)
    hints, health = {}, {}
    for label, location in sources.items():
        key = "watch:feed:" + name(label)
        previous = engine.store.get(key, {})
        if previous.get("source") != digest(location):
            previous = {}
        now = int(engine.clock())
        try:
            ids = identifiers(location)
        except NETWORK_ERRORS:
            health[label] = dict(state="unavailable", last_success=previous.get("at"))
            continue
        with engine.store.atomic():
            engine.store._run("UPDATE kv SET value=value WHERE key=?", (key,))
            prior = engine.store.get(key, {})
            before = set(prior["ids"]) if prior.get("source") == digest(location) else set()
            new = sorted(ids - before)
            engine.store.put(key, dict(source=digest(location), at=now, ids=sorted(ids)))
        hints[label] = ids
        health[label] = dict(state="ok" if ids else "no_identifiers", count=len(ids), new=len(new),
                             sample=new[:8], last_success=now)
    return hints, health
