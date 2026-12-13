"""Read-only inventory inputs. Only operator-owned files can choose endpoints and credentials."""
from __future__ import annotations

import base64
import csv
import io
import os
import re
import sqlite3
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

from ..control import service
from ..control.model import MAX_BODY, canonical, digest, exact, name, parse, require, secret
from . import discovery, kit, oauth

SUFFIXES = (".json", ".jsonl", ".ndjson", ".csv")
LIMIT = service.FILE_LIMIT


def local(root, filename, directory=False):
    require(isinstance(filename, str) and filename and not Path(filename).anchor and ".." not in Path(filename).parts,
            "use a relative path inside the inventory directory")
    path = root / filename
    require(not path.is_symlink() and path.resolve().is_relative_to(root), "source escaped the inventory")
    require(path.is_dir() if directory else path.is_file(), "missing local input")
    return path


def _csv(data, *, limit=discovery.LIMIT):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    headers = reader.fieldnames
    require(headers and all(headers) and len(headers) == len(set(headers)), "invalid CSV headers")
    rows = []
    for row in reader:
        require(None not in row and None not in row.values() and len(rows) < limit, "invalid CSV row")
        rows.append(row)
    return rows


def inventory(path, tenant):
    path = Path(path).resolve(strict=True)
    if path.is_dir():
        entries = []
        for file in path.iterdir():
            if file.suffix.lower() in SUFFIXES and not file.name.startswith("."):
                entries.append({"id": name(file.stem), "source": {"file": file.name}})
                require(len(entries) <= 4096, "too many sources")
        return path, {"tenant": name(tenant), "systems": sorted(entries, key=lambda x: x["id"])}
    require(path.is_file(), "expected an inventory file or a directory of audit exports")
    if path.suffix.lower() == ".csv":
        with path.open("rb") as f:
            data = f.read(LIMIT + 1)
        require(len(data) <= LIMIT)
        entries = []
        for row in _csv(data):
            require(set(row) <= {"id", "file", "url", "domain", "key_env", "auth", "envelope"})
            item = {"id": row.pop("id")}
            if domain := row.pop("domain", None):
                item["domain"] = domain
            entries.append(dict(item, source={k: v for k, v in row.items() if v}))
        return path.parent, {"tenant": name(tenant), "systems": entries}
    cfg = service.read(path)
    require(isinstance(cfg, dict) and set(cfg) <= {"tenant", "systems", "forward", "catalogs"})
    require("systems" in cfg or "catalogs" in cfg, "provide systems or catalogs")
    cfg.setdefault("systems", [])
    require(tenant is None or tenant == cfg["tenant"], "organization mismatch")
    return path.parent, cfg


def _lines(path, previous, *, containers=False):
    """Resume a live log across restarts, truncations and file replacements. Wait for a complete final line."""
    batch, rejected = [], 0
    with path.open("rb") as f:
        info = os.fstat(f.fileno())
        token = digest([str(path), info.st_dev, info.st_ino])
        offset, skipping = previous.get("offset", 0), previous.get("skip", False)
        if (previous.get("file") != token or info.st_size < offset
                or service._prefix(f, offset) != previous.get("prefix")):
            offset, skipping = 0, False
        f.seek(offset)
        for _ in range(discovery.LIMIT):
            pos = f.tell()
            if pos - offset >= LIMIT:
                break
            maximum = LIMIT if containers else MAX_BODY
            line = f.readline(maximum + 1)
            if not line:
                break
            if skipping or len(line) > maximum:
                rejected += int(not skipping)
                skipping = not line.endswith(b"\n")
                continue
            if not line.endswith(b"\n"):
                f.seek(pos)
                break
            try:
                row = parse(line, maximum)
                batch.append(row if containers else discovery.check_record(row))
            except (ValueError, RecursionError):
                rejected += 1
        new = {"file": token, "offset": f.tell(), "prefix": service._prefix(f, f.tell()), "skip": skipping}
    return batch, new, rejected


def _table(root, source):
    exact(source, ("sqlite", "table"))
    table = source["table"]
    require(re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,63}", table) and not table.lower().startswith("sqlite_"))
    uri = local(root, source["sqlite"]).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        # Ordinary bounded tables only. Never execute a query, view or virtual table from a manifest.
        meta = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        require(meta and meta[0].upper().startswith("CREATE TABLE "), "expected an ordinary audit table")
        if hasattr(db, "setlimit"):
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BODY)
        db.row_factory = sqlite3.Row
        rows, size = [], 0
        for row in db.execute(f'SELECT * FROM "{table}" LIMIT {discovery.LIMIT + 1}'):
            data = dict(row)
            size += len(canonical(data))
            require(len(rows) < discovery.LIMIT and size <= LIMIT, "use a bounded snapshot")
            rows.append(data)
        return rows


def api_endpoint(source):
    require(set(source) <= {"url", "key_env", "auth", "envelope"})
    url = source["url"]
    require(isinstance(url, str) and url.isascii() and url.isprintable() and len(url) <= 2048)
    parsed = urlsplit(url)
    host = oauth.origin(parsed.scheme + "://" + parsed.netloc)
    require(not parsed.fragment and parsed.path.startswith("/") and not parsed.path.startswith("//")
            and not parsed.query and url == parsed.scheme + "://" + parsed.netloc + parsed.path,
            "use a fixed product URL or a registered API collector")
    return host, parsed.path


def _api(source):
    host, path = api_endpoint(source)
    return request(host, path, source)


def request(host, path, source, *, accept="application/json", context=None, vcenter=False, total=False):
    """One GET. Endpoint and query are built by the trusted connector, never by a discovery response."""
    headers = {"Accept": accept}
    auth = source.get("auth", "bearer" if "key_env" in source else "none")
    require(auth in ("basic", "bearer", "none") and (auth != "none") == ("key_env" in source))
    if auth != "none":
        require(oauth.KEY.fullmatch(source["key_env"]), "use a dedicated product key")
        token = secret(source["key_env"])
        require(all(33 <= c <= 126 for c in token))
        if vcenter:
            require(auth == "bearer" and path in ("/api/vcenter/vm", "/rest/vcenter/vm"))
            headers["vmware-api-session-id"] = token.decode("ascii")
        elif auth == "basic":
            require(b":" in token)
            headers["Authorization"] = "Basic " + base64.b64encode(token).decode("ascii")
        else:
            headers["Authorization"] = "Bearer " + token.decode("ascii")
    if host.scheme == "https":
        conn = HTTPSConnection(host.hostname, host.port, timeout=5, context=context)
    else:
        require(context is None and host.hostname == "127.0.0.1")
        conn = HTTPConnection(host.hostname, host.port, timeout=5)
    with closing(conn):
        conn.request("GET", path, headers=headers)
        with conn.getresponse() as response:
            require(response.status == 200, "product read declined")
            kind = response.getheader("Content-Type", "").split(";")[0].lower().strip()
            require(kind == "application/json" or kind.endswith("+json"), "expected product JSON")
            data = response.read(LIMIT + 1)
            require(len(data) <= LIMIT)
            if total:
                count = response.getheader("X-Total-Count", "")
                require(re.fullmatch(r"[0-9]{1,10}", count), "complete management list required")
                return parse(data, LIMIT), int(count)
            # Gerrit's REST JSON always starts with this XSSI guard.
            return parse(data.removeprefix(b")]}'\n"), LIMIT)


def _collector(root, source, tenant, system):
    require(set(source) <= {"spec", "origin", "key_env", "oauth", "arguments"}
            and ("key_env" in source) != ("oauth" in source))
    binding = kit.manifest(service.read(local(root, source["spec"])))
    require(binding["tenant"] == tenant and binding["system"] == system, "collector scope mismatch")
    if "oauth" in source:
        reader = oauth.Session(binding, "reader", source["origin"], local(root, source["oauth"], True))
    else:
        reader = source["key_env"]
        require(oauth.KEY.fullmatch(reader), "use a dedicated product key")
    return kit.collect(binding, source["origin"], reader, source.get("arguments"))


def read(root, source, tenant, system, previous):
    require(isinstance(source, dict))
    if "file" in source:
        require(set(source) <= {"file", "envelope"})
        path = local(root, source["file"])
        suffix = path.suffix.lower()
        if suffix in (".ndjson", ".jsonl"):
            require("envelope" not in source)
            return _lines(path, previous)
        with path.open("rb") as f:
            data = f.read(LIMIT + 1)
        require(len(data) <= LIMIT)
        rows = _csv(data) if suffix == ".csv" else parse(data, LIMIT)
    elif "sqlite" in source:
        rows = _table(root, source)
    elif "url" in source:
        rows = _api(source)
    else:
        rows = _collector(root, source, tenant, system)
    if "envelope" in source:
        rows = discovery.get(rows, source["envelope"])
        require(isinstance(rows, list), "expected a list inside the envelope")
    if isinstance(rows, dict):
        rows = [rows]
    require(isinstance(rows, list) and len(rows) <= discovery.LIMIT)
    return [discovery.check_record(r) for r in rows], {}, 0
