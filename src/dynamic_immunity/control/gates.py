"""Local enforcement adapters. A pass always requires the application's own authorization."""
from __future__ import annotations

import base64
import hmac
import io
import os
import sqlite3
import tarfile
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .model import HEX, IMMUTABLE, RECOVERY, SUBJECTS, canonical, digest, mac, parse, require, secret
from .node import claims, scope


class _GuardedCursor(sqlite3.Cursor):
    """Invalidate old prepares before *each* call, including connections opened on CPython 3.10."""
    def execute(self, *args, **kwargs):
        self.connection.set_authorizer(self.connection.guard)
        return super().execute(*args, **kwargs)

    def executemany(self, *args, **kwargs):
        self.connection.set_authorizer(self.connection.guard)
        return super().executemany(*args, **kwargs)

    def executescript(self, *args, **kwargs):
        self.connection.set_authorizer(self.connection.guard)
        return super().executescript(*args, **kwargs)


class _GuardedConnection(sqlite3.Connection):
    # A connection shortcut can otherwise construct a plain cursor internally.
    def cursor(self):
        return super().cursor(factory=_GuardedCursor)

    def execute(self, *args, **kwargs):
        return self.cursor().execute(*args, **kwargs)

    def executemany(self, *args, **kwargs):
        return self.cursor().executemany(*args, **kwargs)

    def executescript(self, *args, **kwargs):
        return self.cursor().executescript(*args, **kwargs)


def guarded_database(site, path, actor, *, virtual_engine=None):
    """Open a new application connection; reauthorize even repeated statements at prepare time."""
    require({"database.read", "database.write", "database.admin"} <= set(site.cfg["targets"]),
            "all database authorizer operations must be registered")
    require(claims(site.cfg, {"actor": actor})["actor"], "trusted database actor required")
    return _authorized_database(path, lambda target: site.check({"target": target, "actor": actor})["decision"] == "pass",
                                virtual_engine=virtual_engine, actor=actor)


def virtual_database(engine, path, actor):
    """Standalone SQLite veto. Use guarded_database(..., virtual_engine=...) at a controlled site."""
    require(isinstance(actor, str) and actor, "trusted database actor required")
    return _authorized_database(path, lambda target: True, virtual_engine=engine, actor=actor)


def _authorized_database(path, permitted, *, virtual_engine=None, actor=None):
    # 3.10 enforces a minimum cache size even when zero was requested.
    connection = sqlite3.connect(path, cached_statements=0, factory=_GuardedConnection)

    def authorize(code, _table, _column, _database, _trigger):
        if code in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT, getattr(sqlite3, "SQLITE_RECURSIVE", 33)):
            return sqlite3.SQLITE_OK
        if code in (sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_FUNCTION):
            operation = "read"
        elif code in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
            operation = "write"
        else:
            operation = "admin"
        try:
            target = "database." + operation
            if permitted(target):
                if virtual_engine is not None and _table:
                    from ..ops.virtual_patch import check_operation
                    qualifier = {sqlite3.SQLITE_INSERT: "insert", sqlite3.SQLITE_DELETE: "delete"}.get(
                        code, _column or operation)
                    if check_operation(virtual_engine, target, actor, _table, qualifier)["decision"] == "deny":
                        return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
        except Exception:
            pass
        return sqlite3.SQLITE_DENY

    connection.guard = authorize
    connection.set_authorizer(authorize)
    return connection


def gerrit(site, argv):
    """Gerrit hooks plugin's synchronous ref-update or commit-received, server-supplied arguments only."""
    require(len(argv) % 2 == 0 and all(x.startswith("--") for x in argv[::2]), "invalid hook options")
    require(argv[::2].count("--uploader-username") == 1, "missing or ambiguous uploader")
    index = argv[::2].index("--uploader-username") * 2
    return site.check({"target": "gerrit.push", "actor": argv[index + 1]})


def server(site, port, *, signed_only=False):
    """HTTP auth_request for a local, authenticated proxy or product plugin. Never bind externally."""
    clients = {}
    for env, targets in site.cfg["clients"].items():
        key = secret(env)
        require(key not in clients and targets and set(targets) <= set(site.cfg["targets"]), "bad client scope")
        require(key != secret(site.cfg["identity_env"]) and all(key != secret(s["key_env"])
                for s in site.cfg.get("sources", {}).values()), "use distinct client credentials")
        clients[key] = set(targets)
    require(clients, "no local clients")
    monitor = None
    if site.cfg.get("monitor_env"):
        env = site.cfg["monitor_env"]
        require(env.startswith("DI_MONITOR_") and hasattr(site, "telemetry"), "invalid monitor")
        monitor = secret(env)
        require(monitor not in clients and monitor != secret(site.cfg["identity_env"]),
                "use a separate read-only monitoring credential")

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(3)

        def log_message(self, *_args):
            pass

        def header(self, key):
            values = self.headers.get_all("X-DI-" + key, [])
            require(len(values) <= 1, "ambiguous proxy input")
            return values[0] if values else ""

        def do_GET(self):
            code = 403
            proof = ""
            command_revision = None
            try:
                if monitor and self.path == "/status":
                    require(self.command == "GET" and "Transfer-Encoding" not in self.headers)
                    nonce = self.header("nonce")
                    require(HEX.fullmatch(nonce) and hmac.compare_digest(
                        self.header("proof"), mac(monitor, ["monitor-v1", nonce])))
                    body = site.telemetry()
                    payload = canonical({"status": body, "mac": mac(monitor, ["health-v1", nonce, body])})
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                require(self.path == "/check" and "Transfer-Encoding" not in self.headers)
                if self.header("nonce"):
                    nonce, encoded = self.header("nonce"), self.header("context")
                    proof = self.header("proof")
                    require(HEX.fullmatch(nonce) and HEX.fullmatch(proof) and len(encoded) <= 8192)
                    signing = next(k for k in clients if hmac.compare_digest(proof, mac(k, ["check-v1", nonce, encoded])))
                    request = parse(base64.b64decode(encoded, validate=True), 8192)
                    require(request["target"] in clients[signing])
                else:
                    require(not signed_only, "signed context required")
                    credential = self.header("key").encode("ascii")
                    target = self.header("target")
                    require(any(hmac.compare_digest(credential, key) and target in allowed
                                for key, allowed in clients.items()))
                    request = dict({k: self.header(k) for k in SUBJECTS}, target=target)
                objects = getattr(site, "objects", None)
                if objects and request["target"] in objects.actions:
                    require(proof and objects.mode == "gateway", "signed gateway context required")
                result = site.check(request)
                if proof and "event" in request and "contract" in request and not result.get("schema_drift"):
                    command_revision = result.get("revision")
                if result["decision"] == "pass":
                    code = 204
            except Exception:
                # Unavailable guard, wrong credentials and malformed contexts all veto the request.
                pass
            self.send_response(code)
            if type(command_revision) is int and command_revision > 0:
                self.send_header("X-DI-Revision", str(command_revision))
                self.send_header("X-DI-Command", mac(signing, ["command-v1", proof, code, command_revision]))
            if code == 204 and proof:
                self.send_header("X-DI-Proof", mac(signing, ["verdict-v1", proof, code]))
                revision = result.get("revision")
                if type(revision) is int and revision > 0 and request.get("operation") == "admitPod":
                    self.send_header("X-DI-Revision", str(revision))
                    self.send_header("X-DI-Release", mac(signing, ["release-v1", proof, code, revision]))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def atomic_write(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".control-", delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(tmp, path)
        finally:
            stream.close()
            tmp.unlink(missing_ok=True)


def snapshot(site):
    """Only verified, active local leases. Receipts do not erase an enforcement decision."""
    with site.store.atomic():
        site.sync()
        revision = site.active["revision"] if site.active else 0
        rows = site.store._all("SELECT id, target, kind, subject, until_ts FROM control_leases "
                               "WHERE revision=? AND until_ts>? ORDER BY id LIMIT 10001", (revision, site.clock()))
        require(len(rows) <= 10000, "export capacity exceeded")
        targets = site.cfg["targets"]
        return {"tenant": site.cfg["tenant"], "node": site.cfg["node"], "revision": revision,
                "scopes": {target: scope(target) for target in targets if target not in IMMUTABLE + RECOVERY
                           and not (getattr(site, "objects", None) and target in site.objects.actions)},
                "leases": [dict(r) for r in rows if r["target"] in targets]}


# OPA receives only canonical, already pseudonymised context from a trusted integration.
# Recovery is not delegated to OPA. An absent or unsupported claim never grants a pass.
REGO = b'''package dynamic_immunity
import rego.v1

default deny := true

matched if {
    some lease in data.di_site.leases
    lease.target == input.target
    lease.subject == input[lease.kind]
    lease.until_ts * 1000000000 > time.now_ns()
}

deny := false if {
    input.tenant == data.di_site.tenant
    input.node == data.di_site.node
    kind := data.di_site.scopes[input.target]
    regex.match("^[a-f0-9]{64}$", input[kind])
    not matched
}
'''


def opa(site, path):
    """Build a local OPA v1 bundle from an admitted release. No downloads or policy source from the bus."""
    current = snapshot(site)
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for filename, content in (("policy.rego", REGO), ("data.json", canonical({"di_site": current}))):
            member = tarfile.TarInfo(filename)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    atomic_write(path, output.getvalue())
    return {"revision": current["revision"], "leases": len(current["leases"]), "snapshot": digest(current)}


def context(site, request):
    require(request["target"] in site.cfg["targets"])
    return {"node": site.cfg["node"], "tenant": site.cfg["tenant"], "target": request["target"],
            **claims(site.cfg, request)}


def export_actions(site, path):
    """A local vendor bridge reconciles desired state. An empty set withdraws previous temporary restrictions."""
    with site.store.atomic():
        data = snapshot(site)
        data["sequence"] = site.store.get("control_sequence", 0) + 1
        site.store.put("control_sequence", data["sequence"])
    data["issued"] = int(site.clock())
    data["expires"] = data["issued"] + 30
    key = secret(site.cfg["bridge_env"])
    require(key != secret(site.cfg["identity_env"]) and all(key != secret(s["key_env"])
            for s in site.cfg.get("sources", {}).values()) and all(key != secret(k)
            for k in site.cfg.get("clients", {})), "use a dedicated bridge key")
    atomic_write(path, canonical({"data": data, "mac": mac(key, ["bridge-v1", data])}))
    return {"revision": data["revision"], "leases": len(data["leases"])}
