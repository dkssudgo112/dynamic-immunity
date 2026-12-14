"""Disposable, loopback-only probes for native cache operations and response withholding."""
from __future__ import annotations

import hashlib
import secrets
import socket

import stream_lab as sql
from infrastructure_lab import environment
from managed_gate_lab import deployment
from mesh_lab import CLIENTS, HOST, channel, examples
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import commands, service, stream_transport
from dynamic_immunity.control.cache_wire import encode_redis
from dynamic_immunity.control.direct import Direct
from dynamic_immunity.control.model import require

SCRIPT = b"return redis.call('SET',KEYS[1],ARGV[1])"
REQUESTS = {"max_bytes": 4096, "deny_contains": ["restricted-input"]}
RESPONSES = {"max_items": 10, "max_bytes": 4096, "deny_contains": ["restricted-sample"]}


def script_rules():
    return {hashlib.sha256(SCRIPT).hexdigest(): {
        "namespace": "orders", "keys": 1, "target": "service.write",
        "parameters": [{"kind": "text", "prefix": "ok-", "max_bytes": 16}]}}


def direct_acl(policy, stack, db, admin, reader):
    """No session gateway on this socket. Native ACLs are applied only inside this fresh test server."""
    proposal = commands.acl_preview(policy, "reports")
    password = secrets.token_hex(24).encode()
    admin.sendall(b"ACL SETUSER " + proposal["acl"].encode()[5:] + b" on >" + password + b"\r\n")
    require(reader.readline() == b"+OK\r\n")
    direct = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    direct.settimeout(3)
    direct.connect(str(db/"cache.sock"))
    reply = stack.enter_context(direct.makefile("rb"))
    direct.sendall(b"AUTH reports " + password + b"\r\nGET fin:x\r\nSET fin:x invalid\r\nGET outside\r\n")
    require(reply.readline() == b"+OK\r\n" and reply.read(12) == b"$6\r\nsample\r\n")
    require(reply.readline().startswith(b"-NOPERM") and reply.readline().startswith(b"-NOPERM"))
    admin.sendall(b"GET fin:x\r\n")
    require(reader.read(12) == b"$6\r\nsample\r\n")
    return password


def exercise(session, eof, admin, reader):
    conn, reply = session()
    conn.sendall(b"MULTI\r\nSET ord:a one\r\nGET ord:a\r\nEXEC\r\n")
    expected = b"+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n+OK\r\n$3\r\none\r\n"
    require(reply.read(len(expected)) == expected)
    conn.sendall(b"MULTI\r\nSET ord:a two\r\nDISCARD\r\n")
    require(reply.read(19) == b"+OK\r\n+QUEUED\r\n+OK\r\n")
    mixed = session()
    mixed[0].sendall(b"MULTI\r\nSET ord:a two\r\n")
    require(mixed[1].read(14) == b"+OK\r\n+QUEUED\r\n")
    mixed[0].sendall(b"GET fin:x\r\nEXEC\r\n")
    require(eof(mixed))
    admin.sendall(b"GET ord:a\r\n")
    require(reader.read(9) == b"$3\r\none\r\n")

    # The wire ID is SHA-1. The policy contains only the SHA-256 digest of the reviewed body.
    handle = hashlib.sha1(SCRIPT, usedforsecurity=False).hexdigest().encode()
    conn.sendall(encode_redis([b"SCRIPT", b"LOAD", SCRIPT]))
    require(reply.read(47) == b"$40\r\n" + handle + b"\r\n")
    for verb, script in ((b"EVALSHA", handle), (b"EVAL", SCRIPT)):
        conn.sendall(encode_redis([verb, script, b"1", b"ord:a", b"ok-write"]))
        require(reply.readline() == b"+OK\r\n")
    for args in ([b"EVAL", SCRIPT, b"1", b"fin:x", b"ok-other"],
                 [b"EVAL", SCRIPT, b"1", b"ord:a", b"outside"],
                 [b"EVAL", SCRIPT+b" ", b"1", b"ord:a", b"ok-other"],
                 [b"EVALSHA", handle, b"1", b"ord:a", b"ok-other"]):
        blocked = session()
        blocked[0].sendall(encode_redis(args))
        require(eof(blocked))
    rejected = session()
    rejected[0].sendall(b"SET ord:a restricted-input\r\n")
    require(eof(rejected))
    # A restricted result in the second operation must stop EXEC before the first mutation.
    rejected = session()
    rejected[0].sendall(b"MULTI\r\nSET ord:a restricted-sample\r\nGET ord:a\r\n")
    expected = b"+OK\r\n+QUEUED\r\n+QUEUED\r\n"
    require(rejected[1].read(len(expected)) == expected)
    rejected[0].sendall(b"EXEC\r\n")
    require(eof(rejected))
    admin.sendall(b"GET ord:a\r\nGET fin:x\r\nSET ord:hidden restricted-sample\r\n")
    require(reader.read(14) == b"$8\r\nok-write\r\n" and reader.read(12) == b"$6\r\nsample\r\n")
    require(reader.readline() == b"+OK\r\n")
    conn.sendall(b"MGET ord:a ord:hidden\r\n")
    require(eof((conn, reply)), "a partial cache response was delivered")


def memcached(root, server, eof, *, driver=False):
    db = root/"cache"
    db.mkdir(mode=0o700)
    front = available_port()
    policy = {"protocol": "memcached", "mode": "gate", "max_batch": 2, "reads_per_second": 100,
              "requests": REQUESTS, "protect_writes": True,
              "responses": dict(RESPONSES, deny_contains=["restricted-sample", "DELETED"]), "namespaces": {"orders": {
                  "prefix": "ord:", "commands": ["GET", "GETS", "SET", "DELETE"]}}}

    def configure(path, _):
        sql.identities(path)
        plan = {"listen": HOST, "port": front, "clients": {"data": CLIENTS},
                "channels": {"data": {"socket_dir": str(db)}}, "inspection": {"data": policy}}
        (path/"items.csv").write_text("id,role,created\ncache,app,one\n")
        _, manifest = sql.directory(path, plan, "--role", "app=data")
        return service.read(manifest)["catalogs"][0]

    with deployment(root, roles={"data": "service.access"}, active={"cache": "data"}, peers=[],
                    sensor_fact="network.alert", targets=commands.operation_scope(policy),
                    examples=examples, mesh=configure) as trial:
        stack, _, poll, _, gate, _, _ = trial
        sock = db/"cache.sock"
        proc = stack.enter_context(running(db, [server, "-s", sock, "-a", "700", "-U", "0"], environment(db)))
        wait_for(proc, sock.is_socket)
        stack.enter_context(stream_transport.serving(gate, root))

        def session():
            conn = stack.enter_context(channel(root, {"cache": {"port": front}}, "cache", "east"))
            return conn, stack.enter_context(conn.makefile("rb"))

        conn, reader = session()
        conn.sendall(b"set ord:a 0 0 3\r\none\r\nget ord:a\r\n")
        expected = b"STORED\r\nVALUE ord:a 0 3\r\none\r\nEND\r\n"
        require(reader.read(len(expected)) == expected)
        for request in (b"set out:a 0 0 3\r\ntwo\r\n", b"get ord:a out:a\r\n", b"get ord:a ord:b ord:c\r\n"):
            blocked = session()
            blocked[0].sendall(request)
            require(eof(blocked))
        for request in (b"set ord:a 0 0 16\r\nrestricted-input\r\n", b"delete ord:a\r\n"):
            blocked = session()
            blocked[0].sendall(request)
            require(eof(blocked))
        conn.sendall(b"set ord:hidden 0 0 17\r\nrestricted-sample\r\n")
        require(reader.readline() == b"STORED\r\n")
        conn.sendall(b"get ord:a ord:hidden\r\n")
        require(eof((conn, reader)))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as direct:
            direct.settimeout(3)
            direct.connect(str(sock))
            direct.sendall(b"get out:a ord:a\r\n")
            with direct.makefile("rb") as response:
                verified = b"VALUE ord:a 0 3\r\none\r\nEND\r\n"
                require(response.read(len(verified)) == verified)
        if driver:
            from pymemcache.client.base import Client
            client = Client(str(sock), timeout=3, connect_timeout=3, default_noreply=False)
            stack.callback(client.close)
            app = Direct(client, policy, tenant="lab", actor="reports")
            require(app.command("GET", "ord:a") == b"one")
            for key in ("outside", "ord:hidden"):
                try:
                    app.command("GET", key)
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("an unapproved response reached the app")
            require(app.status()["denied"] == app.status()["response_denied"] == 1)
        gate.refresh()
        report = poll()
        checks = report["systems"][0]["command_checks"]
        require(checks["denied"] == 5 and checks["response_denied"] == 1 and not checks["invalid_frames"])
        require(checks["input_rejected"] == checks["preflight_rejected"] == 1)
        return {"write_prevented": True, "input_rejected": 1, "inspected": checks["seen"], "rejected": checks["denied"], "response_withheld": 1,
                "unapproved_key_absent": True, "direct_app_checked": driver}
