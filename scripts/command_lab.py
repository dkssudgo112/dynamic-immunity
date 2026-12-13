"""Exercise opt-in command inspection on disposable native services behind the session gateway."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import ssl
import tempfile
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch

import stream_lab as sql
import stream_tls_lab as cache
from database_lab import cluster
from extension_lab import deployment as reviewed, keys
from infrastructure_lab import environment
from managed_gate_lab import deployment
from mesh_lab import examples
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import command_guard, commands, service, stream_transport
from dynamic_immunity.control.command_wire import encode_redis
from dynamic_immunity.control.model import canonical, require


def panel(tag):
    """Independent synthetic adjudications. Neither the proxy nor traffic volume assigns labels."""
    rows = []
    for _ in range(4):
        for resource in ("orders", "finance"):
            for batch in ("one", "several"):
                actor = f"{tag}-{len(rows)}"
                at = 1700000000 + len(rows)
                event = {"time": at, "actor": actor, "event": "service.read", "resource": resource, "batch": batch}
                incident = resource == "finance" and batch == "several"
                rows.append({"id": actor, "actor": actor, "time": at, "event": event, "target": "service.read",
                             "label": "incident" if incident else "normal"})
    return rows


def received_eof(pair):
    try:
        return pair[1].read(1) == b""
    except (ConnectionError, ssl.SSLError):
        return True


def redis(root, binary):
    folder = root/"review"
    folder.mkdir(mode=0o700)
    spec = {"tenant": "lab", "system": "cache", "mode": "gate", "targets": ["service.read"],
            "format": "json", "fields": ["/resource", "/batch"]}
    key = secrets.token_hex(32)
    with ExitStack() as outer:
        outer.enter_context(patch.dict(os.environ, DI_PANEL_KEY=secrets.token_hex(32),
                                      DI_SITE_CLIENT=key, DI_COMMAND_POLICY=key))
        _, port, worker = outer.enter_context(reviewed(folder, keys(folder), "policy", spec, panel))
        policy = {"protocol": "redis", "mode": "gate", "reads_per_second": 100, "max_batch": 2,
                  "namespaces": {"orders": {"prefix": "ord:", "commands": ["GET", "SET", "MGET", "DEL"]},
                                 "finance": {"prefix": "fin:", "commands": ["GET", "MGET"]}},
                  "adapter": {"port": port, "system": "cache", "contract": worker.profile["contract"],
                              "key_env": "DI_COMMAND_POLICY", "targets": ["service.read"]}}
        db, conf, password, front, back = cache.prepare_redis(root)
        stack, _, poll, _, gate, _, _ = outer.enter_context(deployment(
            root, roles={"data": "service.access"}, active={"cache": "data"}, peers=[], follow_wall=True,
            sensor_fact="network.alert", targets=commands.operation_scope(policy), examples=examples,
            mesh=lambda path, _: cache.configure(path, front, back, inspection=policy)))
        proc = stack.enter_context(running(db, [binary, conf], environment(db)))
        wait_for(proc, lambda: (db/"cache.sock").is_socket())
        stack.enter_context(stream_transport.serving(gate, root))
        admin = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        admin.settimeout(3)
        admin.connect(str(db/"cache.sock"))
        reader = stack.enter_context(admin.makefile("rb"))
        admin.sendall(b"AUTH " + password.encode() + b"\r\nSET fin:x sample\r\n")
        require(reader.readline() == reader.readline() == b"+OK\r\n")

        def calls():
            admin.sendall(b"INFO commandstats\r\n")
            size = reader.readline()
            require(size.startswith(b"$") and 0 < int(size[1:]) < 65536)
            return reader.read(int(size[1:])+2)

        def session(user="east"):
            return cache.connect(stack, root, front, user, password)

        other = session("west")
        conn, response = session()
        value = b"private\x00\r\n"
        payload = encode_redis([b"SET", b"ord:101", value]) + b"GET ord:101\r\n"
        conn.sendall(payload[:12])
        conn.sendall(payload[12:])
        require(response.readline() == b"+OK\r\n" and response.readline() == b"$10\r\n")
        require(response.read(12) == value+b"\r\n")
        conn.sendall(b"GET fin:x\r\nMGET ord:1 ord:2\r\n")
        require(response.read(12) == b"$6\r\nsample\r\n" and response.read(14) == b"*2\r\n$-1\r\n$-1\r\n")
        require(b"cmdstat_mget:calls=1," in calls())
        for request in (b"MGET fin:x fin:y", b"MGET ord:1 ord:2 ord:3", b"DEL ord:101 fin:x"):
            pair = session()
            pair[0].sendall(request+b"\r\n")
            require(received_eof(pair))
        info = calls()
        require(b"cmdstat_mget:calls=1," in info and b"cmdstat_del:" not in info)
        admin.sendall(b"GET ord:101\r\nGET fin:x\r\n")
        require(reader.read(17) == b"$10\r\n"+value+b"\r\n" and reader.read(12) == b"$6\r\nsample\r\n")
        other[0].sendall(b"DEL ord:101\r\n")
        require(other[1].readline() == b":1\r\n")
        gate.refresh()
        report = poll()
        counts = report["systems"][0]["command_checks"]
        require(report["stream_command_gates"] == 1 and counts["denied"] == 3
                and counts["adapter_denied"] == 1 and not counts["adapter_errors"])
        samples = command_guard.samples(gate.site, "data", 20)
        require(len(samples) == counts["seen"] and all("label" not in row for row in samples))
        require(all(text not in canonical([report, samples]) for text in
                    (password.encode(), b"ord:101", b"fin:x", b"private\\u0000")))
        return {"native_mtls": True, "fragment_and_pipeline": True, "learned_denials": counts["adapter_denied"],
                "oversize_batches_blocked": 1, "mixed_namespace_deletes_blocked": 1,
                "blocked_commands_at_redis": 0, "inspected": counts["seen"], "other_principal_preserved": True}


SELECT = "SELECT amount FROM amounts WHERE id=1"
UPDATE = "UPDATE amounts SET amount=7 WHERE id=1"
PARAMETER = "SELECT amount FROM amounts WHERE id="


def policy_for(protocol):
    setup = [] if protocol == "postgresql" else [
        "SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'", "SET @@session.autocommit = ON"]
    prepared = PARAMETER + ("$1" if protocol == "postgresql" else "?")
    statements = {hashlib.sha256(text.encode()).hexdigest():
                  {"target": "service.admin" if text in setup else "service.read", "resource": "amounts", "units": 1}
                  for text in [SELECT, prepared, *setup]}
    return {"mode": "gate", "protocol": protocol, "statements": statements, "max_batch": 5, "reads_per_second": 3}


def databases(root, args):
    import mysql.connector
    import psycopg

    with ExitStack() as stack:
        pgport, pgadmin = stack.enter_context(cluster(root/"ledger", "postgresql", args, session_gateway=True))
        _, myadmin = stack.enter_context(cluster(root/"mysql", "mysql", args, session_gateway=True))
        pg = stack.enter_context(closing(pgadmin()))
        my = stack.enter_context(closing(myadmin()))
        pgpass, mypass = sql.provision(pg, True), sql.provision(my, False)
        # Grant the native privilege so a false positive cannot be masked by database authorization.
        sql.query(pg, "GRANT UPDATE ON amounts TO reader")
        sql.query(my, "GRANT UPDATE ON reports.amounts TO 'reader'@'localhost'")
        inspection = {"records": policy_for("postgresql"), "sales": policy_for("mysql")}
        scope = sorted({target for entry in inspection.values() for target in commands.operation_scope(entry)})
        front = available_port()
        local, _, poll, _, gate, _, _ = stack.enter_context(deployment(
            root, roles={"sales": "service.access", "records": "service.access"},
            active={"ledger": "records", "billing": "sales"}, peers=[], sensor_fact="network.alert",
            targets=scope, examples=examples, mesh=lambda path, _: sql.configure(path, front, pgport, inspection=inspection)))
        local.enter_context(stream_transport.serving(gate, root))
        for member, name in (("ledger", ".s.PGSQL.5432"), ("billing", "reader.sock")):
            profile = service.read(root/(member+".json"))
            local.enter_context(stream_transport.client(profile, root/"east", root/"east"/name))
        def pg_client():
            return local.enter_context(closing(psycopg.connect(host=str(root/"east"), port=5432, user="reader",
                password=pgpass, dbname="postgres", connect_timeout=4, autocommit=True)))

        def my_client():
            return local.enter_context(closing(mysql.connector.connect(user="reader", password=mypass, database="reports",
                unix_socket=str(root/"east"/"reader.sock"), connection_timeout=4, read_timeout=4, ssl_disabled=True,
                charset="utf8mb4", collation="utf8mb4_0900_ai_ci", autocommit=True, use_pure=True)))

        for connect, admin in ((pg_client, pg), (my_client, my)):
            connection = connect()
            require(sql.query(connection, SELECT) == [(42,)])
            cur = connection.cursor(**({} if admin is pg else {"prepared": True}))
            for number in (1, 2):
                cur.execute(PARAMETER+"%s", (number,), **({"prepare": True} if admin is pg else {}))
                require(cur.fetchall() == ([(42,)] if number == 1 else []))
            # The policy clock is held still. The same prepared statement must now hit the limit.
            try:
                cur.execute(PARAMETER+"%s", (1,), **({"prepare": True} if admin is pg else {}))
                cur.fetchall()
            except (psycopg.OperationalError, mysql.connector.Error):
                pass
            else:
                raise RuntimeError("prepared execution escaped the read budget")
            another = connect()
            try:
                sql.query(another, UPDATE)
            except (psycopg.OperationalError, mysql.connector.Error):
                pass
            else:
                raise RuntimeError("unapproved statement reached the server")
            require(sql.query(admin, SELECT) == [(42,)])
        gate.refresh()
        report = poll()
        require(report["stream_command_gates"] == 2)
        result = {}
        for entry in report["systems"]:
            stats = entry["command_checks"]
            require(stats["denied"] == 2 and stats["unknown"] == stats["burst"] == 1 and not stats["invalid_frames"])
            samples = command_guard.samples(gate.site, entry["channel"], 20)
            executions = [row["event"] for row in samples if row["event"]["verb"] == "EXECUTE"]
            require([op["pace"] for op in executions] == ["typical", "typical", "limit"])
            require(all(raw not in canonical([report, samples]) for raw in (pgpass.encode(), mypass.encode(),
                    SELECT.encode(), UPDATE.encode(), PARAMETER.encode())))
            result[stats["protocol"]] = {"inspected": stats["seen"], "prepared_reads": 2, "prepared_reads_blocked": 1,
                                         "blocked_updates": 1, "row_unchanged": True}
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--redis", type=Path)
    parser.add_argument("--postgres-bin", type=Path)
    parser.add_argument("--mysql-base", type=Path)
    parser.add_argument("--mysql-libs", type=Path)
    opts = parser.parse_args()
    require(os.name == "posix" and os.geteuid() != 0 and (opts.redis or opts.postgres_bin))
    require(bool(opts.postgres_bin) == bool(opts.mysql_base))
    os.umask(0o077)
    results = {"scope": "Disposable native servers, synthetic data, review labels, approvals and soak clock"}
    if opts.redis:
        with tempfile.TemporaryDirectory() as tmp:
            results["redis"] = redis(Path(tmp).resolve(), opts.redis)
    if opts.postgres_bin:
        with tempfile.TemporaryDirectory() as tmp:
            results.update(databases(Path(tmp).resolve(), opts))
    print(json.dumps(results, indent=2, sort_keys=True))
