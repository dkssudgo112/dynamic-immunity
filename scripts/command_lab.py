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

import cache_command_lab as probes
import stream_lab as sql
import stream_tls_lab as cache
from database_lab import cluster
from extension_lab import deployment as reviewed, keys
from infrastructure_lab import environment
from managed_gate_lab import deployment
from mesh_lab import examples
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import command_guard, commands, service, stream_transport
from dynamic_immunity.control.cache_wire import encode_redis
from dynamic_immunity.control.direct import Direct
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


def redis(root, binary, protocol="redis", *, driver=False):
    folder = root/"review"
    folder.mkdir(mode=0o700)
    spec = {"tenant": "lab", "system": "cache", "mode": "gate", "targets": ["service.read"],
            "format": "json", "fields": ["/resource", "/batch"]}
    key = secrets.token_hex(32)
    with ExitStack() as outer:
        outer.enter_context(patch.dict(os.environ, DI_PANEL_KEY=secrets.token_hex(32),
                                      DI_SITE_CLIENT=key, DI_COMMAND_POLICY=key))
        _, port, worker = outer.enter_context(reviewed(folder, keys(folder), "policy", spec, panel))
        policy = {"protocol": protocol, "mode": "gate", "reads_per_second": 100, "max_batch": 2,
                  "requests": probes.REQUESTS, "protect_writes": True,
                  "scripts": probes.script_rules(), "responses": probes.RESPONSES, "max_transaction": 2,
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
        credential = probes.direct_acl(policy, stack, db, admin, reader)
        probes.exercise(session, received_eof, admin, reader)
        snapshot = commands.cache_stats(policy, calls())
        require(snapshot["commands"]["EXEC"]["calls"] == 1 and snapshot["verified_operations"] == 0)
        if driver:
            from redis import Redis
            db_client = stack.enter_context(Redis(unix_socket_path=str(db/"cache.sock"), username="reports",
                                                  password=credential, socket_timeout=3, protocol=2))
            app = Direct(db_client, policy, tenant="lab", actor="orders")
            require(app.command("GET", "ord:a") == b"ok-write")
            for key in ("outside", "ord:hidden"):
                try:
                    app.command("GET", key)
                except PermissionError:
                    pass
                else:
                    raise RuntimeError("an unapproved native result reached the app")
            require(app.status()["denied"] == app.status()["response_denied"] == 1)
        gate.refresh()
        report = poll()
        counts = report["systems"][0]["command_checks"]
        require(report["stream_command_gates"] == 1 and counts["denied"] == 10
                and counts["adapter_denied"] == 1 and not counts["adapter_errors"])
        require(counts["response_denied"] == counts["transaction_rejected"] == counts["parameter_rejected"] == 1)
        require(counts["input_rejected"] == counts["preflight_rejected"] == 1 and counts["script_rejected"] == 3)
        require(not counts["invalid_frames"])
        samples = command_guard.samples(gate.site, "data", 64)
        require(len(samples) == counts["seen"] and all("label" not in row for row in samples))
        require(all(text not in canonical([report, samples]) for text in
                    (password.encode(), b"ord:101", b"fin:x", b"private\\u0000", probes.SCRIPT, b"restricted-sample")))
        return {"native_mtls": True, "direct_app_checked": driver, "fragment_and_pipeline": True, "learned_denials": counts["adapter_denied"],
                "oversize_batches_blocked": 1, "mixed_namespace_deletes_blocked": 1,
                "native_acl_without_gateway": True, "native_stats": True, "response_withheld": 1, "transaction_discarded": True,
                "input_rejected": 1, "protected_exec_withheld": True,
                "lua_rejected": 4, "mixed_transaction_rejected": 1, "eval_and_evalsha": True,
                "blocked_commands_applied": 0, "inspected": counts["seen"], "other_principal_preserved": True}


SELECT = "SELECT amount FROM amounts WHERE id=1"
UPDATE = "UPDATE amounts SET amount=7 WHERE id=1"
PARAMETER = "SELECT amount FROM amounts WHERE id="
PRIVATE = "SELECT 'visible' AS label UNION ALL SELECT 'restricted-sample'"
CHANGE = "UPDATE amounts SET amount="
ONE = CHANGE+"amount+1 WHERE id=1"
BOTH = CHANGE+"amount+1"
RETURNING = CHANGE+"amount+1 WHERE id=1 RETURNING 'restricted-sample'"
BEGIN = "START TRANSACTION"


def policy_for(protocol):
    setup = ["DEALLOCATE ALL"] if protocol == "postgresql" else [
        "SET NAMES 'utf8mb4' COLLATE 'utf8mb4_0900_ai_ci'", "SET @@session.autocommit = ON"]
    prepared = PARAMETER + ("$1" if protocol == "postgresql" else "?")
    statements = {hashlib.sha256(text.encode()).hexdigest():
                  {"target": "service.admin" if text in setup else "service.read", "resource": "amounts", "units": 1}
                  for text in [SELECT, prepared, *setup]}
    statements[hashlib.sha256(prepared.encode()).hexdigest()]["parameters"] = [{"kind": "integer", "min": 1, "max": 2}]
    update = CHANGE + ("$1" if protocol == "postgresql" else "?") + " WHERE id=1"
    statements[hashlib.sha256(update.encode()).hexdigest()] = {
        "resource": "amounts", "target": "service.write", "units": 1,
        "parameters": [{"kind": "integer", "min": 1, "max": 100}]}
    statements[hashlib.sha256(PRIVATE.encode()).hexdigest()] = {
        "resource": "labels", "target": "service.read", "units": 1}
    for text in (BEGIN, "COMMIT", "ROLLBACK", ONE, BOTH, RETURNING):
        statements[hashlib.sha256(text.encode()).hexdigest()] = {
            "target": "service.write", "units": 1, "resource": "amounts"}
    return {"mode": "gate", "protocol": protocol, "protect_writes": True,
            "max_affected_rows": 1, "statements": statements, "max_batch": 5, "reads_per_second": 3,
            "responses": {"max_bytes": 4096, "max_items": 10, "deny_contains": ["restricted-sample"]}}


def direct_sql(db, admin, protocol):
    statement = PARAMETER + "%s"
    key = hashlib.sha256(statement.encode()).hexdigest()
    policy = policy_for(protocol)
    policy["statements"][key] = {"resource": "amounts", "target": "service.read", "units": 1,
                                 "parameters": [{"kind": "integer", "min": 1, "max": 2}]}
    app = Direct(db, policy, tenant="lab", actor="reports")
    require(app.query(statement, (1,)) == [(42,)])
    for text, params in ((statement, (3,)), (PRIVATE, ())):
        try:
            app.query(text, params)
        except PermissionError:
            pass
        else:
            raise RuntimeError("native query was not contained")
    require(app.status()["denied"] == app.status()["response_denied"] == 1)
    require(app.query(statement, (1,)) == [(42,)])
    sql.query(admin, "INSERT INTO amounts VALUES (3, 12)")
    try:
        app.query(BOTH)
    except PermissionError:
        require(app.status()["rolled_back"] == 2)
    else:
        raise RuntimeError("the direct row limit did not stop the write")
    require(sql.query(admin, "SELECT amount FROM amounts ORDER BY id FOR UPDATE") == [(42,), (12,)])
    app.query(ONE)
    require(sql.query(admin, SELECT) == [(43,)])
    sql.query(admin, "UPDATE amounts SET amount=42 WHERE id=1")
    sql.query(admin, "DELETE FROM amounts WHERE id=3")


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
        with closing(psycopg.connect(host=str(root/"ledger"), port=pgport, user="reader", password=pgpass,
                                     dbname="postgres", connect_timeout=4)) as direct:
            direct_sql(direct, pg, "postgresql")
        with closing(mysql.connector.connect(user="reader", password=mypass, database="reports", use_pure=True,
                     unix_socket=str(root/"mysql"/"billing.sock"), connection_timeout=4, read_timeout=4)) as direct:
            direct_sql(direct, my, "mysql")
        inspection = {"records": policy_for("postgresql"), "sales": policy_for("mysql")}
        scope = sorted({target for entry in inspection.values() for target in commands.operation_scope(entry)})
        front = available_port()
        local, _, poll, _, gate, _, advance = stack.enter_context(deployment(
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
            advance(2)
            guarded = connect()
            cur = guarded.cursor(**({} if admin is pg else {"prepared": True}))
            try:
                cur.execute(CHANGE+"%s WHERE id=1", (101,), **({"prepare": True} if admin is pg else {}))
            except (psycopg.OperationalError, mysql.connector.Error):
                pass
            else:
                raise RuntimeError("out-of-range update reached the database")
            require(sql.query(admin, SELECT) == [(42,)])
            guarded = connect()
            cur = guarded.cursor()
            try:
                cur.execute(PRIVATE)
                cur.fetchone()
            except (psycopg.OperationalError, mysql.connector.Error):
                pass
            else:
                raise RuntimeError("released the first row of a restricted response")
            advance(2)
            sql.query(admin, "INSERT INTO amounts VALUES (2, 12)")
            check = "SELECT amount FROM amounts ORDER BY id FOR UPDATE"
            before = [(42,), (12,)]
            # The second connection takes a lock so an unfinished transaction cannot masquerade as a rollback.
            sql.query(admin, "SET lock_timeout = '3s'" if admin is pg else "SET SESSION innodb_lock_wait_timeout=3")
            for steps in ((ONE,), (BEGIN, BOTH), (BEGIN, ONE, PRIVATE), (BEGIN, ONE, ONE)):
                guarded = connect()
                for text in steps[:-1]:
                    sql.query(guarded, text)
                try:
                    sql.query(guarded, steps[-1])
                except (psycopg.OperationalError, mysql.connector.Error):
                    pass
                else:
                    raise RuntimeError("a protected write was released prematurely")
                require(sql.query(admin, check) == before)
            if admin is pg:
                guarded = connect()
                sql.query(guarded, BEGIN)
                try:
                    sql.query(guarded, RETURNING)
                except psycopg.OperationalError:
                    pass
                else:
                    raise RuntimeError("a restricted write response reached the client")
                require(sql.query(admin, check) == before)
            for finish in ("ROLLBACK", "COMMIT"):
                guarded = connect()
                sql.query(guarded, BEGIN)
                cur = guarded.cursor(**({} if admin is pg else {"prepared": True}))
                cur.execute(CHANGE+"%s WHERE id=1", (43,), **({"prepare": True} if admin is pg else {}))
                cur.close()
                sql.query(guarded, finish)
                expected = before if finish == "ROLLBACK" else [(43,), (12,)]
                require(sql.query(admin, check) == expected)
        gate.refresh()
        report = poll()
        require(report["stream_command_gates"] == 2)
        result = {}
        for entry in report["systems"]:
            stats = entry["command_checks"]
            require(stats["denied"] == 4 and stats["unknown"] == stats["burst"] == 1 and not stats["invalid_frames"])
            pg_result = stats["protocol"] == "postgresql"
            require(stats["response_denied"] == 4 + int(pg_result))
            require(stats["parameter_rejected"] == 1 and stats["parameter_checks"] == 6)
            require(stats["commit_prevented"] == 3 + int(pg_result) and stats["preflight_rejected"] == 1)
            samples = command_guard.samples(gate.site, entry["channel"], 100)
            executions = [row["event"] for row in samples if row["event"]["verb"] == "EXECUTE" and row["target"] == "service.read"]
            require([op["pace"] for op in executions] == ["typical", "typical", "limit"])
            require(all(raw not in canonical([report, samples]) for raw in (pgpass.encode(), mypass.encode(),
                    SELECT.encode(), UPDATE.encode(), PARAMETER.encode(), b"restricted-sample")))
            result[stats["protocol"]] = {"inspected": stats["seen"], "prepared_reads": 2, "prepared_reads_blocked": 1,
                                         "blocked_updates": 3, "approved_commit": True, "explicit_rollback": True,
                                         "direct_row_limit_rollback": True,
                                         "denied_transactions_unchanged": 3 + int(pg_result),
                                         "parameter_rejected": 1, "response_withheld": stats["response_denied"], "direct_app_checked": True}
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--redis", type=Path)
    parser.add_argument("--valkey", type=Path)
    parser.add_argument("--redis-driver", action="store_true", help="also exercise redis-py on a direct ACL account")
    parser.add_argument("--memcached", type=Path)
    parser.add_argument("--memcached-driver", action="store_true", help="also exercise pymemcache directly")
    parser.add_argument("--postgres-bin", type=Path)
    parser.add_argument("--mysql-base", type=Path)
    parser.add_argument("--mysql-libs", type=Path)
    opts = parser.parse_args()
    require(os.name == "posix" and os.geteuid() != 0 and (opts.redis or opts.valkey or opts.memcached or opts.postgres_bin))
    require(bool(opts.postgres_bin) == bool(opts.mysql_base))
    os.umask(0o077)
    results = {"scope": "Disposable native servers, synthetic data, review labels, approvals and soak clock"}
    if opts.redis:
        with tempfile.TemporaryDirectory() as tmp:
            results["redis"] = redis(Path(tmp).resolve(), opts.redis, driver=opts.redis_driver)
    if opts.valkey:
        with tempfile.TemporaryDirectory() as tmp:
            results["valkey"] = redis(Path(tmp).resolve(), opts.valkey, "valkey", driver=opts.redis_driver)
    if opts.memcached:
        with tempfile.TemporaryDirectory() as tmp:
            results["memcached"] = probes.memcached(Path(tmp).resolve(), opts.memcached, received_eof,
                                                     driver=opts.memcached_driver)
    if opts.postgres_bin:
        with tempfile.TemporaryDirectory() as tmp:
            results.update(databases(Path(tmp).resolve(), opts))
    print(json.dumps(results, indent=2, sort_keys=True))
