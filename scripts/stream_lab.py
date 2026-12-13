"""Exercise live PostgreSQL and server-first MySQL sessions over directory-bound mutual TLS on loopback."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import tempfile
import time
from contextlib import ExitStack, closing
from pathlib import Path
from statistics import median

from database_lab import cluster, command
from managed_gate_lab import deployment, issue
from mesh_lab import CLIENTS, HOST, SUFFIX, examples, service_cert
from vendor_lab import available_port

from dynamic_immunity.control import service, stream_transport
from dynamic_immunity.control.model import canonical, require


def query(connection, statement, params=()):
    with closing(connection.cursor()) as cursor:
        cursor.execute(statement, params)
        return cursor.fetchall() if cursor.description else []


def provision(db, postgres):
    password = secrets.token_hex(32)
    if postgres:
        from psycopg import sql
        query(db, sql.SQL("CREATE ROLE reader LOGIN PASSWORD {}").format(sql.Literal(password)))
    else:
        query(db, "CREATE DATABASE reports")
        query(db, "USE reports")
        query(db, "CREATE USER 'reader'@'localhost' IDENTIFIED BY %s", (password,))
    query(db, "CREATE TABLE amounts (id INTEGER PRIMARY KEY, amount INTEGER NOT NULL)")
    query(db, "INSERT INTO amounts VALUES (1, 42)")
    query(db, "GRANT SELECT ON amounts TO reader" if postgres else
          "GRANT SELECT ON reports.amounts TO 'reader'@'localhost'")
    return password


def roster(root, *, billing="", ledger=True):
    rows = "id,role,created\n"
    if ledger:
        rows += "ledger,reports,one\n"
    if billing:
        rows += f"billing,orders,{billing}\n"
    (root/"items.csv").write_text(rows)


def identities(root):
    tls = root/"stream-branch"
    tls.mkdir(mode=0o700)
    service_cert(root, "gateway", "*."+SUFFIX)
    for item in ("gateway.pem", "gateway.key"):
        shutil.copyfile(root/item, tls/item)
    (tls/"gateway.key").chmod(0o600)
    shutil.copyfile(root/"ca.pem", tls/"clients-ca.pem")
    for actor in ("east", "west", "outside"):
        issue(root, actor, actor+"."+("visitors.example.invalid" if actor == "outside" else CLIENTS))
        folder = root/actor
        folder.mkdir(mode=0o700)
        for ext in (".key", ".pem"):
            shutil.copyfile(root/(actor+ext), folder/("client"+ext))
        (folder/"client.key").chmod(0o600)
        shutil.copyfile(root/"ca.pem", folder/"gateway-ca.pem")
    return tls


def directory(root, plan, *roles):
    (root/"plan.json").write_bytes(canonical(plan))
    (root/"directory.json").write_bytes(canonical({"kind": "records", "key": "/id", "role": "/role",
                                                    "incarnation": "/created", "file": "items.csv"}))
    bundle = root/"config"
    setup = command("stream-config", "lab", "branch", bundle, "--node", "office", "--zone", "ingress",
                    "--roster", root/"directory.json", "--service-suffix", SUFFIX, "--plan", root/"plan.json",
                    *roles, "--share-attempts")
    require(not setup["active"])
    shutil.copyfile(root/"items.csv", bundle/"items.csv")
    manifest = bundle/"inventory.json"
    preview = command("stream-check", manifest)
    require(preview["stage"] == "ready" and preview["checks"] == 0 and preview["eligible"] == 1)
    return setup, manifest


def configure(root, port, pgport, *, publish=False, inspection=None):
    identities(root)
    plan = {"listen": HOST, "port": port, "clients": {"sales": CLIENTS, "records": CLIENTS},
            "channels": {"sales": {"socket_dir": str(root/"mysql")},
                         "records": {"postgres_dir": str(root), "port": pgport}}}
    if inspection:
        plan["inspection"] = inspection
    roster(root)
    readers = ["--reader", str(root/"east.pem")+"=sales,records",
               "--reader", str(root/"west.pem")+"=sales"] if publish else []
    setup, manifest = directory(root, plan, "--role", "orders=sales", "--role", "reports=records", *readers)
    if publish:
        for user in ("east", "west"):
            receipt = command("stream-agent-profile", manifest, root/(user+".pem"), root/(user+".json"),
                              "--sha256", setup["digest"], "--loopback")
            require(not receipt["active"] and setup["publishes_private_names"])
    for member in ("ledger", "billing"):
        report = command("stream-profile", manifest, member, root/(member+".json"), "--sha256", setup["digest"],
                         "--loopback")
        require(not report["active"])
    if inspection:
        roster(root, billing="first")
    return service.read(manifest)["catalogs"][0]


def denied(root, port, actor, alias="billing"):
    tls = ssl.create_default_context(cafile=str(root/"ca.pem"))
    if actor:
        tls.load_cert_chain(root/(actor+".pem"), root/(actor+".key"))
    with socket.create_connection((HOST, port), timeout=4) as connection:
        try:
            with tls.wrap_socket(connection, server_hostname=alias+"."+SUFFIX) as secure:
                require(secure.recv(32) == b"", "the refused request received a backend greeting")
        except (ssl.SSLError, ConnectionError):
            pass


def elapsed_until(probe, *, timeout=5):
    start = time.monotonic()
    while not probe():
        require(time.monotonic()-start < timeout, "session was not withdrawn in time")
        time.sleep(.02)
    return round((time.monotonic()-start)*1000, 3)


def timed(db, rounds):
    durations = []
    for _ in range(rounds):
        start = time.perf_counter_ns()
        require(query(db, "SELECT amount FROM amounts WHERE id=1") == [(42,)])
        durations.append((time.perf_counter_ns()-start)/1e6)
    return {"queries": rounds, "median_ms": round(median(durations), 3),
            "p95_ms": round(sorted(durations)[(95*rounds-1)//100], 3)}


def exercise(root, args):
    import mysql.connector
    import psycopg

    with ExitStack() as stack:
        pgport, pgadmin = stack.enter_context(cluster(root/"ledger", "postgresql", args, session_gateway=True))
        _, myadmin = stack.enter_context(cluster(root/"mysql", "mysql", args, session_gateway=True))
        pg = stack.enter_context(closing(pgadmin()))
        my = stack.enter_context(closing(myadmin()))
        pgpass, mypass = provision(pg, True), provision(my, False)
        port = available_port()
        with deployment(root, roles={"sales": "service.access", "records": "service.access"},
                        active={"ledger": "records"}, peers=[], sensor_fact="network.alert",
                        targets=["service.access"], examples=examples,
                        mesh=lambda path, _: configure(path, port, pgport)) as trial:
            local, _, poll, app, gate, clock, advance = trial
            local.enter_context(stream_transport.serving(gate, root))
            for member, user in (("ledger", "east"), ("billing", "east"), ("billing", "west")):
                path = root/user/(".s.PGSQL.5432" if member == "ledger" else "reader.sock")
                profile = service.read(root/(member+".json"))
                local.enter_context(stream_transport.client(profile, root/user, path))

            def pgclient():
                return local.enter_context(closing(psycopg.connect(host=str(root/"east"), port=5432,
                    user="reader", password=pgpass, dbname="postgres", connect_timeout=4, autocommit=True)))

            def myclient(user):
                return local.enter_context(closing(mysql.connector.connect(user="reader", password=mypass,
                    database="reports", unix_socket=str(root/user/"reader.sock"), connection_timeout=4,
                    read_timeout=4, autocommit=True, use_pure=True)))

            def connections():
                return int(query(my, "SHOW GLOBAL STATUS LIKE 'Connections'")[0][1])

            def mysql_closed(ids):
                return not set(ids).intersection(row[0] for row in query(my, "SHOW PROCESSLIST"))

            def pg_closed(pid):
                return not query(pg, "SELECT pid FROM pg_stat_activity WHERE pid=%s", (pid,))

            initial = connections()
            denied(root, port, "east")
            require(connections() == initial)
            p = pgclient()
            pid = query(p, "SELECT pg_backend_pid()")[0][0]
            roster(root, billing="first")
            require(gate.refresh()["checked"] == 1)
            joined = poll()
            require(joined["stream_listed"] == 2 and joined["stream_checked"] == 1)
            denied(root, port, "outside")
            denied(root, port, None)
            require(connections() == initial)
            east, idle, west = myclient("east"), myclient("east"), myclient("west")
            active_ids = [query(db, "SELECT CONNECTION_ID()")[0][0] for db in (east, idle, west)]
            require(len(set(active_ids)) == 3)
            for db in (p, east):
                try:
                    query(db, "UPDATE amounts SET amount=7 WHERE id=1")
                except psycopg.errors.InsufficientPrivilege:
                    require(db is p)
                except mysql.connector.Error as exc:
                    require(db is east and exc.errno == 1142)
                else:
                    raise RuntimeError("native database permission was lost")
            timings = {"postgresql": timed(p, args.rounds), "mysql": timed(east, args.rounds)}
            elapsed_until(lambda: gate.stream_stats.snapshot()["rechecks"] >= 4)
            require(gate.refresh()["checked"] == 2)
            before = poll()
            require(before["stream_checked"] == before["stream_opened"] == 2)
            require(before["stage"] == "connected" and before["guards"][0]["streams"]["active"] == 4)
            require(sum(r["gate"]["checks"] for r in before["systems"]) == 4)
            sensor = app("review", "sales")
            start = time.monotonic()
            require(sensor.signal("billing", {"event": "alert", "actor": "east."+CLIENTS,
                                             "time": int(clock())})["accepted"] == 1)
            ack_ms = round(1000*(time.monotonic()-start), 3)
            risk_ms = elapsed_until(lambda: mysql_closed(active_ids[:2]))
            require(not mysql_closed(active_ids[2:]))
            require(query(west, "SELECT CONNECTION_ID()")[0][0] == active_ids[2])
            require(query(p, "SELECT pg_backend_pid()")[0][0] == pid)
            initial = connections()
            denied(root, port, "east")
            require(initial == connections())
            require(gate.refresh()["checked"] == 2)
            observed = poll()
            require(sum(s["gate"]["denied"] for s in observed["systems"]) == 1)
            frames = (root/"observer/connections/central.jsonl").read_bytes()
            require(len(frames.splitlines()) == 3)
            public = frames + gate.receipts.read_bytes() + gate.roster.read_bytes() + canonical(observed)
            for value in (pgpass, mypass, CLIENTS, SUFFIX, "amounts", "billing", "ledger"):
                require(value.encode() not in public)
            roster(root, billing="second")
            poll()
            advance(1)
            poll()
            replacement_ms = elapsed_until(lambda: mysql_closed(active_ids[2:]))
            fresh = myclient("east")
            latest = query(fresh, "SELECT CONNECTION_ID()")[0][0]
            require(latest not in active_ids)
            roster(root, billing="second", ledger=False)
            require(len(poll()["removed"]) == 1)
            removal_ms = elapsed_until(lambda: pg_closed(pid))
            timed(fresh, 1)
            # Stop the policy worker independently of the I/O loop. Neither traffic nor an idle socket renews itself.
            with gate.lock:
                stalled_ms = elapsed_until(lambda: mysql_closed([latest]))
            require(gate.stream_stats.snapshot()["expired"] >= 1)
            require(gate.refresh()["stage"] == "ready")
            final = myclient("west")
            last_id = query(final, "SELECT CONNECTION_ID()")[0][0]
            advance(31)
            expiry_ms = elapsed_until(lambda: mysql_closed([last_id]))
            initial = connections()
            denied(root, port, "west")
            require(connections() == initial)
            stats = gate.stream_stats.snapshot()
            require(stats["active"] == 0 and stats["opened"] == 6 and stats["revoked"] >= 4)
            return {"scope": "Two local database servers, native clients via private Unix sockets and mutual TLS",
                    "simulated": "directory changes, independent risk event, approvals and policy clock",
                    "long_lived_queries": timings, "signal_ack_ms": ack_ms, "closed_at_database_ms": {
                        "risk_two_sessions_after_ack": risk_ms, "name_reused": replacement_ms, "removed": removal_ms,
                        "stalled_site": stalled_ms, "expired_directory": expiry_ms},
                    "same_user_other_service_preserved": True, "other_user_same_service_preserved": True,
                    "new_generation_admitted": True, "native_permissions_preserved": True,
                    "unauthorized_backend_opens": 0, "shared_access_samples": len(frames.splitlines()),
                    "site_counters": stats}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--mysql-base", type=Path, required=True)
    parser.add_argument("--mysql-libs", type=Path)
    parser.add_argument("--rounds", type=int, default=40)
    opts = parser.parse_args()
    require(1 <= opts.rounds <= 1000 and os.name == "posix" and os.geteuid() != 0)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder).resolve(), opts), indent=2, sort_keys=True))
