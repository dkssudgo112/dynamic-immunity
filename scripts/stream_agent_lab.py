"""Launch the real policy service and two CLI clients. Use isolated, credentialed databases only."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

import mysql.connector
import psycopg
from database_lab import cluster
from infrastructure_lab import environment
from managed_gate_lab import deployment, issue
from mesh_lab import CLIENTS, HOST, SUFFIX, examples
from stream_lab import configure, denied, elapsed_until, provision, query, roster, timed
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control import service
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.onboarding import catalogs, stream_access


@contextmanager
def process(root, name, args, keys=()):
    env = dict(environment(root), PYTHONPATH=str(Path(config.__file__).resolve().parents[1]))
    env.update({k: os.environ[k] for k in keys})
    with (root/(name+".log")).open("ab") as output:
        child = subprocess.Popen([sys.executable, "-B", "-s", "-m", "dynamic_immunity", *args],
                                 cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
            if sys.exc_info()[0] is None:
                require(child.returncode == 0, "local CLI process did not exit cleanly")


def site(root, gate):
    home = root/"local"
    config.init_home(home)
    with closing(sqlite3.connect(home/"immunity.db")) as store:
        gate.site.store.conn.backup(store)
    cfg = service.read(root/"office.json")
    cfg["probe_path"] = str(root/"checks.json")
    (root/"checks.json").write_bytes(canonical(examples("health")))
    settings = root/"service.json"
    settings.write_bytes(canonical(cfg))
    keys = [cfg["identity_env"], *cfg["fleet_gate"]["credentials"].values(),
            *(v["key_env"] for v in cfg["sources"].values())]
    return lambda: process(root, "site", ["--home", home, "control", "--config", settings,
                                            "fleet-serve", "--interval", "0.25"], keys)


def agent(root, user):
    profile = root/(user+".json")
    folder = root/user/"endpoints"
    folder.mkdir(mode=0o700)
    return process(root, user, ["onboard", "stream-agent", profile, folder, "--tls-dir", root/user,
                                "--sha256", digest(service.read(profile)), "--interval", "1"])


def refused_generation(root, port, ref):
    ctx = ssl.create_default_context(cafile=str(root/"ca.pem"))
    ctx.load_cert_chain(root/"east.pem", root/"east.key")
    ctx.set_alpn_protocols([stream_access.SESSION_PROTOCOL])
    with (socket.create_connection((HOST, port), timeout=4) as sock,
          ctx.wrap_socket(sock, server_hostname="billing."+SUFFIX) as channel):
        require(channel.selected_alpn_protocol() == stream_access.SESSION_PROTOCOL)
        channel.sendall(ref.encode("ascii"))
        try:
            require(channel.recv(32) == b"", "obsolete client profile reached the new server")
        except (ssl.SSLError, ConnectionError):
            pass


def exercise(root, args):
    with ExitStack() as stack:
        pgport, pgadmin = stack.enter_context(cluster(root/"ledger", "postgresql", args, session_gateway=True))
        _, myadmin = stack.enter_context(cluster(root/"mysql", "mysql", args, session_gateway=True))
        postgres = stack.enter_context(closing(pgadmin()))
        mysql_db = stack.enter_context(closing(myadmin()))
        pgpass, mypass = provision(postgres, True), provision(mysql_db, False)
        port = available_port()
        with deployment(root, roles={"sales": "service.access", "records": "service.access"},
                        active={"ledger": "records"}, peers=[], sensor_fact="network.alert",
                        targets=["service.access"], examples=examples, follow_wall=True, listen=False,
                        mesh=lambda path, _: configure(path, port, pgport, publish=True)) as trial:
            local, _, poll, app, gate, clock, _ = trial
            launch = site(root, gate)
            east, west = (root/user/"endpoints" for user in ("east", "west"))
            pgpath = east/"ledger/.s.PGSQL.5432"
            epath, wpath = east/"billing.sock", west/"billing.sock"

            def mysql_connection(path):
                return local.enter_context(closing(mysql.connector.connect(user="reader", password=mypass,
                    database="reports", unix_socket=str(path), connection_timeout=4, read_timeout=4, autocommit=True,
                    use_pure=True)))

            def pg_connection():
                return local.enter_context(closing(psycopg.connect(host=str(east/"ledger"), port=5432,
                    user="reader", password=pgpass, dbname="postgres", connect_timeout=4, autocommit=True)))

            def counter():
                return int(query(mysql_db, "SHOW GLOBAL STATUS LIKE 'Connections'")[0][1])

            with ExitStack() as agents:
                with launch():
                    children = [agents.enter_context(agent(root, actor)) for actor in ("east", "west")]
                    elapsed_until(pgpath.is_socket, timeout=9)
                    with socket.socket() as second:
                        second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        try:
                            second.bind((HOST, port))
                            second.listen(1)
                        except OSError:
                            pass
                        else:
                            raise RuntimeError("duplicate listener accepted")
                    require(not epath.exists() and not list(west.iterdir()))
                    require(not query(postgres, "SELECT pid FROM pg_stat_activity WHERE usename='reader'"))
                    require(poll()["stream_checked"] == 0)
                    initial = counter()
                    roster(root, billing="one")
                    poll()
                    enrolled_ms = elapsed_until(lambda: epath.is_socket() and wpath.is_socket())
                    require(not (west/"ledger").exists() and pgpath.is_socket() and counter() == initial)
                    issue(root, "unlisted", "other."+CLIENTS)
                    denied(root, port, "unlisted")
                    require(counter() == initial)
                    p, a, b = pg_connection(), mysql_connection(epath), mysql_connection(wpath)
                    for db in (p, a, b):
                        timed(db, 2)
                    alias = catalogs.identifier("lab", "branch", ["billing"])
                    old_ref = service.read(gate.roster)["payload"]["members"][alias][1]
                    old_sockets = [f.stat().st_ctime_ns for f in (epath, wpath)]
                    roster(root, billing="two")
                    poll()
                    # Allow the new incarnation to become eligible even if the client missed the empty snapshot.
                    time.sleep(1.1)
                    require(poll()["stream_opened"] <= 1)
                    initial = counter()
                    refused_generation(root, port, old_ref)
                    require(counter() == initial)
                    elapsed_until(lambda: all(f.is_socket() and f.stat().st_ctime_ns != previous
                                              for f, previous in zip((epath, wpath), old_sockets)))
                    first, second = mysql_connection(epath), mysql_connection(wpath)
                    timed(first, 2)
                    timed(second, 2)
                    require(app("review", "sales").signal("billing", {"event": "alert", "actor": "east."+CLIENTS,
                                                                   "time": int(clock())})["accepted"] == 1)
                    revoked_ms = elapsed_until(lambda: not epath.exists())
                    require(wpath.is_socket() and pgpath.is_socket())
                    timed(second, 1)
                    timed(p, 1)
                    roster(root, billing="two", ledger=False)
                    poll()
                    removed_ms = elapsed_until(lambda: not pgpath.exists() and not (east/"ledger").exists())
                    require(wpath.is_socket())
                    timed(second, 1)
                outage_ms = elapsed_until(lambda: not list(east.iterdir()) and not list(west.iterdir()))
                poll()
                with launch():
                    restored_ms = elapsed_until(wpath.is_socket, timeout=8)
                    require(not epath.exists())
                    timed(mysql_connection(wpath), 1)
                    require(all(proc.poll() is None for proc in children))
                    elapsed_until(lambda: service.read(gate.receipts)["payload"]["stream_backends"].get(alias))
                    state = poll()
                    require(state["stream_checked"] == state["stream_opened"] == 1)
                    public = gate.receipts.read_bytes() + canonical(state) + (root/"observer/connections/central.jsonl").read_bytes()
                    for field in (pgpass, mypass, "billing", "ledger", CLIENTS, SUFFIX):
                        require(field.encode() not in public)
            require(not list(east.iterdir()) and not list(west.iterdir()))
            return {"scope": "CLI fleet-serve and two independent stream-agent processes, real MySQL and PostgreSQL",
                    "simulated": "isolated CSV directory, sensor alert, approvals and initial pilot clock",
                    "initial_sockets": 1, "after_join": 3, "after_risk": 2, "after_removal": 1,
                    "published_on_client_without_restart_ms": enrolled_ms, "risk_path_removed_ms": revoked_ms,
                    "removed_path_ms": removed_ms, "outage_paths_removed_ms": outage_ms,
                    "recovered_after_site_restart_ms": restored_ms, "readers_isolated": True,
                    "stale_generation_rejected": True, "directory_induced_database_connections": 0,
                    "original_clients_survived_site_restart": True, "private_socket_cleanup": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--mysql-base", type=Path, required=True)
    parser.add_argument("--mysql-libs", type=Path)
    opts = parser.parse_args()
    require(os.name == "posix" and os.geteuid() != 0)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(exercise(Path(temp).resolve(), opts), indent=2, sort_keys=True))
