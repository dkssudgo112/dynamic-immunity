"""Disposable PostgreSQL and MySQL. Loopback TLS only, private bootstrap sockets, no installed services."""
from __future__ import annotations

import argparse
import io
import json
import os
import secrets
import signal
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from kubernetes_lab import certificates
from managed_gate_lab import DOMAIN, deployment, issue, panel
from vendor_lab import available_port

from dynamic_immunity.control.managed_client import Client
from dynamic_immunity.control.model import Refused, canonical, require
from dynamic_immunity.onboarding import cli, databases

HOST = "127.0.0.1"
CATALOG = "di_catalog"
READ = "SELECT amount FROM ledger WHERE id = %s"
WRITE = "UPDATE ledger SET amount = %s WHERE id = %s"
EXPORT = "SELECT id, amount FROM ledger ORDER BY id"
STATEMENTS = {READ: "database.read", WRITE: "database.write", EXPORT: "database.export"}


@contextmanager
def server(root, cmd, env, ready, *, postgres=False):
    with (root / "daemon.log").open("ab") as log:
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, cwd=root, stdout=log, stderr=log)
        try:
            for _ in range(400):
                if proc.poll() is not None:
                    raise RuntimeError("disposable server exited before startup")
                if ready():
                    break
                time.sleep(.1)
            else:
                raise TimeoutError("disposable server startup")
            yield
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT if postgres else signal.SIGTERM)
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


@contextmanager
def cluster(root, driver, args, *, session_gateway=False):
    root.mkdir(mode=0o700)
    certificates(root)
    (root / "server.key").chmod(0o600)
    port = available_port()
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C"}
    for key in ("PGSERVICE", "PGHOSTADDR", "PGSERVICEFILE", "PGSSLKEY", "PGSSLCERT", "PGPASSFILE",
                "PGREQUIREPEER", "PGLOADBALANCEHOSTS"):
        require(key not in os.environ, "run the lab with a clean database client environment")
    data, sock = root / "data", root / "s"
    if session_gateway:
        sock = root / "billing.sock"
    require(len(os.fsencode(sock)) <= 84, "use a short private TMPDIR for Unix sockets")
    kwargs = {"cwd": root, "env": env, "timeout": 100, "capture_output": True}
    if driver == "postgresql":
        import psycopg
        tools = args.postgres_bin.resolve(strict=True)
        auth = ["-A", "trust", "--auth-host=scram-sha-256"]
        credentials = {}
        if session_gateway:
            # Never expose a trust-authenticated Unix socket through a session gateway.
            credentials["password"] = secrets.token_hex(32)
            bootstrap = root/"bootstrap"
            bootstrap.write_text(credentials["password"]+"\n")
            bootstrap.chmod(0o600)
            auth = ["-A", "scram-sha-256", "--pwfile", bootstrap]
        subprocess.run([tools / "initdb", "-U", "postgres", *auth, "--encoding=UTF8", "-D", data],
                       check=True, **kwargs)
        if session_gateway:
            bootstrap.unlink()
        cmd = [tools / "postgres", "-D", data, "-k", root, "-h", HOST, "-p", str(port),
               "-c", "ssl=on", "-c", "ssl_cert_file=" + str(root / "server.pem"),
               "-c", "ssl_key_file=" + str(root / "server.key"), "-c", "log_statement=none"]
        def ready():
            return (root / (".s.PGSQL." + str(port))).exists() and \
                subprocess.run([tools / "pg_isready", "-h", root, "-p", str(port), "-U", "postgres"],
                               env=env, capture_output=True, timeout=5, check=False).returncode == 0
        def admin(database="postgres"):
            return psycopg.connect(host=str(root), port=port, user="postgres", dbname=database,
                                   sslmode="disable", autocommit=True, **credentials)
        with server(root, cmd, env, ready, postgres=True):
            yield port, admin
    else:
        import mysql.connector
        base = args.mysql_base.resolve(strict=True)
        if args.mysql_libs:
            env["DYLD_LIBRARY_PATH"] = str(args.mysql_libs.resolve(strict=True))
        binary = base / "bin/mysqld"
        if not binary.is_file():
            binary = base / "sbin/mysqld"
        cmd = [binary, "--no-defaults", "--basedir=" + str(base), "--datadir=" + str(data),
               "--pid-file=" + str(root / "pid"), "--socket=" + str(sock), "--secure-file-priv=NULL",
               "--local-infile=0", "--mysqlx=OFF", "--skip-log-bin", "--innodb-buffer-pool-size=32M"]
        subprocess.run([*cmd, "--initialize-insecure"], check=True, **kwargs)
        password = secrets.token_hex(32)
        def ready():
            if not sock.is_socket():
                return False
            try:
                with closing(admin()):
                    return True
            except mysql.connector.Error:
                return False
        def admin(database=None):
            return mysql.connector.connect(user="root", password=current, unix_socket=str(sock), use_pure=True,
                                           database=database, connection_timeout=2, autocommit=True)
        current = ""
        with (server(root, [*cmd, "--skip-networking"], env, ready),
              closing(admin()) as db, closing(db.cursor()) as cur):
            cur.execute("ALTER USER 'root'@'localhost' IDENTIFIED BY %s", (password,))
        current = password
        cmd += ["--require-secure-transport=ON", "--skip-name-resolve", "--bind-address=" + HOST,
                "--port=" + str(port), "--ssl-ca=" + str(root / "ca.pem"),
                "--ssl-cert=" + str(root / "server.pem"), "--ssl-key=" + str(root / "server.key")]
        with server(root, cmd, env, ready):
            yield port, admin


def query(admin, database, sql, params=None):
    with closing(admin(database)) as db, closing(db.cursor()) as cur:
        cur.execute(sql, params)
        return cur.fetchall() if cur.description else []


def setup(admin, driver, port):
    pg = driver == "postgresql"
    system = "postgres" if pg else None
    query(admin, system, "CREATE DATABASE di_catalog")
    query(admin, system, "CREATE DATABASE tenantXexcluded")
    for env in ("READER", "APP"):
        user, password = "di_" + env.lower(), secrets.token_hex(32)
        os.environ["DI_PRODUCT_" + env + "_USER"] = user
        os.environ["DI_PRODUCT_" + env + "_PASSWORD"] = password
        if pg:
            from psycopg import sql
            query(admin, system, sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(user), sql.Literal(password)))
        else:
            query(admin, system, "CREATE USER %s@'127.0.0.1' IDENTIFIED BY %s REQUIRE SSL", (user, password))
    if not pg:
        query(admin, system, "GRANT SHOW DATABASES ON *.* TO 'di_reader'@'127.0.0.1'")
        query(admin, system, "GRANT SELECT ON performance_schema.table_io_waits_summary_by_table "
              "TO 'di_reader'@'127.0.0.1'")
        query(admin, system, "GRANT SELECT ON performance_schema.setup_instruments TO 'di_reader'@'127.0.0.1'")
    for ddl in (
        ("CREATE TABLE di_directory (db_name VARCHAR(64) PRIMARY KEY, generation CHAR(32) UNIQUE NOT NULL, "
         "refreshed_at BIGINT NOT NULL, object_id BIGINT NOT NULL)"),
        ("CREATE TABLE di_events (db_name VARCHAR(64) NOT NULL, generation CHAR(32) NOT NULL, "
         "event_id VARCHAR(64) PRIMARY KEY, event_code VARCHAR(63) NOT NULL, occurred_at BIGINT NOT NULL, "
         "actor_id VARCHAR(128) NOT NULL)"),
    ):
        query(admin, CATALOG, ddl)
    if pg:
        query(admin, CATALOG, "GRANT SELECT ON di_directory, di_events TO di_reader")
    else:
        query(admin, CATALOG, "GRANT SELECT ON di_catalog.* TO 'di_reader'@'127.0.0.1'")
    return {"driver": driver, "host": HOST, "port": port, "catalog": CATALOG, "ca": "server-ca.pem",
            "username_env": "DI_PRODUCT_READER_USER", "key_env": "DI_PRODUCT_READER_PASSWORD",
            "prefix": "tenant_"}


def provision(admin, driver, db, generation, stamp):
    require(db in ("tenant_a", "tenant_b"))
    pg = driver == "postgresql"
    query(admin, "postgres" if pg else None, "CREATE DATABASE " + db)
    query(admin, db, "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amount INTEGER NOT NULL)")
    query(admin, db, "INSERT INTO ledger VALUES (1, 42)")
    if pg:
        query(admin, db, "GRANT SELECT, UPDATE ON ledger TO di_app")
        oid = query(admin, db, "SELECT oid::bigint FROM pg_database WHERE datname = %s", (db,))[0][0]
    else:
        query(admin, db, "GRANT SELECT, UPDATE ON " + db + ".ledger TO 'di_app'@'127.0.0.1'")
        oid = 0
    query(admin, CATALOG, "INSERT INTO di_directory VALUES (%s,%s,%s,%s)", (db, generation, stamp, oid))

def command(*argv):
    parser = argparse.ArgumentParser()
    cli.register(parser)
    out = io.StringIO()
    with redirect_stdout(out):
        code = cli.run(parser.parse_args(list(map(str, argv))))
    require(code == 0, "database setup or live check failed")
    return json.loads(out.getvalue())


def refused(work):
    try:
        work()
    except PermissionError:
        return
    raise AssertionError("an unapproved operation was allowed")


def trial(root, driver, version, scope, first, second, a, b, admin, roster, stamp, rounds):
    targets = sorted(set(STATEMENTS.values()))
    role = {"databases": "database.bulk"}
    with deployment(root, roles=role, active={first: "databases"}, peers=(first, second),
                    sensor_fact="network.alert", targets=targets, examples=panel, database_group=scope) as trial:
        stack, _, poll, app, gate, clock, _ = trial
        try:
            databases._snapshot(root, dict(roster, ca="ca.pem"), True, clock())
        except Refused:
            pass
        else:
            raise RuntimeError("database connection accepted an unrelated CA")
        current = "operator"

        def engine(db, generation, peer):
            settings = {"driver": driver, "host": HOST, "port": roster["port"], "database": db,
                        "generation": generation, "ca": "server-ca.pem", "username_env": "DI_PRODUCT_APP_USER",
                        "key_env": "DI_PRODUCT_APP_PASSWORD"}
            guarded = app(peer).sqlalchemy(root, settings, STATEMENTS, lambda: current)
            stack.callback(guarded.dispose)
            return guarded

        old = engine("tenant_a", a, first)
        wrong = engine("tenant_b", b, first)

        def read(db):
            with db.begin() as conn:
                return conn.exec_driver_sql(READ, (1,)).scalar_one()

        def write(db, value):
            with db.begin() as conn:
                conn.exec_driver_sql(WRITE, (value, 1))

        require(not app(second).permits("database.read", actor=current))
        require(read(old) == 42)
        provision(admin, driver, "tenant_b", b, stamp)
        joined = poll()
        require(joined["database_listed"] == 2 and joined["database_feeds"] == 2)
        require(not next(item for item in joined["systems"] if item["database"]["member"] == second).get("gate"))
        bindings = root / "applications"
        prepared = command("database-apps", root / "inventory.json", "branch", bindings, "--node", "office",
                           "--endpoint", app("review").origin.geturl(), "--dns-suffix", DOMAIN,
                           "--username-env", "DI_PRODUCT_APP_USER", "--key-env", "DI_PRODUCT_APP_PASSWORD")
        require(prepared["profiles"] == 2 and not prepared["active"] and not prepared["certificates_issued"])
        folder = bindings / second
        identity = json.loads((folder / "identity.json").read_bytes())
        require(identity["dns"] == second + ".branch." + DOMAIN)
        for dest, src in (("client.pem", second+".pem"), ("client.key", second+".key"),
                          ("site-ca.pem", "ca.pem"), ("database-ca.pem", "server-ca.pem")):
            (folder / dest).write_bytes((root / src).read_bytes())
        client = Client(folder, json.loads((folder / "client.json").read_bytes()))
        new = client.sqlalchemy(folder, json.loads((folder / "database.json").read_bytes()), STATEMENTS, lambda: current)
        stack.callback(new.dispose)
        require(read(new) == 42)
        refused(lambda: read(wrong))
        with new.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            refused(lambda: conn.exec_driver_sql(WRITE, (73, 1)))
        require(query(admin, "tenant_b", READ, (1,)) == [(42,)])
        with new.begin() as conn:
            conn.exec_driver_sql(WRITE, [(43, 1), (44, 1)])
            require(conn.exec_driver_sql(EXPORT).all() == [(1, 44)])
        require(read(new) == 44)
        with new.connect() as conn:
            refused(lambda: conn.exec_driver_sql("SELECT 1"))
        with new.connect() as conn:
            conn.exec_driver_sql(WRITE, (71, 1))
            current = "unrelated"
            refused(lambda: conn.exec_driver_sql(READ, (1,)))
        current = "operator"
        require(read(new) == 44)
        query(admin, CATALOG, "INSERT INTO di_events VALUES (%s,%s,%s,%s,%s,%s)",
              ("tenant_b", b, "case1", "alert", stamp, current))
        observed = poll()
        require(sum(item["emitted"] for item in observed["systems"]) == 1)
        require(sum(item["site_emitted"]["office"] for item in observed["systems"] if item["records"]) == 1)
        require(sum(item["emitted"] for item in poll()["systems"]) == 0)
        require(read(new) == 44)
        samples = []
        for _ in range(rounds):
            start = time.perf_counter_ns()
            require(read(new) == 44)
            samples.append((time.perf_counter_ns() - start) / 1e6)
        with new.connect() as conn, new.connect() as writer:
            require(conn.exec_driver_sql(READ, (1,)).scalar_one() == 44)
            writer.exec_driver_sql(WRITE, (99, 1))
            signal = {"event": "alert", "actor": current, "time": clock()}
            require(app("review").signal(second, signal)["accepted"] == 1)
            refused(lambda: conn.exec_driver_sql(READ, (1,)))
            refused(writer.commit)
        refused(lambda: write(new, 77))
        refused(lambda: read(new))
        require(query(admin, "tenant_b", READ, (1,)) == [(44,)])
        require(read(old) == 42)
        current = "unrelated"
        require(read(new) == 44)
        write(new, 52)
        require(query(admin, "tenant_b", READ, (1,)) == [(52,)])
        require(gate.refresh()["checked"] == 2)
        measured = poll()
        require(measured["stage"] == "connected" and measured["database_checked"] == 2)
        item = next(item for item in measured["systems"] if item["database"]["member"] == second)
        require(item["gate"]["denied"] == 4 and sorted(item["gate"]["targets"]) == targets)
        files = root / "observer/connections"
        public = canonical(measured) + b"".join(p.read_bytes() for p in files.iterdir())
        for word in ("tenant_b", "di_reader", "operator", "ledger", os.environ["DI_PRODUCT_APP_PASSWORD"],
                     os.environ[roster["key_env"]], b):
            require(word.encode() not in public)
        ca = root / "server-ca.pem"
        original = ca.read_bytes()
        ca.write_bytes((root / "ca.pem").read_bytes())
        try:
            failure = poll()
            require(failure["catalog_errors"] == 1 and failure["total"] == 2 and not failure["removed"])
            require(not failure["guards"][0]["eligible"] and not app(first).permits("database.read", actor=current))
        finally:
            ca.write_bytes(original)
        require(poll()["guards"][0]["eligible"] == 2 and read(old) == 42)
        # Revoke before retiring the old database. Only the two isolated servers created above are used.
        query(admin, CATALOG, "DELETE FROM di_directory WHERE db_name = %s", ("tenant_b",))
        require(poll()["stages"].get("awaiting_grant") == 1)
        refused(lambda: read(new))
        wrong.dispose()
        new.dispose()
        query(admin, CATALOG, "DROP DATABASE tenant_b")
        fresh = secrets.token_hex(16)
        provision(admin, driver, "tenant_b", fresh, stamp)
        replaced = poll()
        require(len(replaced["removed"]) == 1)
        require(all(item["records"] == 0 for item in replaced["systems"]))
        replacement = databases.member_id(roster, "tenant_b", fresh)
        row = next(item for item in replaced["systems"] if item["database"]["member"] == replacement)
        require("gate" not in row)
        refused(lambda: read(new))
        issue(root, replacement, replacement + ".branch." + DOMAIN)
        restored = engine("tenant_b", fresh, replacement)
        require(read(restored) == 42)
        require(read(old) == 42)
        query(admin, CATALOG, "DELETE FROM di_directory WHERE db_name = %s", ("tenant_a",))
        require(poll()["stages"].get("awaiting_grant") == 1)
        refused(lambda: read(old))
        query(admin, CATALOG, "UPDATE di_directory SET refreshed_at = %s", (clock() - 121,))
        require(poll()["stages"].get("database_stale") == 1)
        require(not gate.refresh()["members"])
    samples.sort()
    return {"driver": driver, "version": version, "scope": "loopback TLS, fixture identities, signals, approval and soak",
            "native_counter_advanced": True, "autocommit_refused": True, "catalog_outage_withdraws_guard": True,
            "physical_recreation": True, "new_certificate_admitted": True, "generated_profiles": 2,
            "prefix_matches": 1, "joined_live": True, "wrong_ca_rejected": True, "wrong_workload_rejected": True,
            "checked_members": 2, "targets": targets, "denied_at_policy": 4, "blocked_repeated_select": True,
            "rolled_back_pending_write": True, "unrelated_actor_write_confirmed": True,
            "other_database_read_confirmed": True, "generation_changed": True, "revocation_checked": True,
            "stale_feed_rejected": True, "sensitive_fields_in_report_or_exchange": False,
            "warm_read_ms": {"n": rounds, "median": round(samples[rounds // 2], 3),
                             "p95": round(samples[(rounds * 95 - 1) // 100], 3)}}


def exercise(folder, driver, args):
    root = folder / "policy"
    root.mkdir(mode=0o700)
    db_root = folder / "db"
    with cluster(db_root, driver, args) as (port, admin), patch.dict(os.environ):
        (root / "server-ca.pem").write_bytes((db_root / "ca.pem").read_bytes())
        version = query(admin, "postgres" if driver == "postgresql" else None, "SELECT VERSION()")[0][0].split()[0:2]
        roster = setup(admin, driver, port)
        stamp = int(time.time())
        a, b = secrets.token_hex(16), secrets.token_hex(16)
        provision(admin, driver, "tenant_a", a, stamp)
        opts = ["--driver", driver, "--host", HOST, "--port", port, "--catalog", CATALOG, "--ca", "server-ca.pem",
                "--prefix", "tenant_", "--username-env", roster["username_env"], "--key-env", roster["key_env"]]
        path = root / "preview.json"
        require(not command("database-config", "lab", "branch", path, *opts)["active"])
        preview = command("database-check", path)
        require(preview["listed"] == 1 and not preview["granted"] and not preview["checks"])
        metrics = root / "activity.json"
        command("database-config", "lab", "branch", metrics, *opts, "--activity")
        first_sample = command("database-check", metrics)
        require(first_sample["sampled"] == 1 and not first_sample["granted"])
        writes = first_sample["systems"][0]["activity"]["writes"]
        query(admin, "tenant_a", WRITE, (42, 1))
        for _ in range(12):
            current = command("database-check", metrics)
            if current["systems"][0]["activity"]["writes"] > writes:
                break
            time.sleep(.15)
        else:
            raise AssertionError("native counters did not advance")
        path = root / "guarded.json"
        command("database-config", "lab", "branch", path, *opts,
                "--channel", "databases", "--zone", "database", "--map", "alert=database.bulk")
        scope = json.loads(path.read_bytes())["catalogs"][0]
        first, second = databases.member_id(roster, "tenant_a", a), databases.member_id(roster, "tenant_b", b)
        preview = command("database-check", path)
        require(preview["granted"] == 1 and preview["systems"][0]["member"] == first)
        return trial(root, driver, version, scope, first, second, a, b, admin, roster, stamp, args.rounds)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--postgres-bin", type=Path)
    parser.add_argument("--mysql-base", type=Path)
    parser.add_argument("--mysql-libs", type=Path)
    parser.add_argument("--rounds", type=int, default=12)
    options = parser.parse_args()
    require(options.postgres_bin or options.mysql_base)
    require(1 <= options.rounds <= 500)
    for name, selected in (("postgresql", options.postgres_bin), ("mysql", options.mysql_base)):
        if selected:
            with tempfile.TemporaryDirectory() as tmp:
                print(json.dumps(exercise(Path(tmp).resolve(), name, options), sort_keys=True), flush=True)
