"""Isolation test of direct SQL access. Only temporary servers and generated accounts are used."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from statistics import median
from unittest.mock import patch

from database_lab import CATALOG, HOST, cluster, command, provision, query, setup
from managed_gate_lab import DOMAIN, deployment, panel

from dynamic_immunity.control import service, sql_windows
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.onboarding import databases, sql_views

DB = "tenant_a"
JDBC = {
    "postgresql": ("postgresql-42.7.15.jar", "9776fca62dfc84f312d5c1aff9791f6f3cf56d518a8eca4a3a8dca7a95ef8881"),
    "mysql": ("mysql-connector-j-26.10.0.jar", "cef70caf532833c9ab8f41f74773ce22c08bf503fad215c9c2ee1e9db87e759e"),
}


@contextmanager
def jdbc(directory, root, driver, port, passwords):
    """Reuse two independent JDBC connections and their prepared statements throughout the trial."""
    filename, expected = JDBC[driver]
    jar = (directory / filename).resolve(strict=True)
    require(hashlib.sha256(jar.read_bytes()).hexdigest() == expected, "unexpected JDBC driver digest")
    env = {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C"}
    source = Path(__file__).resolve().with_name("DatabaseViewClient.java")
    subprocess.run(["javac", "-proc:none", "-d", str(root), str(source)], env=env, cwd=root,
                   capture_output=True, timeout=30, check=True)
    cmd = ["java", "-Xmx96m", "-Duser.home=" + str(root), "-Djava.io.tmpdir=" + str(root), "-cp",
           os.pathsep.join([str(root), str(jar)]), "DatabaseViewClient", driver, str(port), str(root/"server-ca.pem")]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, cwd=root) as proc:
        def exchange(step):
            data = passwords["di_east"]+"\n"+passwords["di_west"] if step == "ready" else step
            proc.stdin.write((data+"\n").encode())
            proc.stdin.flush()
            require(select.select([proc.stdout], [], [], 12)[0] and proc.stdout.readline(64).strip() == step.encode(),
                    "JDBC trial failed during " + step)
        try:
            exchange("ready")
            yield exchange
            require(proc.wait(timeout=8) == 0, "JDBC shutdown failed")
        finally:
            if proc.poll() is None:
                proc.kill()


def rules(driver):
    host = {} if driver == "postgresql" else {"host": HOST}
    return {"table": "ledger", "columns": ["id", "amount"], "update": ["amount"],
            "worker": {"login": "di_windows", **host, "username_env": "DI_PRODUCT_SQL_SYNC_USER",
                       "key_env": "DI_PRODUCT_SQL_SYNC_KEY"},
            "accounts": [{"login": "di_east", "view": "east", "actor": "operator", **host},
                         {"login": "di_west", "view": "west", "actor": "other", **host}]}


def accounts(driver, admin, plan):
    passwords = {}
    for role in [plan["worker"], *plan["accounts"]]:
        login = role["login"]
        passwords[login] = secrets.token_hex(32)
        if driver == "postgresql":
            from psycopg import sql
            query(admin, DB, sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(login), sql.Literal(passwords[login])))
        else:
            query(admin, DB, "CREATE USER %s@'127.0.0.1' IDENTIFIED BY %s REQUIRE SSL", (login, passwords[login]))
    os.environ["DI_PRODUCT_SQL_SYNC_USER"] = "di_windows"
    os.environ["DI_PRODUCT_SQL_SYNC_KEY"] = passwords["di_windows"]
    return passwords


def cli_query(root, driver, args, port, login, password, statement, *, denied=False):
    """Credentials stay in a fresh private client file outside argv and home directory defaults."""
    with tempfile.TemporaryDirectory(dir=root) as home:
        env = {"PATH": os.environ["PATH"], "HOME": home, "TMPDIR": home, "LC_ALL": "C"}
        credential = Path(home) / "private"
        ca = str(root / "server-ca.pem")
        if driver == "postgresql":
            credential.write_text(f"{HOST}:{port}:{DB}:{login}:{password}\n")
            env.update(PGPASSFILE=str(credential), PGSSLMODE="verify-full", PGSSLROOTCERT=ca, PGCONNECT_TIMEOUT="4")
            program = args.psql or args.postgres_bin/"psql"
            argv = [program.resolve(strict=True), "-X", "-w", "-v", "ON_ERROR_STOP=1", "-qAt",
                    "-h", HOST, "-p", str(port), "-U", login, "-d", DB, "-c", statement]
        else:
            credential.write_text(f"[client]\npassword={password}\n")
            if args.mysql_libs:
                env["DYLD_LIBRARY_PATH"] = str(args.mysql_libs.resolve(strict=True))
            program = args.mysql or args.mysql_base/"bin/mysql"
            argv = [program.resolve(strict=True), "--defaults-file=" + str(credential), "--batch", "--skip-column-names",
                    "--protocol=TCP", "--ssl-mode=VERIFY_IDENTITY", "--ssl-ca=" + ca, "--connect-timeout=4",
                    "--host=" + HOST, "--port=" + str(port), "--user=" + login, DB, "-e", statement]
        credential.chmod(0o600)
        result = subprocess.run(argv, env=env, cwd=home, capture_output=True, timeout=15, check=False)
        if denied:
            error = (b"permission denied" in result.stderr if driver == "postgresql" else
                     result.stderr.startswith((b"ERROR 1142 ", b"ERROR 1143 ")))
            if denied == "withdrawn" and driver == "mysql":
                # Revoking the last table privilege can also refuse selection of the database itself.
                error = error or result.stderr.startswith(b"ERROR 1044 ")
            require(result.returncode != 0 and error,
                    "expected a product permission denial")
        else:
            require(result.returncode == 0, "native test command failed")
        return result.stdout.decode().strip()


def install(admin, settings, path, *, remove=False):
    create, withdraw = sql_views.statements(settings)
    commands = withdraw if remove else create
    require(path.read_bytes() == sql_views._script(commands, settings["database"]["driver"] == "postgresql"))
    with closing(admin(DB)) as connection, closing(connection.cursor()) as cur:
        for sql in path.read_text().strip().removesuffix(";").split(";\n"):
            cur.execute(sql)


def profile(root, driver, port, member, app):
    command("database-apps", root/"inventory.json", "branch", root/"apps", "--node", "office",
            "--endpoint", app("review").origin.geturl(), "--dns-suffix", DOMAIN,
            "--username-env", "DI_PRODUCT_APP_USER", "--key-env", "DI_PRODUCT_APP_PASSWORD")
    plan = rules(driver)
    (root/"rules.json").write_bytes(canonical(plan))
    result = command("database-views", root/"apps"/member, root/"rules.json", root/"worker")
    require(result["profiles"] == 1 and not result["active"])
    dest = root/"worker"
    for target, src in (("database-ca.pem", "server-ca.pem"), ("site-ca.pem", "ca.pem"),
                        ("client.key", member+".key"), ("client.pem", member+".pem")):
        (dest / target).write_bytes((root / src).read_bytes())
    settings = service.read(dest/"worker.json")
    require(settings["database"]["port"] == port)
    return dest, settings, result["digest"]


@contextmanager
def cli_worker(root, pin):
    """Exercise the installed CLI and a persistent worker, including a directory withdrawal."""
    keys = ("PATH", "HOME", "TMPDIR", "PYTHONPATH", "DI_PRODUCT_SQL_SYNC_USER", "DI_PRODUCT_SQL_SYNC_KEY")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", HOME=str(root))
    output = root / "status.jsonl"
    cmd = [sys.executable, "-B", "-m", "dynamic_immunity", "control", "--config", str(root/"worker.json"),
           "database-serve", "--sha256", pin, "--interval", "0.4"]
    with output.open("wb") as log:
        proc = subprocess.Popen(cmd, env=env, stdout=log, stderr=subprocess.DEVNULL)
        try:
            def wait_for(stage):
                for _ in range(100):
                    require(proc.poll() is None, "database worker stopped")
                    if any(json.loads(s)["stage"] == stage for s in output.read_bytes().splitlines(keepends=True)
                           if s.endswith(b"\n")):
                        return
                    time.sleep(.08)
                raise TimeoutError("database worker did not reach the expected state")
            wait_for("published")
            yield wait_for
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        require(proc.returncode == 0)


@contextmanager
def snapshot(root, roster, passwords, login):
    """Keep an independent repeatable-read session open through revocation."""
    creds = dict(roster, catalog=DB, username_env="DI_PRODUCT_TEST_USER", key_env="DI_PRODUCT_TEST_KEY")
    require(login in ("di_east", "di_west"))
    with patch.dict(os.environ, {creds["username_env"]: login, creds["key_env"]: passwords[login]}), \
            closing(databases._connect(root, creds, application=True)) as db, closing(db.cursor()) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        def visible():
            cur.execute("SELECT COUNT(*) FROM " + login)
            return cur.fetchone()[0]
        require(visible() == 1)
        yield visible
        db.rollback()


def latency(root, roster, passwords, worker, rounds):
    """Alternate two warm native driver sessions. Exclude login, policy refreshes and client startup."""
    direct = dict(roster, catalog=DB, username_env="DI_PRODUCT_APP_USER", key_env="DI_PRODUCT_APP_PASSWORD")
    limited = dict(roster, catalog=DB, username_env="DI_PRODUCT_TEST_USER", key_env="DI_PRODUCT_TEST_KEY")
    samples = {"baseline": [], "protected_view": []}
    with (patch.dict(os.environ, {limited["username_env"]: "di_east", limited["key_env"]: passwords["di_east"]}),
          closing(databases._connect(root, direct, application=True)) as base,
          closing(databases._connect(root, limited, application=True)) as scoped,
          closing(base.cursor()) as plain, closing(scoped.cursor()) as view):
        base.autocommit = scoped.autocommit = True
        pair = [("baseline", plain, "SELECT amount FROM ledger WHERE id=1"),
                ("protected_view", view, "SELECT amount FROM di_east WHERE id=1")]
        expires = 0
        for i in range(rounds+1):
            if time.time() + 1 >= expires:
                expires = worker.tick()["until_ms"] / 1000
            for key, cur, statement in pair:
                start = time.perf_counter_ns()
                cur.execute(statement)
                rows = cur.fetchall()
                elapsed = time.perf_counter_ns() - start
                require(rows == [(43,)])
                if i:
                    samples[key].append(elapsed / 1000)
            pair.reverse()
    return {k: {"n": rounds, "median": round(median(values), 2),
                "p95": round(sorted(values)[(rounds*95-1)//100], 2)} for k, values in samples.items()}


def exercise(folder, driver, args):
    root, db_root = folder/"trial", folder/"db"
    root.mkdir(mode=0o700)
    with cluster(db_root, driver, args) as (port, admin), patch.dict(os.environ):
        (root / "server-ca.pem").write_bytes((db_root / "ca.pem").read_bytes())
        roster = setup(admin, driver, port)
        stamp, generation = int(time.time()), secrets.token_hex(16)
        provision(admin, driver, DB, generation, stamp)
        member = databases.member_id(roster, DB, generation)
        command("database-config", "lab", "branch", root/"scope.json", "--driver", driver, "--host", HOST,
                "--port", port, "--catalog", CATALOG, "--ca", "server-ca.pem", "--prefix", "tenant_",
                "--username-env", roster["username_env"], "--key-env", roster["key_env"],
                "--channel", "databases", "--zone", "database", "--map", "alert=database.bulk")
        scope = service.read(root/"scope.json")["catalogs"][0]
        query(admin, CATALOG, "INSERT INTO di_events VALUES (%s,%s,%s,%s,%s,%s)",
              (DB, generation, "case1", "alert", stamp, "operator"))
        with deployment(root, roles={"databases": "database.bulk"}, active={member: "databases"}, peers=[member],
                        sensor_fact="network.alert", targets=["database.read", "database.write"], examples=panel,
                        database_group=scope, follow_wall=True) as trial:
            stack, _, poll, app, gate, clock, _ = trial
            dest, settings, pin = profile(root, driver, port, member, app)
            passwords = accounts(driver, admin, settings["rules"])
            version = query(admin, DB, "SELECT VERSION()")[0][0].split()[:2]
            install(admin, settings, dest/"install.sql")
            def run(statement, login="di_east", *, denied=False):
                return cli_query(root, driver, args, port, login, passwords[login], statement, denied=denied)

            require(run("SELECT COUNT(*) FROM di_east") == "0")
            verify = (dest / "check-east.sql").read_text()
            require(run(verify) == "matched" and run((dest / "check-west.sql").read_text(), "di_west") == "matched",
                    "expected the scoped view privileges")
            # The check must detect a stray column privilege even if no full-table privilege was granted.
            target = "di_east" if driver == "postgresql" else "'di_east'@'127.0.0.1'"
            query(admin, DB, "GRANT SELECT(id) ON ledger TO " + target)
            require(run(verify) == "review")
            query(admin, DB, "REVOKE SELECT(id) ON ledger FROM " + target)
            require(run(verify) == "matched")
            run("SELECT * FROM ledger", denied=True)
            run("SELECT * FROM di_west", denied=True)
            run("SELECT * FROM ledger", "di_windows", denied=True)
            run("SELECT * FROM " + sql_views.window_table(settings), denied=True)
            run("UPDATE di_east_edit SET id=8 WHERE id=1", denied=True)
            run("DELETE FROM di_east_edit WHERE id=1", denied=True)
            probe = stack.enter_context(jdbc(args.jdbc, root, driver, port, passwords)) if args.jdbc else None
            worker = stack.enter_context(closing(sql_windows.Writer(dest, settings, pin)))
            first = worker.tick()
            require(first.get("editable") == 2, "window not published")
            with closing(sql_windows.Writer(dest, settings, pin)) as other:
                require(other.tick()["stage"] == "unavailable", "second writer took the session")
            require(run("SELECT amount FROM di_east") == "42")
            worker.tick()
            run("UPDATE di_east_edit SET amount=43 WHERE id=1")
            require(query(admin, DB, "SELECT amount FROM ledger") == [(43,)])
            require(run("SELECT amount FROM di_west", "di_west") == "43")
            if probe:
                probe("open")
            measured = latency(root, roster, passwords, worker, args.rounds)
            require(worker.tick()["stage"] == "published")
            with (snapshot(root, roster, passwords, "di_east") as visible,
                  snapshot(root, roster, passwords, "di_west") as other_visible):
                require(app("review").signal(member, {"event": "alert", "actor": "operator",
                                                      "time": int(clock())})["accepted"] == 1)
                blocked = worker.tick()
                require(blocked.get("editable") == 1 and blocked["hidden"] == 1)
                require(visible() == 0, "revoked transaction snapshot still exposed rows")
                require(other_visible() == 1, "unrelated transaction lost access")
            if probe:
                probe("restricted")
            require(run("SELECT COUNT(*) FROM di_east") == "0")
            run("UPDATE di_east_edit SET amount=77 WHERE id=1")
            require(query(admin, DB, "SELECT amount FROM ledger") == [(43,)])
            run("UPDATE di_west_edit SET amount=51 WHERE id=1", "di_west")
            require(query(admin, DB, "SELECT amount FROM ledger") == [(51,)])
            require(worker.tick()["hidden"] == 1 and gate.refresh()["checked"] == 0)
            observed = poll()
            require(observed["database_checked"] == 0 and observed["database_window_reports"] == 1)
            summary = observed["systems"][0]["sql_window"]
            require(summary["hidden"] == 1 and summary["editable"] == 1 and summary["plan"] == pin)
            require(b"operator" not in canonical(observed) and b"di_east" not in canonical(observed))
            # A suspended writer must not preserve access through an indefinitely live connection.
            report = worker.tick()
            require(report["stage"] == "published")
            before = int(clock())
            time.sleep(5.1)
            require(gate.refresh()["checked"] == 0 and poll()["database_window_reports"] == 0)
            prefix = f"SET SESSION timestamp = {before}; " if driver == "mysql" else ""
            if probe:
                probe("expired")
                require(query(admin, DB, "SELECT amount FROM ledger") == [(51,)])
            require(run(prefix + "SELECT COUNT(*) FROM di_west", "di_west") == "0")
            require(worker.tick()["stage"] == "published")
            require(run("SELECT COUNT(*) FROM di_west", "di_west") == "1")
            worker.close()
            require(run("SELECT COUNT(*) FROM di_west", "di_west") == "0")
            with cli_worker(dest, pin) as wait_for:
                require(run("SELECT COUNT(*) FROM di_west", "di_west") == "1")
                query(admin, CATALOG, "DELETE FROM di_directory WHERE db_name = %s", (DB,))
                require(not poll()["guards"][0]["eligible"])
                wait_for("unavailable")
                require(run("SELECT COUNT(*) FROM di_west", "di_west") == "0")
            install(admin, settings, dest/"withdraw.sql", remove=True)
            run("SELECT * FROM di_west", "di_west", denied="withdrawn")
    return {"driver": driver, "version": version, "native_client": "psql" if driver == "postgresql" else "mysql",
            **({"jdbc_prepared_statements": JDBC[driver][0]} if args.jdbc else {}),
            "scope": "disposable database grants, simulated approvals, independent risk signals and pilot time",
            "authorized_write": True, "restricted_update_rows": 0, "other_actor_updated": True,
            "previous_snapshot_hidden": True, "unrelated_snapshot_preserved": True,
            "stray_column_grant_detected": True,
            "invalid_privileges_refused": True, "concurrent_worker_refused": True,
            "window_expiry_verified": True, "disconnect_verified": True, "directory_withdrawal_verified": True,
            "grants_withdrawn": True, "sql_window_reports": 1, "app_operation_receipts": 0, "warm_driver_read_us": measured}


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=51)
    parser.add_argument("--jdbc", type=Path, help="also exercise pinned JDBC drivers from this directory")
    for flag in ("postgres-bin", "mysql-base", "mysql-libs", "psql", "mysql"):
        parser.add_argument("--" + flag, type=Path)
    options = parser.parse_args()
    require(options.postgres_bin or options.mysql_base)
    require(1 <= options.rounds <= 1000)
    for name, selected in (("postgresql", options.postgres_bin), ("mysql", options.mysql_base)):
        if selected:
            with tempfile.TemporaryDirectory() as tmp:
                print(json.dumps(exercise(Path(tmp).resolve(), name, options), sort_keys=True), flush=True)
