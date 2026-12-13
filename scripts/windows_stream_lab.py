"""Windows native, local-only MySQL over per-login pipes and a signed policy site. No installed service changes."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path

from database_lab import command
from managed_gate_lab import deployment
from mesh_lab import CLIENTS, SUFFIX, examples
from stream_lab import directory, identities
from vendor_lab import available_port

from dynamic_immunity.control import service, stream_transport
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.onboarding import stream_agent, windows_pipes

READ = "SELECT CONNECTION_ID(), amount FROM reports.ledger WHERE id=1;"


def client_args(mysql, root, pipe, user):
    return [mysql, "--defaults-file="+str(root/(user+".ini")), "--no-login-paths", "--protocol=PIPE",
            "--host=.", "--socket="+pipe, "--connect-timeout=4", "--skip-reconnect", "--unbuffered",
            "--batch", "--skip-column-names", "--raw", "--server-public-key-path="+str(root/"data/public_key.pem")]


def execute(db, statement, *, pipe=None, expect=None):
    mysql, folder, name = db
    args = client_args(mysql, folder, pipe or name, "reader" if pipe else "admin")
    result = subprocess.run(args, input=statement.encode("ascii")+b"\n", capture_output=True,
                            cwd=folder, check=False, timeout=12)
    if expect is not None:
        require(result.returncode and f"ERROR {expect} ".encode() in result.stderr, "unexpected native authorization")
        return None
    if result.returncode:
        code = re.search(rb"ERROR (\d+)", result.stderr)
        raise RuntimeError("MySQL client failure "+(code[1].decode() if code else "during protocol setup"))
    return result.stdout.decode("ascii").strip()


@contextmanager
def cluster(root, binary):
    """Initialize an isolated data directory. Only a random local named pipe can reach this instance."""
    binary = binary.resolve(strict=True)
    mysql = binary.with_name("mysql.exe")
    require(mysql.is_file() and binary.name.lower() == "mysqld.exe")
    prefix = "di-lab-"+secrets.token_hex(12)+"-"
    pipe = prefix+"billing"
    data = root/"data"
    args = [binary, "--no-defaults", "--basedir="+str(binary.parent.parent), "--datadir="+str(data),
            "--console", "--mysqlx=OFF", "--local-infile=OFF", "--secure-file-priv=NULL", "--skip-log-bin",
            "--skip-networking", "--named-pipe", "--socket="+pipe, "--innodb-buffer-pool-size=32M"]
    # The offline initialization process never serves clients. The init file sets both credentials before readiness.
    subprocess.run([*args, "--initialize-insecure"], cwd=root, capture_output=True, timeout=100, check=True)
    admin, reader = secrets.token_hex(32), secrets.token_hex(32)
    for filename, user, value in (("admin", "root", admin), ("reader", "reader", reader)):
        (root/(filename+".ini")).write_text(f"[client]\nuser={user}\npassword={value}\n", encoding="ascii")
    init = root/"init.sql"
    init.write_text(f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{admin}';\n"
                    f"CREATE USER 'reader'@'localhost' IDENTIFIED BY '{reader}';\n"
                    "CREATE DATABASE reports;\nCREATE TABLE reports.ledger(id INT PRIMARY KEY, amount INT);\n"
                    "INSERT INTO reports.ledger VALUES(1,42);\n"
                    "GRANT SELECT ON reports.ledger TO 'reader'@'localhost';\n", encoding="ascii")
    db = mysql, root, pipe
    with (root/"server.log").open("wb") as output:
        proc = subprocess.Popen([*args, "--init-file="+init.as_posix()], cwd=root, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=output)
        try:
            deadline = time.monotonic()+60
            while time.monotonic() < deadline:
                require(proc.poll() is None, "isolated MySQL exited during startup")
                if b"ready for connections" in (root/"server.log").read_bytes():
                    break
                time.sleep(.2)
            require(execute(db, "SELECT amount FROM reports.ledger;") == "42")
            init.unlink()
            yield db, prefix
        finally:
            if proc.poll() is None:
                with suppress(RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                    execute(db, "SHUTDOWN;")
                    proc.wait(timeout=15)
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=8)


class Reader:
    """Keep the actual mysql.exe session open across the policy change."""
    def __init__(self, db, pipe):
        mysql, folder, _ = db
        self.proc = subprocess.Popen(client_args(mysql, folder, pipe, "reader"), cwd=folder, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.results = queue.Queue()

        def collect():
            for row in self.proc.stdout:
                self.results.put(row)
            self.results.put(None)

        self.thread = threading.Thread(target=collect, daemon=True)
        self.thread.start()

    def read(self):
        self.proc.stdin.write(READ.encode("ascii")+b"\n")
        self.proc.stdin.flush()
        output = self.results.get(timeout=8)
        require(output and re.fullmatch(rb"[0-9]+\t42\r?\n", output), "unexpected native query result")
        return int(output.split()[0])

    def close(self):
        with suppress(OSError):
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        self.thread.join(timeout=3)
        self.proc.stdout.close()


def enroll(root, port, prefix, binary):
    identities(root)
    destination = {"windows_pipe": prefix+"{service}", "server_sid": windows_pipes.Security().account,
                   "server_image": str(binary.resolve(strict=True))}
    plan = {"listen": "127.0.0.1", "port": port, "clients": {"sales": CLIENTS},
            "channels": {"sales": destination}}
    (root/"items.csv").write_text("id,role,created\nbilling,orders,one\n")
    result, manifest = directory(root, plan, "--role", "orders=sales", "--reader", str(root/"east.pem")+"=sales",
                                 "--reader", str(root/"west.pem")+"=sales")
    for user in ("east", "west"):
        base = root/("client-"+user)
        require(not command("stream-windows-init", base)["active"])
        for name in ("client.pem", "client.key", "gateway-ca.pem"):
            shutil.copyfile(root/user/name, base/"tls"/name)
        command("stream-agent-profile", manifest, root/(user+".pem"), base/"profile.json",
                "--sha256", result["digest"], "--loopback")
    return service.read(manifest)["catalogs"][0]


async def exercise(root, binary, db, prefix):
    port = available_port()
    with deployment(root, roles={"sales": "service.access"}, active={"billing": "sales"}, peers=[],
                    sensor_fact="network.alert", targets=["service.access"], examples=examples,
                    mesh=lambda path, _: enroll(path, port, prefix, binary), follow_wall=True) as trial:
        stack, _, poll, app, gate, clock, _ = trial
        stack.enter_context(stream_transport.serving(gate, root))
        agents, profiles, state = {}, {}, {}

        def name(user):
            folder, sha = profiles[user]
            return windows_pipes.lookup(folder, "billing", sha)["name"]

        async def wait(east, west):
            start = time.monotonic()
            while True:
                for agent in agents.values():
                    if agent.done():
                        agent.result()
                        raise RuntimeError("Windows agent stopped")
                if all(state.get(user, {}).get("pipes") == n for user, n in (("east", east), ("west", west))):
                    return round(1000*(time.monotonic()-start), 3)
                require(time.monotonic()-start < 10, "unexpected authorized endpoint count")
                await asyncio.sleep(.05)

        def mysql_sessions():
            rows = execute(db, "SELECT ID FROM information_schema.processlist WHERE user='reader';")
            return {int(s) for s in rows.splitlines()}

        async def wait_closed():
            start = time.monotonic()
            while await asyncio.to_thread(mysql_sessions):
                require(time.monotonic()-start < 5, "database session survived withdrawal")
                await asyncio.sleep(.05)

        try:
            for user in ("east", "west"):
                folder = root/("client-"+user)
                data = service.read(folder/"profile.json")
                profiles[user] = folder, digest(data)
                agents[user] = asyncio.create_task(stream_agent.serve(
                    data, folder, folder/"tls", 1, lambda info, u=user: state.update({u: info})))
            await wait(1, 1)
            require(not mysql_sessions())
            names = [name(user) for user in ("east", "west")]
            require(names[0] != names[1])
            require(command("stream-endpoint", profiles["east"][0], "billing",
                            "--sha256", profiles["east"][1])["name"] == names[0])
            await asyncio.to_thread(execute, db, "UPDATE reports.ledger SET amount=7 WHERE id=1;",
                                    pipe=names[0], expect=1142)
            with ExitStack() as clients:
                first, other = (Reader(db, item) for item in names)
                for client in (first, other):
                    clients.callback(client.close)
                ids = [await asyncio.to_thread(client.read) for client in (first, other)]
                require(set(ids) == mysql_sessions() and len(set(ids)) == 2)
                for _ in range(8):
                    for index, client in enumerate((first, other)):
                        require(await asyncio.to_thread(client.read) == ids[index])
                require(gate.refresh()["checked"] == 1)
                report = poll()
                require(report["stream_opened"] == 1 and report["stage"] == "connected")
                start = time.monotonic()
                require(app("review", "sales").signal("billing", {
                    "actor": "east."+CLIENTS, "event": "alert", "time": int(clock())})["accepted"] == 1)
                while ids[0] in await asyncio.to_thread(mysql_sessions):
                    require(time.monotonic()-start < 5)
                    await asyncio.sleep(.05)
                drop = round(1000*(time.monotonic()-start), 3)
                require(mysql_sessions() == {ids[1]})
                await wait(0, 1)
                require(await asyncio.to_thread(other.read) == ids[1])
                require(name("west") == names[1])
                require(not gate.stream_stats.snapshot()["backend_errors"])
                # A lost reader scope can yield an empty directory. Keep the asset record, withdraw live grants.
                (root/"items.csv").write_text("id,role,created\n")
                lost = poll()
                require(lost["catalog_errors"] == 1 and not lost["removed"] and lost["total"] == 1)
                require(gate.refresh()["members"] == 0)
                unavailable = await wait(0, 0)
                await wait_closed()
                (root/"items.csv").write_text("id,role,created\nbilling,orders,one\n")
                require(not poll()["catalog_errors"])
                await wait(0, 1)
                restored = Reader(db, name("west"))
                clients.callback(restored.close)
                require(await asyncio.to_thread(restored.read) not in ids)
                # A valid nonempty directory confirms retirement even though another role is still unassigned.
                (root/"items.csv").write_text("id,role,created\nstandby,pending,one\n")
                retired = poll()
                require(not retired["catalog_errors"] and len(retired["removed"]) == 1)
                removed = await wait(0, 0)
                await wait_closed()
                (root/"items.csv").write_text("id,role,created\nbilling,orders,two\n")
                poll()
                await asyncio.sleep(1.1)
                poll()
                await wait(1, 1)
                require({name("east"), name("west")}.isdisjoint(names))
                value = await asyncio.to_thread(execute, db, "SELECT amount FROM reports.ledger;", pipe=name("east"))
                require(value == "42")
                require(gate.refresh()["checked"] == 1)
                report = poll()
                public = canonical(report)+gate.roster.read_bytes()+gate.receipts.read_bytes()
                require(all(v.encode() not in public for v in [*names, prefix, CLIENTS, SUFFIX]))
                result = {"scope": "Windows MySQL server, mysql.exe clients and native named pipes with loopback mTLS",
                          "simulated": "directory, risk, approvals and initial pilot timing",
                          "python": f"{sys.version_info.major}.{sys.version_info.minor}",
                          "native_sessions": 2, "continuous_queries": 18, "native_write_denied": True,
                          "risk_to_database_removal_ms": drop, "other_session_unchanged": True,
                          "unavailable_directory_preserved_asset": True, "unavailable_withdrawal_ms": unavailable,
                          "recovery_preserved_active_restriction": True, "confirmed_retirements": 1,
                          "remaining_pipe_withdrawal_ms": removed,
                          "new_generation_read": 42, "reused_old_pipe_names": 0,
                          "site": gate.stream_stats.snapshot()}
        finally:
            for agent in agents.values():
                agent.cancel()
            await asyncio.gather(*agents.values(), return_exceptions=True)
        require(all(not (f/windows_pipes.INDEX).exists() and not (f/windows_pipes.LOCK).exists()
                    for f, _ in profiles.values()))
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysqld", required=True, type=Path)
    args = parser.parse_args()
    require(os.name == "nt", "use an isolated Windows host")
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        windows_pipes.initialize(base/"mysql")
        windows_pipes.initialize(base/"trial")
        with cluster(base/"mysql", args.mysqld) as (database, label):
            print(json.dumps(asyncio.run(exercise(base/"trial", args.mysqld, database, label)), sort_keys=True, indent=2))
