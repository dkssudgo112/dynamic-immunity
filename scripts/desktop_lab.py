"""Exercise the real Guacamole web app, JDBC, guacd and an in-memory loopback-only VNC display."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from statistics import median
from unittest.mock import patch
from urllib.parse import urlencode

from database_lab import HOST, cluster, command, query
from database_views_lab import JDBC
from managed_gate_lab import deployment, panel
from vendor_lab import available_port

from dynamic_immunity.control import adapters, service, stream
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.onboarding import guacamole
from dynamic_immunity.store import Store

TOMCAT = "apache-tomcat-9.0.125"
PLUGIN = "guacamole-auth-jdbc-1.6.0"
DB = "guacamole_db"


def verified(path, expected):
    require(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected, "check product digest")
    return path


def unpack(args, root, driver):
    for name, checksum in (
        (TOMCAT, "cdde875a3114caf1138dd24c83cc97e7c4a45d23e6954d71b538fb4607f211e0"),
        (PLUGIN, "97bc5fd3d67d25c0e98a475d1dfd308a037859f549fac47171c723b7a7039366"),
    ):
        with tarfile.open(verified(args.assets/(name+".tar.gz"), checksum)) as archive:
            archive.extractall(root, filter="data")
    home = root/"broker"
    for folder in ("lib", "extensions", "conf", "webapps", "temp", "work", "logs"):
        (home/folder).mkdir(parents=True)
    jdbc, checksum = JDBC[driver]
    shutil.copyfile(verified(args.jdbc/jdbc, checksum), home/"lib"/jdbc)
    provider = root/PLUGIN/driver
    jar = f"guacamole-auth-jdbc-{driver}-1.6.0.jar"
    shutil.copyfile(provider/jar, home/"extensions"/jar)
    shutil.copyfile(verified(args.assets/"guacamole-1.6.0.war", guacamole.WAR), home/"webapps/guac.war")
    return (provider/"schema/001-create-schema.sql").read_text()


def accounts(admin, driver, schema):
    pg = driver == "postgresql"
    query(admin, "postgres" if pg else None, "CREATE DATABASE guacamole_db")
    sql = "\n".join(line for line in schema.splitlines() if not line.strip().startswith("--"))
    for statement in sql.split(";"):
        if statement.strip():
            query(admin, DB, statement)
    password = secrets.token_hex(24)
    os.environ["DI_PRODUCT_DESKTOP_USER"] = "roster"
    os.environ["DI_PRODUCT_DESKTOP_KEY"] = secrets.token_hex(24)
    for user, secret in (("roster", os.environ["DI_PRODUCT_DESKTOP_KEY"]), ("broker", password)):
        if pg:
            from psycopg import sql
            query(admin, DB, sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(user), sql.Literal(secret)))
        else:
            query(admin, DB, "CREATE USER %s@'127.0.0.1' IDENTIFIED BY %s REQUIRE SSL", (user, secret))
    if pg:
        query(admin, DB, "GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO broker")
        query(admin, DB, "GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO broker")
    else:
        query(admin, DB, "GRANT SELECT,INSERT,UPDATE,DELETE ON guacamole_db.* TO 'broker'@'127.0.0.1'")
    reader = "roster" if pg else "'roster'@'127.0.0.1'"
    query(admin, DB, "GRANT SELECT (connection_id, parent_id, protocol, connection_name) "
          f"ON guacamole_connection TO {reader}")
    access = {}
    for i, actor in enumerate(("east", "west"), 1):
        access[actor] = secrets.token_hex(24)
        salt = secrets.token_bytes(32)
        key = hashlib.sha256((access[actor] + salt.hex().upper()).encode()).digest()
        query(admin, DB, "INSERT INTO guacamole_entity(entity_id, name, type) VALUES (%s,%s,'USER')", (i, actor))
        query(admin, DB, "INSERT INTO guacamole_user(entity_id,password_hash,password_salt,password_date) "
              "VALUES (%s,%s,%s,CURRENT_TIMESTAMP)", (i, key, salt))
    return password, access


def add(admin, dest, number, label, *, both=True):
    query(admin, DB, "INSERT INTO guacamole_connection(connection_id,connection_name,protocol) "
          "VALUES (%s,%s,'vnc')", (number, label))
    for k, v in (("hostname", HOST), ("port", str(dest)), ("read-only", "true")):
        query(admin, DB, "INSERT INTO guacamole_connection_parameter(connection_id,parameter_name,parameter_value) "
              "VALUES (%s,%s,%s)", (number, k, v))
    for actor in ((1, 2) if both else (2,)):
        query(admin, DB, "INSERT INTO guacamole_connection_permission(entity_id,connection_id,permission) "
              "VALUES (%s,%s,'READ')", (actor, number))
    return guacamole.member_id(number, None, "vnc", label)


@contextmanager
def process(root, name, cmd, env, ready):
    with (root/(name+".log")).open("wb") as log:
        child = subprocess.Popen(cmd, cwd=root, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 env=env, start_new_session=True)
        try:
            for _ in range(350):
                require(child.poll() is None, "fixture stopped during startup: " + name)
                if ready():
                    break
                time.sleep(.1)
            else:
                raise TimeoutError(name)
            yield
        finally:
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=10)
            except (subprocess.TimeoutExpired, ProcessLookupError):
                pass
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)


def http(port, path, data=None):
    with closing(HTTPConnection(HOST, port, timeout=12)) as client:
        if data is None:
            client.request("GET", "/guac/"+path)
        else:
            client.request("POST", "/guac/"+path, urlencode(data), {"Content-Type": "application/x-www-form-urlencoded"})
        response = client.getresponse()
        return response.status, response.getheader("Guacamole-Tunnel-Token"), response.read(65536)


def screen_update(port, token):
    headers = {"Guacamole-Tunnel-Token": token}
    with closing(HTTPConnection(HOST, port, timeout=6)) as client:
        client.request("GET", "/guac/tunnel?read:0", headers=headers)
        with client.getresponse() as response:
            require(response.status == 200)
            screen = bytearray()
            deadline = time.monotonic()+8
            while time.monotonic() < deadline and len(screen) < 131072:
                part = response.read1(8192)
                if not part:
                    break
                screen.extend(part)
                if b"4.size,1.0,3.160,2.96;" in screen and b"3.img," in screen and b"4.blob," in screen:
                    break
            require(b"4.size,1.0,3.160,2.96;" in screen and b"3.img," in screen and b"4.blob," in screen,
                    "no screen update in tunnel")
    with closing(HTTPConnection(HOST, port, timeout=5)) as client:
        client.request("POST", "/guac/tunnel?write:0", b"10.disconnect;",
                       {**headers, "Content-Type": "application/octet-stream"})
        with client.getresponse() as response:
            response.read(4096)


def ready(port):
    try:
        return http(port, "")[0] == 200
    except OSError:
        return False


def launch(stack, root, driver, dbport, password, args):
    home = root / "broker"
    env = {"PATH": os.environ["PATH"], "LANG": "C", "GUACAMOLE_HOME": str(home),
           "HOME": str(root), "TMPDIR": str(root)}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]
    guacd, port = available_port(), available_port()
    guacd_env = dict(env)
    library_path = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    guacd_env[library_path] = str(args.guacd.resolve().parent.parent/"lib")
    stack.enter_context(process(root, "guacd", [args.guacd, "-b", HOST, "-l", str(guacd), "-f", "-L", "info"],
                                guacd_env, lambda: b"Listening on host" in (root/"guacd.log").read_bytes()))
    props = {"guacd-hostname": HOST, "guacd-port": guacd, "extension-priority": "dynamic-immunity, *",
             driver+"-hostname": HOST, driver+"-port": dbport, driver+"-database": DB,
             driver+"-username": "broker", driver+"-password": password}
    if driver == "postgresql":
        props.update({"postgresql-ssl-mode": "verify-full", "postgresql-ssl-root-cert-file": root/"database-ca.pem"})
    else:
        trust = root/"trust.p12"
        trust_password = secrets.token_hex(16)
        subprocess.run(["keytool", "-importcert", "-noprompt", "-keystore", trust, "-storetype", "PKCS12",
                        "-storepass:env", "DI_STORE", "-file", root/"database-ca.pem"], capture_output=True,
                       timeout=15, env=dict(env, DI_STORE=trust_password), check=True)
        props.update({"mysql-driver": "mysql", "mysql-ssl-mode": "verify-identity",
                      "mysql-ssl-trust-store": trust, "mysql-ssl-trust-password": trust_password})
    (home/"guacamole.properties").write_text("".join(f"{k}: {v}\n" for k, v in props.items()))
    (home/"conf/server.xml").write_text(
        f'<Server port="-1"><Service name="fixture"><Connector address="{HOST}" port="{port}" '
        'maxThreads="20"/><Engine name="Catalina" defaultHost="localhost"><Host name="localhost" '
        'appBase="webapps" unpackWARs="true" autoDeploy="false"/></Engine></Service></Server>')
    tomcat = root/TOMCAT
    for f in ("web.xml", "catalina.properties", "context.xml"):
        shutil.copyfile(tomcat/"conf"/f, home/"conf"/f)
    cmd = ["java", "-XX:-UsePerfData", "-Xmx384m", f"-Dcatalina.home={tomcat}", f"-Dcatalina.base={home}",
           f"-Djava.io.tmpdir={home}/temp", "-cp", f"{tomcat}/bin/bootstrap.jar:{tomcat}/bin/tomcat-juli.jar",
           "org.apache.catalina.startup.Bootstrap", "start"]
    stack.enter_context(process(root, "tomcat", cmd, env, lambda: ready(port)))
    return port


def examples(prefix):
    return [dict(case, facts=[f.replace("database.bulk", "vdi.new_session") for f in case["facts"]])
            for case in panel(prefix)]


def run(root, driver, args):
    schema = unpack(args, root, driver)
    canvas = available_port()
    with ExitStack() as hosts, patch.dict(os.environ, {}):
        port, admin = hosts.enter_context(cluster(root/"db", driver, args))
        password, access = accounts(admin, driver, schema)
        shutil.copyfile(root/"db/ca.pem", root/"database-ca.pem")
        trace = root/"canvas.log"
        hosts.enter_context(process(root, "canvas", [args.canvas, str(canvas)], {"PATH": os.environ["PATH"]},
                                    lambda: b"READY" in trace.read_bytes()))
        add(admin, canvas, 1, "First desk")
        add(admin, canvas, 2, "Private desk", both=False)

        def prepare(folder, site_port):
            tls = folder/"identity"
            tls.mkdir(mode=0o700)
            for k, v in (("broker.pem", "client.pem"), ("ca.pem", "site-ca.pem")):
                shutil.copyfile(folder/k, tls/v)
            subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", folder/"broker.key",
                            "-out", tls/"client.key"], check=True, timeout=10, capture_output=True)
            (tls/"client.key").chmod(0o600)
            spec = folder/"bundle"
            receipt = command("guacamole-config", "lab", "branch", spec, "--driver", driver, "--host", HOST,
                              "--port", port, "--catalog", DB, "--ca", "database-ca.pem",
                              "--username-env", "DI_PRODUCT_DESKTOP_USER", "--key-env", "DI_PRODUCT_DESKTOP_KEY",
                              "--node", "office", "--endpoint", f"https://127.0.0.1:{site_port}", "--tls-dir", tls,
                              "--client-cert", folder/"broker.pem", "--channel", "desktops", "--zone", "workspace",
                              "--dedicated-broker", "--share-sessions")
            path = spec/"inventory.json"
            shutil.copyfile(folder/"database-ca.pem", spec/"database-ca.pem")
            require(command("guacamole-check", path)["total"] == 2)
            jar = folder/"broker/extensions/immunity.jar"
            result = command("guacamole-build", path, args.assets/"guacamole-1.6.0.war", jar,
                             "--sha256", receipt["digest"])
            require(not result["active"] and result["sha256"] == hashlib.sha256(jar.read_bytes()).hexdigest())
            return service.read(path)["catalogs"][0]

        with deployment(root, roles={"desktops": "vdi.new_session"}, active={1: "desktops", 2: "desktops"},
                        peers=["broker"], sensor_fact="network.alert", targets=["vdi.connect"],
                        examples=examples, broker=prepare) as trial:
            stack, _, poll, app, gate, clock, advance = trial
            tomcat = launch(stack, root, driver, port, password, args)
            tokens = {}
            for actor, auth in access.items():
                code, _, response = http(tomcat, "api/tokens", {"username": actor, "password": auth})
                require(code == 200, "temporary broker login failed")
                login = json.loads(response)
                require(login["dataSource"] == driver and login["username"] == actor)
                tokens[actor] = login["authToken"]

            def attempts():
                return trace.read_bytes().count(b"CONNECTED")

            def connect(actor, number, *, refused=False, kind="c", hidden=False):
                before = attempts()
                req = {"token": tokens[actor], "GUAC_DATA_SOURCE": driver, "GUAC_TYPE": kind,
                       "GUAC_ID": number, "GUAC_WIDTH": 160, "GUAC_HEIGHT": 96, "GUAC_DPI": 96,
                       "GUAC_IMAGE": "image/png"}
                start = time.monotonic()
                status, session, result = http(tomcat, "tunnel?connect", req)
                ms = round((time.monotonic()-start)*1000, 2)
                if refused:
                    require(status == (404 if hidden else 403) and not session,
                            f"unconfirmed broker refusal ({status})")
                    require(attempts() == before, "the refused request reached the display")
                else:
                    require(status == 200 and session and uuid.UUID(result.decode()), f"no tunnel ({status})")
                    screen_update(tomcat, session)
                    require(attempts() == before+1)
                return ms

            connect("east", 2, refused=True, hidden=True)
            require(gate.refresh()["checked"] == 0)
            key = root/"identity/client.key"
            key.chmod(0o640)
            connect("east", 1, refused=True)
            key.chmod(0o600)
            require(gate.refresh()["checked"] == 0)
            allowed = [connect("east", 1)]
            member = add(admin, canvas, 3, "새 데스크톱")
            connect("east", 3, refused=True)
            require(gate.refresh()["checked"] == 1)
            first = poll()
            require(first["desktops"] == 3 and first["desktops_opened"] == 1 and first["desktop_emitted"] == 1)
            allowed.append(connect("east", 3))
            require(app("review", "desktops").signal(member, {"event": "alert", "actor": "east",
                                                             "time": int(clock())})["accepted"] == 1)
            denied = [connect("east", 3, refused=True) for _ in range(3)]
            allowed.extend([connect("west", 3), connect("east", 1), connect("west", 2)])
            require(gate.refresh()["checked"] == 3)
            report = poll()
            require(report["stage"] == "connected" and report["desktops_checked"] == 3)
            require(report["desktops_opened"] == 3 and report["desktop_emitted"] == 4)
            require(sum(s["gate"]["denied"] for s in report["systems"]) == 3)
            require(sum(s["desktop"]["openings"] for s in report["systems"]) == 5)
            central = (root/"observer/connections/central.jsonl").read_bytes()
            frames = [json.loads(line) for line in central.splitlines()]
            collector = service.read(root/"collector.json")
            require(len(frames) == 5 and all(adapters.verify(collector, f, clock())["fact"] == "vdi.new_session"
                                             for f in frames))
            with closing(Store(":memory:")) as store:
                require(stream.accept(store, collector, frames, clock())["accepted"] == len(frames))
                require(stream.accept(store, collector, frames, clock())["duplicates"] == len(frames))
            public = canonical(report) + gate.roster.read_bytes() + gate.receipts.read_bytes() + central
            for raw in ("east", "west", password, *access.values(), *tokens.values(), "Private desk", "First desk"):
                require(raw.encode() not in public)
            query(admin, DB, "UPDATE guacamole_connection SET connection_name='Changed' WHERE connection_id=2")
            connect("west", 2, refused=True)
            require(len(poll()["removed"]) == 1)
            connect("west", 2)
            query(admin, DB, "INSERT INTO guacamole_connection_group(connection_group_id,connection_group_name,type) "
                  "VALUES (7,'Pool','BALANCING')")
            query(admin, DB, "INSERT INTO guacamole_connection_group_permission(entity_id,connection_group_id,"
                  "permission) VALUES (1,7,'READ')")
            query(admin, DB, "UPDATE guacamole_connection SET parent_id=7 WHERE connection_id=1")
            require(len(poll()["removed"]) == 1)
            connect("east", 7, refused=True, kind="g")
            advance(31)
            connect("west", 2, refused=True)
            require(attempts() == 6)
            return {"provider": driver, "native_permission_preserved": True, "desktops_checked": 3,
                    "direct_connections": attempts(), "new_desktop_without_restart": True,
                    "changed_definition_refused_before_refresh": True, "stale_roster_refused": True,
                    "other_user_and_desktop_allowed": True, "group_refused": True, "unsafe_key_refused": True,
                    "central_sample": len(frames), "duplicates": len(frames),
                    "policy_refusals_before_display": len(denied),
                    "tunnel_ms": {"permitted_median": median(allowed), "permitted_samples": len(allowed),
                                  "denied_median": median(denied), "denied_samples": len(denied)},
                    "scope": "Tomcat, Guacamole 1.6.0, JDBC, guacd and synthetic VNC display on loopback",
                    "simulated": "network signal, approvals and pilot clock"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("assets", "jdbc", "guacd", "canvas"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--postgres-bin", type=Path)
    parser.add_argument("--mysql-base", type=Path)
    parser.add_argument("--mysql-libs", type=Path)
    args = parser.parse_args()
    require(args.postgres_bin or args.mysql_base)
    require(os.name == "posix" and os.geteuid() != 0)
    for key in ("assets", "jdbc", "guacd", "canvas"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    for driver in (["postgresql"] if args.postgres_bin else []) + (["mysql"] if args.mysql_base else []):
        with tempfile.TemporaryDirectory() as directory:
            print(json.dumps(run(Path(directory).resolve(), driver, args), sort_keys=True), flush=True)
