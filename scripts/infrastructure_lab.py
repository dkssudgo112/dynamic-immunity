"""Read-only inventory against isolated local services. All products and VM inputs come from the operator."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from vendor_lab import available_port, fetch, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory


def environment(root):
    return {"PATH": os.environ["PATH"], "HOME": str(root), "TMPDIR": str(root), "LANG": "C"}


def api(port, method, path, data=None, headers=None):
    with closing(HTTPConnection("127.0.0.1", port, timeout=8)) as conn:
        conn.request(method, path, body=data, headers=headers or {})
        with conn.getresponse() as response:
            require(200 <= response.status < 300, f"fixture setup failed ({response.status})")
            output = response.read()
            return json.loads(output) if output else None


@contextmanager
def keycloak(root, dist):
    # Never start with an existing data directory, profile or providers.
    folder = root / "keycloak"
    for part in ("bin", "lib", "conf", "themes"):
        shutil.copytree(dist / part, folder / part)
    for part in ("providers", "data"):
        (folder / part).mkdir()
    port = available_port()
    password = secrets.token_hex(32)
    env = dict(environment(root), KC_BOOTSTRAP_ADMIN_USERNAME="fixture", KC_BOOTSTRAP_ADMIN_PASSWORD=password,
               JAVA_OPTS_APPEND="-XX:ActiveProcessorCount=4 -Xmx768m")
    cmd = [str(folder / "bin/kc.sh"), "start-dev", "--http-host=127.0.0.1", f"--http-port={port}", "--cache=local"]
    with running(folder, cmd, env) as proc:
        wait_for(proc, lambda: fetch(port, "/realms/master/.well-known/openid-configuration"))
        def login():
            data = urlencode({"client_id": "admin-cli", "grant_type": "password",
                              "username": "fixture", "password": password})
            return api(port, "POST", "/realms/master/protocol/openid-connect/token", data,
                       {"Content-Type": "application/x-www-form-urlencoded"})["access_token"]
        api(port, "PUT", "/admin/realms/master/events/config", canonical({"eventsEnabled": True}),
            {"Authorization": "Bearer " + login(), "Content-Type": "application/json"})
        with patch.dict(os.environ, {"DI_PRODUCT_IDENTITY": login()}):
            yield {"url": f"http://127.0.0.1:{port}/admin/realms/master/events", "key_env": "DI_PRODUCT_IDENTITY"}


def privileged(root, program):
    port = available_port()
    env = dict(environment(root), BAO_DEV_ROOT_TOKEN_ID=secrets.token_hex(32))
    headers = {"X-Vault-Token": env["BAO_DEV_ROOT_TOKEN_ID"], "Content-Type": "application/json"}
    cmd = [str(program), "server", "-dev", "-dev-no-store-token", f"-dev-listen-address=127.0.0.1:{port}"]
    directory = root / "pam"
    directory.mkdir()
    log = directory / "audit.jsonl"
    conf = directory / "audit.hcl"
    conf.write_text('audit "file" "fixture" {\n  options {\n    file_path = ' + json.dumps(str(log)) + '\n  }\n}\n')
    with running(directory, [*cmd, "-config=" + str(conf)], env) as proc:
        wait_for(proc, lambda: fetch(port, "/v1/sys/health"))
        api(port, "GET", "/v1/sys/auth", headers=headers)
    # Keep real requests only. The audit device also writes a startup check with a separate schema.
    rows = [json.loads(line) for line in log.read_bytes().splitlines()]
    records = [r for r in rows if r.get("type") == "request" and r.get("request", {}).get("path") == "sys/auth"]
    require(records)
    (root / "access.json").write_bytes(canonical(records))


def nginx(root, program):
    web, tcp = available_port(), available_port()
    directory = root / "nginx"
    directory.mkdir()
    (directory / "logs").mkdir()
    template = r"""
daemon off;
master_process off;
events { worker_connections 64; }
http {
    log_format record escape=json '{"request_id":"$request_id","time_iso8601":"$time_iso8601","http_status":$status}';
    access_log ../web.jsonl record;
    server { listen 127.0.0.1:WEB; location / { return 200 "ok"; } }
}
stream {
    log_format record escape=json '{"connection":$connection,"time_iso8601":"$time_iso8601","stream_status":$status}';
    access_log ../network.jsonl record;
    server { listen 127.0.0.1:TCP; proxy_pass 127.0.0.1:WEB; }
}
"""
    conf = directory / "nginx.conf"
    conf.write_text(template.replace("WEB", str(web)).replace("TCP", str(tcp)))
    with running(directory, [str(program), "-p", str(directory) + "/", "-c", str(conf)], environment(root)) as proc:
        wait_for(proc, lambda: fetch(tcp, "/") == b"ok")
        wait_for(proc, lambda: (root / "network.jsonl").stat().st_size)


def storage(root, program):
    database = root / "app.db"
    with closing(sqlite3.connect(database)) as db:
        db.execute("CREATE TABLE events (event TEXT, actor TEXT, time INT)")
        db.execute("INSERT INTO events VALUES ('commit','fixture',?)", (int(time.time()),))
        db.commit()
    env = dict(environment(root), RESTIC_PASSWORD=secrets.token_hex(32), RESTIC_REPOSITORY=str(root / "repository"))
    def run(*args):
        return subprocess.run([program, "--no-cache", "--json", *args], cwd=root, env=env,
                              capture_output=True, timeout=60, check=True).stdout
    run("init")
    run("backup", database.name)
    (root / "snapshots.json").write_bytes(run("snapshots"))
    run("restore", "latest", "--target", str(root / "recovered"))
    restored = root / "recovered" / database.name
    require(restored.read_bytes() == database.read_bytes(), "restore differs")
    (root / "restore.json").write_bytes(canonical({"event": "verified_restore", "asset": "lab-db",
                                                  "time": int(time.time())}))


def guest(root, program, firmware, image, busybox, loader):
    fs = root / "guest"
    for part in ("bin", "lib", "dev", "proc"):
        (fs / part).mkdir(parents=True)
    shutil.copyfile(busybox, fs / "bin/busybox")
    shutil.copyfile(loader, fs / "lib/ld-musl-x86_64.so.1")
    (fs / "init").write_text(r"""#!/bin/busybox sh
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox printf '{"event":"boot","asset":"guest","time":%s,"kernel":"%s"}\n' "$(/bin/busybox date +%s)" "$(/bin/busybox uname -r)" >/dev/ttyS0
while true; do /bin/busybox sleep 60; done
""")
    for name in ("init", "bin/busybox", "lib/ld-musl-x86_64.so.1"):
        (fs / name).chmod(0o755)
    paths = "".join(str(file.relative_to(fs)) + "\n" for file in sorted(fs.rglob("*")))
    with (root / "initramfs").open("wb") as archive:
        subprocess.run(["cpio", "-o", "-H", "newc"], cwd=fs, input=paths.encode(), stdout=archive,
                       stderr=subprocess.PIPE, check=True, timeout=10)
    env = environment(root)
    if os.environ.get("QEMU_LAB_PATH"):
        env["DYLD_LIBRARY_PATH"] = os.environ["QEMU_LAB_PATH"]
    cmd = [str(program), "-L", str(firmware), "-accel", "tcg", "-cpu", "max", "-nodefaults", "-m", "256",
           "-no-reboot", "-nic", "none", "-serial", "file:guest.log", "-kernel", str(image),
           "-initrd", "initramfs", "-append", "console=ttyS0 quiet panic=-1", "-vga", "std",
           "-qmp", "unix:qmp,server=on,wait=off", "-vnc", "unix:display"]
    with running(root, cmd, env) as proc:
        serial = root / "guest.log"
        wait_for(proc, lambda: b'"event":"boot"' in serial.read_bytes())
        boot = next(json.loads(line) for line in serial.read_bytes().splitlines() if line.startswith(b'{"event"'))
        (root / "os.json").write_bytes(canonical(boot))
        with socket.socket(socket.AF_UNIX) as qmp:
            qmp.settimeout(8)
            qmp.connect(str(root / "qmp"))
            with qmp.makefile("rb") as f:
                require("QMP" in json.loads(f.readline()))
                events = []
                def send(command):
                    qmp.sendall(canonical({"execute": command}) + b"\n")
                    while True:
                        row = json.loads(f.readline())
                        if "event" in row:
                            events.append({"instance": "guest", **row})
                        else:
                            require("return" in row)
                            return
                send("qmp_capabilities")
                send("stop")
                send("cont")
                # Connect only to the guest's private display socket. No screen data is requested.
                with socket.socket(socket.AF_UNIX) as display:
                    display.settimeout(5)
                    display.connect(str(root / "display"))
                    require(display.recv(12).startswith(b"RFB "))
                send("query-status")
        for name, kind in (("virtualization", "STOP"), ("desktop", "VNC_CONNECTED")):
            event = next(r for r in events if r["event"] == kind)
            (root / (name + ".json")).write_bytes(canonical(event))
    return boot["kernel"]


def exercise(root, args, resources):
    assets, report = [], {"scope": "local products, read-only inventory, isolated fixtures"}
    def add(identifier, domain, source):
        if isinstance(source, str):
            source = {"file": source}
        assets.append({"id": identifier, "domain": domain, "source": source})

    if args.nginx:
        nginx(root, args.nginx)
        add("reverse-proxy", "web", "web.jsonl")
        add("tcp-proxy", "network", "network.jsonl")
    if args.bao:
        privileged(root, args.bao)
        add("privileged", "pam", "access.json")
    if args.restic:
        storage(root, args.restic)
        add("database", "database", {"sqlite": "app.db", "table": "events"})
        add("snapshots", "backup", "snapshots.json")
        add("restore", "recovery", "restore.json")
        report["byte_identical_restore"] = True
    if args.qemu:
        report["linux"] = guest(root, args.qemu, args.firmware, args.kernel, args.busybox, args.loader)
        add("hypervisor", "virtualization", "virtualization.json")
        add("display", "vdi", "desktop.json")
        add("operating-system", "host", "os.json")
    if args.keycloak:
        add("identity", "iam", resources.enter_context(keycloak(root, args.keycloak)))
    require(assets)
    path = root / "systems.json"
    path.write_bytes(canonical({"tenant": "lab", "systems": assets}))
    home = root / "observer"
    engine = Engine(home, config=config.init_home(home))
    resources.callback(engine.store.close)
    for _ in range(2):
        current = inventory.reconcile(engine, path)
        for item in current["systems"]:
            require(item["stage"] in inventory.GOOD, f'{item["id"]} {item["stage"]} {item.get("error", "")}')
        require(current["observing"] == len(assets))
    report["detected"] = {r["domain"]: r["format"] for r in current["systems"]}
    report["observing"] = current["observing"]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("nginx", "bao", "restic", "qemu", "firmware", "kernel", "busybox", "loader", "keycloak"):
        parser.add_argument("--" + item, type=lambda p: Path(p).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        report = exercise(Path(tmp).resolve(), args, stack)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
