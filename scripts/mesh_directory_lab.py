"""Live route verification across 64 synthetic local services using Envoy and ansible-inventory."""

import argparse
import json
import os
import re
import selectors
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPResponse
from pathlib import Path

from database_lab import command
from infrastructure_lab import environment
from managed_gate_lab import deployment, issue
from mesh_lab import CLIENTS, HOST, SUFFIX, channel, connected, examples, service_cert
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import envoy, service
from dynamic_immunity.control.model import canonical, require


def fixture(stack, root):
    names = [f"svc{i:02}" for i in range(64)]
    listeners = stack.enter_context(selectors.DefaultSelector())
    served = []
    stop = threading.Event()
    for index, name in enumerate(names):
        sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        sock.bind(str(root / (name + ".sock")))
        sock.listen(32)
        listeners.register(sock, selectors.EVENT_READ, (index, name))

    def attend():
        while not stop.is_set():
            for ready, _ in listeners.select(0.05):
                index, name = ready.data
                try:
                    conn, _ = ready.fileobj.accept()
                    with conn:
                        conn.settimeout(1)
                        data = conn.recv(8192)
                        if not data:
                            continue
                        prefix = (
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
                            if index % 2 == 0
                            else b""
                        )
                        served.append(name)
                        conn.sendall(prefix + name.encode())
                except OSError:
                    continue

    thread = threading.Thread(target=attend, daemon=True)
    thread.start()
    stack.callback(thread.join, 4)
    stack.callback(stop.set)
    return names, served


def export(root, binary):
    # Build only our static local INI. Do not read a real inventory or execute a playbook.
    locale = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    (root / "ansible.cfg").write_text("[inventory]\nenable_plugins = ini\n")
    env = dict(environment(root), ANSIBLE_CONFIG=str(root / "ansible.cfg"), LC_ALL=locale, LANG=locale)

    def run(*args):
        return subprocess.run(
            [binary, *args],
            check=True,
            env=env,
            cwd=root,
            stdin=subprocess.DEVNULL,
            timeout=30,
            capture_output=True,
        ).stdout

    version = re.search(rb"core ([0-9.]+)", run("--version"))
    require(version)
    for count in (2, 64, 32):
        lines = ["[managed:children]", "webapps", "stores"]
        for slot, role in enumerate(("webapps", "stores")):
            lines.append("[" + role + "]")
            lines.extend(f"svc{k:02}" for k in range(slot, count, 2))
        (root / "hosts.ini").write_text("\n".join(lines) + "\n")
        (root / f"{count}.json").write_bytes(run("-i", "hosts.ini", "--list"))
    return version[1].decode("ascii")


def exercise(root, args):
    version = export(root, args.ansible)
    port = available_port()

    def update(n):
        shutil.copyfile(root / (str(n) + ".json"), root / "hosts.json")

    def prepare(root, _):
        service_cert(root, "gateway", "*." + SUFFIX)
        issue(root, "east", "east." + CLIENTS)
        for tag in ("site-ca", "clients-ca"):
            shutil.copyfile(root / "ca.pem", root / (tag + ".pem"))
        cfg = root / "config"
        rule = {"listen": HOST, "port": port, "channels": {k: {"socket_dir": str(root)} for k in ("front", "data")}}
        roster = {"kind": "ansible", "file": "hosts.json", "group": "managed"}
        (root / "plan.json").write_bytes(canonical(rule))
        (root / "roster.json").write_bytes(canonical(roster))
        setup_args = (
            "mesh-config",
            "lab",
            "branch",
            cfg,
            "--roster",
            root / "roster.json",
            "--node",
            "office",
            "--zone",
            "ingress",
            "--origin",
            f"https://127.0.0.1:{available_port()}",
            "--proxy-cert",
            root / "proxy.pem",
            "--role",
            "webapps=front:http",
            "--role",
            "stores=data:tcp",
            "--service-suffix",
            SUFFIX,
            "--clients",
            CLIENTS,
            "--tls-dir",
            root,
            "--discovery",
            root / "plan.json",
        )
        require(not command(*setup_args)["active"])
        update(2)
        return service.read(cfg / "inventory.json")["catalogs"][0]

    with ExitStack() as stack:
        names, served = fixture(stack, root)
        routes = {k: {"port": port} for k in names}

        def call(name):
            try:
                with channel(root, routes, name, "east") as client:
                    if int(name[-2:]) % 2 == 0:
                        client.sendall(
                            f"GET / HTTP/1.1\r\nHost: {name}.{SUFFIX}\r\nConnection: close\r\n\r\n".encode()
                        )
                        with HTTPResponse(client) as reply:
                            reply.begin()
                            return reply.read(5).decode() if reply.status == 200 else ""
                    client.sendall(b"status\n")
                    with client.makefile("rb") as stream:
                        return stream.read(5).decode()
            except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
                return ""

        trial = stack.enter_context(
            deployment(
                root,
                roles={"front": "service.access", "data": "service.access"},
                active={k: None for k in names[:2]},
                peers=["proxy"],
                sensor_fact="network.alert",
                targets=["service.access"],
                examples=examples,
                mesh=prepare,
            )
        )
        _, _, poll, _, gate, _, _ = trial
        bootstrap = root / "observer/connections/envoy-branch/envoy.json"
        edge = root / "edge"
        edge.mkdir()
        cmd = [args.envoy, "--disable-hot-restart", "--concurrency", "2", "-l", "warning", "-c", bootstrap]
        proc = stack.enter_context(running(edge, cmd, environment(root)))
        wait_for(proc, lambda: connected(port))
        stack.enter_context(envoy.serving(gate, root))
        require([call(k) for k in names[:2]] == names[:2])
        require(not call(names[-1]))
        update(64)
        start = time.monotonic()
        require(poll()["mesh_published"] == 64)
        wait_for(proc, lambda: call(names[-1]) == names[-1])
        elapsed = round((time.monotonic() - start) * 1000, 2)
        with ThreadPoolExecutor(max_workers=6) as pool:
            result = list(pool.map(call, names))
        require(result == names and set(served) == set(names))
        require(gate.refresh()["checked"] == 64)
        full = poll()
        require(full["mesh_http_checked"] == full["mesh_tcp_checked"] == 32 and full["stage"] == "connected")
        update(32)
        smaller = poll()
        require(smaller["mesh_published"] == 32 and len(smaller["removed"]) == 32)
        previous = len(served)
        with ThreadPoolExecutor(max_workers=6) as pool:
            require(not any(pool.map(call, names[32:])))
        require(len(served) == previous)
        wait_for(proc, lambda: call(names[0]) == names[0])
        require(proc.poll() is None)
        return {
            "source": "ansible-inventory --list, ansible-core " + version,
            "initial": 2,
            "expanded": 64,
            "one_envoy_process": True,
            "verified_http": 32,
            "verified_tcp": 32,
            "wrong_destination": 0,
            "withdrawn": 32,
            "withdrawn_reached_service": 0,
            "remaining_route_verified": True,
            "publication_to_first_observed_new_route_ms": elapsed,
            "scope": "64 isolated local Unix socket services with distinct synthetic replies, loopback mTLS and a single Envoy process. Includes polling delay.",
        }


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible", type=Path, required=True)
    parser.add_argument("--envoy", type=Path, required=True)
    args = parser.parse_args()
    args.ansible = args.ansible.absolute()
    args.envoy = args.envoy.absolute()
    require(os.name == "posix" and os.geteuid() != 0)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp).resolve(), args), indent=2, sort_keys=True))
