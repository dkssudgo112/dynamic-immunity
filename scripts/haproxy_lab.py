"""Real HAProxy TCP admission in front of two disposable, loopback-only Redis servers."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from extension_lab import deployment, keys
from infrastructure_lab import environment
from kubernetes_lab import certificates
from vendor_lab import available_port, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory
from dynamic_immunity.onboarding.haproxy import Routes


def panel(tag):
    rows = []
    for service in ("archive", "jobs"):
        for _ in range(4):
            for sensitive in (False, True):
                for managed in (False, True):
                    who, at = f"{tag}-{len(rows)}", 1700000000 + len(rows)
                    body = {"sensitive": sensitive, "managed": managed}
                    rows.append({"id": who, "actor": who, "time": at, "target": "network.connect",
                                 "label": "incident" if sensitive and not managed else "normal",
                                 "event": {"event": "connect", "time": at, "actor": who, **body},
                                 "request": {"operation": "open_" + service, "body": body}})
    return rows


def ready(port):
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        return True


def check(root, who, port, credential):
    tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
    tls.load_cert_chain(root / (who + ".pem"), root / (who + ".key"))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=4) as raw, \
                tls.wrap_socket(raw, server_hostname="127.0.0.1") as channel:
            channel.sendall(b"PING\r\n")
            with channel.makefile("rb") as read:
                value = read.readline(256)
                if not value:
                    return False
                require(value.startswith(b"-NOAUTH"), "service-native authentication lost")
                channel.sendall(b"AUTH " + credential.encode("ascii") + b"\r\nPING\r\n")
                require(read.readline(128) == b"+OK\r\n" and read.readline(128) == b"+PONG\r\n")
                return True
    except (ConnectionResetError, ssl.SSLEOFError, BrokenPipeError):
        return False


def exercise(root, proxy, redis, provider="local"):
    certificates(root)
    pem = root / "server-bundle.pem"
    pem.write_bytes((root / "server.pem").read_bytes() + (root / "server.key").read_bytes())
    pem.chmod(0o600)
    env = environment(root)
    if os.environ.get("HAPROXY_LAB_PATH"):
        env["DYLD_LIBRARY_PATH"] = os.environ["HAPROXY_LAB_PATH"]
    services, passwords = {}, {}
    with ExitStack() as stack:
        for name in ("archive", "jobs"):
            directory = root / name
            directory.mkdir()
            port, passwords[name] = available_port(), secrets.token_hex(32)
            conf = directory / "redis.conf"
            conf.write_text(f'bind 127.0.0.1\nport {port}\nrequirepass {passwords[name]}\nsave ""\nappendonly no\n')
            conf.chmod(0o600)
            server = stack.enter_context(running(directory, [redis, conf], env))
            wait_for(server, lambda bound=port: ready(bound))
            services[name] = {"listen": "127.0.0.1", "port": available_port(), "local_port": port,
                              "sensitive": name == "archive"}
        cfg = {"tenant": "lab", "system": "gateway", "client_ca": "ca.pem", "server_pem": pem.name,
               "services": services, "clients": [{"cert": "review.pem", "managed": True, "services": ["archive"]},
               {"cert": "fixture.pem", "managed": False, "services": ["archive", "jobs"]}]}
        path = root / "routes.json"
        path.write_bytes(canonical(cfg))
        routes = Routes(path)
        directory = root / "edge"
        routes.generate(directory)
        cmd = [proxy, "-f", directory / "haproxy.cfg"]
        subprocess.run([*cmd, "-c"], env=env, cwd=directory, capture_output=True, check=True, timeout=15)
        spec = routes.specification(True)
        metrics = {}
        with deployment(root, keys(root), "gateway", spec, panel, "DI_MONITOR_PROXY",
                        provider=provider, metrics=metrics) as (_, site_port, worker):
            require(metrics["projections"] == {"open_archive": provider, "open_jobs": provider})
            with routes.endpoint(directory, site_port, "DI_SITE_CLIENT") as endpoint:
                thread = threading.Thread(target=endpoint.serve_forever, args=(.02,), daemon=True)
                thread.start()
                try:
                    process = stack.enter_context(running(directory, [*cmd, "-db"], env))
                    wait_for(process, lambda: ready(services["jobs"]["port"]))
                    for cert, name, expected in (("review", "archive", True), ("fixture", "archive", False),
                                                 ("fixture", "jobs", True), ("review", "jobs", False)):
                        accepted = check(root, cert, services[name]["port"], passwords[name])
                        require(accepted == expected, f"wrong connection result for {name} and {cert}")
                    observations = worker.guard.status()["observations"]
                    require(observations["total"] == 3 and observations["denied"] == 1 and not observations["drift"])
                    (root / "spec.json").write_bytes(canonical(spec))
                    source = {"spec": "spec.json", "port": site_port, "node": "office", "key_env": "DI_MONITOR_PROXY"}
                    manifest = root / "inventory.json"
                    manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [
                        {"id": "databases", "kind": "haproxy", "source": source}]}))
                    home = root / "observer"
                    observer = Engine(home, config=config.init_home(home))
                    stack.callback(observer.store.close)
                    status = inventory.reconcile(observer, manifest, require_gates=True)
                    require(status["stage"] == "connected" and status["recent_gate_checks"] == 2)
                    require(sorted(item["gate"]["checks"] for item in status["systems"]) == [1, 2])
                finally:
                    endpoint.shutdown()
                    thread.join(timeout=2)
            require(not check(root, "review", services["archive"]["port"], passwords["archive"]),
                    "unexpected grant without the local agent")
    return {"scope": "loopback HAProxy and Redis, generated configuration, synthetic policy approval and soak",
            "services": 2, "native_auth_retained": True, "allowed": 2, "vetoed": 1,
            "native_client_denial": 1, "agent_unavailable_denial": 1, "verified_services": 2, "design": metrics}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("haproxy", type=Path)
    parser.add_argument("redis", type=Path)
    parser.add_argument("--provider", choices=("local", "openai", "anthropic"), default="local",
                        help="explicitly allow external inference on anonymous synthetic tables")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            key: secrets.token_hex(32) for key in ("DI_PANEL_KEY", "DI_SITE_CLIENT", "DI_MONITOR_PROXY")}):
        print(json.dumps(exercise(Path(tmp).resolve(), args.haproxy.resolve(), args.redis.absolute(), args.provider),
                         sort_keys=True, indent=2))
