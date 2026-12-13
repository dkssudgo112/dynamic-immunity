"""Real Collector, nginx and Redis. Temporary roles. No host discovery or production data."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from extension_lab import deployment, git_lab, keys
from infrastructure_lab import api, environment
from kubernetes_lab import certificates
from vendor_lab import available_port, fetch, running, wait_for

import dynamic_immunity
from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.demo.extensions import specification
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, receiver

PEER = "sender.lab.invalid"


def port_open(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1):
        return True


def launch(root, nginx, redis, http_port, cache_port, stack):
    web, cache = root / "web", root / "cache"
    for d in (web, cache):
        d.mkdir()
    (web / "logs").mkdir()
    (web / "nginx.conf").write_text("""
daemon off;
master_process off;
pid nginx.pid;
error_log logs/error.log;
events {}
http {
    access_log off;
    client_body_temp_path logs/client;
    proxy_temp_path logs/proxy;
    fastcgi_temp_path logs/fcgi;
    uwsgi_temp_path logs/uwsgi;
    scgi_temp_path logs/scgi;
    server {
        listen 127.0.0.1:PORT;
        location /stub_status { stub_status; }
        location / { return 200 'ok'; }
    }
}
""".replace("PORT", str(http_port)))
    server = stack.enter_context(running(web, [nginx, "-p", str(web) + "/", "-c", str(web / "nginx.conf")],
                                        environment(web)))
    wait_for(server, lambda: b"Active connections" in fetch(http_port, "/stub_status"))
    settings = cache / "redis.conf"
    settings.write_text(f'bind 127.0.0.1\nport {cache_port}\nsave ""\nappendonly no\ndaemonize no\n')
    db = stack.enter_context(running(cache, [redis, settings], environment(cache)))
    wait_for(db, lambda: port_open(cache_port))
    require(fetch(http_port, "/orders") == b"ok")
    with socket.create_connection(("127.0.0.1", cache_port), timeout=2) as connection:
        connection.sendall(b"PING\r\n")
        require(connection.recv(256).startswith(b"+PONG"))


def tool(root, *args):
    runtime = dict(environment(root), PYTHONDONTWRITEBYTECODE="1",
                   PYTHONPATH=str(Path(dynamic_immunity.__file__).resolve().parents[1]))
    proc = subprocess.run([sys.executable, "-m", "dynamic_immunity", "--home", str(root/"manager"),
                           "onboard", *args], cwd=root, env=runtime, capture_output=True, timeout=20, check=True)
    return json.loads(proc.stdout)


def prepare(root, program, port, folder, args):
    report = tool(root, "telemetry-config", "lab", "apps", folder, "--endpoint", f"https://127.0.0.1:{port}",
                  "--peer", PEER, *args)
    require(not report["active"])
    observer = root / folder / "observer"
    collector = root / folder / "collector"
    for original, target in (("server.pem", "server.pem"), ("server.key", "server.key"), ("ca.pem", "client-ca.pem")):
        shutil.copyfile(root / original, observer / target)
    for original, target in (("review.pem", "client.pem"), ("review.key", "client.key"), ("ca.pem", "server-ca.pem")):
        shutil.copyfile(root / original, collector / target)
    flags = []
    if "--attach" in args:
        path = root / args[args.index("--attach") + 1]
        flags += ["--config", str(path)]
        require(tool(root, "telemetry-check", folder, "--base", str(path))["base_checked"])
    else:
        require(not tool(root, "telemetry-check", folder)["base_checked"])
    flags += ["--config", str(collector / "collector.yaml")]
    runtime = dict(environment(collector), DI_TELEMETRY_DIR=str(collector))
    subprocess.run([program, "validate", *flags], env=runtime, cwd=collector, capture_output=True,
                   check=True, timeout=20)
    return observer/"inventory.json", collector, [program, *flags]


def send(port, service_name, signals=("metrics", "logs", "traces")):
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": service_name}}]}
    stamp = str(time.time_ns())
    events = {"logs": {"logRecords": [{"timeUnixNano": stamp, "body": {"stringValue": "fixture-private"}}]},
              "metrics": {"metrics": [{"name": "lab.purchase", "gauge": {"dataPoints": [
                  {"timeUnixNano": stamp, "asInt": "1"}]}}]},
              "traces": {"spans": [{"startTimeUnixNano": stamp, "endTimeUnixNano": stamp, "name": "fixture-private",
                                    "traceId": "a" * 32, "spanId": "b" * 16, "kind": 2}]}}
    for signal in signals:
        capital = "Spans" if signal == "traces" else signal.capitalize()
        payload = {"resource" + capital: [{"resource": resource, "scope" + capital: [events[signal]]}]}
        api(port, "POST", "/v1/" + signal, canonical(payload), {"Content-Type": "application/json"})


def observe(engine, path, queues, predicate, proc):
    until = time.monotonic() + 35
    while time.monotonic() < until and proc.poll() is None:
        current = inventory.reconcile(engine, path, listeners=queues)
        if predicate(current):
            return current
        time.sleep(.2)
    raise RuntimeError("collector did not deliver the expected resource summaries")


def summary(report):
    return {k: report[k] for k in ("observing", "telemetry_logs", "telemetry_metrics", "telemetry_traces",
                                    "recent_gate_checks", "attention")}


def verify_gate(root, engine, path, queues, member):
    """The same telemetry identity has no coverage until an installed product hook is actually invoked."""
    spec = dict(specification("git-receive"), system=member)
    settings = {k: secrets.token_hex(32) for k in ("DI_PANEL_KEY", "DI_SITE_CLIENT", "DI_MONITOR_GIT")}
    with patch.dict(os.environ, settings), deployment(
            root, keys(root), "git-receive", spec, monitor_env="DI_MONITOR_GIT") as (sdk, port, _):
        site = json.loads((sdk.parent/"site.json").read_bytes())
        site["monitor_env"] = "DI_MONITOR_GIT"
        (root/"site.json").write_bytes(canonical(site))
        bound = path.with_name("monitored.json")
        tool(root, "telemetry-bind", str(path), str(bound), "--site", f"{port}=site.json")
        first = inventory.reconcile(engine, bound, listeners=queues, require_gates=True)
        require(first["stages"] == {"awaiting_checks": 1} and first["recent_gate_checks"] == 0)
        result = git_lab(sdk, port)
        after = inventory.reconcile(engine, bound, listeners=queues, require_gates=True)
        gate = after["systems"][0]["gate"]
        require(after["stage"] == "connected" and after["recent_gate_checks"] == 1)
        require(gate["checks"] == 2 and gate["denied"] == 1 and result["ref_preserved"])
    lost = inventory.reconcile(engine, bound, listeners=queues, require_gates=True)
    require(lost["stages"] == {"gate_unverified": 1} and not lost["healthy_gates"])
    return {"before_checks": first["stage"], "checked": gate["checks"], "denied": gate["denied"],
            "ref_preserved": True, "after": after["stage"], "monitor_stopped": lost["systems"][0]["stage"]}


def exercise(root, program, nginx, redis):
    certificates(root, client_dns=PEER)
    ports = set()
    while len(ports) < 7:
        ports.add(available_port())
    gateway, http, grpc, web, cache, second, origin = sorted(ports)
    path, folder, cmd = prepare(root, program, gateway, "generated", [
        "--http-port", str(http), "--grpc-port", str(grpc), "--host", "node",
        "--nginx", f"front={web}", "--redis", f"cache={cache}"])
    home = root / "hub"
    engine = Engine(home, config=config.init_home(home))
    try:
        with ExitStack() as stack:
            queues = stack.enter_context(receiver.serving(engine, path))
            empty = inventory.reconcile(engine, path, listeners=queues)
            require(empty["telemetry_gaps"] == 3 and not empty["observing"])
            launch(root, nginx, redis, web, cache, stack)
            proc = stack.enter_context(running(folder, cmd, environment(folder)))
            wait_for(proc, lambda: port_open(http))
            send(http, "first-private")
            first = observe(engine, path, queues, lambda r: r["observing"] == 4 and r["telemetry_traces"] == 1
                            and r["telemetry_logs"] == 1 and r["telemetry_metrics"] == 4, proc)
            send(http, "second-private", ("traces",))
            second_report = observe(engine, path, queues, lambda r: r["observing"] == 5, proc)
            require(second_report["telemetry_traces"] == 2 and not queues["apps"].counts["rejected"])
        engine.store.close()
        engine = Engine(home)
        with receiver.serving(engine, path) as queues:
            after = inventory.reconcile(engine, path, listeners=queues)
            require(after["stages"] == {"idle": 5} and after["recent_gate_checks"] == 0)
        saved = str([r["value"] for r in engine.store._all("SELECT value FROM kv")])
        require(all(token not in saved for token in ("fixture-private", "first-private", "second-private", PEER)))
    finally:
        engine.store.close()

    base = {"receivers": {"otlp": {"protocols": {"http": {"endpoint": f"127.0.0.1:{origin}"}}}},
            "exporters": {"file": {"path": "old.json"}},
            "service": {"telemetry": {"metrics": {"level": "none"}}, "pipelines": {
                "logs": {"receivers": ["otlp"], "exporters": ["file"]},
                "traces": {"receivers": ["otlp"], "exporters": ["file"]}}}}
    (root/"existing.json").write_bytes(canonical(base))
    path, folder, cmd = prepare(root, program, second, "overlay", ["--attach", "existing.json", "--pipeline", "logs"])
    observer = root/"other"
    engine = Engine(observer, config=config.init_home(observer))
    try:
        runtime = dict(environment(root), DI_TELEMETRY_DIR=str(folder))
        with receiver.serving(engine, path) as queues, running(root, cmd, runtime) as proc:
            wait_for(proc, lambda: port_open(origin))
            send(origin, "selected", ("logs",))
            send(origin, "excluded", ("traces",))
            observed = observe(engine, path, queues, lambda r: r["telemetry_logs"] == 1, proc)
            wait_for(proc, lambda: (root/"old.json").exists() and b"excluded" in (root/"old.json").read_bytes())
            require(b"selected" in (root/"old.json").read_bytes())
            require((root/"existing.json").read_bytes() == canonical(base))
            gate = verify_gate(root, engine, path, queues, observed["systems"][0]["id"])
        require(observed["total"] == 1 and not observed["telemetry_traces"] and queues["apps"].counts["accepted"] == 1)
    finally:
        engine.store.close()
    return {"scope": "loopback Collector, host CPU and memory, nginx and Redis metrics, synthetic app signals",
            "git_gate": gate, "approval": "synthetic with simulated soak",
            "before_first_data": empty["telemetry_gaps"], "first": summary(first), "after_join": summary(second_report),
            "after_restart": after["stages"], "overlay": {"previous_exports": 2, "selected": 1, "unselected": 0}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("otel", "nginx"):
        parser.add_argument("--" + argument, type=lambda p: Path(p).resolve(strict=True), required=True)
    # Ubuntu packages use a multicall binary. Resolving the link can invoke the database checker.
    parser.add_argument("--redis", type=lambda p: Path(p).absolute(), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp).resolve(), args.otel, args.nginx, args.redis), indent=2, sort_keys=True))
