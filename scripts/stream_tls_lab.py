"""Verify both TLS legs, backend failures and selective withdrawal under continuous Redis traffic."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import ssl
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from statistics import median

from infrastructure_lab import environment
from kubernetes_lab import certificates
from managed_gate_lab import deployment, issue
from mesh_lab import CLIENTS, HOST, backend_counter, channel, examples, service_cert
from stream_lab import denied, directory, elapsed_until, identities
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import service, stream_transport
from dynamic_immunity.control.model import canonical, require

PRIVATE = "backend.example.invalid"


def configure(root, port, backend, *, inspection=None):
    tls = identities(root)
    issue(root, "upstream", "gateway.ops.example.invalid")
    for ext in (".key", ".pem"):
        shutil.copyfile(root/("upstream"+ext), tls/("upstream"+ext))
    (tls/"upstream.key").chmod(0o600)
    shutil.copyfile(root/"redis/ca.pem", tls/"upstream-ca.pem")
    plan = {"listen": HOST, "port": port, "clients": {"data": CLIENTS},
            "channels": {"data": {"suffix": PRIVATE, "port": backend, "loopback": True}}}
    if inspection:
        plan["inspection"] = {"data": inspection}
    (root/"items.csv").write_text("id,role,created\ncache,app,one\n")
    _, manifest = directory(root, plan, "--role", "app=data")
    return service.read(manifest)["catalogs"][0]


def connect(stack, root, port, actor, password):
    conn = stack.enter_context(channel(root, {"cache": {"port": port}}, "cache", actor))
    reader = stack.enter_context(conn.makefile("rb"))
    conn.sendall(b"PING\r\n")
    require(reader.readline(128).startswith(b"-NOAUTH"))
    conn.sendall(b"AUTH "+password.encode()+b"\r\n")
    require(reader.readline(128) == b"+OK\r\n")
    return conn, reader


def ping(pair):
    conn, reader = pair
    try:
        conn.sendall(b"PING\r\n")
        return reader.readline(128) == b"+PONG\r\n"
    except (ConnectionError, ssl.SSLError):
        return False


def prepare_redis(root):
    db = root/"redis"
    db.mkdir(mode=0o700)
    certificates(db)
    service_cert(db, "cache", "cache."+PRIVATE)
    password, front, back = secrets.token_hex(24), available_port(), available_port()
    conf = db/"redis.conf"
    conf.write_text(f'bind 127.0.0.1\nport 0\ntls-port {back}\ntls-auth-clients yes\n'
                    f'tls-cert-file {db}/cache.pem\ntls-key-file {db}/cache.key\ntls-ca-cert-file {root}/ca.pem\n'
                    f'unixsocket {db}/cache.sock\nunixsocketperm 700\nrequirepass {password}\nsave ""\nappendonly no\n')
    return db, conf, password, front, back


def run(root, server, count):
    db, conf, password, front, back = prepare_redis(root)
    with deployment(root, roles={"data": "service.access"}, active={"cache": "data"}, peers=[],
                    sensor_fact="network.alert", targets=["service.access"], examples=examples,
                    mesh=lambda folder, _: configure(folder, front, back)) as trial:
        stack, _, poll, app, gate, clock, _ = trial
        stack.enter_context(stream_transport.serving(gate, root))
        denied(root, front, "east", "cache")
        require(gate.refresh()["checked"] == 1)
        down = poll()
        require(down["stage"] == "attention" and down["stream_checked"] == down["stream_backend_errors"] == 1)
        require(down["stream_opened"] == 0)
        proc = stack.enter_context(running(db, [server, conf], environment(db)))
        wait_for(proc, lambda: (db/"cache.sock").is_socket())
        counter = backend_counter(stack, db, back, True, password)
        baseline = counter()
        with ExitStack() as clients:
            east, west = [], []
            for _ in range(count//2):
                for actor, pairs in (("east", east), ("west", west)):
                    pairs.append(connect(clients, root, front, actor, password))
            require(counter() == baseline+count)
            require(gate.refresh()["checked"] == 1)
            up = poll()
            require(up["stream_opened"] == 1 and up["stream_backend_errors"] == 0 and up["stage"] == "connected")
            require(up["guards"][0]["streams"]["active"] == count)
            require(up["systems"][0]["gate"]["checks"] == count+1)
            (root/"items.csv").write_text("id,role,created\ncache,app,one\nwrong,app,one\n")
            poll()
            denied(root, front, "east", "wrong")
            require(gate.refresh()["checked"] == 2)
            mismatched = poll()
            require(mismatched["stage"] == "attention" and mismatched["stream_backend_errors"] == 1)
            require(mismatched["stream_opened"] == 1 and mismatched["stream_checked"] == 2)
            (root/"items.csv").write_text("id,role,created\ncache,app,one\n")
            poll()
            times = []
            for _ in range(5):
                for pair in east+west:
                    start = time.perf_counter_ns()
                    require(ping(pair))
                    times.append((time.perf_counter_ns()-start)/1e6)
            signal = {"event": "alert", "actor": "east."+CLIENTS, "time": int(clock())}
            sent = time.monotonic()
            require(app("review", "data").signal("cache", signal)["accepted"] == 1)
            start = time.monotonic()
            ack_ms = round(1000*(start-sent), 3)
            active = east
            allowed_in_window = 0
            while active:
                active = [pair for pair in active if ping(pair)]
                allowed_in_window += len(active)
                require(all(ping(pair) for pair in west), "unrelated connection interrupted")
                require(time.monotonic()-start < 5)
                if active:
                    time.sleep(.01)
            duration = round(1000*(time.monotonic()-start), 3)
            require(allowed_in_window == 0, "a PING started after the risk acknowledgement reached Redis")
            require(gate.stream_stats.snapshot()["revoked"] == len(east))
            total = counter()
            denied(root, front, "east", "cache")
            require(total == counter())
            require(all(ping(pair) for pair in west))
            # An invalid HMAC must close every remaining session and block new handshakes to the real backend.
            packet = service.read(gate.roster)
            packet["signature"] = "f"*64
            gate.roster.write_bytes(canonical(packet))
            tamper_ms = elapsed_until(lambda: gate.stream_stats.snapshot()["active"] == 0)
            require(not any(ping(pair) for pair in west))
            denied(root, front, "west", "cache")
            require(total == counter())
            return {"scope": "Local Redis requiring mTLS and native authentication, gateway mTLS, two identities",
                    "simulated": "directory, approvals, policy clock and independent risk signal",
                    "sessions": count, "withdrawn_under_load": len(east), "unrelated_sessions_preserved": len(west),
                    "pings_before_withdrawal": len(times), "selected_pings_accepted_after_ack": allowed_in_window,
                    "median_ms": round(median(times), 3), "p95_ms": round(sorted(times)[(95*len(times)-1)//100], 3),
                    "signal_ack_ms": ack_ms, "all_selected_closed_after_ack_ms": duration,
                    "invalid_signature_closed_ms": tamper_ms,
                    "unavailable_backend_detected": True, "mismatched_service_certificate_detected": True,
                    "recovered_without_restart": True, "denied_backend_connections": 0,
                    "site_counters": gate.stream_stats.snapshot()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--redis", type=Path, required=True)
    parser.add_argument("--sessions", type=int, default=16)
    args = parser.parse_args()
    require(2 <= args.sessions <= 96 and args.sessions % 2 == 0 and os.name == "posix" and os.geteuid() != 0)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory_name:
        # Ubuntu installs a multicall binary. Its invocation name must remain redis-server.
        print(json.dumps(run(Path(directory_name).resolve(), args.redis.absolute(), args.sessions),
                         indent=2, sort_keys=True))
