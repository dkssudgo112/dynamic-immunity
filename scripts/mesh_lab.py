"""Real Envoy v3 checks, a disposable Kubernetes Service directory, HTTP and Redis on loopback only."""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from unittest.mock import patch

from database_lab import command
from infrastructure_lab import environment
from kubernetes_lab import NS, RBAC, certificates, control_plane
from managed_gate_lab import deployment, issue, panel
from vendor_lab import available_port, running, wait_for

from dynamic_immunity.control import adapters, envoy, service, stream
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.onboarding import mesh
from dynamic_immunity.store import Store

HOST = "127.0.0.1"
SUFFIX = NS + ".svc.cluster.local"
CLIENTS = "employees.example.invalid"
SERVICES = f"/api/v1/namespaces/{NS}/services"


class Portal(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"portal ready")

    def log_message(self, *args):
        pass


def examples(prefix):
    return [dict(case, facts=[f.replace("database.bulk", "service.access") for f in case["facts"]])
            for case in panel(prefix)]


def service_cert(root, member, dns=None):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=root, timeout=15, check=True, capture_output=True)

    (root/"server-extensions").write_text("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
        f"subjectAltName=DNS:{dns or member+'.'+SUFFIX}\n")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", member+".key", "-out", member+".csr",
        "-subj", "/CN=local-trial")
    run("x509", "-req", "-in", member+".csr", "-days", "1", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-extfile", "server-extensions", "-out", member+".pem")


def enroll(api, alias, role):
    api.create(SERVICES, {"kind": "Service", "apiVersion": "v1",
                          "metadata": {"namespace": NS, "name": alias, "labels": {mesh.LABEL: role}},
                          "spec": {"ports": [{"port": 4321}], "selector": {"app": alias}}})


def setup(api):
    api.create("/api/v1/namespaces", {"kind": "Namespace", "apiVersion": "v1", "metadata": {"name": NS}})
    base = f"/apis/{RBAC}/v1/namespaces/{NS}/"
    api.create(base+"roles", {"kind": "Role", "apiVersion": RBAC+"/v1", "metadata": {"name": "observer"},
                              "rules": [{"apiGroups": [""], "resources": ["services"], "verbs": ["list"]}]})
    api.create(base+"rolebindings", {"kind": "RoleBinding", "apiVersion": RBAC+"/v1", "metadata": {"name": "reader"},
                                     "subjects": [{"kind": "User", "apiGroup": RBAC, "name": "reader"}],
                                     "roleRef": {"apiGroup": RBAC, "kind": "Role", "name": "observer"}})
    enroll(api, "portal", "web")


def channel(root, routes, member, actor):
    tls = ssl.create_default_context(cafile=str(root/"ca.pem"))
    if actor:
        tls.load_cert_chain(root/(actor+".pem"), root/(actor+".key"))
    with socket.create_connection((HOST, routes[member]["port"]), timeout=4) as sock:
        return tls.wrap_socket(sock, server_hostname=member+"."+SUFFIX)


def http(root, routes, actor="east", *, host="portal."+SUFFIX):
    with channel(root, routes, "portal", actor) as sock:
        sock.sendall(("GET /private-path?token=fixture-only HTTP/1.1\r\nHost: " + host +
                      "\r\nConnection: close\r\nAuthorization: Bearer fixture-only\r\n"
                      "X-Forwarded-Client-Cert: By=west.employees.example.invalid\r\n\r\n").encode("ascii"))
        with HTTPResponse(sock) as response:
            response.begin()
            if response.status == 200:
                require(response.read(256) == b"portal ready")
            return response.status


def tcp(root, routes, password, actor="east"):
    try:
        with channel(root, routes, "cache", actor) as conn, conn.makefile("rb") as f:
            conn.sendall(b"PING\r\n")
            first = f.readline(128)
            if not first:
                return False
            require(first.startswith(b"-NOAUTH"), "Redis authentication missing")
            conn.sendall(b"AUTH " + password.encode() + b"\r\nPING\r\n")
            require(f.readline(128) == b"+OK\r\n" and f.readline(128) == b"+PONG\r\n")
            return True
    except (ConnectionResetError, BrokenPipeError, ssl.SSLError):
        return False


def backend_counter(stack, db, port, dynamic, password):
    """Read Redis's own connection counter over one existing administrative connection."""
    if dynamic:
        sock = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        sock.settimeout(3)
        sock.connect(str(db/"cache.sock"))
    else:
        sock = stack.enter_context(socket.create_connection((HOST, port), timeout=3))
    reader = stack.enter_context(sock.makefile("rb"))
    sock.sendall(b"AUTH "+password.encode()+b"\r\n")
    require(reader.readline(128) == b"+OK\r\n")

    def count():
        sock.sendall(b"INFO stats\r\n")
        raw = reader.readline(80)
        require(raw.startswith(b"$") and 0 < int(raw[1:]) < 65536)
        info = reader.read(int(raw[1:])+2)
        return int(re.search(rb"total_connections_received:(\d+)", info)[1])
    return count


def connected(port):
    with socket.create_connection((HOST, port), timeout=1):
        return True


def prepare_directory(root, api, routes, dynamic):
    extra = []
    if dynamic:
        service_cert(root, "gateway", "*."+SUFFIX)
        issue(root, "upstream", "backend.clients.example.invalid")
        shutil.copyfile(root/"ca.pem", root/"upstream-ca.pem")
        plan = {"listen": HOST, "port": routes["portal"]["port"], "channels": {
            "front": {"suffix": "private.example.invalid", "port": routes["portal"]["local_port"], "loopback": True},
            "data": {"socket_dir": str(root/"redis")}}}
        (root/"discovery.json").write_bytes(canonical(plan))
        extra = ["--discovery", root/"discovery.json"]
    else:
        for alias in routes:
            service_cert(root, alias)
    for who in ("east", "west"):
        issue(root, who, who+"."+CLIENTS)
    issue(root, "outside", "reader.unrelated.example.invalid")
    for name in ("site-ca", "clients-ca"):
        shutil.copyfile(root/"ca.pem", root/(name+".pem"))
    bundle = root/"config"
    receipt = command("mesh-config", "lab", "branch", bundle, "--namespace", NS, "--api", api.origin,
                      "--ca", "cluster-ca.pem", "--key-env", "DI_PRODUCT_MESH_READER", "--node", "office",
                      "--zone", "ingress", "--origin", f"https://127.0.0.1:{available_port()}",
                      "--proxy-cert", root/"proxy.pem", "--role", "web=front:http", "--role", "store=data:tcp",
                      "--service-suffix", SUFFIX, "--clients", CLIENTS, "--tls-dir", root, "--share-attempts", *extra)
    shutil.copyfile(root/"kube/ca.pem", root/"cluster-ca.pem")
    shutil.copyfile(root/"cluster-ca.pem", bundle/"cluster-ca.pem")
    manifest = bundle/"inventory.json"
    require(command("mesh-check", manifest)["total"] == 1)
    require(not receipt["active"] and receipt["dynamic"] == dynamic)
    if not dynamic:
        (root/"routes.json").write_bytes(canonical(routes))
        proxy = command("mesh-proxy", manifest, root/"routes.json", root/"gateway.json", "--tls-dir", root,
                        "--sha256", receipt["digest"])
        require(not proxy["active"] and proxy["listeners"] == len(routes))
    return service.read(manifest)["catalogs"][0]


def wait_for_route(process, root, routes):
    def ready():
        try:
            with channel(root, routes, "cache", "west"):
                return True
        except ssl.SSLError:
            return False
    wait_for(process, ready)


def exercise(root, args):
    env, password, token = environment(root), secrets.token_hex(24), secrets.token_hex(32)
    cluster, db, gateway = (root/k for k in ("kube", "redis", "edge"))
    for folder in (cluster, db, gateway):
        folder.mkdir(mode=0o700)
    certificates(cluster)
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, DI_PRODUCT_MESH_READER=token))
        api = stack.enter_context(control_plane(cluster, args.envtest, available_port(), token))
        setup(api)
        dynamic = args.dynamic
        port = available_port()
        conf = db/"redis.conf"
        local = f'unixsocket {db}/cache.sock\nunixsocketperm 700\nport 0' if dynamic else f'port {port}'
        conf.write_text(f'bind 127.0.0.1\n{local}\nrequirepass {password}\nsave ""\nappendonly no\n')
        conf.chmod(0o600)
        redis = stack.enter_context(running(db, [args.redis, conf], env))
        wait_for(redis, lambda: (db/"cache.sock").is_socket() if dynamic else connected(port))
        connections = backend_counter(stack, db, port, dynamic, password)
        portal = stack.enter_context(ThreadingHTTPServer((HOST, 0), Portal))
        if dynamic:
            service_cert(cluster, "portal", "portal.private.example.invalid")
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(cluster/"portal.pem", cluster/"portal.key")
            tls.verify_mode = ssl.CERT_REQUIRED
            # The dedicated local app must trust the separate upstream identity of the gateway.
            def enable_backend():
                tls.load_verify_locations(cafile=str(root/"ca.pem"))
                shutil.copyfile(cluster/"ca.pem", root/"upstream-ca.pem")
                portal.socket = tls.wrap_socket(portal.socket, server_side=True)
        portal.requests = 0
        worker = threading.Thread(target=portal.serve_forever, daemon=True)
        routes = {"portal": {"listen": HOST, "port": available_port(), "local_port": portal.server_port, "mode": "http"},
                  "cache": {"listen": HOST, "port": available_port(), "local_port": port, "mode": "tcp"}}
        if dynamic:
            routes["cache"]["port"] = routes["portal"]["port"]
        with deployment(root, roles={"front": "service.access", "data": "service.access"}, active={"portal": "front"},
                        peers=["proxy"], sensor_fact="network.alert", targets=["service.access"], examples=examples,
                        mesh=lambda folder, _: prepare_directory(folder, api, routes, dynamic)) as trial:
            local, _, poll, app, gate, clock, advance = trial
            bootstrap = root/"gateway.json"
            if dynamic:
                enable_backend()
                bootstrap = root/"observer/connections/envoy-branch/envoy.json"
                require(len(service.read(bootstrap.parent/"cds.json")["resources"]) == 1)
            worker.start()
            stack.callback(worker.join, 5)
            stack.callback(portal.shutdown)
            proc = local.enter_context(running(gateway, [args.envoy, "--disable-hot-restart", "--concurrency", "2",
                                                        "-l", "warning", "-c", bootstrap], env))
            wait_for(proc, lambda: connected(routes["portal"]["port"]))
            with envoy.serving(gate, root):
                require(http(root, routes) == 200, "original HTTP request failed")
                require(http(root, routes, actor="outside") == 403)
                require(http(root, routes, host="cache."+SUFFIX) in (403, 404))
                require(portal.requests == 1)
                initial = connections()
                require(not tcp(root, routes, password) and connections() == initial, "unregistered Redis connection")
                enroll(api, "cache", "store")
                require(gate.refresh()["checked"] == 1)
                joined = poll()
                require(joined["mesh_listed"] == 2 and joined["mesh_http_checked"] == 1)
                require(joined["mesh_tcp_checked"] == 0 and joined["mesh_emitted"] == 1)
                if dynamic:
                    require(joined["mesh_published"] == 2)
                    wait_for_route(proc, root, routes)
                require(tcp(root, routes, password), "new TCP service not admitted")
                require(connections() > initial)
                timings = {}
                for mode, request in (("http", lambda: http(root, routes) == 200),
                                      ("tcp", lambda: tcp(root, routes, password))):
                    durations = []
                    for _ in range(args.rounds):
                        start = time.perf_counter_ns()
                        require(request())
                        durations.append((time.perf_counter_ns()-start)/1e6)
                    timings[mode] = round(median(durations), 3)
                def paired(index):
                    start = time.perf_counter_ns()
                    ok = http(root, routes) == 200 if index % 2 else tcp(root, routes, password)
                    require(ok)
                    return (time.perf_counter_ns()-start)/1e6
                with ThreadPoolExecutor(max_workers=4) as pool:
                    concurrent = sorted(pool.map(paired, range(40)))
                for member, channel_id in (("portal", "front"), ("cache", "data")):
                    data = {"event": "alert", "actor": "east."+CLIENTS, "time": int(clock())}
                    sensor = app("review", channel_id)
                    require(sensor.signal(member, data)["accepted"] == 1)
                    count = portal.requests
                    require(http(root, routes) == 403 and portal.requests == count)
                    baseline = connections()
                    require(tcp(root, routes, password) == (member == "portal"))
                    require(connections() == baseline + int(member == "portal"))
                    require(http(root, routes, "west") == 200)
                    require(tcp(root, routes, password, "west"))
                require(gate.refresh()["checked"] == 2)
                report = poll()
                require(report["stage"] == "connected" and report["mesh_emitted"] == 3)
                require(report["mesh_http_checked"] == 1 and report["mesh_tcp_checked"] == 1)
                totals = {row["mesh"]["mode"]: row["gate"] for row in report["systems"]}
                require(totals["tcp"]["denied"] == 1 and totals["http"]["denied"] == 2)
                central = (root/"observer/connections/central.jsonl").read_bytes()
                frames = [json.loads(line) for line in central.splitlines()]
                collector = service.read(root/"collector.json")
                require(len(frames) == 4 and all(adapters.verify(collector, f, clock())["fact"] == "service.access"
                                                 for f in frames))
                with closing(Store(":memory:")) as store:
                    require(stream.accept(store, collector, frames, clock())["accepted"] == 4)
                    require(stream.accept(store, collector, frames, clock())["duplicates"] == 4)
                public = canonical(report) + gate.roster.read_bytes() + gate.receipts.read_bytes() + central
                for field in ("east", "west", SUFFIX, "private-path", "fixture-only", token, password):
                    require(field.encode() not in public)
                require(api.call("DELETE", SERVICES+"/cache")[0] == 200)
                baseline = connections()
                require(len(poll()["removed"]) == 1 and not tcp(root, routes, password, "west"))
                enroll(api, "cache", "store")
                require(poll()["mesh_tcp_checked"] == 0 and not tcp(root, routes, password, "west"))
                require(connections() == baseline)
                advance(1)
                poll()
                if dynamic:
                    wait_for(proc, lambda: tcp(root, routes, password))
                else:
                    require(tcp(root, routes, password), "the replacement inherited an obsolete identity")
                advance(31)
                baseline = connections()
                count = portal.requests
                require(http(root, routes, "west") == 403 and not tcp(root, routes, password, "west"))
                require(portal.requests == count)
                require(proc.poll() is None)
            require(http(root, routes, "west") in (403, 503) and not tcp(root, routes, password, "west"))
            require(portal.requests == count and connections() == baseline)
            return {"scope": "Envoy v3, real Kubernetes API and etcd, HTTP application and authenticated Redis",
                    "simulated": "risk notifications, approval and pilot clock, no Kubernetes workloads or network scan",
                    "checks": {k: {f: data[f] for f in ("checks", "denied")} for k, data in totals.items()},
                    "permitted_rounds_per_protocol": args.rounds, "end_to_end_median_ms": timings,
                    "mixed_load": {"rounds": len(concurrent), "workers": 4, "ok": len(concurrent),
                                   "median_ms": round(median(concurrent), 3), "p95_ms": round(concurrent[37], 3)},
                    "backend_counters_verified": True,
                    "shared_facts": len(frames), "replayed_duplicates": 4, "service_added_without_restart": True,
                    "automatic_routes": dynamic,
                    "role_and_member_scoped": True, "removed_service_refused": True, "reused_name_isolated": True,
                    "redis_auth_preserved": True, "expired_roster_refused": True, "site_outage_refused": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ("envtest", "envoy", "redis"):
        parser.add_argument("--"+opt, type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--dynamic", action="store_true")
    options = parser.parse_args()
    require(1 <= options.rounds <= 100 and os.name == "posix" and os.geteuid() != 0)
    for opt in ("envtest", "envoy", "redis"):
        setattr(options, opt, getattr(options, opt).absolute())
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(exercise(Path(directory).resolve(), options), sort_keys=True, indent=2))
