"""Live multi-service ingestion through isolated OpenTelemetry and Prometheus processes."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import ssl
import tempfile
import threading
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from infrastructure_lab import api, environment
from kubernetes_lab import certificates
from vendor_lab import available_port, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory


def configured(root, catalog):
    home = root / catalog["id"]
    engine = Engine(home, config=config.init_home(home))
    path = root / (catalog["id"] + ".json")
    path.write_bytes(canonical({"tenant": "lab", "catalogs": [catalog]}))
    return engine, path


def logs(program, root):
    port = available_port()
    path, feed = root / "otel.yml", root / "events.jsonl"
    path.write_text(f"""receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:{port}
exporters:
  file:
    path: {json.dumps(str(feed))}
    format: json
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [file]
""")
    observer, manifest = configured(root, {"id": "events", "kind": "otlp", "source": {"file": feed.name}})
    def ready():
        with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as conn:
            conn.connect()
        return True
    def send(names):
        resources = []
        for service in names:
            attrs = [{"key": "service.name", "value": {"stringValue": service}}]
            record = {"timeUnixNano": str(time.time_ns()), "eventName": "task",
                      "severityNumber": 9, "body": {"stringValue": "fixture-text-never-forward"}}
            resources.append({"resource": {"attributes": attrs}, "scopeLogs": [{"logRecords": [record]}]})
        offset = feed.stat().st_size if feed.exists() else 0
        api(port, "POST", "/v1/logs", canonical({"resourceLogs": resources}), {"Content-Type": "application/json"})
        wait_for(server, lambda: feed.stat().st_size > offset and feed.read_bytes().endswith(b"\n"))
        return inventory.reconcile(observer, manifest)
    try:
        with running(root, [program, "--config", str(path)], environment(root)) as server:
            wait_for(server, ready)
            first = send(["synthetic-billing", "synthetic-portal"])
            second = send(["synthetic-worker"])
            replay = inventory.reconcile(observer, manifest)
            require(first["observing"] == 2 and second["observing"] == 3 and
                    second["stages"] == {"observing": 1, "idle": 2} and replay["stages"] == {"idle": 3})
            stored = str([r["value"] for r in observer.store._all("SELECT value FROM kv")])
            require("fixture-text-never-forward" not in stored and "synthetic-billing" not in stored)
        return {"initial": 2, "after_addition": 3, "replayed_records": 0, "raw_log_in_store": False}
    finally:
        observer.store.close()


def metrics(program, root):
    down = threading.Event()
    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(503 if down.is_set() else 200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(b"fixture_value 1\n")

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Metrics) as app:
        port = available_port()
        path = root / "prometheus.yml"
        path.write_text(f"""global:
  scrape_interval: 1s
  scrape_timeout: 900ms
scrape_configs:
  - job_name: local
    static_configs:
      - targets: ["127.0.0.1:{app.server_port}", "127.0.0.1:{port}"]
""")
        args = [program, f"--web.listen-address=127.0.0.1:{port}", "--config.file=" + str(path),
                "--storage.tsdb.path=" + str(root / "tsdb")]
        engine, manifest = configured(root, {"id": "metrics", "kind": "prometheus", "job": "local",
                                             "source": {"origin": f"http://127.0.0.1:{port}"}})
        thread = threading.Thread(target=app.serve_forever, args=(.02,), daemon=True)
        thread.start()
        try:
            with running(root, args, environment(root)) as proc:
                counts = []
                for count in (2, 1, 2):
                    down.set() if count == 1 else down.clear()
                    def measured(expected=count):
                        report = inventory.reconcile(engine, manifest)
                        return report["total"] == 2 and report["observing"] == expected and (
                            report["stages"].get("target_down", 0) == 2 - expected)
                    wait_for(proc, measured)
                    counts.append(count)
                return {"observed": counts, "targets": 2, "down_detected": True, "recovered": True}
        finally:
            app.shutdown()
            thread.join(timeout=2)
            engine.store.close()


def virtual_machines(program, root):
    """Exercise govc property collection against the official govmomi simulator."""
    certificates(root)
    port = available_port()
    args = [program, "-l", f"127.0.0.1:{port}", "-vm", "2", "-tlscert", str(root / "server.pem"),
            "-tlskey", str(root / "server.key")]
    tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
    def ready():
        with closing(HTTPSConnection("127.0.0.1", port, context=tls, timeout=2)) as conn:
            conn.connect()
        return True
    with running(root, args, environment(root)) as proc:
        wait_for(proc, ready)
        source = {"origin": f"https://127.0.0.1:{port}", "ca": "ca.pem", "key_env": "DI_PRODUCT_SIM",
                  "username_env": "DI_PRODUCT_USER"}
        engine, manifest = configured(root, {"id": "guests", "kind": "govc", "folder": "/DC0/vm", "source": source})
        binary = program.parent / "govc"
        identity = {"DI_GOVC_BIN": str(binary), "DI_GOVC_SHA256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                    "DI_PRODUCT_USER": "fixture", "DI_PRODUCT_SIM": secrets.token_hex(32)}
        try:
            with patch.dict(os.environ, identity):
                report = inventory.reconcile(engine, manifest)
            require(report["observing"] == report["total"] >= 2, "missing simulated VMs")
            return {"simulator": "govmomi vcsim", "vm_states": report["observing"]}
        finally:
            engine.store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--otel", type=Path)
    parser.add_argument("--prometheus", type=Path)
    parser.add_argument("--vcsim", type=Path)
    args = parser.parse_args()
    require(args.otel or args.prometheus or args.vcsim)
    report = {"scope": "real loopback management processes with synthetic monitored workloads"}
    for key, fn in (("otel", logs), ("prometheus", metrics), ("vcsim", virtual_machines)):
        program = getattr(args, key)
        if program:
            with tempfile.TemporaryDirectory() as tmp:
                report[key] = fn(program.resolve(strict=True), Path(tmp).resolve())
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
