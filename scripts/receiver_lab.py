"""Live, isolated push sources. Client and server keys live only inside a temporary directory."""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import tempfile
import time
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path

from infrastructure_lab import api, environment
from kubernetes_lab import certificates
from vendor_lab import available_port, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, receiver, sender


def collector(root, program, queue):
    source = root / "otel"
    source.mkdir()
    port = available_port()
    conf = source / "config.yml"
    conf.write_text(f"""receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:{port}
exporters:
  otlp_http:
    endpoint: https://127.0.0.1:{queue.cfg['source']['port']}
    encoding: json
    compression: gzip
    tls:
      ca_file: {root}/ca.pem
      cert_file: {root}/review.pem
      key_file: {root}/review.key
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp_http]
""")
    def ready():
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    with running(source, [program, "--config", conf], environment(root)) as proc:
        wait_for(proc, ready)
        logs = []
        for label in ("warehouse", "billing"):
            attrs = [{"key": "service.name", "value": {"stringValue": label}}]
            record = {"timeUnixNano": str(time.time_ns()), "eventName": "read",
                      "body": {"stringValue": "fixture-body-never-store"}}
            logs.append({"resource": {"attributes": attrs}, "scopeLogs": [{"logRecords": [record]}]})
        api(port, "POST", "/v1/logs", canonical({"resourceLogs": logs}), {"Content-Type": "application/json"})
        wait_for(proc, lambda: queue.counts["accepted"] == 2)


def syslog(root, program, queue, modules=None):
    source = root / "rsyslog"
    source.mkdir()
    log, conf = source / "app.log", source / "config.conf"
    log.write_text("fixture-body-never-store\n")
    conf.write_text(f"""global(workDirectory="{source}" defaultNetstreamDriverCAFile="{root}/ca.pem"
       defaultNetstreamDriverCertFile="{root}/review.pem" defaultNetstreamDriverKeyFile="{root}/review.key")
module(load="imfile" mode="polling" PollingInterval="1")
input(type="imfile" File="{log}" Tag="fixture:" Severity="info" Facility="local0")
action(type="omfwd" Target="127.0.0.1" Port="{queue.cfg['source']['port']}" Protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
       StreamDriverPermittedPeers="localhost" TCP_Framing="octet-counted" Template="RSYSLOG_SyslogProtocol23Format")
""")
    runtime = environment(root)
    if os.environ.get("RSYSLOG_LAB_PATH"):
        runtime["DYLD_LIBRARY_PATH"] = os.environ["RSYSLOG_LAB_PATH"]
    cmd = [program, "-n", "-i", source / "pid", "-f", conf]
    if modules:
        cmd += ["-M", modules]
    with running(source, cmd, runtime) as proc:
        try:
            wait_for(proc, lambda: queue.counts["accepted"] >= 1)
        except RuntimeError:
            # Only report a known startup category. Never print raw daemon logs, keys or paths.
            diagnostic = (source / "server.log").read_bytes()[-16384:].lower()
            reason = next((s for s in ("permission denied", "could not load module", "error during parsing",
                                        "cannot access", "certificate", "gtls", "suspended", "pidfile")
                           if s.encode() in diagnostic), "unknown")
            raise RuntimeError(f"rsyslog delivery failure ({reason}, exit {proc.poll()}, "
                               f"rejected {queue.counts['rejected']})") from None


def exercise(root, otel=None, rsyslog=None, modules=None):
    certificates(root, client_dns="agent.lab.invalid")
    common = {"cert": "server.pem", "key": "server.key", "client_ca": "ca.pem", "dns_suffix": "lab.invalid"}
    catalogs = []
    for kind, group, enabled in (("events-http", "appliance", True), ("otlp-http", "apps", otel),
                                 ("syslog-tls", "equipment", rsyslog)):
        if enabled:
            catalogs.append({"id": group, "kind": kind, "source": dict(common, port=available_port()),
                             "codes": ["read"]})
    path = root / "inventory.json"
    path.write_bytes(canonical({"tenant": "lab", "catalogs": catalogs}))
    port = catalogs[0]["source"]["port"]
    client = {"id": "sender", "cert": "review.pem", "key": "review.key", "ca": "ca.pem",
              "origin": f"https://127.0.0.1:{port}", "source": {"file": "activity.jsonl"},
              "fields": {"time": "/time", "event": "/task", "actor": "/user", "codes": ["read"]}}
    settings = root / "ship.json"
    settings.write_bytes(canonical(client))
    data = canonical({"time": int(time.time()), "task": "read", "user": "private-user",
                      "message": "fixture-body-never-store"}) + b"\n"
    (root / "activity.jsonl").write_bytes(data)
    for home in (root / "agent", root / "hub"):
        config.init_home(home)
    agent = Engine(root / "agent")
    hub = Engine(root / "hub")
    try:
        with receiver.serving(hub, path):
            # This client chains to the same CA, but has no authorized DNS identity.
            tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
            tls.load_cert_chain(root / "fixture.pem", root / "fixture.key")
            with closing(HTTPSConnection("127.0.0.1", port, context=tls, timeout=3)) as conn:
                try:
                    conn.request("POST", "/v1/events", canonical([{"time": int(time.time()), "event": "read"}]),
                                 {"Content-Type": "application/json"})
                    require(conn.getresponse().status >= 400)
                except (ConnectionError, HTTPException, ssl.SSLError):
                    pass
            require(not hub.store._all("SELECT seq FROM incoming_events"))
            require(sender.ship(agent, settings)["accepted"] == 1)
        hub.store.close()
        hub = Engine(root / "hub")
        with receiver.serving(hub, path) as queues:
            (root / "activity.jsonl").write_bytes(data * 2)
            require(sender.ship(agent, settings)["duplicates"] == 1)
            if otel:
                collector(root, otel, queues["apps"])
            if rsyslog:
                syslog(root, rsyslog, queues["equipment"], modules)
            saved = str([tuple(row) for row in hub.store._all("SELECT * FROM incoming_events")])
            expected = 1 + 2 * bool(otel) + bool(rsyslog)
            report = inventory.reconcile(hub, path, listeners=queues)
            require(report["catalog_events"] == expected and report["observing"] == expected)
            second = inventory.reconcile(hub, path, listeners=queues)
            require(second["stages"] == {"idle": expected})
            require(not hub.store._all("SELECT seq FROM incoming_events WHERE body IS NOT NULL"))
            saved += str([row["value"] for row in hub.store._all("SELECT value FROM kv")])
            require(all(text not in saved for text in ("fixture-body-never-store", "private-user", "agent.lab.invalid")))
            return {"scope": "loopback mutual TLS, isolated sources, synthetic event content",
                    "observed": expected, "senders": {name: q.counts for name, q in queues.items()},
                    "recovered_after_restart": True, "unprocessed": 0, "raw_content_in_storage": False,
                    "unregistered_client_refused": True, "before_restart_accepted": 1}
    finally:
        agent.store.close()
        hub.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("otel", "rsyslog", "modules"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(strict=True))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result = exercise(Path(tmp).resolve(), args.otel, args.rsyslog, args.modules)
        print(json.dumps(result, indent=2, sort_keys=True))
