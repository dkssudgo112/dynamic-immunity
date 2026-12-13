"""Measure loopback OTLP enrollment over mTLS, a restart, loss of one required signal and replay."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import platform
import ssl
import tempfile
import time
from contextlib import closing
from http.client import HTTPSConnection
from pathlib import Path

from kubernetes_lab import certificates
from vendor_lab import available_port

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, receiver

SIGNALS = ("logs", "metrics", "traces")


def envelope(kind, start, end, stamp):
    suffix = {"logs": "Logs", "metrics": "Metrics", "traces": "Spans"}[kind]
    rows = []
    for n in range(start, end):
        attrs = [{"key": "service.name", "value": {"stringValue": f"app-{n}"}}]
        timestamp = str(stamp * 10**9 + n)
        if kind == "logs":
            record = {"logRecords": [{"timeUnixNano": timestamp, "severityNumber": 9}]}
        elif kind == "metrics":
            point = {"timeUnixNano": timestamp, "asInt": str(n)}
            record = {"metrics": [{"name": "items", "gauge": {"dataPoints": [point]}}]}
        else:
            record = {"spans": [{"startTimeUnixNano": timestamp, "endTimeUnixNano": timestamp,
                                 "traceId": f"{n+1:032x}", "spanId": f"{n+1:016x}", "name": "order"}]}
        rows.append({"resource": {"attributes": attrs}, "scope"+suffix: [record]})
    return gzip.compress(canonical({"resource" + suffix: rows}))


def submit(tls, port, bodies):
    started = time.perf_counter()
    for kind, body in bodies:
        with closing(HTTPSConnection("127.0.0.1", port, context=tls, timeout=10)) as client:
            client.request("POST", "/v1/" + kind, body, {"Content-Type": "application/json", "Content-Encoding": "gzip"})
            with client.getresponse() as response:
                require(response.status == 200 and json.loads(response.read()) == {})
    return round((time.perf_counter() - started) * 1000, 2)


def drain(engine, path, listeners):
    started = time.perf_counter()
    for count in range(1, 100):
        result = inventory.reconcile(engine, path, listeners=listeners)
        if not result["telemetry_pending"]:
            return result, count, round((time.perf_counter() - started) * 1000, 2)
        require(result["stage"] != "connected")
    raise RuntimeError("backlog did not drain")


def run(root, size, batch):
    certificates(root, client_dns="collector.lab.invalid")
    tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
    tls.load_cert_chain(root / "review.pem", root / "review.key")
    port = available_port()
    manifest = root / "inventory.json"
    cfg = {"id": "apps", "kind": "telemetry", "member_limit": size, "required": list(SIGNALS),
           "source": {"port": port, "cert": "server.pem", "key": "server.key", "client_ca": "ca.pem",
                      "dns_suffix": "lab.invalid", "peers": ["collector.lab.invalid"]}}
    manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [cfg]}))
    home, now = root/"store", int(time.time())
    bodies = [(kind, envelope(kind, pos, min(pos + batch, size), now)) for pos in range(0, size, batch)
              for kind in SIGNALS]
    engine = Engine(home, config=config.init_home(home))
    try:
        with receiver.serving(engine, manifest) as sources:
            accept = submit(tls, port, bodies)
            require(sources["apps"].counts["accepted"] == 3*size)
            report, polls, elapsed = drain(engine, manifest, sources)
            require(report["observing"] == size and report["stage"] == "connected")
            require(all(report["telemetry_" + k] == size for k in SIGNALS))
            require(not engine.store._all("SELECT seq FROM incoming_events"))
            receipts = engine.store._all("SELECT count(*) AS n FROM telemetry_receipts")[0]["n"]
            require(receipts == len(bodies))
        engine.store.close()
        engine = Engine(home)
        with receiver.serving(engine, manifest) as sources:
            replay = submit(tls, port, bodies)
            queue = sources["apps"]
            require(not queue.counts["accepted"] and queue.counts["duplicates"] == 3 * size)
            after, _, _ = drain(engine, manifest, sources)
            require(after["stages"] == {"idle": size})
            require(all(v["received"] == 1 for item in after["systems"] for v in item["telemetry"]["signals"].values()))
            # Only this part advances the observation clock.
            engine.clock = queue.clock = lambda: now + 301
            current = [(kind, envelope(kind, 0, 1, now + 301)) for kind in ("logs", "metrics")]
            submit(tls, port, current)
            loss, _, _ = drain(engine, manifest, sources)
            require(loss["telemetry_gaps"] == 1 and loss["stages"].get("stale", 0) == size-1)
            submit(tls, port, [("traces", envelope("traces", 0, 1, now + 301))])
            fixed, _, _ = drain(engine, manifest, sources)
            require(fixed["observing"] == 1 and not fixed["telemetry_gaps"])
    finally:
        engine.store.close()
    return {"scope": "loopback mTLS and gzip, synthetic OTLP, on-disk observer, simulated expiry only",
            "python": platform.python_version(), "resources": size, "signals": list(SIGNALS), "requests": len(bodies),
            "observations": 3*size, "post_ms": accept, "drain_passes": polls, "drain_ms": elapsed,
            "replay_ms": replay, "new_on_replay": 0, "receipts": receipts, "observing": report["observing"],
            "pending": report["telemetry_pending"], "recent_gate_checks": report["recent_gate_checks"],
            "simulated_signal_loss": loss["stages"], "after_resuming_one": fixed["stages"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=4096)
    parser.add_argument("--batch", type=int, default=128)
    args = parser.parse_args()
    require(1 <= args.size <= 4096 and 1 <= args.batch <= 512)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(run(Path(directory).resolve(), args.size, args.batch), indent=2, sort_keys=True))
