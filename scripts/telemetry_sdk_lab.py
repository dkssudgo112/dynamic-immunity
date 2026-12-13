"""Exercise standard gRPC and OTLP/HTTP Protobuf exporters against a generated private deployment."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from infrastructure_lab import environment
from kubernetes_lab import certificates
from telemetry_lab import PEER, observe, port_open, prepare, summary
from vendor_lab import available_port, running, wait_for

from dynamic_immunity import config
from dynamic_immunity.control.model import require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, receiver


def emit(root, endpoint, *, grpc):
    from opentelemetry.logs import SeverityNumber
    from opentelemetry.sdk.logs import LoggerProvider
    from opentelemetry.sdk.logs.export import SimpleLogRecordProcessor
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.trace import Status, StatusCode

    if grpc:
        from opentelemetry.exporter.otlp.proto.grpc.log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    else:
        from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
        from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    def export(cls, signal):
        if grpc:
            return cls(endpoint=endpoint, insecure=True, timeout=5)
        return cls(endpoint=endpoint + "/v1/" + signal, certificate_file=str(root/"ca.pem"),
                   client_key_file=str(root/"review.key"), client_certificate_file=str(root/"review.pem"), timeout=5)

    resource = Resource.create({"service.name": "lab-orders", "service.namespace": "lab-private",
                                "service.instance.id": "grpc-copy" if grpc else "direct-copy"})
    traces = TracerProvider(resource=resource)
    traces.add_span_processor(SimpleSpanProcessor(export(OTLPSpanExporter, "traces")))
    logs = LoggerProvider(resource=resource)
    logs.add_log_record_processor(SimpleLogRecordProcessor(export(OTLPLogExporter, "logs")))
    reader = PeriodicExportingMetricReader(export(OTLPMetricExporter, "metrics"), export_interval_millis=60000)
    meter = MeterProvider(resource=resource, metric_readers=[reader])
    try:
        processed = meter.get_meter("orders").create_counter("fixture.orders")
        logger = logs.get_logger("fixture")
        tracer = traces.get_tracer("fixture")
        with closing(sqlite3.connect(":memory:")) as orders:
            orders.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY)")
            for index in (1, 1, 2):
                with tracer.start_as_current_span("private-order-action") as span:
                    try:
                        orders.execute("INSERT INTO orders VALUES (?)", (index,))
                    except sqlite3.IntegrityError:
                        span.set_status(Status(StatusCode.ERROR))
                        level = SeverityNumber.ERROR
                    else:
                        processed.add(1)
                        level = SeverityNumber.INFO
                    logger.emit(timestamp=time.time_ns(), body="private-order-body", severity_number=level)
            require(orders.execute("SELECT COUNT(*) FROM orders").fetchone() == (2,))
    finally:
        traces.shutdown()
        logs.shutdown()
        meter.shutdown()


def exercise(root, program):
    certificates(root, client_dns=PEER)
    ports = set()
    while len(ports) < 3:
        ports.add(available_port())
    receiver_port, grpc_port, http_port = sorted(ports)
    path, folder, cmd = prepare(root, program, receiver_port, "generated",
                                ["--grpc-port", str(grpc_port), "--http-port", str(http_port),
                                 "--error-limit", "2", "--instances",
                                 "--required", "logs", "--required", "metrics", "--required", "traces"])
    home = root / "service"
    engine = Engine(home, config=config.init_home(home))
    try:
        with receiver.serving(engine, path) as queues, running(folder, cmd, environment(folder)) as proc:
            wait_for(proc, lambda: port_open(grpc_port))
            emit(root, f"127.0.0.1:{grpc_port}", grpc=True)
            emit(root, f"https://127.0.0.1:{receiver_port}", grpc=False)
            report = observe(engine, path, queues, lambda r: r["telemetry_errors"] == 2, proc)
            require(report["total"] == 2 and not queues["apps"].counts["rejected"])
            for item in report["systems"]:
                status = item["telemetry"]
                require(status["errors_60s"] == 2 and not status["missing"])
                for signal in ("traces", "logs"):
                    require(status["signals"][signal]["received"] == 3)
                    require(status["signals"][signal]["errors"] == 1)
            again = inventory.reconcile(engine, path, listeners=queues)
            require(not again["catalogs"][0]["receiver"]["pending"])
            saved = str([r["value"] for r in engine.store._all("SELECT value FROM kv")])
            require(all(token not in saved for token in ("private-order", "lab-orders", "lab-private", "client.key")))
            return {"input": ["grpc-through-collector", "direct-protobuf-mtls"], "instances": 2, "report": summary(report),
                    "per_instance": {"logs": 3, "spans": 3, "failed_sql_inserts": 1, "error_observations": 2},
                    "assets_over_error_limit": report["telemetry_errors"], "remaining": 0}
    finally:
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("otel", type=lambda path: Path(path).resolve(strict=True))
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        with patch.dict(os.environ, environment(root), clear=True):
            print(json.dumps(exercise(root, args.otel), indent=2, sort_keys=True))
