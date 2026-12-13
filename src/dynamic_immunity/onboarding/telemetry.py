"""Observe resources across OTLP transports. Resource labels never authorize operations or select destinations."""
from __future__ import annotations

import base64
import hashlib
import math
import re

from ..control import service
from ..control.model import FUTURE, WINDOW, canonical, digest, mac, parse, require

ROUTES = {"/v1/" + kind: kind for kind in ("logs", "metrics", "traces")}
SIGNALS = tuple(ROUTES.values())
METRICS = ("gauge", "sum", "histogram", "exponentialHistogram", "summary")
IDENTITIES = ("service.name", "service.namespace", "service.instance.id", "deployment.environment.name",
              "k8s.namespace.name", "k8s.deployment.name", "k8s.statefulset.name", "k8s.pod.uid", "host.id", "host.name")
PROTO = "application/x-protobuf"
MAX_INPUTS = 8192


class Unsupported(ValueError):
    """The optional Protobuf decoder was not installed or a client chose an unsupported content type."""


class Projection(list):
    rejected = 0
    receipt = ""


def validate(cfg):
    from ..control.model import HEX, OPERATIONS, exact, name
    from .catalogs import COMMON
    require(set(cfg) <= COMMON | {"instances", "required", "member_limit", "error_limit", "retire_after"})
    bindings = cfg.get("bindings", {})
    require(isinstance(bindings, dict) and len(bindings) <= cfg.get("member_limit", 512))
    require(all(re.fullmatch(re.escape(cfg["id"]) + r"\.[0-9a-f]{24}", k) for k in bindings))
    retirement = cfg.get("retire_after", 0)
    require(type(retirement) is int and (retirement == 0 or
            max(WINDOW, cfg.get("max_age", WINDOW)) < retirement <= 31_536_000))
    for item in [cfg, *cfg.get("bindings", {}).values()]:
        require(item.get("domain", "service") in OPERATIONS)
        if item is not cfg:
            require(set(item) <= {"domain", "max_age", "required", "error_limit", "monitor"})
            if "monitor" in item:
                monitor = item["monitor"]
                exact(monitor, {"node", "port", "key_env", "contract"})
                name(monitor["node"])
                require("domain" in item and HEX.fullmatch(monitor["contract"])
                        and re.fullmatch("DI_MONITOR_[A-Z_0-9]{1,69}", monitor["key_env"])
                        and type(monitor["port"]) is int and 1 <= monitor["port"] <= 65535)
        required = item.get("required", [])
        require(isinstance(required, list) and len(required) <= 3 and len(set(required)) == len(required)
                and set(required) <= set(SIGNALS))
        limit = item.get("error_limit", 0)
        require(type(limit) is int and 0 <= limit <= 10**6)
        age = item.get("max_age", WINDOW)
        require(type(age) is int and 10 <= age <= 86400)


def _protobuf(signal, raw):
    try:
        from google.protobuf.json_format import MessageToDict
        from google.protobuf.message import DecodeError
        from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
        from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
        from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
    except ImportError as exc:
        raise Unsupported("install the telemetry extra or send OTLP JSON") from exc
    message = {"logs": ExportLogsServiceRequest, "traces": ExportTraceServiceRequest,
               "metrics": ExportMetricsServiceRequest}[signal]()
    try:
        message.ParseFromString(raw)
        result = MessageToDict(message, use_integers_for_enums=True)
        if signal == "traces":
            for resource in result.get("resourceSpans", []):
                for scope in resource.get("scopeSpans", []):
                    for span in scope.get("spans", []):
                        for field in ("traceId", "spanId"):
                            if field in span:
                                span[field] = base64.b64decode(span[field], validate=True).hex()
        return result
    except DecodeError as exc:
        raise ValueError("invalid OTLP message") from exc


def _time(value, now):
    require(type(value) in (str, int) and re.fullmatch(r"[1-9][0-9]{0,19}", str(value)))
    nanos = int(value)
    require(0 < nanos < 2**64)
    stamp = nanos // 10**9
    require(now - WINDOW < stamp <= now + FUTURE, "outside telemetry window")
    return stamp


def identity(tenant, group, peer, attributes, instances):
    """Namespace the fallback type so an unnamed host and a service cannot alias one another."""
    from .catalogs import identifier
    require(set(attributes) <= set(IDENTITIES))
    for value in attributes.values():
        require(isinstance(value, str) and 1 <= len(value) <= 512 and value.isprintable() and value.strip() == value)
    instance = attributes.get("service.instance.id") if instances else None
    require(not instances or instance, "missing instance ID")
    namespace = attributes.get("service.namespace", attributes.get("k8s.namespace.name", "default"))
    environment = attributes.get("deployment.environment.name", "")
    for key in ("service.name", "k8s.deployment.name", "k8s.statefulset.name", "k8s.pod.uid",
                "host.id", "host.name", "service.instance.id"):
        value = attributes.get(key)
        if value and not (key == "service.name" and value.split(":")[0] == "unknown_service"):
            return identifier(tenant, group, [peer, key, digest([environment, namespace, value, instance])]), key
    raise ValueError("no stable resource identity")


def _resource(resource):
    attributes = {}
    for attr in resource["resource"]["attributes"]:
        key = attr["key"]
        if key in IDENTITIES:
            require(key not in attributes)
            attributes[key] = attr["value"]["stringValue"]
    return attributes


def _metric(metric, now):
    require(isinstance(metric["name"], str) and 1 <= len(metric["name"]) <= 512)
    kind, = (k for k in METRICS if k in metric)
    points = metric[kind]["dataPoints"]
    require(isinstance(points, list) and points)
    for point in points:
        stamp = _time(point["timeUnixNano"], now)
        flags = point.get("flags", 0)
        require(type(flags) is int and 0 <= flags < 2**32)
        if flags & 1:
            # A stale-series marker is not a current data point.
            continue
        if kind in ("gauge", "sum"):
            field, = (k for k in ("asDouble", "asInt") if k in point)
            value = point[field]
            if field == "asInt":
                require(type(value) in (int, str) and re.fullmatch("-?[0-9]{1,19}", str(value))
                        and -(2**63) <= int(value) < 2**63)
            else:
                require((type(value) in (int, float) and math.isfinite(value)) or
                        value in ("NaN", "Infinity", "-Infinity"))
        else:
            count = point.get("count", 0)
            require(type(count) in (str, int) and re.fullmatch("[0-9]{1,20}", str(count)) and int(count) < 2**64)
        yield stamp, False


def _observations(signal, scope, now):
    if signal == "logs":
        for item in scope["logRecords"]:
            severity = item.get("severityNumber", 0)
            require(type(severity) is int and 0 <= severity <= 24)
            value = item.get("timeUnixNano")
            if value in (None, 0, "0"):
                value = item["observedTimeUnixNano"]
            yield _time(value, now), severity >= 17
    elif signal == "traces":
        for item in scope["spans"]:
            status = item.get("status", {}).get("code", 0)
            require(type(status) is int and status in (0, 1, 2))
            end = _time(item["endTimeUnixNano"], now)
            start = item["startTimeUnixNano"]
            require(type(start) in (int, str) and re.fullmatch("[1-9][0-9]{0,19}", str(start))
                    and int(start) <= int(item["endTimeUnixNano"]))
            for field, width in (("traceId", 32), ("spanId", 16)):
                value = item[field]
                require(len(value) == width and re.fullmatch("[0-9a-fA-F]+", value) and int(value, 16))
            yield end, status == 2
    else:
        for metric in scope["metrics"]:
            yield from _metric(metric, now)


def _count(signal, scopes):
    """Count before projecting so partial acknowledgements include every discarded record."""
    size = 0
    for scope in scopes:
        if signal == "metrics":
            require(isinstance(scope["metrics"], list))
            for metric in scope["metrics"]:
                kind, = (k for k in METRICS if k in metric)
                points = metric[kind]["dataPoints"]
                require(isinstance(points, list))
                size += len(points)
        else:
            items = scope["logRecords" if signal == "logs" else "spans"]
            require(isinstance(items, list))
            size += len(items)
    return size


def partial(signal, rejected, binary):
    field = {"logs": "rejectedLogRecords", "metrics": "rejectedDataPoints", "traces": "rejectedSpans"}[signal]
    if not binary:
        return canonical({"partialSuccess": {field: str(rejected), "errorMessage": "invalid resource"}})
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceResponse
    from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceResponse
    from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceResponse
    response = {"logs": ExportLogsServiceResponse, "metrics": ExportMetricsServiceResponse,
                "traces": ExportTraceServiceResponse}[signal]()
    count = {"logs": "rejected_log_records", "metrics": "rejected_data_points", "traces": "rejected_spans"}
    setattr(response.partial_success, count[signal], rejected)
    response.partial_success.error_message = "invalid resource"
    return response.SerializeToString()


def project(queue, peer, data, signal, content_type, now):
    """One aggregate per peer, service and signal in a batch. Persist no names, spans, attributes or metric values."""
    require(signal in SIGNALS and len(data) <= service.FILE_LIMIT)
    if content_type == PROTO:
        require(len(data) <= 512 * 1024)
        packet = _protobuf(signal, data)
    elif content_type == "application/json":
        packet = parse(data, service.FILE_LIMIT)
    else:
        raise Unsupported()
    suffix = "Spans" if signal == "traces" else signal.capitalize()
    resource_key = "resource" + suffix
    require(isinstance(packet, dict) and not any(k != resource_key and k in packet
                                               for k in ("resourceLogs", "resourceSpans", "resourceMetrics")))
    if not packet:
        return []
    resources = packet[resource_key]
    require(isinstance(resources, list) and len(resources) <= 512)
    cfg, count, grouped = queue.cfg, 0, {}
    rows = Projection()
    for resource in resources:
        scopes = resource["scope" + suffix]
        require(isinstance(scopes, list))
        size = _count(signal, scopes)
        count += size
        require(count <= MAX_INPUTS)
        try:
            system, kind = identity(queue.tenant, cfg["id"], peer, _resource(resource), cfg.get("instances", False))
            events = [entry for scope in scopes for entry in _observations(signal, scope, now)]
        except (KeyError, ValueError, TypeError, OverflowError, AttributeError):
            rows.rejected += size
            continue
        for stamp, failed in events:
            summary = grouped.setdefault(system, {"signal": signal, "identity": kind, "time": 0,
                                                  "count": 0, "errors": 0, "recent": {}})
            summary["time"] = max(stamp, summary["time"])
            summary["count"] += 1
            summary["errors"] += int(failed)
            if failed and stamp > now - 60:
                errors = summary["recent"]
                errors[str(stamp)] = errors.get(str(stamp), 0) + 1
    require(grouped or not rows.rejected, "no valid resources in the batch")
    body = hashlib.sha256(data).hexdigest()
    client = mac(queue.key, [queue.tenant, cfg["id"], peer])
    rows.receipt = mac(queue.key, [client, signal, body])
    rows.extend((queue.binding, client, member, mac(queue.key, [member, signal, body]), item["time"], canonical(item))
                for member, item in grouped.items())
    return rows


def merge(batch, now):
    """Commit summaries in the same catalog transaction as queue acknowledgements."""
    from .catalogs import Member
    for member in batch.cfg.get("bindings", {}):
        batch.members.setdefault(member, Member(level="metadata"))
    streams = batch.prior.get("cursor", {}).get("streams", {})
    batch.cursor["streams"] = streams
    retirement = batch.cfg.get("retire_after", 0)
    for key, member in list(batch.members.items()):
        state = streams.setdefault(key, {"signals": {}, "recent": {}})
        recent = state["recent"]
        for row in member.rows:
            state["identity"] = row["identity"]
            channel = state["signals"].setdefault(row["signal"], {"last": 0, "received": 0, "errors": 0})
            channel["last"] = max(row["time"], channel["last"])
            channel["received"] += row["count"]
            channel["errors"] += row["errors"]
            for stamp, errors in row["recent"].items():
                recent[stamp] = recent.get(stamp, 0) + errors
        state["recent"] = {k: v for k, v in recent.items() if int(k) > now - 60}
        latest = max((v["last"] for v in state["signals"].values()), default=0)
        if key not in batch.cfg.get("bindings", {}) and (not latest or (retirement and now-latest >= retirement)):
            del batch.members[key], streams[key]


def report(batch, asset, status, now, age):
    key = asset["id"]
    settings = {**batch.cfg, **batch.cfg.get("bindings", {}).get(key, {})}
    state = batch.cursor["streams"][key]
    signals = state["signals"]
    if not signals:
        status.update(stage="telemetry_gap", level="metadata", reachable=False, domain=asset.get("domain", "service"),
                      telemetry={"identity": "expected", "signals": {}, "fresh": [], "missing":
                                 sorted(settings.get("required", [])), "errors_60s": 0, "expires": now + age})
        return status
    fresh = sorted(k for k, v in signals.items() if now - age < v["last"] <= now + FUTURE)
    missing = sorted(set(settings.get("required", [])) - set(fresh))
    latest = max(v["last"] for v in signals.values())
    limit = settings.get("error_limit", 0)
    errors = sum(n for stamp, n in state["recent"].items() if now - 60 < int(stamp) <= now + FUTURE)
    if not fresh or latest > now + FUTURE:
        stage = "stale"
    elif missing:
        stage = "telemetry_gap"
    elif limit and errors >= limit:
        stage = "telemetry_errors"
    else:
        stage = "observing" if batch.members[key].rows else "idle"
    live = [signals[k]["last"] + age for k in fresh]
    if stage == "telemetry_errors":
        remaining = errors
        for stamp, count in sorted((int(k), v) for k, v in state["recent"].items()
                                   if now - 60 < int(k) <= now + FUTURE):
            remaining -= count
            if remaining < limit:
                live.append(stamp + 60)
                break
    status.update(stage=stage, format="otlp", domain=asset.get("domain", "service"), latest=latest,
                  level="event" if "logs" in fresh or "traces" in fresh else "metric" if fresh else "metadata",
                  records=sum(r["count"] for r in batch.members[key].rows),
                  last_success=latest if fresh else None,
                  telemetry={"identity": state["identity"], "signals": signals, "fresh": fresh,
                             "missing": missing, "errors_60s": errors, "expires": min(live, default=now + age)})
    return status
