"""Generate an inactive OTLP gateway or add a destination to selected existing Collector pipelines."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path

from ..control import release, service
from ..control.model import Refused, exact, name, parse, require
from . import catalogs, discovery, oauth, receiver, sources, telemetry

COMPONENT = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,62}(?:/[a-zA-Z0-9_.-]{1,128})?")
EXPORTER = "otlp_http/dynamic_immunity"


def register(add):
    parser = add("telemetry-config", "prepare local Collector and receiver settings without starting either one",
                 "tenant", "group", "directory")
    parser.add_argument("--endpoint", required=True, help="explicit HTTPS destination including port")
    parser.add_argument("--peer", required=True, help="single authorized Collector certificate DNS name")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--instances", action="store_true", help="require a service instance ID in every resource")
    parser.add_argument("--max-age", default=300, type=int)
    parser.add_argument("--retire-after", default=0, type=int,
                        help="forget inactive, unbound resources after N seconds, 0 retains them")
    parser.add_argument("--error-limit", default=0, type=int, help="flag this many errors in 60 seconds, 0 disables")
    parser.add_argument("--member-limit", default=512, type=int)
    parser.add_argument("--required", action="append", default=[], choices=telemetry.SIGNALS)
    parser.add_argument("--grpc-port", type=int)
    parser.add_argument("--http-port", type=int)
    parser.add_argument("--host", metavar="ALIAS", help="also collect local CPU and memory metrics")
    for kind in ("nginx", "redis"):
        parser.add_argument("--" + kind, action="append", default=[], metavar="ALIAS=PORT",
                            help="add an explicitly selected loopback metrics source")
    parser.add_argument("--attach", help="inspect a trusted, standalone local Collector configuration offline")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--pipeline", action="append", default=[])
    choice.add_argument("--all-pipelines", action="store_true", help="include all existing logs, metrics and traces")
    inspect = add("telemetry-check", "check the generated files and the digest of the original Collector configuration",
                  "directory")
    inspect.add_argument("--base")
    bind = add("telemetry-bind", "match authorized site contracts to observed resources offline", "inventory", "output")
    bind.add_argument("--site", required=True, action="append", metavar="PORT=FILE")
    add("telemetry-id", "derive a resource ID locally from peer and resource attribute JSON on stdin",
        "tenant", "group").add_argument("--instances", action="store_true")


def _base(path):
    file = Path(path)
    require(file.is_file() and not file.is_symlink())
    with file.open("rb") as stream:
        data = stream.read(service.FILE_LIMIT + 1)
    require(0 < len(data) <= service.FILE_LIMIT)
    return data, hashlib.sha256(data).hexdigest()


def _config(raw):
    """Only static configuration. Never resolve include paths, environment expansions or executable tags."""
    if raw.lstrip().startswith(b"{"):
        return parse(raw, service.FILE_LIMIT)
    try:
        import yaml
    except ImportError as exc:
        raise Refused("install the telemetry extra to inspect YAML") from exc

    class Static(yaml.BaseLoader):
        def compose_node(self, parent, index):
            require(not self.check_event(yaml.AliasEvent), "use a standalone file without YAML aliases")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            mapping = super().construct_mapping(node, deep)
            require(len(mapping) == len(node.value) and "<<" not in mapping, "ambiguous YAML mapping")
            return mapping

    try:
        return yaml.load(raw, Loader=Static)
    except yaml.YAMLError as exc:
        raise Refused("invalid Collector YAML") from exc


def _overlay(args):
    require(not (args.host or args.redis or args.nginx or args.grpc_port is not None or args.http_port is not None),
            "use the receivers already enabled in the base configuration")
    require(args.pipeline or args.all_pipelines, "select the pipelines allowed to send telemetry")
    data, pin = _base(args.attach)
    cfg = _config(data)
    available = cfg["service"]["pipelines"]
    require(isinstance(available, dict) and len(available) <= 256 and isinstance(cfg["exporters"], dict))
    require(EXPORTER not in cfg["exporters"] and "otlphttp/dynamic_immunity" not in cfg["exporters"])
    choices = list(available) if args.all_pipelines else args.pipeline
    require(len(set(choices)) == len(choices))
    pipelines = {}
    for key in choices:
        require(COMPONENT.fullmatch(key))
        if key.split("/")[0] not in telemetry.SIGNALS and args.all_pipelines:
            continue
        require(key.split("/")[0] in telemetry.SIGNALS and key in available)
        previous = available[key]["exporters"]
        require(isinstance(previous, list) and 1 <= len(previous) <= 128)
        require(all(COMPONENT.fullmatch(item) and item not in (EXPORTER, "otlphttp/dynamic_immunity")
                    for item in previous))
        # Merging arrays replaces them on the default Collector. Preserve every existing exporter in order.
        pipelines[key] = {"exporters": [*previous, EXPORTER]}
    require(pipelines, "no eligible telemetry pipelines")
    return {"service": {"pipelines": pipelines}}, pin


def _port(value):
    require(type(value) is int and 1 <= value <= 65535)
    return f"127.0.0.1:{value}"


def _new(args, cfg):
    require(not args.pipeline and not args.all_pipelines)
    grpc = _port(args.grpc_port if args.grpc_port is not None else 4317)
    http = _port(args.http_port if args.http_port is not None else 4318)
    require(len({grpc, http, _port(cfg["source"]["port"])}) == 3, "use distinct listener ports")
    inputs = {"otlp": {"protocols": {"grpc": {"endpoint": grpc}, "http": {"endpoint": http}}}}
    pipelines = {k: {"receivers": ["otlp"], "exporters": [EXPORTER]}
                 for k in telemetry.SIGNALS}
    processors = {}
    bindings = {}
    sources = []
    if args.host:
        sources.append(("host_metrics", name(args.host), {"scrapers": {"cpu": {}, "memory": {}}}, "host"))
    for kind in ("nginx", "redis"):
        for pair in getattr(args, kind):
            alias, separator, port = pair.partition("=")
            require(separator and re.fullmatch("[0-9]{1,5}", port))
            endpoint = _port(int(port))
            require(endpoint not in (grpc, http, _port(cfg["source"]["port"])))
            if kind == "nginx":
                settings = {"endpoint": "http://" + endpoint + "/stub_status"}
            else:
                settings = {"endpoint": endpoint, "transport": "tcp"}
            sources.append((kind, name(alias), settings, "web" if kind == "nginx" else "database"))
    require(len(sources) <= 64)
    for kind, alias, settings, domain in sources:
        require(re.fullmatch("[a-z][a-z0-9_-]{0,30}", alias))
        source, processor, pipeline = f"{kind}/{alias}", f"resource/{alias}", f"metrics/{alias}"
        require(pipeline not in pipelines, "use distinct source aliases")
        attrs = {"service.namespace": "local", "service.name": alias, "service.instance.id": alias}
        system, _ = telemetry.identity(args.tenant, args.group, args.peer, attrs, args.instances)
        bindings[system] = {"domain": domain, "required": ["metrics"]}
        inputs[source] = {**settings, "collection_interval": "10s", "initial_delay": "1s"}
        processors[processor] = {"attributes": [{"key": k, "value": v, "action": "upsert"} for k, v in attrs.items()]}
        pipelines[pipeline] = {"receivers": [source], "processors": [processor], "exporters": [EXPORTER]}
    if bindings:
        cfg["bindings"] = bindings
    return {"receivers": inputs, "processors": processors, "service": {
        "telemetry": {"metrics": {"level": "none"}}, "pipelines": pipelines}}, None


def _save(directory, filename, data):
    content = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
    require(len(content) <= service.FILE_LIMIT)
    with open(directory / filename, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
        file.write(content)
    return hashlib.sha256(content).hexdigest()


def prepare(args):
    endpoint = oauth.origin(args.endpoint)
    address = ipaddress.IPv4Address(args.listen)
    require(not address.is_multicast and str(address) == args.listen and endpoint.scheme == "https" and endpoint.port)
    require(catalogs.GROUP.fullmatch(args.group) and receiver.DNS.fullmatch(args.peer))
    require(1 <= args.member_limit <= catalogs.MAX_MEMBERS)
    peer_zone = args.peer.partition(".")[2]
    require(receiver.DNS.fullmatch(peer_zone), "use a dedicated client DNS name with a two-part parent domain")
    cfg = {"id": args.group, "kind": "telemetry", "instances": args.instances, "max_age": args.max_age,
           "retire_after": args.retire_after,
           "member_limit": args.member_limit, "error_limit": args.error_limit, "required": args.required,
           "source": {"listen": args.listen, "port": endpoint.port, "dns_suffix": peer_zone, "peers": [args.peer],
                      "cert": "server.pem", "key": "server.key", "client_ca": "client-ca.pem"}}
    collector, pin = _overlay(args) if args.attach else _new(args, cfg)
    telemetry.validate(cfg)
    inventory = {"tenant": name(args.tenant), "catalogs": [cfg]}
    # An overlay must not change the working directory or borrow a base Collector's TLS files.
    prefix = "${env:DI_TELEMETRY_DIR}/" if pin else ""
    collector["exporters"] = {EXPORTER: {
        "endpoint": args.endpoint.rstrip("/"), "encoding": "json", "compression": "gzip",
        "sending_queue": {"enabled": True, "batch": {"min_size": 128, "max_size": 256, "flush_timeout": "1s"}},
        "tls": {"ca_file": prefix + "server-ca.pem", "cert_file": prefix + "client.pem",
                "key_file": prefix + "client.key"}}}
    report = {"stage": "prepared", "active": False, "group": args.group, "mode": "overlay" if pin else "standalone",
              "pipelines": len(collector["service"]["pipelines"]), "expected_members": len(cfg.get("bindings", {}))}
    target = Path(args.directory)
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    for part in ("observer", "collector"):
        (target/part).mkdir(mode=0o700)
    hashes = {"observer/inventory.json": _save(target, "observer/inventory.json", inventory),
              "collector/collector.yaml": _save(target, "collector/collector.yaml", collector)}
    _save(target, "plan.json", {"files": hashes, "base": pin, "summary": report})
    return report


def check(directory, base):
    root = Path(directory).resolve(strict=True)
    plan = service.read(sources.local(root, "plan.json"))
    exact(plan, {"files", "base", "summary"})
    exact(plan["files"], {"observer/inventory.json", "collector/collector.yaml"})
    require((base is not None) == bool(plan["base"]), "supply the base file only for an overlay")
    if base is not None:
        require(_base(base)[1] == plan["base"], "Collector base changed, generate a new overlay")
    for file, expected in plan["files"].items():
        require(_base(sources.local(root, file))[1] == expected, "generated settings changed")
    return {"stage": "unchanged", "active": False, "base_checked": bool(base)}


def member(tenant, group, data, instances):
    exact(data, {"peer", "attributes"})
    require(receiver.DNS.fullmatch(data["peer"]))
    key, category = telemetry.identity(name(tenant), group, data["peer"], data["attributes"], instances)
    return {"id": key, "identity": category}


def bind(inventory, output, sites):
    """Read site contracts locally. An observed resource cannot choose a port, domain, key or approval."""
    root, manifest = sources.inventory(inventory, None)
    target = Path(output)
    require(target.parent.resolve(strict=True) == root)
    groups = {g["id"]: g for g in manifest["catalogs"]}
    require(len(manifest["catalogs"]) == len(groups) and 1 <= len(sites) <= 128)
    seen = set()
    for entry in sites:
        port, sep, path = entry.partition("=")
        require(sep and re.fullmatch("[1-9][0-9]{0,4}", port) and int(port) <= 65535)
        cfg = service.read(path)
        require(cfg["role"] == "site" and name(cfg["node"]) != cfg["trust"]["canary"])
        release.pins(cfg["trust"])
        contract = discovery.contract(cfg["spec"])
        require(manifest["tenant"] == contract["tenant"] == cfg["trust"]["tenant"] and contract["mode"] == "gate")
        system = contract["system"]
        group = groups[system.partition(".")[0]]
        require(group["kind"] == "telemetry" and system not in seen)
        seen.add(system)
        binding = group.setdefault("bindings", {}).setdefault(system, {})
        require(binding.get("domain", contract["domain"]) == contract["domain"] and "monitor" not in binding)
        binding.update(domain=contract["domain"], monitor={"contract": contract["contract"], "node": cfg["node"],
                       "port": int(port), "key_env": cfg["monitor_env"]})
        telemetry.validate(group)
    _save(root, target.name, manifest)
    return {"stage": "prepared", "monitors": len(seen), "active": False}
