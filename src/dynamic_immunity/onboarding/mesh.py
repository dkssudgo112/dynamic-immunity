"""Apply Envoy access checks to managed services. Route destinations stay within reviewed templates."""
from __future__ import annotations

import ipaddress
import re
import tempfile
from pathlib import Path

from ..control import commands, service
from ..control.model import HEX, digest, exact, name, require
from . import catalogs, fleet, oauth, receiver, sources, virtualization

LABEL = "dynamic-immunity.io/role"
TRANSPORT = "envoy.transport_sockets.tls"
TYPES = "type.googleapis.com/envoy.extensions."
FACTS = {"access": "service.access"}
LIMITS = {"resource_monitors": [{"name": "envoy.resource_monitors.global_downstream_max_connections",
           "typed_config": {"@type": TYPES+"resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
                            "max_active_downstream_connections": 1024}}]}
GROUP = re.compile("[a-z][a-z0-9-]{0,30}")
CHANNEL = re.compile("[a-z][a-z0-9_.-]{0,63}")
ROSTERS = ("netbox", "servicenow", "ansible", "records", "kubernetes-services")
TLS_DIR = re.compile(r"/(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*")


def validate_gate(gate):
    exact(gate, ("node", "cert_sha256", "service_suffix", "clients", "origin", "share_attempts", "modes", "dynamic"))
    require(type(gate["dynamic"]) is bool)
    require(GROUP.fullmatch(gate["node"]) and gate["node"] != "central" and HEX.fullmatch(gate["cert_sha256"]))
    require(type(gate["share_attempts"]) is bool)
    suffix = gate["service_suffix"]
    require(receiver.DNS.fullmatch(suffix) and len(suffix) < 190)
    validate_clients(gate["clients"], suffix)
    origin = oauth.origin(gate["origin"])
    require(origin.scheme == "https" and origin.port and receiver.DNS.fullmatch(origin.hostname))
    modes = gate["modes"]
    require(isinstance(modes, dict) and 1 <= len(modes) <= 128)
    require(all(CHANNEL.fullmatch(k) and v in ("http", "tcp") for k, v in modes.items()))


def validate_clients(clients, suffix):
    if clients.startswith("spiffe://"):
        domain, _, path = clients[9:].partition("/")
        require(receiver.DNS.fullmatch(domain) and re.fullmatch(r"(?:[a-z0-9][a-z0-9._-]*/)+", path))
        require(len(clients) <= 190)
    else:
        require(receiver.DNS.fullmatch(clients) and clients != suffix and len(clients) < 190)


def validate(cfg):
    fields = ("id", "kind", "roster", "source", "group_by", "zone", "profiles", "mesh", "max_age")
    exact(cfg, (*fields, "discovery") if cfg["mesh"]["dynamic"] else fields)
    require(GROUP.fullmatch(cfg["id"]) and cfg["kind"] == "envoy")
    require(type(cfg["max_age"]) is int and 15 <= cfg["max_age"] <= 300)
    gate = cfg["mesh"]
    validate_gate(gate)
    if gate["dynamic"]:
        from . import mesh_routes
        mesh_routes.validate(cfg["discovery"], gate)
    require(cfg["group_by"] == "destination.principal" and
            cfg["source"] == {"envoy": digest([gate, cfg.get("discovery")])})
    validate_directory(cfg, gate["modes"])


def validate_directory(cfg, expected):
    validate_roster(cfg["roster"])
    require(isinstance(cfg["profiles"], dict) and len(cfg["profiles"]) == len(expected))
    channels = set()
    for role, profile in cfg["profiles"].items():
        fleet.label(role)
        key, _ = fleet.channel(cfg, role)
        expected_map = FACTS
        if cfg["kind"] == "stream":
            expected_map = commands.facts(cfg["access"]["plan"].get("inspection", {}).get(key))
        require(profile == {"domain": "service", "signal": {"channel": key, "map": expected_map}})
        channels.add(key)
    require(channels == set(expected))


def validate_roster(roster):
    require(roster["kind"] in ROSTERS)
    if roster["kind"] in ("netbox", "servicenow", "kubernetes-services"):
        fields = {"netbox": ("object", "site_id"), "servicenow": ("assignment_group", "active_statuses"),
                  "kubernetes-services": ("namespace", "role_label")}
        exact(roster, ("kind", "source", *fields[roster["kind"]]))
        api = roster["source"]
        require(set(api) <= {"origin", "auth", "ca", "key_env"} and api.get("auth", "bearer") == "bearer")
        require(oauth.origin(api["origin"]).scheme == "https" and oauth.KEY.fullmatch(api["key_env"]))
        if "ca" in api:
            require(api["ca"] and not Path(api["ca"]).anchor and ".." not in Path(api["ca"]).parts)
    else:
        if roster["kind"] == "ansible":
            exact(roster, ("kind", "file", "group"))
        else:
            required = ("kind", "file", "key", "role")
            exact(roster, (*required, "incarnation") if "incarnation" in roster else required)
        require(roster["file"] and not Path(roster["file"]).anchor and ".." not in Path(roster["file"]).parts)


def load(batch, root, now):
    cfg = batch.cfg
    if cfg["kind"] == "stream":
        from . import stream_access
        stream_access.validate(cfg)
    else:
        validate(cfg)
    entries = fleet.directory(root, cfg, catalogs._reader)
    batch.mesh_names = {}
    for alias, (_, member) in fleet.assign(batch, entries, now).items():
        if member.profile:
            channel = cfg["profiles"][member.profile]["signal"]["channel"]
            if not catalogs.NAMESPACE.fullmatch(alias) or (cfg["kind"] == "stream" and alias == stream_access.DIRECTORY):
                member.stage = "unusable_service_id"
            elif ((cfg["kind"] == "envoy" and cfg["mesh"]["dynamic"])
                  or (cfg["kind"] == "stream" and "readers" in cfg["access"]["plan"])):
                batch.mesh_names[catalogs.identifier(batch.tenant, batch.group, [alias])] = alias
            mode = "stream" if cfg["kind"] == "stream" else cfg["mesh"]["modes"][channel]
            member.mesh = {"mode": mode, "at": now}
            if mode == "stream" and (rule := cfg["access"]["plan"].get("inspection", {}).get(channel)):
                member.mesh["inspection"] = commands.summary(rule)
        member.level = "metadata"


def inspect(path, now, *, kind="envoy"):
    root, cfg = sources.inventory(path, None)
    require(not cfg["systems"] and len(cfg["catalogs"]) == 1)
    spec, = cfg["catalogs"]
    require(spec["kind"] == kind)
    batch = catalogs.Batch(name(cfg["tenant"]), spec, catalogs.source_binding(root, cfg["tenant"], spec), {})
    load(batch, root, now)
    eligible = sum(not m.stage for m in batch.members.values())
    return {"stage": "ready" if batch.members and eligible == len(batch.members) else "attention",
            "total": len(batch.members), "eligible": eligible, "checks": 0,
            "services": [{"id": key, "stage": m.stage or "listed", **m.mesh}
                         for key, m in sorted(batch.members.items())]}


def fragments(gate, tls_dir):
    """Upstream authorization cluster and two filters. The proxy owns all workload routes."""
    validate_gate(gate)
    require(TLS_DIR.fullmatch(tls_dir))
    host = oauth.origin(gate["origin"])

    def file(value):
        return {"filename": tls_dir + "/" + value}

    target = {"address": {"socket_address": {"address": host.hostname, "port_value": host.port}}}
    try:
        ipaddress.ip_address(host.hostname)
        kind, san_type = "STATIC", "IP_ADDRESS"
    except ValueError:
        kind, san_type = "STRICT_DNS", "DNS"
    context = {"tls_certificates": [{"certificate_chain": file("proxy.pem"), "private_key": file("proxy.key")}],
               "validation_context": {"trusted_ca": file("site-ca.pem"), "match_typed_subject_alt_names": [
                   {"san_type": san_type, "matcher": {"exact": host.hostname}}]}, "alpn_protocols": ["h2"]}
    proto = TYPES + "upstreams.http.v3.HttpProtocolOptions"
    cluster = {"name": "di_admission", "type": kind, "connect_timeout": "1s",
               "load_assignment": {"cluster_name": "di_admission",
                                   "endpoints": [{"lb_endpoints": [{"endpoint": target}]}]},
               "typed_extension_protocol_options": {proto.split("/", 1)[1]: {"@type": proto,
                   "explicit_http_config": {"http2_protocol_options": {}}}},
               "transport_socket": {"name": TRANSPORT, "typed_config": {
                   "@type": TYPES + "transport_sockets.tls.v3.UpstreamTlsContext",
                   **({"sni": host.hostname} if kind == "STRICT_DNS" else {}), "common_tls_context": context}}}
    data = {"cluster": cluster}
    for mode in set(gate["modes"].values()):
        layer = "network" if mode == "tcp" else "http"
        ext = {"@type": TYPES + "filters." + layer + ".ext_authz.v3.ExtAuthz", "transport_api_version": "V3",
               "grpc_service": {"envoy_grpc": {"cluster_name": "di_admission"}, "timeout": "2s"},
               "include_peer_certificate": True, "include_tls_session": True, "failure_mode_allow": False}
        if mode == "tcp":
            ext["stat_prefix"] = "di"
        else:
            ext["allowed_headers"] = {"patterns": [{"exact": ":authority"}, {"exact": ":method"}]}
        data[mode] = {"name": "envoy.filters." + layer + ".ext_authz", "typed_config": ext}
    return data


def directory_options(cmd):
    selection = cmd.add_mutually_exclusive_group(required=True)
    selection.add_argument("--roster", help="approved roster JSON, paths relative to the new inventory")
    selection.add_argument("--namespace", help="one Kubernetes namespace")
    for key in ("api", "ca", "key-env"):
        cmd.add_argument("--" + key)
    cmd.add_argument("--role-label", default=LABEL)


def register(add):
    cmd = add("mesh-config", "prepare fleet admission for an approved Envoy service directory", "tenant", "group",
              "directory")
    directory_options(cmd)
    cmd.add_argument("--discovery", help="approved channel-to-backend rules for automatic Envoy discovery")
    cmd.add_argument("--role", action="append", required=True, metavar="ROLE=CHANNEL:http|tcp")
    for key in ("node", "zone", "proxy-cert", "service-suffix", "clients", "origin", "tls-dir"):
        cmd.add_argument("--" + key, required=True)
    cmd.add_argument("--share-attempts", action="store_true")
    add("mesh-check", "inspect directory roles without probing any service", "inventory")
    proxy = add("mesh-proxy", "prepare inactive Envoy listeners for reviewed local services",
                "inventory", "routes", "output")
    proxy.add_argument("--sha256", required=True)
    proxy.add_argument("--tls-dir", required=True)


def roster_for(args):
    if args.namespace:
        require(not args.roster and args.api and args.ca and args.key_env and catalogs.NAMESPACE.fullmatch(args.namespace))
        roster = {"kind": "kubernetes-services", "namespace": args.namespace, "role_label": args.role_label,
                  "source": {"origin": args.api, "ca": args.ca, "key_env": args.key_env}}
    else:
        require(args.roster and not any((args.api, args.ca, args.key_env)) and args.role_label == LABEL)
        roster = service.read(args.roster)
    return roster


def prepare(args):
    roster = roster_for(args)
    modes, profiles = {}, {}
    for item in args.role:
        role, sep, route = item.partition("=")
        key, _, mode = route.partition(":")
        require(sep and role not in profiles and key not in modes)
        modes[key] = mode
        profiles[role] = {"domain": "service", "signal": {"channel": key, "map": FACTS}}
    gate = {"node": args.node, "cert_sha256": virtualization.fingerprint(args.proxy_cert),
            "service_suffix": args.service_suffix, "clients": args.clients, "modes": modes,
            "origin": args.origin, "share_attempts": args.share_attempts, "dynamic": bool(args.discovery)}
    cfg = {"id": args.group, "kind": "envoy", "roster": roster,
           "group_by": "destination.principal", "zone": args.zone, "profiles": profiles, "mesh": gate, "max_age": 60}
    if args.discovery:
        cfg["discovery"] = {"tls_dir": args.tls_dir, "plan": service.read(args.discovery)}
    cfg["source"] = {"envoy": digest([gate, cfg.get("discovery")])}
    validate(cfg)
    files = fragments(gate, args.tls_dir)
    draft = write_config(args, cfg, modes, {} if gate["dynamic"] else files)
    return dict(draft, ports={"grpc": oauth.origin(args.origin).port},
                filters=sorted(set(modes.values())), dynamic=gate["dynamic"])


def write_config(args, cfg, channels, files):
    tenant = name(args.tenant)
    output = Path(args.directory)
    require(not output.exists() and not output.is_symlink())
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        folder = Path(tmp)/"mesh"
        folder.mkdir(mode=0o700)
        inventory = folder/"inventory.json"
        fleet._write(inventory, {"tenant": tenant, "catalogs": [cfg], "forward": "collector.json"})
        draft = fleet.prepare(inventory, folder/"collector.json", [args.node+"="+",".join(sorted(channels))], [args.node])
        for key, value in files.items():
            fleet._write(folder/("envoy-"+key+".json"), value)
        folder.rename(output)
    return dict(draft, digest=digest(cfg))


def prompt_directory(args, ask):
    args.group = ask("Managed group", "services")
    args.directory = ask("New private output directory")
    args.role_label = LABEL
    args.api = args.namespace = args.ca = args.key_env = args.roster = None
    if ask("Read Kubernetes Services from an approved namespace?", "no").lower() in ("y", "yes"):
        args.namespace = ask("Namespace")
        args.api = ask("Kubernetes API HTTPS origin")
        args.ca = ask("API CA beside the inventory", "cluster-ca.pem")
        args.key_env = ask("Service list token variable", "DI_PRODUCT_KUBE")
        args.role_label = ask("Trusted role label", LABEL)
    else:
        args.roster = ask("Approved NetBox, ServiceNow, Ansible or local roster JSON")


def prompt(args, ask):
    prompt_directory(args, ask)
    args.role = ask("Space-separated role mappings, for example web=front:http databases=data:tcp").split()
    args.node = ask("Managed site node")
    args.zone = ask("Gateway trust zone")
    args.proxy_cert = ask("Envoy public gRPC client certificate")
    args.origin = ask("Site gRPC HTTPS origin with port")
    args.tls_dir = ask("Absolute TLS directory on Envoy")
    args.service_suffix = ask("Approved service DNS suffix")
    args.clients = ask("Client DNS suffix or SPIFFE identity prefix ending in /")
    args.discovery = ask("Optional approved backend plan for automatic Envoy routes") or None
    args.share_attempts = ask("Forward pseudonymous access signals to central?", "no").lower() in ("y", "yes")


def chain(gate, files, tls_dir, alias, mode, target, ref=None):
    from copy import deepcopy

    def file(key):
        return {"filename": tls_dir + "/" + key}

    pair = "gateway" if ref else alias
    server = alias+"."+gate["service_suffix"]
    tls = {"require_client_certificate": True, "common_tls_context": {
        "tls_certificates": [{"certificate_chain": file(pair+".pem"), "private_key": file(pair+".key")}],
        "validation_context": {"trusted_ca": file("clients-ca.pem")},
        "tls_params": {"tls_minimum_protocol_version": "TLSv1_2"}}}
    ext = deepcopy(files[mode])
    if ref:
        ext["typed_config"]["grpc_service"]["initial_metadata"] = [{"key": "x-di-member", "value": ref}]
    if mode == "tcp":
        filters = [ext, {"name": "envoy.filters.network.tcp_proxy", "typed_config": {
            "@type": TYPES+"filters.network.tcp_proxy.v3.TcpProxy", "stat_prefix": target,
            "cluster": target, "upstream_connect_mode": "ON_DOWNSTREAM_DATA", "max_early_data_bytes": 32768}}]
    else:
        virtual = {"name": target, "domains": [server, server+":*"],
                   "routes": [{"match": {"prefix": "/"}, "route": {"cluster": target}}]}
        router = {"name": "envoy.filters.http.router",
                  "typed_config": {"@type": TYPES+"filters.http.router.v3.Router"}}
        filters = [{"name": "envoy.filters.network.http_connection_manager", "typed_config": {
            "@type": TYPES+"filters.network.http_connection_manager.v3.HttpConnectionManager",
            "stat_prefix": target, "route_config": {"name": target, "virtual_hosts": [virtual]},
            "http_filters": [ext, router]}}]
    return {"filter_chain_match": {"server_names": [server]}, "filters": filters,
            "transport_socket": {"name": TRANSPORT, "typed_config": {
                "@type": TYPES+"transport_sockets.tls.v3.DownstreamTlsContext", **tls}}}


def listener(key, ip, port, chains):
    return {"name": key, "address": {"socket_address": {"address": ip, "port_value": port}},
            "listener_filters": [{"name": "envoy.filters.listener.tls_inspector", "typed_config": {
                "@type": TYPES+"filters.listener.tls_inspector.v3.TlsInspector"}}], "filter_chains": chains}


def bootstrap(gate, tls_dir, routes):
    """Render fixed local service listeners. Inventory cannot supply a port, host or file path."""
    files = fragments(gate, tls_dir)
    clusters, listeners = [files["cluster"]], []
    front, back = set(), set()
    require(isinstance(routes, dict) and 1 <= len(routes) <= 512)

    def address(ip, port):
        return {"socket_address": {"address": ip, "port_value": port}}

    for alias, route in sorted(routes.items()):
        require(catalogs.NAMESPACE.fullmatch(alias))
        exact(route, ("listen", "port", "local_port", "mode"))
        ip, port, local, mode = (route[k] for k in ("listen", "port", "local_port", "mode"))
        require(type(ip) is str and not ipaddress.IPv4Address(ip).is_multicast)
        require(all(type(p) is int and 1 <= p <= 65535 for p in (port, local)))
        require(mode in gate["modes"].values() and port not in front and local not in back)
        front.add(port)
        back.add(local)
        target = "local_" + alias
        clusters.append({"name": target, "type": "STATIC", "connect_timeout": "2s",
                         "load_assignment": {"cluster_name": target, "endpoints": [{"lb_endpoints": [
                             {"endpoint": {"address": address("127.0.0.1", local)}}]}]}})
        listeners.append(listener("ingress_"+alias, ip, port, [chain(gate, files, tls_dir, alias, mode, target)]))
    require(not front & back and oauth.origin(gate["origin"]).port not in front | back,
            "keep authorization and workload listeners separate")
    return {"overload_manager": LIMITS, "static_resources": {"listeners": listeners, "clusters": clusters}}


def proxy(args):
    _, cfg = sources.inventory(args.inventory, None)
    group, = cfg["catalogs"]
    validate(group)
    require(not group["mesh"]["dynamic"], "dynamic listeners are published with signed membership")
    require(not cfg["systems"] and digest(group) == args.sha256, "review the inventory before generating listeners")
    result = bootstrap(group["mesh"], args.tls_dir, service.read(args.routes))
    fleet._write(Path(args.output), result)
    return {"stage": "prepared", "active": False, "listeners": len(result["static_resources"]["listeners"]),
            "digest": digest(result)}
