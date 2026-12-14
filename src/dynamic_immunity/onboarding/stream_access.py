"""Prepare reviewed, directory-bound TCP listeners and single-service client profiles."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..control import commands, service
from ..control.model import HEX, digest, exact, require
from . import catalogs, fleet, mesh, mesh_routes, receiver, sources, virtualization

DIRECTORY = "di-directory"
LIST_PROTOCOL = "di-directory/1"
SESSION_PROTOCOL = "di-session/1"


def validate_access(access, reserved=()):
    exact(access, ("node", "service_suffix", "plan", "share_attempts"))
    require(mesh.GROUP.fullmatch(access["node"]) and access["node"] != "central")
    require(type(access["share_attempts"]) is bool)
    suffix = access["service_suffix"]
    require(receiver.DNS.fullmatch(suffix) and len(suffix) < 190)
    plan = access["plan"]
    fields = ("listen", "port", "channels", "clients")
    require(isinstance(plan, dict) and set(fields) <= set(plan) <= set(fields) | {"readers", "inspection"})
    require(type(plan["listen"]) is str)
    address = ipaddress.IPv4Address(plan["listen"])
    require(not address.is_multicast and not address.is_unspecified and not address.is_reserved)
    port = plan["port"]
    require(type(port) is int and 1 <= port <= 65535 and port not in reserved)
    channels = plan["channels"]
    require(isinstance(channels, dict) and 1 <= len(channels) <= 128)
    exact(plan["clients"], channels)
    selected = plan.get("inspection", {})
    require(isinstance(selected, dict) and selected.keys() <= channels.keys())
    for channel, policy in selected.items():
        commands.validate(policy)
        require(not policy.get("share_findings") or access["share_attempts"],
                "sharing findings needs explicit stream sharing")
        if "postgres_dir" in channels[channel]:
            require(policy["protocol"] == "postgresql")
    if "readers" in plan:
        readers = plan["readers"]
        require(isinstance(readers, dict) and 1 <= len(readers) <= 256)
        coverage = set()
        for cert, allowed in readers.items():
            require(HEX.fullmatch(cert) and isinstance(allowed, list) and allowed)
            require(len(set(allowed)) == len(allowed) and set(allowed) <= channels.keys())
            coverage.update(allowed)
        require(coverage == channels.keys(), "assign each channel to an approved certificate")
    for channel, clients in plan["clients"].items():
        require(mesh.CHANNEL.fullmatch(channel))
        mesh.validate_clients(clients, suffix)
    ordinary = {k: v for k, v in channels.items() if "postgres_dir" not in v and "windows_pipe" not in v}
    mesh_routes.validate_destinations(ordinary, suffix, {port, *reserved})
    for target in channels.values():
        if "windows_pipe" in target:
            validate_pipe(target)
        if "postgres_dir" in target:
            exact(target, ("postgres_dir", "port"))
            require(type(target["port"]) is int and 1 <= target["port"] <= 65535)
            require(mesh.TLS_DIR.fullmatch(target["postgres_dir"]) and len(target["postgres_dir"]) <= 83)
        folder = target.get("socket_dir", target.get("postgres_dir"))
        if folder is not None:
            require(str(PurePosixPath(folder)) == folder and not folder.startswith("//"))


def validate_pipe(target):
    """A local service name may fill one slot. Its executable and Windows identity are operator pins."""
    exact(target, ("windows_pipe", "server_image", "server_sid"))
    pattern = target["windows_pipe"]
    require(len(pattern) <= 160 and re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_$-]{2,63}\{service\}(?:\\[a-zA-Z0-9_$-]{1,48}){0,4}", pattern))
    path = target["server_image"]
    image = PureWindowsPath(path)
    require(re.fullmatch(r"[a-zA-Z]:", image.drive) and image.is_absolute() and str(image) == path
            and image.suffix.lower() == ".exe" and all(re.fullmatch(r'[\w ().$+-]+', part)
            and not part.endswith((" ", ".")) for part in image.parts[1:]))
    require(re.fullmatch(r"S-1-5-(?:[0-9]{1,10}-){0,14}[0-9]{1,10}", target["server_sid"]))


def validate(cfg):
    exact(cfg, ("kind", "id", "max_age", "group_by", "access", "source", "zone", "profiles", "roster"))
    require(cfg["kind"] == "stream" and mesh.GROUP.fullmatch(cfg["id"]) and cfg["group_by"] == "tls.sni")
    require(type(cfg["max_age"]) is int and 15 <= cfg["max_age"] <= 300)
    validate_access(cfg["access"])
    require(cfg["source"] == {"stream": digest(cfg["access"])})
    mesh.validate_directory(cfg, cfg["access"]["plan"]["channels"])


def binding(access):
    return {"digest": digest(access), "share_attempts": access["share_attempts"]}


def validate_groups(groups, options):
    require(isinstance(groups, dict) and len(groups) <= 16)
    ports = {options["source"]["port"]}
    for group, access in groups.items():
        require(mesh.GROUP.fullmatch(group))
        validate_access(access, ports)
        ports.add(access["plan"]["port"])
        for channel in access["plan"]["channels"]:
            route = options["routes"][channel]
            require(route["catalog"] == group and route["stream"] == binding(access))
    for access in groups.values():
        validate_access(access, ports - {access["plan"]["port"]})


def register(add):
    module = add("cache-module", "prepare private Redis or Valkey server module inputs without installing them",
                 "inventory", "channel", "user", "directory")
    module.add_argument("--sha256", required=True, help="reviewed stream-config digest")
    acl = add("cache-acl", "preview a disabled Redis or Valkey ACL user from a reviewed channel",
              "inventory", "channel", "user")
    acl.add_argument("--sha256", required=True, help="reviewed stream-config digest")
    stats = add("cache-stats", "compare native INFO commandstats from stdin with a cache channel",
                "inventory", "channel")
    stats.add_argument("--sha256", required=True, help="reviewed stream-config digest")
    add("script-review", "analyze cache script operations from stdin without executing code")
    add("script-id", "hash exact Lua script bytes from stdin for a reviewed cache contract")
    add("statement-id", "hash exact SQL bytes from stdin for a reviewed stream contract")
    cmd = add("stream-config", "prepare continuous checks for TCP sessions including server-first services",
              "tenant", "group", "directory")
    mesh.directory_options(cmd)
    cmd.add_argument("--role", action="append", required=True, metavar="ROLE=CHANNEL")
    for key in ("node", "zone", "service-suffix", "plan"):
        cmd.add_argument("--"+key, required=True)
    cmd.add_argument("--share-attempts", action="store_true")
    cmd.add_argument("--reader", action="append", metavar="CERT=CHANNEL[,CHANNEL]",
                     help="opt in to private name publication and pin a client certificate to selected channels")
    add("stream-check", "check an approved directory without opening any backend connections", "inventory")
    profile = add("stream-profile", "prepare a single-service mTLS client profile", "inventory", "member", "output")
    profile.add_argument("--sha256", required=True, help="reviewed stream-config digest")
    profile.add_argument("--loopback", action="store_true", help="reach this gateway on loopback with normal SAN checks")
    client = add("stream-socket", "serve a private Unix socket for a single reviewed mTLS destination",
                 "profile", "socket")
    client.add_argument("--sha256", required=True, help="reviewed stream-profile digest")
    client.add_argument("--tls-dir", required=True, help="private directory with client.pem, client.key and gateway-ca.pem")
    agent = add("stream-agent-profile", "prepare a directory client for one approved certificate",
                "inventory", "cert", "output")
    agent.add_argument("--sha256", required=True)
    agent.add_argument("--loopback", action="store_true")
    add("stream-windows-init", "create a new account-private Windows agent directory and TLS folder", "directory")
    lookup = add("stream-endpoint", "read one live Windows service pipe from a private agent directory",
                 "directory", "member")
    lookup.add_argument("--sha256", required=True, help="reviewed stream-agent-profile digest")
    agent = add("stream-agent", "synchronize Unix sockets or Windows pipes with an authenticated service list",
                "profile", "directory")
    agent.add_argument("--sha256", required=True)
    agent.add_argument("--tls-dir", required=True)
    agent.add_argument("--interval", type=int, default=5)


def prepare(args):
    profiles = {}
    for item in args.role:
        role, sep, channel = item.partition("=")
        require(sep and role not in profiles)
        profiles[role] = {"domain": "service", "signal": {"channel": channel, "map": mesh.FACTS}}
    access = {"node": args.node, "share_attempts": args.share_attempts, "service_suffix": args.service_suffix,
              "plan": service.read(args.plan)}
    validate_access(access)
    for profile in profiles.values():
        signal = profile["signal"]
        signal["map"] = commands.facts(access["plan"].get("inspection", {}).get(signal["channel"]))
    if getattr(args, "reader", None):
        plan = access["plan"]
        require("readers" not in plan)
        plan["readers"] = {}
        for spec in args.reader:
            path, sep, channels = spec.rpartition("=")
            require(sep and path)
            key = virtualization.fingerprint(path)
            require(key not in plan["readers"])
            plan["readers"][key] = sorted(channels.split(","))
    cfg = {"kind": "stream", "id": args.group, "zone": args.zone, "profiles": profiles, "access": access,
           "source": {"stream": digest(access)}, "roster": mesh.roster_for(args), "group_by": "tls.sni", "max_age": 60}
    validate(cfg)
    draft = mesh.write_config(args, cfg, access["plan"]["channels"], {})
    if access["plan"].get("inspection"):
        draft["inspection"] = {key: commands.summary(rule) for key, rule in access["plan"]["inspection"].items()}
    return dict(draft, tls_directory="stream-"+args.group, port=access["plan"]["port"],
                publishes_private_names="readers" in access["plan"])


def prompt(args, ask):
    mesh.prompt_directory(args, ask)
    args.role = ask("Space-separated role mappings, for example databases=data mail=messages").split()
    args.node = ask("Managed site node")
    args.zone = ask("Trust zone for session access")
    args.service_suffix = ask("Dedicated gateway DNS suffix")
    args.plan = ask("Reviewed listener, client scopes and backend rules JSON")
    args.reader = ask("Optional certificate pins for private service name publication (CERT=CHANNEL[,CHANNEL])").split()
    args.share_attempts = ask("Share pseudonymous access attempts with central?", "no").lower() in ("y", "yes")


def validate_profile(data):
    exact(data, ("server", "port", "loopback"))
    require(type(data["loopback"]) is bool and type(data["port"]) is int and 1 <= data["port"] <= 65535)
    require(receiver.DNS.fullmatch(data["server"]) and receiver.DNS.fullmatch(data["server"].partition(".")[2]))
    require(not data["server"].rsplit(".", 1)[1].isdigit())


def cache_policy(args):
    _, cfg = sources.inventory(args.inventory, None)
    group, = cfg["catalogs"]
    validate(group)
    require(not cfg["systems"] and digest(group) == args.sha256)
    return group["access"]["plan"]["inspection"][args.channel]


def profile(args):
    _, cfg = sources.inventory(args.inventory, None)
    group, = cfg["catalogs"]
    validate(group)
    require(not cfg["systems"] and digest(group) == args.sha256)
    require(catalogs.NAMESPACE.fullmatch(args.member) and args.member != DIRECTORY)
    access = group["access"]
    data = {"server": args.member+"."+access["service_suffix"], "port": access["plan"]["port"],
            "loopback": args.loopback}
    validate_profile(data)
    fleet._write(Path(args.output), data)
    return {"stage": "prepared", "active": False, "digest": digest(data)}


def agent_profile(args):
    _, cfg = sources.inventory(args.inventory, None)
    group, = cfg["catalogs"]
    validate(group)
    require(not cfg["systems"] and digest(group) == args.sha256)
    access = group["access"]
    cert = virtualization.fingerprint(args.cert)
    require(cert in access["plan"]["readers"])
    result = {"suffix": access["service_suffix"], "port": access["plan"]["port"],
              "binding": digest(access), "client": cert, "loopback": args.loopback}
    fleet._write(Path(args.output), result)
    return {"stage": "prepared", "active": False, "digest": digest(result)}


def run_socket(args, emit):
    from ..control import stream_transport
    data = service.read(args.profile)
    validate_profile(data)
    require(digest(data) == args.sha256, "review the client profile before starting the local socket")
    with stream_transport.client(data, Path(args.tls_dir), Path(args.socket)) as worker:
        emit({"stage": "listening", "checks": 0})
        try:
            worker.wait()
        except KeyboardInterrupt:
            pass
