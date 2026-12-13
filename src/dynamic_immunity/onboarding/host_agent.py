"""A common, certificate-scoped endpoint profile with local-only native log selection and durable acknowledgements."""
from __future__ import annotations

import ipaddress
import os
import secrets
import ssl
from pathlib import Path

from ..control import service
from ..control.model import FUTURE, WINDOW, digest, exact, name, require
from . import fleet, host_logs, oauth, sources

PROTOCOL = "di.host.v1"


def register(add):
    create = add("host-config", "prepare a receiver and a shared cross-platform audit profile", "tenant", "group",
                 "directory")
    create.add_argument("--endpoint", required=True, help="fixed observer HTTPS origin including port")
    create.add_argument("--listen", default="127.0.0.1", help="observer IPv4 bind address")
    create.add_argument("--dns-suffix", required=True, help="dedicated DNS suffix for client certificates")
    create.add_argument("--peer", action="append", default=[], help="optionally pin exact client DNS names")
    create.add_argument("--windows", action="append", default=[], metavar="ALIAS=CHANNEL")
    create.add_argument("--linux", action="append", default=[], metavar="ALIAS=UNIT.service")
    create.add_argument("--macos", action="append", default=[], metavar="ALIAS=SUBSYSTEM")
    create.add_argument("--inputs", help="additional private channel selection JSON")
    create.add_argument("--max-age", type=int, default=120, help="seconds until a missing heartbeat needs review")
    create.add_argument("--member-limit", type=int, default=512)
    add("host-check", "test approved local readers without sending or advancing a cursor", "config")
    add("host-bind", "join a host listener to one trusted directory and its host roles", "inventory",
        "directory_inventory", "output")


def prepare(args):
    from . import catalogs, receiver
    streams = service.read(args.inputs) if args.inputs else {}
    require(isinstance(streams, dict))
    for kind, field in (("windows", "channel"), ("linux", "unit"), ("macos", "subsystem")):
        for pair in getattr(args, kind):
            alias, sep, value = pair.partition("=")
            require(sep and alias not in streams, "use one alias per local input")
            streams[alias] = {"os": kind, field: value}
    host_logs.validate(streams)
    endpoint = oauth.origin(args.endpoint)
    require(endpoint.scheme == "https" and endpoint.port and catalogs.GROUP.fullmatch(args.group))
    address = ipaddress.IPv4Address(args.listen)
    require(not address.is_multicast and args.listen == str(address) and receiver.DNS.fullmatch(args.dns_suffix))
    require(30 <= args.max_age <= 3600 and 1 <= args.member_limit <= catalogs.MAX_MEMBERS)
    source = {"listen": args.listen, "port": endpoint.port, "dns_suffix": args.dns_suffix, "cert": "server.pem",
              "key": "server.key", "client_ca": "client-ca.pem"}
    if args.peer:
        require(len(args.peer) == len(set(args.peer)) <= args.member_limit)
        for peer in args.peer:
            receiver._allowed(peer, source)
        source["peers"] = sorted(args.peer)
    group = {"kind": "host-audit", "id": args.group, "streams": streams, "source": source,
             "member_limit": args.member_limit, "max_age": args.max_age}
    agent = {"protocol": PROTOCOL, "tenant": name(args.tenant), "group": args.group, "streams": streams,
             "origin": args.endpoint.rstrip("/"), "cert": "client.pem", "key": "client.key", "ca": "server-ca.pem"}
    root = Path(args.directory)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    for part in ("observer", "agent"):
        (root/part).mkdir(mode=0o700)
    fleet._write(root/"observer"/"inventory.json", {"tenant": args.tenant, "catalogs": [group]})
    fleet._write(root/"agent"/"host.json", agent)
    return {"stage": "prepared", "active": False, "inputs": len(streams), "profile": digest(streams),
            "platforms": sorted({s["os"] for s in streams.values()})}


def bind(inventory, directory_inventory, output):
    """Require the observer inputs beside one another. No remote reads or secret resolution here."""
    from .host_receiver import validate
    root, cfg = sources.inventory(inventory, None)
    folder, directory = sources.inventory(directory_inventory, cfg["tenant"])
    out = Path(output)
    require(root == folder == out.parent.resolve(strict=True) and not directory["systems"])
    group, = cfg["catalogs"]
    roster, = directory["catalogs"]
    require(group["kind"] == "host-audit" and "roster" not in group and roster["kind"] == "fleet")
    require(set(roster) <= {"id", "kind", "roster", "profiles", "zone", "max_age"})
    group.update(roster=roster["roster"], profiles=roster["profiles"], group_by="certificate",
                 zone=name(roster["zone"]), format="native")
    validate(group)
    fleet._write(out, cfg)
    return {"stage": "prepared", "active": False, "profiles": len(group["profiles"])}


def _agent(cfg):
    from .catalogs import GROUP
    exact(cfg, ("protocol", "tenant", "group", "streams", "origin", "cert", "key", "ca"))
    require(cfg["protocol"] == PROTOCOL and name(cfg["tenant"]) and GROUP.fullmatch(cfg["group"]))
    host_logs.validate(cfg["streams"])
    host = oauth.origin(cfg["origin"])
    require(host.scheme == "https" and host.port)
    return host


def inspect(path, now):
    cfg = service.read(path)
    _agent(cfg)
    channels, _ = host_logs.collect(cfg["streams"], secrets.token_bytes(32), int(now), {})
    result = {k: {"status": v["status"], "events": len(v["events"])} for k, v in channels.items()}
    return {"stage": "ready" if all(v["status"] == "ready" for v in result.values()) else "review_required",
            "platform": host_logs.platform(), "channels": result, "sent": False}


def _context(root, cfg):
    cert, key, ca = (sources.local(root, cfg[k]) for k in ("cert", "key", "ca"))
    require(os.name == "nt" or key.stat().st_mode & 0o077 == 0)
    tls = ssl.create_default_context(cafile=str(ca))
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key, password=lambda: b"")
    return tls, digest(cert.read_bytes().hex())


def ship(engine, root, cfg):
    from .sender import _deliver
    host = _agent(cfg)
    tls, certificate = _context(root, cfg)
    store = engine.store
    slot = "endpoint_" + digest([str(root), cfg, certificate])
    with store.atomic():
        state = store.get(slot)
        if not state:
            state = {"key": secrets.token_hex(32), "seen": {}}
            store.put(slot, state)
    now = int(engine.clock())
    require(now + FUTURE >= state.get("at", 0), "local clock moved backwards")
    pending = state.get("pending")
    if pending is None or now - pending["at"] >= WINDOW:
        channels, seen = host_logs.collect(cfg["streams"], bytes.fromhex(state["key"]), now, state["seen"])
        packet = {"protocol": PROTOCOL, "tenant": cfg["tenant"], "group": cfg["group"],
                  "profile": digest(cfg["streams"]), "platform": host_logs.platform(), "at": now,
                  "nonce": secrets.token_hex(32), "channels": channels,
                  "gap": pending is not None or now - state.get("at", now) >= WINDOW}
        # Neither failed connections nor a lost response advance the acknowledged fingerprints.
        with store.atomic():
            require(store.get(slot) == state, "concurrent endpoint pass")
            state.update(pending=packet, next_seen=seen)
            store.put(slot, state)
    else:
        packet = pending
    ack = _deliver(host, tls, [packet], route="/v1/host")
    summary = {k: {"status": v["status"], "events": len(v["events"])} for k, v in packet["channels"].items()}
    gap = packet["gap"] or any(v["status"] != "ready" for v in summary.values())
    result = {"stage": "delivery_gap" if gap else "delivered", "channels": summary,
              "at": packet["at"], "platform": packet["platform"], **ack}
    with store.atomic():
        require(store.get(slot) == state, "concurrent endpoint acknowledgement")
        state["seen"] = state.pop("next_seen")
        state["at"] = state.pop("pending")["at"]
        state["last"] = result
        store.put(slot, state)
    return result
