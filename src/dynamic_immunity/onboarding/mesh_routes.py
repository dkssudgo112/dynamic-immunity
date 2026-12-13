"""Publish private Envoy filesystem xDS resources from the exact roster used for admission."""
from __future__ import annotations

import ipaddress
import os
import stat

from ..control import gates
from ..control.model import HEX, canonical, digest, exact, require
from . import catalogs, mesh, oauth, receiver

SCHEMA = "type.googleapis.com/envoy.config."
CLUSTER = SCHEMA+"cluster.v3.Cluster"
LISTENER = SCHEMA+"listener.v3.Listener"
MAX_ROUTES = 1024


def validate(settings, gate):
    exact(settings, ("tls_dir", "plan"))
    require(mesh.TLS_DIR.fullmatch(settings["tls_dir"]))
    plan = settings["plan"]
    exact(plan, ("listen", "port", "channels"))
    ip = plan["listen"]
    require(type(ip) is str and not ipaddress.IPv4Address(ip).is_multicast)
    port = plan["port"]
    require(type(port) is int and 1 <= port <= 65535 and port != oauth.origin(gate["origin"]).port)
    channels = plan["channels"]
    require(isinstance(channels, dict) and channels.keys() == gate["modes"].keys())
    validate_destinations(channels, gate["service_suffix"], {port, oauth.origin(gate["origin"]).port})


def validate_destinations(channels, suffix, reserved):
    for channel in channels.values():
        if "socket_dir" in channel:
            exact(channel, ("socket_dir",))
            require(mesh.TLS_DIR.fullmatch(channel["socket_dir"]) and len(channel["socket_dir"]) <= 90)
        else:
            exact(channel, ("suffix", "port", "loopback"))
            require(type(channel["port"]) is int and 1 <= channel["port"] <= 65535)
            require(type(channel["loopback"]) is bool and receiver.DNS.fullmatch(channel["suffix"]))
            require(channel["suffix"] != suffix and len(channel["suffix"]) < 190)
            require(not channel["loopback"] or channel["port"] not in reserved)


def cluster(target, alias, upstream, tls):
    # Only the validated, single DNS label comes from the directory. No address or port is copied.
    require(catalogs.NAMESPACE.fullmatch(alias))
    item = {"@type": CLUSTER, "name": target, "type": "STATIC", "connect_timeout": "2s"}
    if "socket_dir" in upstream:
        path = upstream["socket_dir"] + "/" + alias + ".sock"
        require(len(path) <= 100, "use a short dedicated socket directory")
        address = {"pipe": {"path": path}}
    else:
        server = alias+"."+upstream["suffix"]
        if not upstream["loopback"]:
            item["type"] = "STRICT_DNS"
        endpoint = "127.0.0.1" if upstream["loopback"] else server
        address = {"socket_address": {"address": endpoint, "port_value": upstream["port"]}}
        context = {"tls_certificates": [{"certificate_chain": {"filename": tls+"/upstream.pem"},
                                       "private_key": {"filename": tls+"/upstream.key"}}],
                   "validation_context": {"trusted_ca": {"filename": tls+"/upstream-ca.pem"},
                       "match_typed_subject_alt_names": [{"san_type": "DNS", "matcher": {"exact": server}}]}}
        item["transport_socket"] = {"name": mesh.TRANSPORT, "typed_config": {
            "@type": mesh.TYPES+"transport_sockets.tls.v3.UpstreamTlsContext", "sni": server, "common_tls_context": context}}
    item["load_assignment"] = {"cluster_name": target, "endpoints": [{"lb_endpoints": [{"endpoint": {
        "address": address}}]}]}
    return item


def resources(cfg, names, eligible):
    gate, settings = cfg["mesh"], cfg["discovery"]
    tls, plan = settings["tls_dir"], settings["plan"]
    files = mesh.fragments(gate, tls)
    clusters, chains = [], []
    for key in sorted(names.keys() & eligible.keys()):
        alias = names[key]
        channel, ref, _, _ = eligible[key]
        require(HEX.fullmatch(ref) and len(chains) < MAX_ROUTES)
        target = "di_" + ref
        clusters.append(cluster(target, alias, plan["channels"][channel], tls))
        chains.append(mesh.chain(gate, files, tls, alias, gate["modes"][channel], target, ref))
    listeners = []
    if chains:
        listeners.append({"@type": LISTENER, **mesh.listener("di_services", plan["listen"], plan["port"], chains)})
    return clusters, listeners, files["cluster"]


def _write(path, doc):
    data = canonical(doc) + b"\n"
    require(len(data) <= 8*1024*1024 and not path.is_symlink())
    if path.exists():
        st = path.stat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
        if st.st_size == len(data) and path.read_bytes() == data:
            return
    gates.atomic_write(path, data)


def publish(folder, cfg, batch, eligible):
    mesh.validate(cfg)
    require(cfg["mesh"]["dynamic"] and not folder.is_symlink())
    directory = folder / ("envoy-"+cfg["id"])
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink() and directory.is_dir())
    if os.name == "posix":
        st = directory.stat()
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o077)
    names = {} if batch.failed else batch.mesh_names
    clusters, listeners, authority = resources(cfg, names, eligible)
    dynamic = {}
    for kind, schema, values in (("cds", CLUSTER, clusters), ("lds", LISTENER, listeners)):
        path = directory/(kind+".json")
        _write(path, {"version_info": digest(values), "type_url": schema, "resources": values})
        dynamic[kind+"_config"] = {"path_config_source": {"path": str(path.absolute())}, "resource_api_version": "V3"}
    _write(directory/"envoy.json", {"overload_manager": mesh.LIMITS,
                                   "node": {"id": cfg["id"], "cluster": cfg["mesh"]["node"]},
                                   "static_resources": {"clusters": [authority]}, "dynamic_resources": dynamic})
    return len(clusters)
