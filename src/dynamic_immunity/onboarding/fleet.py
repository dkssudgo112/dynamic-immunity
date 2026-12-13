"""Join a complete management directory to one authorized audit feed. No addresses come from the directory."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..control import adapters, service
from ..control.model import FACTS, OPERATIONS, WINDOW, canonical, digest, exact, name, require, secret
from . import discovery, sources

MAX_ASSETS = 4096
MANAGED = ("fleet", "host-audit", "sql", "libvirt", "guacamole", "envoy", "stream")
PAGE = 128
SYS_ID = re.compile(r"[a-f0-9]{32}")


@dataclass(frozen=True, repr=False)
class Entry:
    key: str
    role: str | None
    incarnation: str = ""
    active: bool = True
    conflict: bool = False


def label(value):
    require(type(value) is str and 0 < len(value) <= 256 and value.isprintable() and value == value.strip())
    return value


def asset_id(value):
    require(type(value) in (str, int))
    return label(str(value))


def _netbox(roster, get):
    exact(roster, ("kind", "object", "site_id", "source"))
    site = roster["site_id"]
    require(type(site) is int and site > 0)
    path = {"devices": "/api/dcim/devices/", "vms": "/api/virtualization/virtual-machines/"}[roster["object"]]
    offset, expected, last = 0, None, 0
    for _ in range(64):
        result = get(path, {"site_id": site, "fields": "id,role,site,status,created",
                            "ordering": "id", "offset": offset, "limit": PAGE})
        rows, count = result["results"], result["count"]
        require(type(count) is int and 0 <= count <= MAX_ASSETS and expected in (None, count))
        require(isinstance(rows, list) and len(rows) <= PAGE and offset + len(rows) <= count)
        expected = count
        for row in rows:
            key = row["id"]
            require(type(key) is int and key > last and type(row["site"]["id"]) is int and row["site"]["id"] == site)
            last = key
            role = label(row["role"]["slug"]) if row["role"] is not None else None
            created = label(row["created"])
            yield Entry(str(key), role, created, label(row["status"]["value"]) == "active")
        offset += len(rows)
        # A continuation URL is never used as a destination or as a source of request parameters.
        if offset == expected:
            require(result["next"] is None)
            return
        require(rows and result["next"])
    raise ValueError("incomplete device list")


def _servicenow(roster, get):
    exact(roster, ("kind", "assignment_group", "source", "active_statuses"))
    group, statuses = roster["assignment_group"], roster["active_statuses"]
    require(SYS_ID.fullmatch(group) and isinstance(statuses, list) and 1 <= len(statuses) <= 16)
    require(all(re.fullmatch(r"[0-9]{1,8}", state) for state in statuses))
    offset, expected, last = 0, None, ""
    for _ in range(64):
        result, total = get("/api/now/table/cmdb_ci", {
            "sysparm_query": "assignment_group=" + group + "^ORDERBYsys_id",
            "sysparm_fields": "sys_id,sys_class_name,sys_created_on,assignment_group,install_status",
            "sysparm_exclude_reference_link": "true", "sysparm_display_value": "false",
            "sysparm_limit": PAGE, "sysparm_offset": offset}, total=True)
        rows = result["result"]
        require(type(total) is int and 0 <= total <= MAX_ASSETS and expected in (None, total))
        require(isinstance(rows, list) and len(rows) <= PAGE and offset + len(rows) <= total)
        expected = total
        for row in rows:
            key = row["sys_id"]
            require(SYS_ID.fullmatch(key) and key > last and row["assignment_group"] == group)
            last = key
            yield Entry(key, label(row["sys_class_name"]), label(row["sys_created_on"]),
                        label(row["install_status"]) in statuses)
        offset += len(rows)
        if offset == expected:
            return
        require(rows)
    raise ValueError("incomplete configuration item list")


def _ansible(root, roster, profiles):
    """Use only explicit group membership in static ansible-inventory --list JSON. Never evaluate variables."""
    exact(roster, ("kind", "file", "group"))
    directory = service.read(sources.local(root, roster["file"]))
    require(isinstance(directory, dict) and 1 <= len(directory) <= MAX_ASSETS + 1)
    target = label(roster["group"])
    require(target != "_meta" and target in directory)
    if profiles is None:
        profiles = {key for key, group in directory.items() if key not in ("_meta", "all", "ungrouped")
                    and isinstance(group, dict) and group.get("hosts")}
    edges = {}
    roles = {}
    pending = set()
    seen = set()
    visits = 0

    def walk(group, depth):
        nonlocal visits
        require(group != "_meta" and depth <= 32 and group not in pending)
        if group in seen:
            return
        node = directory.get(group)
        if node is None and group == "ungrouped" and group not in directory:
            node = {}
        require(isinstance(node, dict))
        hosts, children = node.get("hosts", []), node.get("children", [])
        require(isinstance(hosts, list) and isinstance(children, list))
        pending.add(group)
        edges[group] = set()
        for host in hosts:
            edges[group].add(label(host))
        for child in children:
            walk(label(child), depth + 1)
            edges[group].update(edges[child])
        pending.remove(group)
        seen.add(group)
        visits += len(edges[group])
        require(len(edges[group]) <= MAX_ASSETS and visits <= MAX_ASSETS * 32)
        if group in profiles:
            for host in edges[group]:
                roles.setdefault(host, set()).add(group)

    walk(target, 0)
    for host in sorted(edges[target]):
        matches = roles.get(host, set())
        yield Entry(host, next(iter(matches)) if len(matches) == 1 else None, conflict=len(matches) > 1)


def _records(root, roster):
    require(set(roster) <= {"kind", "file", "key", "role", "incarnation"})
    path = sources.local(root, roster["file"])
    require(path.suffix.lower() in (".csv", ".json"))
    if path.suffix.lower() == ".csv":
        with path.open("rb") as stream:
            raw = stream.read(sources.LIMIT + 1)
        require(len(raw) <= sources.LIMIT)
        rows = sources._csv(raw, limit=MAX_ASSETS)
    else:
        rows = service.read(path)
    require(isinstance(rows, list) and len(rows) <= MAX_ASSETS)
    for record in rows:
        entry = discovery.check_record(record)
        version = asset_id(discovery.get(entry, roster["incarnation"])) if "incarnation" in roster else ""
        yield Entry(asset_id(discovery.get(entry, roster["key"])), label(discovery.get(entry, roster["role"])), version)


def _services(roster, get):
    from . import catalogs
    exact(roster, ("kind", "source", "namespace", "role_label"))
    key = roster["role_label"]
    require(re.fullmatch(r"(?:[a-z0-9][a-z0-9.-]{0,251}/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", key))
    uids = set()
    for meta in catalogs.kubernetes_metadata(get, roster["namespace"], "services"):
        uid, alias = label(meta["uid"]), label(meta["name"])
        require(uid not in uids and catalogs.NAMESPACE.fullmatch(alias))
        uids.add(uid)
        role = meta.get("labels", {}).get(key)
        yield Entry(alias, label(role) if role else None, uid, not meta.get("deletionTimestamp"))


def directory(root, cfg, reader, *, preview=False):
    roster, roles = cfg["roster"], cfg["profiles"]
    require(isinstance(roles, dict) and len(roles) <= 128 and (preview or roles))
    for role, options in roles.items():
        label(role)
        require(isinstance(options, dict) and set(options) <= {"domain", "max_age", "design", "signal"})
        require(options["domain"] in OPERATIONS)
        if "signal" in options:
            channel(cfg, role)
        if "design" in options:
            require(isinstance(options["design"], dict) and "intent" not in options["design"],
                    "a shared profile can only prepare observation candidates")
    kind = roster["kind"]
    if kind == "ansible":
        records = _ansible(root, roster, None if preview else roles)
    elif kind == "records":
        records = _records(root, roster)
    else:
        require("key_env" in roster["source"] and roster["source"].get("auth", "bearer") == "bearer")
        get = reader(root, roster)
        records = {"netbox": _netbox, "servicenow": _servicenow, "kubernetes-services": _services}[kind](roster, get)
    entries = {}
    for item in records:
        require(item.key not in entries and len(entries) < MAX_ASSETS, "duplicate or oversized management list")
        entries[item.key] = item
    return entries

def _audit(root, batch, index, otel):
    cfg, lookup = batch.cfg, batch.cfg["group_by"]
    source = cfg["source"]
    is_otel = cfg.get("format", "records") == "otlp"
    require(cfg.get("format", "records") in ("records", "otlp"))
    if is_otel:
        exact(source, ("file",))
        require(lookup in ("service.name", "service.instance.id"))
        path = sources.local(root, source["file"])
        if path.suffix.lower() in (".jsonl", ".ndjson"):
            rows, cursor, rejected = sources._lines(path, batch.prior.get("cursor", {}), containers=True)
        else:
            rows, cursor, rejected = [service.read(path)], {}, 0
    else:
        discovery.pointer(lookup)
        rows, cursor, rejected = sources.read(root, source, batch.tenant, batch.group, batch.prior.get("cursor", {}))
    batch.cursor, batch.rejected = cursor, rejected

    def route(key, event):
        row = index.get(asset_id(key))
        if row is None:
            batch.coverage["unlisted_events"] += 1
            batch.rejected += 1
            return
        parts, member = row
        if member.stage:
            batch.coverage["unassigned_events"] += 1
            batch.rejected += 1
            return
        batch.put(parts, event, scope=member.scope)

    for row in rows:
        try:
            if is_otel:
                otel(batch, row, lambda attrs, event: route(attrs[lookup], event))
            else:
                route(discovery.get(row, lookup), row)
        except discovery.UNSAFE:
            batch.rejected += 1


def load(batch, root, now, reader, otel, *, directory_only=False):
    cfg = batch.cfg
    if directory_only:
        require(cfg["kind"] == "host-audit")
    else:
        require(set(cfg) <= {"kind", "id", "profiles", "roster", "source", "group_by", "format", "max_age", "zone"})
    require(("source" in cfg) == ("group_by" in cfg) and ("source" in cfg or "format" not in cfg))
    entries = directory(root, cfg, reader)
    index = assign(batch, entries, now)
    if "source" in cfg and not directory_only:
        _audit(root, batch, index, otel)


def assign(batch, entries, now):
    """Bind each complete directory snapshot to the current roles and resource generations."""
    cfg = batch.cfg
    # A valid but empty result can also mean the reader lost visibility. Never retire an entire fleet silently.
    require(entries or not batch.prior.get("members"), "directory became empty")
    coverage = {"assigned": 0, "inactive": 0, "unmapped": 0, "conflicts": 0, "changed": 0,
                "unlisted_events": 0, "unassigned_events": 0}
    index = {}
    previous = batch.prior.get("assignments", {})
    for item in entries.values():
        parts = [item.key]
        key = batch.put(parts, level="event" if "source" in cfg else "metadata")
        member = batch.members[key]
        if item.incarnation:
            member.directory_revision = digest(["directory-entry-v1", batch.tenant, key, item.incarnation])
        if not item.active:
            member.stage = "inactive"
            coverage["inactive"] += 1
        elif item.conflict:
            member.stage = "role_conflict"
            coverage["conflicts"] += 1
        elif item.role not in cfg["profiles"]:
            member.stage = "role_unmapped"
            coverage["unmapped"] += 1
        else:
            member.profile = item.role
            coverage["assigned"] += 1
            if "source" not in cfg:
                member.stage = "listed"
        # Keep provider IDs and host variables out of the journal. A role or generation change must
        # invalidate old observations before the incoming records can use a different trusted map.
        version = digest([item.role, item.incarnation, item.active, item.conflict])
        old = previous.get(key)
        if old and (old.get("retired") or old["scope"] != version):
            member.since = now + 1
            coverage["changed"] += 1
        elif old:
            member.since = old["since"]
        member.scope = digest([batch.binding, version, member.since])
        batch.assignments[key] = {"scope": version, "since": member.since}
        index[item.key] = (parts, member)
    for key, old in previous.items():
        if key not in batch.assignments and old.get("retired", now) > now - WINDOW:
            batch.assignments[key] = {"retired": old.get("retired", now)}
    require(len(batch.assignments) <= 3 * MAX_ASSETS, "too much recent directory turnover")
    batch.coverage = coverage
    return index

def channel(cfg, role):
    """One collector grant per approved profile. Directory fields cannot choose keys, maps or trust zones."""
    profile = cfg["profiles"][role]
    signal = profile["signal"]
    require(set(signal) <= {"channel", "format", "map", "fields", "milliseconds", "link_actors"})
    identifier = name(signal["channel"])
    domain = profile["domain"]
    require(domain in OPERATIONS and "source" in cfg)
    fmt = signal.get("format", "json")
    require(fmt in adapters.FORMATS and adapters.FORMATS[fmt][0] in ("", domain))
    mapping = signal["map"]
    require(isinstance(mapping, dict) and 0 < len(mapping) <= 256)
    for action, fact in mapping.items():
        require(label(action) and fact in FACTS and fact.startswith(domain + "."))
    fields = signal.get("fields", {})
    require(isinstance(fields, dict) and set(fields) <= {"event", "time", "actor", "session", "id"})
    for value in fields.values():
        label(value)
    require(all(type(signal.get(k, False)) is bool for k in ("milliseconds", "link_actors")))
    scope = digest([cfg["id"], role, cfg["roster"], cfg["source"], cfg["group_by"], cfg.get("format", "records")])
    if cfg["kind"] == "host-audit":
        scope = digest([scope, cfg["streams"]])
    return identifier, {"domain": domain, "format": fmt, "map": mapping, "zone": name(cfg["zone"]),
                        "key_env": "DI_FLEET_" + digest(identifier)[:16].upper(), "fleet": scope,
                        "link_actors": signal.get("link_actors", False),
                        **{k: signal[k] for k in ("fields", "milliseconds") if k in signal}}


def _feed_key(source, root):
    # An alternate spelling, envelope or hard link to the same local feed cannot prove another trust zone.
    for kind in ("file", "sqlite"):
        if kind in source and root is not None:
            filename = source[kind]
            require(isinstance(filename, str) and not Path(filename).anchor and ".." not in Path(filename).parts)
            path = root / filename
            try:
                info = sources.local(root, filename).stat()
            except (ValueError, OSError):
                return digest(["file", str(path)])
            return digest(["file", info.st_dev, info.st_ino]) if info.st_ino else digest(["file", str(path.resolve())])
    if "url" in source:
        from urllib.parse import urlsplit
        url = urlsplit(source["url"])
        return digest([url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80), url.path])
    return digest(source)


def channels(cfg, root=None, *, individual=None):
    result, zones = {}, {}
    # The same audit export cannot establish two independent trust zones, even
    # when it is also referenced by a directory profile or a different filename.
    for asset in cfg.get("systems", []):
        if individual and asset["id"] in individual:
            zone = name(individual[asset["id"]]["zone"])
            feed = _feed_key(asset["source"], root)
            require(zones.setdefault(feed, zone) == zone, "one audit feed has one trust zone")
    for catalog in cfg.get("catalogs", []):
        if catalog["kind"] not in MANAGED or "profiles" not in catalog:
            continue
        if catalog["kind"] == "sql":
            from .databases import validate
            validate(catalog)
        if catalog["kind"] == "libvirt":
            from . import virtualization
            virtualization.validate(catalog)
        if catalog["kind"] == "guacamole":
            from . import guacamole
            guacamole.validate(catalog)
        if catalog["kind"] == "envoy":
            from . import mesh
            mesh.validate(catalog)
        if catalog["kind"] == "stream":
            from . import stream_access
            stream_access.validate(catalog)
        for role, options in catalog["profiles"].items():
            if "signal" not in options:
                continue
            key, value = channel(catalog, role)
            require(key not in result, "reused fleet channel")
            feed = _feed_key(catalog["source"], root)
            require(zones.setdefault(feed, value["zone"]) == value["zone"], "one audit feed has one trust zone")
            result[key] = value
    return result


def _destination(tenant, node, selected, pins):
    require(re.fullmatch("[a-z][a-z0-9_-]{0,30}", node) and node != "central")
    require(selected and len(set(selected)) == len(selected) and set(selected) <= pins.keys(),
            "select approved channels per site")
    sources = {k: dict(pins[k], key_env="DI_FLEET_" + digest([tenant, node, k])[:16].upper()) for k in selected}
    return {"tenant": tenant, "audience": node, "sources": sources}


def validate_sites(forward, pins):
    sites = forward.get("fleet_sites", {})
    require(isinstance(sites, dict) and len(sites) <= 16)
    if not sites:
        return
    keys = {secret(s["key_env"]) for s in forward["sources"].values()}
    keys.add(secret(forward["identity_env"]))
    for node, grant in sites.items():
        require(grant == _destination(forward["tenant"], node, list(grant["sources"]), pins),
                "review the site evidence binding")
        adapters.validate_ingress(grant)
        for source in grant["sources"].values():
            key = secret(source["key_env"])
            require(key not in keys, "use a separate key for each destination and channel")
            keys.add(key)


def _write(target, draft):
    data = canonical(draft) + b"\n"
    require(len(data) <= sources.LIMIT)
    with open(target, "xb", opener=lambda file, flags: os.open(file, flags, 0o600)) as f:
        f.write(data)


def prepare(path, output, sites=(), guards=()):
    """Produce a pinned template locally without querying management APIs or resolving any secrets."""
    root, cfg = sources.inventory(path, None)
    pins = channels(cfg, root)
    target = Path(output)
    require(pins and target.parent.resolve(strict=True) == root, "create the collector template beside the inventory")
    draft = {"tenant": name(cfg["tenant"]), "audience": "central", "identity_env": "DI_FLEET_IDENTITY",
             "sources": pins}
    destinations = {}
    require(len(sites) <= 16)
    for route in sites:
        node, _, names = route.partition("=")
        require(node not in destinations)
        destinations[node] = _destination(draft["tenant"], node, names.split(","), pins)
    if destinations:
        draft["fleet_sites"] = destinations
    if guards:
        from .membership import grants
        draft["guards"] = grants(draft["tenant"], destinations, guards)
    _write(target, draft)
    return {"stage": "prepared", "active": False, "identity_env": draft["identity_env"],
            **({"guards": draft["guards"]} if guards else {}),
            "sites": {node: {k: v["key_env"] for k, v in grant["sources"].items()}
                      for node, grant in destinations.items()},
            "channels": {key: value["key_env"] for key, value in pins.items()}}

# Only exact role names contribute to hints. They cannot grant permissions, generate commands or map signals.
HINTS = {key: domain for domain, roles in {
    "database": ["db", "databases", "dbservers", "postgresql", "mysql", "cmdb_ci_db_instance"],
    "host": ["servers", "workstations", "linux", "windows", "cmdb_ci_server", "cmdb_ci_computer",
             "cmdb_ci_linux_server", "cmdb_ci_win_server"],
    "network": ["routers", "firewalls", "switches", "cmdb_ci_netgear"],
    "web": ["webservers", "nginx", "cmdb_ci_web_server"],
    "virtualization": ["hypervisors", "vmware", "cmdb_ci_vm_instance"],
    "backup": ["backups"], "recovery": ["dr"], "iam": ["sso"], "vdi": ["desktops"],
}.items() for key in roles}


def draft(path, output):
    """A first read of directory roles only. Always write a new, private, unsigned observation file."""
    from .catalogs import GROUP, _reader
    root, cfg = sources.inventory(path, None)
    target = Path(output)
    require(target.parent.resolve(strict=True) == root and not target.exists() and not target.is_symlink())
    require(not cfg["systems"] and "forward" not in cfg and 1 <= len(cfg["catalogs"]) <= 64)
    groups, report = set(), []
    for spec in cfg["catalogs"]:
        require(spec["kind"] == "fleet" and GROUP.fullmatch(spec["id"]) and spec["id"] not in groups)
        groups.add(spec["id"])
        require(set(spec) <= {"id", "kind", "roster", "source", "group_by", "format", "zone", "max_age"})
        require(("source" in spec) == ("group_by" in spec))
        spec["profiles"] = {}
        entries = directory(root, spec, _reader, preview=True)
        choices = {}
        generic = 0
        for item in entries.values():
            if not item.role or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", item.role):
                continue
            key = item.role.casefold()
            domain = key if key in OPERATIONS else HINTS.get(key, "service")
            choices[item.role] = {"domain": domain}
            generic += int(domain == "service")
        require(1 <= len(choices) <= 128, "supply explicit profiles for this directory")
        spec["profiles"] = choices
        report.append({"id": spec["id"], "members": len(entries), "profiles": len(choices),
                       "generic": generic, "unassigned": sum(e.role not in choices for e in entries.values())})
    _write(target, {"tenant": name(cfg["tenant"]), "catalogs": cfg["catalogs"]})
    return {"stage": "prepared", "mode": "observe", "catalogs": report, "active": False}
