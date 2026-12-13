"""Expand trusted management feeds into read-only sources without following discovered endpoints."""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlencode

from ..control import adapters, service, session_products
from ..control.model import HEX, OPERATIONS, canonical, digest, exact, name, parse, require, secret
from . import backups, discovery, fleet, oauth, sources, velero

MAX_MEMBERS = 4096
GROUP = re.compile(r"[a-z][a-z0-9_-]{0,30}")
NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
METADATA = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
DOMAINS = {**session_products.KINDS, "kubernetes": "cloud", "jenkins": "jenkins", "gerrit": "gerrit", "govc": "virtualization",
           "velero": "backup", "velero-restores": "recovery", "host-audit": "host", "sql": "database",
           "libvirt": "virtualization", "guacamole": "vdi", "envoy": "service", "stream": "service",
           "azure-vdi": "vdi", "vcenter": "virtualization", "haproxy": "network", "restic": "backup"}
COMMON = {"id", "kind", "source", "domain", "max_age", "bindings"}


def identifier(tenant, group, parts):
    """Locally reproducible pseudonym. No raw field becomes a filename, log message or URL."""
    require(GROUP.fullmatch(group) and isinstance(parts, list) and 1 <= len(parts) <= 4)
    require(all(type(p) in (str, int) and str(p).isprintable() and str(p).strip() == str(p)
                and 1 <= len(str(p)) <= 512 for p in parts), "invalid catalog member identifier")
    return group + "." + digest(["catalog-v1", name(tenant), group, parts])[:24]


@dataclass
class Member:
    rows: list = field(default_factory=list)
    level: str = "event"
    stage: str = ""
    scope: str = ""
    profile: str = ""
    since: int = 0
    backup: dict = field(default_factory=dict)
    host: dict = field(default_factory=dict)
    database: dict = field(default_factory=dict)
    guest: dict = field(default_factory=dict)
    desktop: dict = field(default_factory=dict)
    mesh: dict = field(default_factory=dict)
    directory_revision: str = ""


class Batch:
    """Only stable IDs and a bounded cursor survive a poll. Never persist upstream JSON."""
    def __init__(self, tenant, cfg, binding, prior):
        self.tenant = tenant
        self.cfg = cfg
        self.group = cfg["id"]
        self.binding = binding
        self.members = {}
        self.cursor = {}
        self.prior = prior
        self.rejected = 0
        self.failed = False
        self.bytes = 0
        self.receipts = {}
        self.refusals = 0
        self.gate = None
        self.assignments = {}
        self.designs = {}

    def put(self, parts, row=None, *, level="event", stage="", scope=""):
        key = identifier(self.tenant, self.group, parts)
        member = self.members.setdefault(key, Member(level=level, stage=stage, scope=scope))
        require(len(self.members) <= MAX_MEMBERS and member.scope == scope, "ambiguous catalog membership")
        if row is not None:
            discovery.check_record(row)
            self.bytes += len(canonical(row))
            require(self.bytes <= 8 * sources.LIMIT and len(member.rows) < discovery.LIMIT,
                    "split the catalog into smaller groups")
            member.rows.append(row)
        return key

    def retain(self, failed=False):
        self.failed = failed
        for key in self.prior.get("members", []):
            self.members.setdefault(key, Member(stage="catalog_error" if failed else ""))
        require(len(self.members) <= MAX_MEMBERS)

    def state(self):
        return {"binding": self.binding, "members": sorted(self.members), "cursor": self.cursor,
                **({"repository": self.repository} if hasattr(self, "repository") else {}),
                "receipts": self.receipts, **({"assignments": self.assignments} if self.assignments else {})}

    def asset(self, key):
        binding = self.cfg.get("bindings", {}).get(key, {})
        if self.cfg["kind"] == "telemetry":
            binding = {k: v for k, v in binding.items() if k in ("domain", "max_age", "monitor")}
        require(set(binding) <= {"design", "monitor", "domain", "max_age"})
        require("domain" not in binding or self.cfg["kind"] not in DOMAINS or
                binding["domain"] == DOMAINS[self.cfg["kind"]])
        source = {"catalog": self.binding, "scope": self.members[key].scope}
        asset = {"id": key, "source": source}
        domain = self.cfg.get("domain", DOMAINS.get(self.cfg["kind"]))
        if domain:
            asset["domain"] = domain
        if "max_age" in self.cfg:
            asset["max_age"] = self.cfg["max_age"]
        if self.members[key].profile:
            profile = self.cfg["profiles"][self.members[key].profile]
            asset.update({k: v for k, v in profile.items() if k in ("domain", "design", "max_age")})
        return {**asset, **binding}


def _attrs(items):
    """OTLP resource identification and event names only. Bodies, spans and arbitrary values stay upstream."""
    result = {}
    for item in items:
        key = item["key"]
        if key in ("service.name", "service.namespace", "service.instance.id", "event.name", "user.id"):
            require(key not in result)
            value = item["value"]["stringValue"]
            require(isinstance(value, str) and 1 <= len(value) <= 512)
            result[key] = value
    return result


def _otel(batch, container, sink=None):
    for resource in container["resourceLogs"]:
        attrs = _attrs(resource["resource"]["attributes"])
        parts = [attrs.get("service.namespace", "default"), attrs["service.name"]]
        if batch.cfg.get("instances"):
            parts.append(attrs["service.instance.id"])
        asset = identifier(batch.tenant, batch.group, parts)
        for scope in resource["scopeLogs"]:
            for entry in scope["logRecords"]:
                labels = _attrs(entry.get("attributes", []))
                stamp = entry.get("timeUnixNano") or entry.get("observedTimeUnixNano")
                require(type(stamp) in (str, int) and re.fullmatch("[0-9]{1,20}", str(stamp)) and int(stamp) > 0)
                action = entry.get("eventName") or labels.get("event.name") or entry.get("severityText") or "log"
                require(isinstance(action, str) and 1 <= len(action) <= 256)
                row = {"event": action, "time": int(stamp) // 10**9, "asset": asset, "id": str(stamp)}
                if "user.id" in labels:
                    row["actor"] = labels["user.id"]
                if sink is None:
                    batch.put(parts, row)
                else:
                    sink(attrs, row)


def _exports(batch, root):
    cfg = batch.cfg
    otlp = cfg["kind"] == "otlp"
    require(set(cfg) <= COMMON | ({"instances"} if otlp else {"group_by", "roster"}))
    if otlp:
        require(type(cfg.get("instances", False)) is bool)
    else:
        discovery.pointer(cfg["group_by"])
    source = cfg["source"]
    if "file" in source and sources.local(root, source["file"]).suffix.lower() in (".jsonl", ".ndjson"):
        require(set(source) == {"file"})
        rows, batch.cursor, batch.rejected = sources._lines(
            sources.local(root, source["file"]), batch.prior.get("cursor", {}), containers=otlp)
    elif otlp:
        require(set(source) == {"file"})
        rows = [service.read(sources.local(root, source["file"]))]
    else:
        require(set(source).intersection({"file", "url", "sqlite"}))
        rows, _, _ = sources.read(root, source, batch.tenant, batch.group, {})
    roster = cfg.get("roster")
    if roster is not None:
        require(not otlp and set(roster) == {"file", "group_by"})
        # The operator-owned list is authoritative even when an asset has never emitted an event.
        members, cursor, _ = sources.read(root, {"file": roster["file"]}, batch.tenant, batch.group, {})
        require(not cursor, "roster must be a complete snapshot")
        for item in members:
            batch.put([discovery.get(item, roster["group_by"])])
        require(len(batch.members) == len(members), "duplicate roster identity")
    for row in rows:
        try:
            if otlp:
                _otel(batch, row)
            else:
                parts = [discovery.get(row, cfg["group_by"])]
                if roster is not None:
                    require(identifier(batch.tenant, batch.group, parts) in batch.members, "unlisted record")
                batch.put(parts, row)
        except discovery.UNSAFE:
            batch.rejected += 1
    if roster is None and (batch.cursor or batch.rejected):
        batch.retain()


def _reader(root, cfg):
    source = cfg["source"]
    require(set(source) <= {"origin", "ca", "key_env", "auth"})
    host = oauth.origin(source["origin"])
    context = None
    if "ca" in source:
        context = ssl.create_default_context(cafile=str(sources.local(root, source["ca"])))
    if cfg["kind"] in ("kubernetes", "kubernetes-services", "vcenter", "azure-vdi", "velero", "velero-restores"):
        require(host.scheme == "https" and "key_env" in source and source.get("auth", "bearer") == "bearer")
    def get(path, params=None, accept="application/json", *, total=False):
        query = "?" + urlencode(params) if params else ""
        if total:
            require(cfg["kind"] == "servicenow")
            return sources.request(host, path + query, source, context=context, accept=accept, total=True)
        return sources.request(host, path + query, source, context=context, accept=accept,
                               vcenter=cfg["kind"] == "vcenter")
    return get


def _kubernetes(batch, get):
    cfg = batch.cfg
    require(set(cfg) <= COMMON | {"namespace", "resource", "audit", "admission"})
    require(("audit" in cfg) == ("admission" in cfg))
    namespace = cfg["namespace"]
    require(NAMESPACE.fullmatch(namespace), "use an explicit namespace")
    resource = cfg.get("resource", "pods")
    for meta in kubernetes_metadata(get, namespace, resource):
        parts = [namespace, resource, meta["name"]]
        require(identifier(batch.tenant, batch.group, parts) not in batch.members, "duplicate object")
        batch.put(parts, level="metadata", stage="listed", scope=digest(meta["uid"]))


def kubernetes_metadata(get, namespace, resource):
    """Read one resourceVersion and reject mixed pages or accidentally returned specifications."""
    require(NAMESPACE.fullmatch(namespace))
    prefix = {"pods": "/api/v1", "deployments": "/apis/apps/v1", "statefulsets": "/apis/apps/v1",
              "daemonsets": "/apis/apps/v1", "services": "/api/v1"}[resource]
    path = f"{prefix}/namespaces/{namespace}/{resource}"
    params = {"limit": 256}
    seen, version = set(), None
    for _ in range(32):
        page = get(path, params, METADATA)
        require(page["kind"] == "PartialObjectMetadataList" and page["apiVersion"] == "meta.k8s.io/v1")
        metadata = page["metadata"]
        if version is None:
            version = metadata["resourceVersion"]
        require(version and metadata["resourceVersion"] == version, "inconsistent Kubernetes snapshot")
        for obj in page["items"]:
            meta = obj["metadata"]
            require(meta["namespace"] == namespace and meta["uid"] and not set(obj).intersection({"spec", "status"}))
            yield meta
        cursor = metadata.get("continue")
        if not cursor:
            return
        require(isinstance(cursor, str) and len(cursor) <= 4096 and cursor not in seen)
        seen.add(cursor)
        params["continue"] = cursor
    raise ValueError("too many pages")


def _audit(root, batch, now):
    """Join only final API results annotated by the registered webhook for this exact object UID."""
    from .admission import webhook_id
    cfg = batch.cfg
    require(cfg.get("resource", "pods") == "pods")
    gate = cfg["admission"]
    exact(gate, ("system", "port", "node", "key_env", "contract"))
    require(HEX.fullmatch(gate["contract"]))
    namespace = cfg["namespace"]
    prefix = webhook_id(batch.tenant, name(gate["system"]), namespace) + ".dynamic-immunity.local/"
    entries, batch.cursor, batch.rejected = sources._lines(
        sources.local(root, cfg["audit"]), batch.prior.get("cursor", {}))
    for key, prior in batch.prior.get("receipts", {}).items():
        if key in batch.members and prior["object"] == batch.members[key].scope:
            batch.receipts[key] = prior
    for row in entries:
        try:
            if (row.get("apiVersion") != "audit.k8s.io/v1" or row.get("stage") != "ResponseComplete"
                    or row.get("verb") not in ("create", "update", "patch")):
                continue
            ref = row["objectRef"]
            if ref.get("namespace") != namespace or ref.get("resource") != "pods" or ref.get("subresource"):
                continue
            tags = row.get("annotations", {})
            if tags.get(prefix + "contract") != gate["contract"]:
                continue
            code = row["responseStatus"]["code"]
            if tags.get(prefix + "result") == "refused" and code == 403:
                batch.refusals += 1
                continue
            if not (200 <= code < 300 and tags.get(prefix + "result") == "pass"):
                continue
            key = identifier(batch.tenant, batch.group, [namespace, "pods", ref["name"]])
            target = batch.members.get(key)
            if not target or tags.get(prefix + "object") != target.scope:
                continue
            at = adapters._time(row["stageTimestamp"])
            revision = int(tags[prefix + "revision"])
            require(0 < revision < 2**53 and 0 < at <= now + 5)
            # Project only audit metadata required by the Kubernetes adapter. Never keep request or response bodies.
            item = {k: row[k] for k in ("apiVersion", "verb", "stageTimestamp", "auditID")}
            item.update(user={"username": row["user"]["username"]}, objectRef={"uid": target.scope})
            require(item["user"]["username"] and len(target.rows) < discovery.LIMIT)
            target.rows.append(discovery.check_record(item))
            prior = batch.receipts.get(key)
            if not prior or prior["at"] <= at:
                batch.receipts[key] = {"object": target.scope, "at": at, "revision": revision}
        except discovery.UNSAFE:
            batch.rejected += 1
    for key in batch.receipts:
        batch.members[key].level = "audit"
        batch.members[key].stage = ""


def _prometheus(batch, get, now):
    cfg = batch.cfg
    require(set(cfg) <= COMMON | {"job"})
    job = cfg["job"]
    require(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", job), "provide one configured job")
    selector = 'up{job="' + job + '"}'
    def points(query):
        data = get("/api/v1/query", {"query": query, "time": now})
        require(data["status"] == "success" and data["data"]["resultType"] == "vector" and not data.get("warnings"))
        found = {}
        for sample in data["data"]["result"]:
            labels = sample["metric"]
            require(labels["job"] == job and labels["instance"] not in found)
            found[labels["instance"]] = sample["value"][1]
        return found
    health = points(selector)
    stamps = points(f"timestamp({selector})")
    require(stamps.keys() == health.keys(), "inconsistent Prometheus sample")
    for instance, value in health.items():
        require(value in ("0", "1"))
        parts = [job, instance]
        row = {"event": "up" if value == "1" else "down", "time": int(float(stamps[instance])),
               "asset": identifier(batch.tenant, batch.group, parts)}
        batch.put(parts, row, level="metric", stage="target_down" if value == "0" else "")


def _govc(batch, root, now):
    """One read-only property from a named inventory folder. The operator pins the binary outside the manifest."""
    cfg = batch.cfg
    require(set(cfg) <= COMMON | {"folder"})
    source = cfg["source"]
    exact(source, ("origin", "ca", "username_env", "key_env"))
    require(oauth.origin(source["origin"]).scheme == "https" and oauth.KEY.fullmatch(source["username_env"])
            and oauth.KEY.fullmatch(source["key_env"]) and source["username_env"] != source["key_env"])
    folder = cfg["folder"]
    require(re.fullmatch(r"/[a-zA-Z0-9_-][a-zA-Z0-9_. -]{0,90}/vm(?:/[a-zA-Z0-9_-][a-zA-Z0-9_. -]{0,90}){0,8}",
                         folder), "use an explicit VM folder")
    binary = Path(os.environ["DI_GOVC_BIN"])
    require(binary.is_absolute() and binary.is_file() and binary.name in ("govc", "govc.exe"))
    fingerprint = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            fingerprint.update(chunk)
    require(fingerprint.hexdigest() == os.environ["DI_GOVC_SHA256"], "govc digest mismatch")
    ca = sources.local(root, source["ca"])
    require(os.pathsep not in str(ca))
    username = os.environ[source["username_env"]]
    require(username and username.isprintable() and len(username) <= 256)
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as output:
        env = {key: value for key, value in os.environ.items() if key.upper() in ("SYSTEMROOT", "WINDIR")}
        env.update(HOME=tmp, USERPROFILE=tmp, TMPDIR=tmp, TMP=tmp, TEMP=tmp, GOVC_PERSIST_SESSION="false",
                   GOVC_URL=source["origin"].rstrip("/") + "/sdk", GOVC_TLS_CA_CERTS=str(ca),
                   GOVC_USERNAME=username, GOVC_PASSWORD=secret(source["key_env"]).decode())
        subprocess.run([str(binary), "object.collect", "-json", "-type", "m", folder, "runtime.powerState"],
                       cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                       check=True, timeout=12)
        output.seek(0)
        data = output.read(sources.LIMIT + 1)
        require(len(data) <= sources.LIMIT)
    # govc writes successive pretty-printed JSON objects, not a single array.
    text, pos, decoder = data.decode(), 0, json.JSONDecoder()
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        _, end = decoder.raw_decode(text, pos)
        record = parse(text[pos:end].encode())
        pos = end
        require(record["obj"]["type"] == "VirtualMachine" and record["kind"] == "enter")
        change, = record["changeSet"]
        require(change["name"] == "runtime.powerState" and change["op"] == "assign" and
                change["val"] in ("poweredOn", "poweredOff", "suspended"))
        parts = [record["obj"]["value"]]
        key = identifier(batch.tenant, batch.group, parts)
        require(key not in batch.members)
        batch.put(parts, {"asset": key, "time": now, "event": change["val"]}, level="metric")


def _vcenter(batch, get, now):
    require(set(batch.cfg) <= COMMON | {"legacy"})
    legacy = batch.cfg.get("legacy", False)
    require(type(legacy) is bool)
    rows = get("/rest/vcenter/vm")["value"] if legacy else get("/api/vcenter/vm")
    require(isinstance(rows, list))
    for vm in rows:
        state = vm["power_state"]
        require(state in ("POWERED_ON", "POWERED_OFF", "SUSPENDED"))
        parts = [vm["vm"]]
        row = {"asset": identifier(batch.tenant, batch.group, parts), "time": now, "event": state}
        batch.put(parts, row, level="metric")
    require(len(rows) == len(batch.members))


def _azure(batch, get):
    cfg = batch.cfg
    require(set(cfg) <= COMMON | {"subscription", "resource_group", "pool"})
    path = session_products.arm_path(cfg) + "/sessionHosts"
    for item in session_products.arm_pages(get, path):
        pool, host = item["name"].split("/")
        require(pool.lower() == cfg["pool"].lower())
        parts = [pool.lower(), host.lower()]
        key = identifier(batch.tenant, batch.group, parts)
        require(key not in batch.members)
        properties = item["properties"]
        state = properties["status"]
        require(isinstance(state, str) and 0 < len(state) <= 64)
        if not properties.get("lastHeartBeat"):
            batch.put(parts, level="metadata", stage="listed")
            continue
        row = {"event": state, "asset": key, "time": properties["lastHeartBeat"]}
        batch.put(parts, row, level="metric", stage="" if state == "Available" else "target_unavailable")


def _sessions(batch, root, now):
    cfg = batch.cfg
    directory = session_products.Directory(root, cfg)
    apps, entries = directory.list()
    batch.sessions = len(entries)
    if directory.kind == "keycloak" or directory.kind in session_products.APPLICATIONS:
        counts = dict.fromkeys(apps, 0)
        for session in entries:
            if session.state != "active":
                continue
            for uid, _ in session.applications:
                if uid in counts:
                    counts[uid] += 1
        for uid, client in apps.items():
            parts = [cfg.get("realm", directory.kind), client]
            key = identifier(batch.tenant, batch.group, parts)
            row = {"asset": key, "time": now, "event": "online" if counts[uid] else "idle", "count": counts[uid]}
            batch.put(parts, row, level="metric", scope=digest(uid))
    else:
        for session in entries:
            parts = [cfg["pool"].lower(), session.host.lower(), session.sid, session.started]
            key = identifier(batch.tenant, batch.group, parts)
            row = {"asset": key, "time": now, "event": session.state}
            batch.put(parts, row, level="metric", scope=session.handle(directory))


def _jenkins(batch, get):
    require(set(batch.cfg) <= COMMON)
    fields = "number,timestamp,result,fullDisplayName,actions[causes[userId]]"
    jobs = get("/api/json", {"tree": f"jobs[name,lastCompletedBuild[{fields}]]"})["jobs"]
    for job in jobs:
        build = job.get("lastCompletedBuild")
        batch.put([job["name"]], build, stage="waiting_for_events" if not build else "")
    require(len(jobs) == len(batch.members), "duplicate job")


def _gerrit(batch, get):
    require(set(batch.cfg) <= COMMON | {"prefix"})
    prefix = batch.cfg.get("prefix", "")
    require(isinstance(prefix, str) and len(prefix) <= 256)
    for _ in range(32):
        query = {"n": 256, "S": len(batch.members)}
        if prefix:
            query["p"] = prefix
        page = get("/a/projects/" if "key_env" in batch.cfg["source"] else "/projects/", query)
        more = False
        for key, item in page.items():
            require(key.startswith(prefix) and identifier(batch.tenant, batch.group, [key]) not in batch.members)
            batch.put([key], level="metadata", stage="listed")
            more |= item.get("_more_projects", False)
        if not more:
            return
    raise ValueError("too many pages")


def _haproxy(batch, root, now, monitor):
    source = dict(batch.cfg["source"])
    exact(source, ("spec", "node", "key_env", "port"))
    profile = discovery.contract(service.read(sources.local(root, source.pop("spec"))))
    require(profile["mode"] == "gate" and profile["tenant"] == batch.tenant and
            profile["targets"] == ["network.connect"] and
            profile["interface"]["plugin"]["id"].startswith("haproxy-"))
    source["contract"] = profile["contract"]
    batch.gate = monitor(source, batch.tenant, profile["system"], "network", now, services=True)
    counts = batch.gate["services"]
    for op in profile["interface"]["operations"]:
        require(op.startswith("open_"))
        parts = [profile["system"], op[5:]]
        if op not in counts:
            batch.put(parts, level="metadata", stage="listed")
            continue
        item = counts[op]
        exact(item, ("total", "denied", "at"))
        require(all(type(v) is int for v in item.values()) and item["total"] > 0 and
                0 <= item["denied"] <= item["total"] and 0 < item["at"] <= now + 5)
        key = identifier(batch.tenant, batch.group, parts)
        batch.put(parts, {"event": "connection_checked", "asset": key, "time": item["at"], "id": item["total"]},
                  level="audit")
        batch.receipts[key] = {"at": item["at"], "checks": item["total"], "denied": item["denied"],
                               "revision": batch.gate["revision"]}


def source_binding(root, tenant, cfg):
    """Directory aliases must identify the same trust boundary for both admission and polling."""
    excluded = {"bindings"}
    if cfg.get("kind") == "telemetry":
        excluded.update(("required", "max_age", "error_limit", "retire_after"))
    return digest([str(root.resolve(strict=True)), tenant, {k: v for k, v in cfg.items() if k not in excluded}])


def expand(root, tenant, cfg, previous, now, listener=None, monitor=None):
    binding = source_binding(root, tenant, cfg)
    prior = previous if previous.get("binding") == binding else {}
    batch = Batch(tenant, cfg, binding, prior)
    require(cfg.get("domain", "service") in OPERATIONS)
    require(cfg.get("domain", DOMAINS.get(cfg["kind"])) == DOMAINS.get(cfg["kind"], cfg.get("domain")))
    require(isinstance(cfg.get("bindings", {}), dict))
    if listener is not None:
        listener.fetch(batch)
    elif cfg["kind"] == "fleet":
        fleet.load(batch, root, now, _reader, _otel)
    elif cfg["kind"] == "sql":
        from . import databases
        databases.load(batch, root, now)
    elif cfg["kind"] == "libvirt":
        from . import virtualization
        virtualization.load(batch, now)
    elif cfg["kind"] == "guacamole":
        from . import guacamole
        guacamole.load(batch, root, now)
    elif cfg["kind"] in ("envoy", "stream"):
        from . import mesh
        mesh.load(batch, root, now)
    elif cfg["kind"] == "restic":
        # Changes to a sample or schedule must not erase a repository's high water marks.
        batch.repository = digest([tenant, cfg["id"], cfg["source"]["id"], cfg["tag"]])
        if previous.get("repository") == batch.repository:
            batch.prior = previous
        backups.load(batch, root, now)
    elif cfg["kind"] in session_products.KINDS:
        _sessions(batch, root, now)
    elif cfg["kind"] == "haproxy":
        require(set(cfg) <= COMMON)
        _haproxy(batch, root, now, monitor)
    elif cfg["kind"] in ("records", "otlp"):
        _exports(batch, root)
    elif cfg["kind"] == "govc":
        _govc(batch, root, now)
    else:
        get = _reader(root, cfg)
        if cfg["kind"] in ("prometheus", "vcenter"):
            {"prometheus": _prometheus, "vcenter": _vcenter}[cfg["kind"]](batch, get, now)
        elif cfg["kind"] in ("velero", "velero-restores"):
            velero.load(batch, get, now)
        else:
            {"kubernetes": _kubernetes, "jenkins": _jenkins, "gerrit": _gerrit,
             "azure-vdi": _azure}[cfg["kind"]](batch, get)
        if cfg["kind"] == "kubernetes" and "audit" in cfg:
            _audit(root, batch, now)
    return batch


def load(root, cfg, store, now, failures, listeners=None, monitor=None):
    specs = cfg.get("catalogs", [])
    require(isinstance(specs, list) and len(specs) <= 64, "invalid catalogs")
    groups = {name(c["id"]) for c in specs}
    require(len(groups) == len(specs) and all(GROUP.fullmatch(group) for group in groups),
            "invalid or duplicate catalog id")
    batches, reports, assets, owners = [], [], [], {}
    for spec in specs:
        group = spec["id"]
        slot = "catalog_" + digest([cfg["tenant"], group])
        previous = store.get(slot, {})
        try:
            batch = expand(root, cfg["tenant"], spec, previous, now, (listeners or {}).get(group), monitor)
            entries = [batch.asset(key) for key in sorted(batch.members)]
            stage = "invalid_records" if batch.rejected else "ready" if entries else "empty"
        except failures:
            # A failed or partial listing is not evidence that members were removed.
            batch = Batch(cfg["tenant"], {"id": group, "kind": "unavailable"}, "", previous)
            batch.retain(failed=True)
            entries = [batch.asset(key) for key in sorted(batch.members)]
            stage = "catalog_error"
        require(len(assets) + len(entries) <= MAX_MEMBERS, "catalog inventory too large")
        reports.append({"id": group, "stage": stage, "members": len(entries), "rejected": batch.rejected,
                        "admission_refusals": batch.refusals})
        if hasattr(batch, "sessions"):
            reports[-1]["session_count"] = batch.sessions
        if hasattr(batch, "coverage"):
            reports[-1]["fleet"] = batch.coverage
        if hasattr(batch, "stats"):
            reports[-1]["receiver"] = batch.stats
        if hasattr(batch, "backup"):
            reports[-1]["backup"] = batch.backup
        batches.append((slot, batch))
        owners.update({entry["id"]: batch for entry in entries})
        assets.extend(entries)
    return assets, owners, reports, batches
