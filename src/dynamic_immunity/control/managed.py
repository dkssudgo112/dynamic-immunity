"""Fleet-wide admission via workload certificates and an independent, healthy policy site."""
from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from ..onboarding import catalogs, guacamole, membership, mesh, receiver, stream_access, virtualization
from . import adapters, command_guard, commands, desktops, envoy, guest_feedback, service, stream, stream_transport
from .model import (
    FUTURE,
    HEX,
    IMMUTABLE,
    MAX_BODY,
    PRESENCE,
    RECOVERY,
    SUBJECTS,
    WINDOW,
    canonical,
    digest,
    exact,
    mac,
    name,
    parse,
    require,
    secret,
)
from .stream_access import Sessions

FAILURES = (ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError, RecursionError,
            OSError, sqlite3.Error, subprocess.SubprocessError, HTTPException)


def stamp(path):
    require(not path.is_symlink())
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _frames(site, path, expected, previous):
    """Match an exact signed spool before advancing. Old data is authenticated before being discarded."""
    length, checksum = expected
    require(type(length) is int and 0 <= length <= membership.MAX_SPOOL and HEX.fullmatch(checksum))
    if not length:
        require(membership.watermark(path) == expected)
        return
    offset, prefix = previous or (0, "")
    with path.open("rb") as f:
        data = f.read(membership.MAX_SPOOL + 1)
    require(len(data) == length and hashlib.sha256(data).hexdigest() == checksum and data.endswith(b"\n"),
            "evidence does not match the signed directory")
    if offset and (length < offset or hashlib.sha256(memoryview(data)[:offset]).hexdigest() != prefix):
        offset = 0
    now = site.clock()
    while offset < length:
        end = data.index(b"\n", offset, offset + MAX_BODY + 1)
        frame = parse(data[offset:end])
        event = adapters.verify(site.cfg, frame, None)
        require("fleet" in site.cfg["sources"][event["source"]] and event["time"] <= now + FUTURE)
        if event["time"] > now - WINDOW:
            yield frame
        offset = end + 1


def _consume(site, path, expected, previous):
    frames = []
    for frame in _frames(site, path, expected, previous):
        frames.append(frame)
        if len(frames) == 256:
            stream.accept(site.store, site.cfg, frames, site.clock())
            frames = []
    if frames:
        stream.accept(site.store, site.cfg, frames, site.clock())


def _settings(cfg):
    require(cfg["node"] == cfg["audience"] != cfg["canary"] and not cfg.get("spool"))
    options = cfg["fleet_gate"]
    require(set(options) <= {"exchange", "credentials", "routes", "source", "sensors", "streams"})
    if "streams" in options:
        stream_access.validate_groups(options["streams"], options)
    require(isinstance(options["routes"], dict) and options["routes"])
    require(1 <= len(options["routes"]) <= 128)
    channels, hosts, gateways = {}, set(), {}
    for key, route in options["routes"].items():
        src = cfg["sources"][name(key)]
        if "hypervisor" in route:
            exact(route, ("catalog", "targets", "hypervisor"))
            hook = route["hypervisor"]
            virtualization.validate_hook(hook)
            require(hook["node"] == cfg["node"] and hook["channel"] == key and src["domain"] == "virtualization")
            require(src["format"] == "json" and not src.get("fields") and not src.get("link_actors"))
            require(set(src["map"]) <= set(hook["permissions"]) and src["map"])
            require(all(virtualization.fact(p) == v for p, v in src["map"].items()))
            require(route["targets"] == sorted({virtualization.target(p) for p in hook["permissions"]}))
            require(hook["cert_sha256"] not in hosts)
            hosts.add(hook["cert_sha256"])
        elif "broker" in route:
            exact(route, ("catalog", "targets", "broker", "binding"))
            broker = route["broker"]
            guacamole.validate_broker(broker)
            require(HEX.fullmatch(route["binding"]) and route["targets"] == [desktops.TARGET])
            require(broker["node"] == cfg["node"] and broker["channel"] == key and src["domain"] == "vdi")
            require(src["format"] == "json" and src["map"] == guacamole.SIGNALS
                    and not any(src.get(k) for k in ("fields", "link_actors", "aliases", "milliseconds")))
            require(broker["cert_sha256"] not in hosts)
            hosts.add(broker["cert_sha256"])
        elif "stream" in route:
            exact(route, ("catalog", "targets", "stream"))
            access = options["streams"][route["catalog"]]
            require(access["node"] == cfg["node"] and key in access["plan"]["channels"])
            inspector = access["plan"].get("inspection", {}).get(key)
            require(src["domain"] == "service" and route["targets"] == commands.operation_scope(inspector))
            require(src["format"] == "json" and src["map"] == commands.facts(inspector)
                    and not any(src.get(k) for k in ("fields", "link_actors", "aliases", "milliseconds")))
        elif "gateway" in route:
            exact(route, ("catalog", "targets", "gateway"))
            gateway = route["gateway"]
            mesh.validate_gate(gateway)
            require(gateway["node"] == cfg["node"] and key in gateway["modes"])
            require(src["domain"] == "service" and route["targets"] == [envoy.TARGET])
            require(src["format"] == "json" and src["map"] == mesh.FACTS
                    and not any(src.get(k) for k in ("fields", "link_actors", "aliases", "milliseconds")))
            identity = gateway["cert_sha256"]
            require(gateways.setdefault(identity, (route["catalog"], gateway)) == (route["catalog"], gateway))
        elif "sql_views" in route:
            exact(route, ("catalog", "targets", "sql_views"))
            require(route["sql_views"] is True and src["domain"] == "database")
        else:
            exact(route, ("catalog", "targets"))
        require(HEX.fullmatch(src["fleet"]) and catalogs.GROUP.fullmatch(route["catalog"]))
        require(type(src["link_actors"]) is bool)
        targets = route["targets"]
        require(isinstance(targets, list) and targets and len(targets) == len(set(targets)))
        require(all(t in cfg["targets"] and t.startswith(src["domain"] + ".")
                    and t not in IMMUTABLE + RECOVERY for t in targets))
        channels[key] = src
    expected = membership.grants(cfg["tenant"], {cfg["node"]: {"sources": channels}}, [cfg["node"]])
    require(options["credentials"] == expected[cfg["node"]])
    adapters.validate_ingress(cfg)
    keys = [secret(cfg["identity_env"]), *(secret(src["key_env"]) for src in cfg["sources"].values()),
            *(secret(key) for key in options["credentials"].values())]
    for group in options.get("streams", {}).values():
        for rule in group["plan"].get("inspection", {}).values():
            if "adapter" in rule:
                require(secret(rule["adapter"]["key_env"]) not in keys, "use a dedicated product-check key")
    require(len(keys) == len(set(keys)), "use separate attestation and evidence secrets")
    require(not hosts.intersection(gateways))
    for _, entry in gateways.values():
        for key in entry["modes"]:
            require(options["routes"][key].get("gateway") == entry)
    hosts.update(gateways)
    sensors = options.get("sensors", {})
    require(isinstance(sensors, dict) and len(sensors) <= 128 and not hosts.intersection(sensors))
    for fingerprint, sensor in sensors.items():
        require(HEX.fullmatch(fingerprint))
        exact(sensor, ("source", "channels"))
        src = cfg["sources"][name(sensor["source"])]
        require(src["format"] == "json" and "fleet" not in src and "fields" not in src
                and not src.get("milliseconds") and not src.get("aliases"))
        require(isinstance(sensor["channels"], list) and sensor["channels"])
        require(all(channels[c]["zone"] != src["zone"] and channels[c]["domain"] != src["domain"]
                    for c in sensor["channels"]), "independent sensor required")
    return channels


class Managed:
    """Private site worker. The observer never receives policy signing keys or a product's client credentials."""

    def __init__(self, site, *, pinned=lambda: True):
        self.site = site
        cfg = site.cfg
        self.channels = _settings(cfg)
        self.node, self.tenant = cfg["node"], cfg["tenant"]
        self.opts = cfg["fleet_gate"]
        self.hosts = {r["hypervisor"]["cert_sha256"]: k for k, r in self.opts["routes"].items() if "hypervisor" in r}
        self.gateways = {r["gateway"]["cert_sha256"]: r for r in self.opts["routes"].values() if "gateway" in r}
        self.brokers = {r["broker"]["cert_sha256"] for r in self.opts["routes"].values() if "broker" in r}
        self.feeds = [product for product, (role, flag) in guest_feedback.FEEDS.items()
                      if any(r.get(role, {}).get(flag) for r in self.opts["routes"].values())]
        if self.brokers:
            desktops.setup(site.store)
        self.streams = self.opts.get("streams", {})
        self.inspections = {k: rule for access in self.streams.values()
                            for k, rule in access["plan"].get("inspection", {}).items()}
        if self.inspections:
            command_guard.setup(site.store)
        self.stream_stats = Sessions()
        if self.gateways or self.streams:
            envoy.setup(site.store)
        for product in self.feeds:
            guest_feedback.setup(site.store, product=product)
        self.cfg = {"kind": "managed", "source": self.opts["source"]}
        self.auth = self.opts["credentials"]
        folder = Path(self.opts["exchange"]).resolve(strict=True)
        require(folder.is_dir())
        self.roster = folder / ("roster-" + self.node + ".json")
        self.spool = folder / ("site-" + self.node + ".jsonl")
        self.receipts = folder / ("checks-" + self.node + ".json")
        self.lock, self.pinned = threading.RLock(), pinned
        self.current = self.version = None
        self._sql_pending, self._sql_last = {}, {}
        self.failures = 0
        site.store._run("""CREATE TABLE IF NOT EXISTS managed_checks(
            member TEXT, revision INTEGER, target TEXT, last_at INTEGER, total INTEGER, denied INTEGER,
            PRIMARY KEY(member, revision, target))""")

    def add(self, field, amount=1):
        with self.lock:
            self.failures += amount

    def _version(self):
        return stamp(self.roster), stamp(self.spool)

    def _load(self):
        site, now = self.site, self.site.clock()
        version = self._version()
        data = membership.read(self.roster, membership.ROSTER, self.auth["roster_env"], self.tenant, self.node, now)
        require(data["channels"] == digest(self.channels) and HEX.fullmatch(data["nonce"]))
        require(hmac.compare_digest(data["identity"], mac(secret(site.cfg["identity_env"]),
                ["roster-identity-v1", self.tenant, self.node, data["nonce"]])), "identity key mismatch")
        require(type(data["seq"]) is int and data["seq"] > 0)
        members = data["members"]
        require(isinstance(members, dict) and len(members) <= catalogs.MAX_MEMBERS)
        for key, (channel, ref, since, until) in members.items():
            require(key.partition(".")[0] == self.opts["routes"][channel]["catalog"] and HEX.fullmatch(ref))
            require(type(since) is int and type(until) is int and 0 <= since <= data["at"] < until
                    <= data["at"] + membership.TTL)
        signature = digest(data)
        with site.store.atomic():
            high = site.store.get("managed_head", {})
            require(data["seq"] > high.get("seq", 0) or signature == high.get("digest"),
                    "superseded membership snapshot")
            if version != self.version or signature != high.get("digest"):
                _consume(site, self.spool, data["spool"], high.get("spool"))
                for product in self.feeds:
                    guest_feedback.confirm(site.store, data.get(product+"_ack", []), product=product)
            require(version == self._version(), "concurrent inventory update")
            site.store.put("managed_head", {"seq": data["seq"], "digest": signature, "spool": data["spool"]})
        self.current, self.version, self.binding = data, version, signature

    def _health(self):
        site, now = self.site, self.site.clock()
        require(self.pinned() and self.current and 0 <= now - self.current["at"] < membership.TTL)
        require(self.version == self._version(), "inventory changed")
        slot = site.sync()
        require(site.active and slot["healthy"] and not slot.get("rolled_back")
                and slot["high"] == site.active["revision"] and 0 <= now - slot["end"] < membership.TTL)
        require(site.store.get("managed_head", {}).get("digest") == self.binding)
        if site.cfg.get("health_path"):
            sample = service.read(site.cfg["health_path"])
            require(sample["node"] == self.node and sample["ok"] is True and sample["revision"] == slot["high"]
                    and type(sample["at"]) is int and slot["start"] <= sample["at"] <= now < sample["at"] + 30)
        return slot

    def _drain(self):
        store, now = self.site.store, self.site.clock()
        while store._all("SELECT 1 FROM control_events WHERE processed=0 AND ts<=? LIMIT 1", (now,)):
            result = self.site.drain()
            require(not result["over_budget"] and result["processed"], "incomplete site processing")
        require(store.get("control_overflow", 0) <= now - WINDOW)
        require(not store._all("SELECT 1 FROM control_audit WHERE kind='budget_exceeded' AND ts>? LIMIT 1",
                               (now - WINDOW,)), "incomplete containment")

    def _report(self, slot):
        now, site, revision = int(self.site.clock()), self.site, slot["high"]
        checks, times = {}, {}
        assigned = {entry[1]: (key, entry) for key, entry in self.current["members"].items()}
        require(len(assigned) == len(self.current["members"]))
        for row in site.store._all("SELECT * FROM managed_checks WHERE revision=? AND last_at>? ORDER BY target",
                                   (revision, now - WINDOW)):
            ref = row["member"]
            if ref not in assigned:
                continue
            key, (channel, _, _, until) = assigned[ref]
            if (until <= now or row["target"] not in self.opts["routes"][channel]["targets"]
                    or row["target"] not in site.active["targets"]):
                continue
            count = checks.setdefault(key, [ref, 0, 0, 0, []])
            count[1] = max(count[1], row["last_at"])
            count[2] += row["total"]
            count[3] += row["denied"]
            count[4].append(row["target"])
            times.setdefault(key, []).append(row["last_at"])
        value = {"tenant": self.tenant, "node": self.node, "at": now, "health_at": slot["end"],
                 "until": min(self.current["at"], slot["end"]) + membership.TTL,
                 "revision": revision, "roster": self.binding, "checks": checks}
        # A single-target record already has an exact timestamp. Never age a write check by a later read.
        if any(len(values) > 1 for values in times.values()):
            value["target_times"] = {k: ts for k, ts in times.items() if len(ts) > 1}
        # Only the most recent worker-confirmed plan per database goes in the signed receipt.
        # This reports publication, never execution or a successful business query.
        now_ms = int(site.clock()*1000)
        for records in (self._sql_pending, self._sql_last):
            for ref, info in list(records.items()):
                if info["until_ms"] <= now_ms or info["revision"] != revision or info["ref"] not in assigned:
                    del records[ref]
        if self._sql_last:
            value["sql_windows"] = {assigned[ref][0]: info for ref, info in self._sql_last.items()}
        if self.brokers:
            value["desktop_openings"] = desktops.report(site, assigned, revision, now)
        if self.streams:
            value["streams"] = self.stream_stats.snapshot()
            value["stream_backends"] = self.stream_stats.report(assigned, revision, now)
        if self.inspections:
            value["command_checks"] = command_guard.receipts(site.store, assigned, revision, now)
        for product in self.feeds:
            value[product+"_feedback"] = guest_feedback.receipt(
                site.store, assigned, self.opts["routes"], now, product=product)
        membership.seal(self.receipts, membership.RECEIPT, self.auth["receipt_env"], value)
        return {"stage": "ready", "revision": revision, "members": len(assigned), "checked": len(checks),
                "rejected_connections": self.failures, "until": value["until"]}

    def refresh(self):
        with self.lock:
            try:
                require(self.pinned(), "restart after reconfiguration")
                self._load()
                result = service.local_tick(self.site)
                require(not result["errors"])
                self._drain()
                slot = self._health()
                self.site.store._run("DELETE FROM managed_checks WHERE revision!=? OR last_at<=?",
                                     (slot["high"], self.site.clock() - WINDOW))
                return self._report(slot)
            except FAILURES as exc:
                self.withdraw()
                return {"stage": "unavailable", "error": type(exc).__name__}

    def withdraw(self):
        """Failure cannot keep advertising recent admission checks as healthy."""
        with self.lock:
            self.current = None
            self._sql_pending.clear()
            self._sql_last.clear()
            try:
                self.receipts.unlink(missing_ok=True)
            except OSError:
                # If the receipt directory is also unavailable, its last signed proof expires independently.
                self.failures += 1

    def _entry(self, request, member_id):
        require(request["tenant"] == self.tenant and request["node"] == self.node)
        require(HEX.fullmatch(request["nonce"]))
        channel = name(request["channel"])
        catalog = self.opts["routes"][channel]["catalog"]
        key = catalogs.identifier(self.tenant, catalog, [member_id])
        assigned, ref, since, until = self.current["members"][key]
        require(assigned == channel and since <= self.site.clock() < until)
        return ref, since, until

    def _product(self, request, peer, issued):
        route = self.opts["routes"][request["channel"]]
        require(not {"hypervisor", "broker", "gateway", "stream"}.intersection(route), "use the pinned product endpoint")
        suffix = "." + route["catalog"] + "." + self.cfg["source"]["dns_suffix"]
        require(peer.endswith(suffix))
        member = peer.removesuffix(suffix)
        # Product bindings may narrow the certificate identity, never replace it.
        if "expected_member" in request:
            require(request["expected_member"] == member)
        ref, since, until = self._entry(request, member)
        require(issued >= since, "reissue the client certificate after a directory reassignment")
        return route, ref, until

    def _operate(self, request, peer, issued):
        fields = ("tenant", "node", "channel", "target", "actor", "session", "nonce")
        exact(request, (*fields, "expected_member") if "expected_member" in request else fields)
        channel, target = request["channel"], request["target"]
        route, ref, _ = self._product(request, peer, issued)
        require(target in route["targets"] and target in self.site.active["targets"])
        raw = {k: request.get(k) for k in SUBJECTS}
        return self._record(channel, ref, target, raw)

    def _record(self, channel, ref, target, raw, *, veto=False):
        ids = adapters.identities_for(self.site.cfg, self.channels[channel], raw, ref)
        result = self.site._decide(target, ids, None)
        denied = veto or result["decision"] != "pass"
        revision = self.site.active["revision"]
        now = int(self.site.clock())
        self.site.store._run("""INSERT INTO managed_checks VALUES(?,?,?,?,1,?)
            ON CONFLICT(member,revision,target) DO UPDATE SET last_at=excluded.last_at,
            total=total+1,denied=denied+excluded.denied""", (ref, revision, target, now, int(denied)))
        return {"decision": "deny" if denied else "pass", "revision": revision}

    def _hypervisor(self, request, fingerprint):
        """Only the approved host can attest a local login and a guest in its current signed directory."""
        exact(request, ("tenant", "node", "channel", "nonce", "binding", "permission", "member", "actor"))
        channel = request["channel"]
        require(self.hosts.get(fingerprint) == channel)
        route = self.opts["routes"][channel]
        hook = route["hypervisor"]
        member, actor, permission = request["member"], request["actor"], request["permission"]
        require(request["binding"] == digest(hook) and permission in hook["permissions"])
        require(virtualization.UUID.fullmatch(member) and virtualization.ACCOUNT.fullmatch(actor))
        target = virtualization.target(permission)
        require(target in route["targets"] and target in self.site.active["targets"])
        ref, _, _ = self._entry(request, member)
        # A polkit callback attests intent, never a successful operation or a training label.
        now = self.site.clock()
        data = {"event": permission, "time": int(now), "actor": actor, "id": request["nonce"]}
        event = adapters.normalize(self.site.cfg, channel, data, member=ref)
        if event:
            frame = adapters.seal(self.site.cfg, event)
            result = stream.accept(self.site.store, self.site.cfg, [frame], now)
            if result["accepted"] and hook["share_attempts"]:
                guest_feedback.queue(self.site.store, ref, frame)
            self._drain()
        return self._record(channel, ref, target, {"actor": actor, "session": None})

    def _sql_window(self, request, peer, issued, valid_until, fingerprint):
        """Return a short, identity-bound projection. Never count a refresh as a product operation."""
        exact(request, ("tenant", "node", "channel", "expected_member", "actors", "write", "nonce", "plan", "applied"))
        route, ref, until = self._product(request, peer, issued)
        require(route.get("sql_views") is True and re.fullmatch("db-[a-f0-9]{40}", request["expected_member"]))
        actors = request["actors"]
        require(isinstance(actors, list) and 1 <= len(actors) <= 32 and len(actors) == len(set(actors)))
        require(type(request["write"]) is bool)
        require(HEX.fullmatch(request["plan"]) and (request["applied"] is None or HEX.fullmatch(request["applied"])))
        targets = {"database.read", "database.write"} if request["write"] else {"database.read"}
        require(targets.issubset(route["targets"]) and targets.issubset(self.site.active["targets"]))
        channel = self.channels[request["channel"]]
        start = int(self.site.clock() * 1000)
        levels = []
        for actor in actors:
            require(type(actor) is str and 0 < len(actor) <= 128 and actor == actor.strip() and actor.isprintable())
            ids = adapters.identities_for(self.site.cfg, channel, {"actor": actor, "session": None}, ref)
            level = 0
            if self.site._decide("database.read", ids, None)["decision"] == "pass":
                level = 1
                if request["write"] and self.site._decide("database.write", ids, None)["decision"] == "pass":
                    level = 2
            levels.append(level)
        slot = self._health()
        deadline = min(valid_until, until, slot["end"] + membership.TTL)
        if self.site.cfg.get("health_path"):
            sample = service.read(self.site.cfg["health_path"])
            require(sample["ok"] is True and sample["revision"] == slot["high"]
                    and sample["node"] == self.node and type(sample["at"]) is int)
            deadline = min(deadline, sample["at"] + 30)
        end = min(start + 5000, int(deadline * 1000))
        require(start <= self.site.clock() * 1000 < end)
        binding = digest([ref, fingerprint, request["plan"], actors, request["write"]])
        previous = self._sql_pending.get(binding)
        if (previous and request["applied"] == previous["token"] and previous["revision"] == slot["high"]
                and previous["from_ms"] <= start < previous["until_ms"]):
            self._sql_last[ref] = {k: v for k, v in previous.items() if k != "token"}
        require(previous or len(self._sql_pending) < catalogs.MAX_MEMBERS)
        self._sql_pending[binding] = {
            "ref": ref, "token": digest(request), "plan": request["plan"], "revision": slot["high"],
            "from_ms": start, "until_ms": end, "hidden": levels.count(0),
            "read_only": levels.count(1), "editable": levels.count(2)}
        return {"decision": "projected", "revision": slot["high"], "from_ms": start, "until_ms": end,
                "levels": levels}

    def _signal(self, request, fingerprint):
        """A role's product cannot act as its own independent sensor."""
        exact(request, ("tenant", "node", "channel", "member", "record", "nonce"))
        sensor = self.opts["sensors"][fingerprint]
        channel = request["channel"]
        require(channel in sensor["channels"] and type(request["member"]) is str)
        ref, since, _ = self._entry(request, request["member"])
        record = request["record"]
        require(set(record) <= {"event", "time", "actor", "session", "id"} and type(record["time"]) is int)
        require(since <= record["time"] <= self.site.clock() and record["time"] > self.site.clock() - WINDOW)
        source = sensor["source"]
        src = self.site.cfg["sources"][source]
        primary = self.channels[channel]
        # Only the directory can supply the asset. Keep the primary's per-member identity isolation.
        scoped = dict(src, fleet=primary["fleet"], link_actors=primary["link_actors"])
        cfg = dict(self.site.cfg, sources={source: scoped})
        event = adapters.normalize(cfg, source, record, member=ref)
        require(event and event["fact"] not in PRESENCE)
        frame = adapters.seal(self.site.cfg, event)
        result = stream.accept(self.site.store, self.site.cfg, [frame], self.site.clock())
        self._drain()
        # Reconcile the authenticated, member-scoped subject before acknowledging the sensor.
        if ("stream" in self.opts["routes"][channel] and event["actor"]
                and self.site._decide(envoy.TARGET, event, None)["decision"] == "deny"):
            self.stream_stats.revoke(event["actor"])
        return {"decision": "recorded", "accepted": result["accepted"]}

    @contextmanager
    def transaction(self):
        with self.lock:
            if not self.current or self._version() != self.version:
                require(self.refresh()["stage"] == "ready")
            site = self.site
            with site.store.atomic():
                slot = self._health()
                self._drain()
                yield slot
                self._health()

    def handle(self, request, peer, issued, fingerprint, *, signal=False, sql_views=False, valid_until=0,
               hypervisor=False, desktop=False, gateway=False):
        with self.transaction():
            if gateway:
                response = envoy.authorize(self, request, fingerprint)
            elif desktop:
                response = desktops.handle(self, request, fingerprint)
            elif hypervisor:
                response = self._hypervisor(request, fingerprint)
            elif signal:
                response = self._signal(request, fingerprint)
            else:
                require(fingerprint not in self.opts.get("sensors", {}) and fingerprint not in self.hosts
                        and fingerprint not in self.brokers and fingerprint not in self.gateways)
                response = (self._sql_window(request, peer, issued, valid_until, fingerprint) if sql_views
                            else self._operate(request, peer, issued))
            return dict(response, request=digest(request))

    def server(self, root):
        return receiver.Listener(self, root, handler=Handler)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        gate = self.server.queue
        try:
            require(self.path in ("/v1/check", "/v1/evidence", "/v1/sql-window", "/v1/libvirt", "/v1/desktop")
                    and self.command == "POST")
            size, = self.headers.get_all("Content-Length", [])
            media, = self.headers.get_all("Content-Type", [])
            require(size.isdecimal() and 0 < int(size) <= 8192 and "Transfer-Encoding" not in self.headers
                    and media.lower() == "application/json" and "Content-Encoding" not in self.headers)
            raw = self.rfile.read(int(size))
            require(len(raw) == int(size) and time.time() < self.connection.valid_until)
            decision = gate.handle(parse(raw, 8192), self.connection.peer_name, self.connection.valid_from,
                                   hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest(),
                                   signal=self.path == "/v1/evidence", sql_views=self.path == "/v1/sql-window",
                                   valid_until=self.connection.valid_until, hypervisor=self.path == "/v1/libvirt",
                                   desktop=self.path == "/v1/desktop")
            code, body = (403 if decision["decision"] == "deny" else 200), canonical(decision)
        except FAILURES:
            gate.add("rejected")
            code, body = 403, b""
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def serve(site, root, interval, emit, pinned):
    require(.1 <= interval <= 5)
    gate = Managed(site, pinned=pinned)
    previous = None
    with gate.server(root) as server, envoy.serving(gate, root), stream_transport.serving(gate, root) as sessions:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            while True:
                require(pinned(), "restart after config change")
                if sessions:
                    sessions.check()
                result = gate.refresh()
                if sessions:
                    result["streams"] = gate.stream_stats.snapshot()
                summary = {k: v for k, v in result.items() if k not in ("until", "streams")}
                if sessions:
                    summary["streams"] = {k: v for k, v in result["streams"].items() if k != "rechecks"}
                if summary != previous:
                    emit(result)
                    previous = summary
                time.sleep(interval)
        except KeyboardInterrupt:
            return
        finally:
            server.shutdown()
            thread.join(timeout=5)
            gate.withdraw()
