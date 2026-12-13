"""Reconcile an authorized inventory. No network discovery, implicit writes or invented labels."""
from __future__ import annotations

import hmac
import os
import re
import secrets
import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from pathlib import Path

from ..control import adapters, commands, service
from ..control.model import (
    FACTS,
    FUTURE,
    HEX,
    OPERATIONS,
    TARGETS,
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
from . import catalogs, coverage, custom, discovery, enrollment, fleet, membership, sources, telemetry, workflow
from .scope import Scope

FAILURES = workflow.FAILURES + (HTTPException, sqlite3.Error)
GOOD = ("observing", "idle")
FIELDS = (("event", "action", "operation", "verb", "activity", "eventtype", "eventname", "type"),
          ("actor", "user", "username", "userid", "principal", "subject", "account", "operator", "owner"),
          ("time", "at", "timestamp", "createdat", "eventtime", "occurredat", "datetime", "ts"))


def _infer(rows):
    """Infer simple event/subject/time paths for observation. Never use these guesses to sign evidence."""
    flat = [discovery.flatten(row) for row in rows]
    common = set.intersection(*(set(x) for x in flat))
    fields = []
    for names in FIELDS:
        options = [k for k in common if not discovery.PRIVATE.search(k) and
                   k.split("/")[-1].lower().replace("_", "").replace("-", "") in names]
        require(len(options) == 1, "need reviewed mappings")
        fields.append(options[0])
    clocks = []
    for row in flat:
        require(all(type(row[k]) in (str, int) and str(row[k]).strip() for k in fields))
        value = row[fields[-1]]
        clocks.append(adapters._time(value, str(value).isdecimal() and len(str(value)) == 13))
    return fields, clocks


def _inspect(asset, rows, signal):
    if signal:
        kind, domain = signal["format"], signal["domain"]
    else:
        profile = discovery.discover(rows)
        kind, domain = profile["source_type"], profile["domain_hint"]
    require(kind != "ambiguous", "ambiguous source")
    if "domain" in asset:
        require(asset["domain"] in OPERATIONS and
                (domain == asset["domain"] or (not signal and domain == "service")), "domain mismatch")
        domain = asset["domain"]
    paths, clocks, kinds = [], [], []
    if kind == "custom":
        paths, clocks = _infer(rows)
        kinds = [discovery.get(row, paths[0]) for row in rows]
        kind = "inferred"
    else:
        for row in rows:
            selector, stamp, ids = adapters.extract(signal or {"format": kind}, row)
            require(str(selector).strip() and ((signal and signal.get("fleet")) or
                    any(type(v) in (str, int) and str(v).strip() for v in ids.values())))
            kinds.append(selector)
            clocks.append(adapters._time(stamp, (signal or {}).get("milliseconds", kind in adapters.MILLISECONDS)))
    require(min(clocks) > 0)
    return {"format": kind, "domain": domain, "latest": max(clocks)}, digest([kind, domain, paths]), kinds


def _observe(state, rows, kinds):
    """Keep a bounded per-source frequency window. Frequency never supplies a label, key or permission."""
    if "salt" not in state:
        state["salt"] = secrets.token_hex(32)
    salt = bytes.fromhex(state["salt"])
    entries = state.get("window", {})
    warmed = len(entries) >= 8
    known = set(entries.values())
    new, unseen = 0, set()
    for row, kind in zip(rows, kinds):
        key = mac(salt, ["record", row])[:32]
        if key in entries:
            continue
        value = mac(salt, ["kind", kind])[:32]
        if warmed and value not in known:
            unseen.add(value)
        entries[key] = value
        new += 1
    if len(entries) > 1024:
        entries = dict(list(entries.items())[-1024:])
    state["window"] = entries
    return {"new_records": new, "window": len(entries), "operation_types": len(set(entries.values())),
            "new_types": len(unseen)}


def _individual_sites(forwarding, systems):
    """Only explicit, operator-owned systems may send to ordinary site spools.

    Reuse the exact central mapping and identity binding. Never write a plain
    sensor frame to a managed roster's separately verified spool.
    """
    routes = forwarding.get("site_keys", {})
    managed = forwarding.get("fleet_sites", {})
    require(isinstance(routes, dict) and len(routes) + len(managed) <= 16
            and routes.keys().isdisjoint(managed), "use separate managed and ordinary site names")
    if not routes:
        return {}
    sources = forwarding["sources"]
    keys = {secret(forwarding["identity_env"])}
    for grant in (forwarding, *managed.values()):
        keys.update(secret(s["key_env"]) for s in grant["sources"].values())
    for guard in forwarding.get("guards", {}).values():
        keys.update(secret(env) for env in guard.values())
    destinations = {}
    for node, mapping in routes.items():
        require(re.fullmatch("[a-z][a-z0-9_-]{0,30}", node) and node != "central", "invalid site name")
        require(isinstance(mapping, dict) and mapping and mapping.keys() <= systems & sources.keys(),
                "select approved individual sources per site")
        selected = {}
        for system, env in mapping.items():
            key = secret(env)
            require(key not in keys, "use a separate key for each destination and channel")
            keys.add(key)
            selected[system] = dict(sources[system], key_env=env)
        destinations[node] = {"tenant": forwarding["tenant"], "audience": node, "sources": selected}
    return destinations


def _forward(root, cfg, systems):
    forwarding = service.read(sources.local(root, cfg["forward"]))
    require(forwarding["tenant"] == cfg["tenant"] and forwarding["audience"] == "central"
            and forwarding["identity_env"] and forwarding["sources"], "collector scope mismatch")
    pins = fleet.channels(cfg, root, individual=forwarding["sources"])
    require(not systems.intersection(pins), "fleet channels and individual assets must be distinct")
    require(all(forwarding["sources"].get(k) == v for k, v in pins.items()), "review changed fleet bindings")
    require(all("fleet" not in v or k in pins for k, v in forwarding["sources"].items()),
            "unknown fleet binding")
    # A retired member must not suspend unrelated collectors. Keep dormant pins out of the active key set.
    groups = {c["id"] for c in cfg.get("catalogs", [])}
    for absent in set(forwarding["sources"]) - systems - set(pins):
        group, _, suffix = absent.partition(".")
        require(group in groups and re.fullmatch("[0-9a-f]{24}", suffix), "collector scope mismatch")
    forwarding["sources"] = {k: v for k, v in forwarding["sources"].items() if k in systems or k in pins}
    if not forwarding["sources"] and not forwarding.get("site_keys"):
        return {}
    adapters.validate_ingress(forwarding)
    fleet.validate_sites(forwarding, pins)
    membership.credentials(forwarding)
    forwarding["individual_sites"] = _individual_sites(forwarding, {a["id"] for a in cfg["systems"]})
    for src in forwarding["sources"].values():
        require(src["map"] and all(fact in FACTS and fact.startswith(src["domain"] + ".")
                                   for fact in src["map"].values()), "invalid signal map")
    return forwarding


def _send(engine, cfg, events, now, sent):
    """A replay after a crash has the same event ID. Sign and append only to the pinned recipient's file."""
    recent = {key: at for key, at in sent.items() if now - WINDOW < at}
    frames, stale = [], 0
    for event in events:
        if event["id"] in recent:
            continue
        if not now - WINDOW < event["time"] <= now + FUTURE:
            stale += 1
            continue
        frames.append(adapters.seal(cfg, event))
        recent[event["id"]] = event["time"]
    append_frames(engine, cfg, frames)
    return len(frames), stale, dict(list(recent.items())[-2048:])


def append_frames(engine, cfg, frames):
    """Return only after all signed frames are durable. Callers manage their own acknowledgements."""
    if not frames:
        return
    filename = "central.jsonl" if cfg["audience"] == "central" else "site-" + name(cfg["audience"]) + ".jsonl"
    path = engine.home / "connections" / filename
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not path.parent.is_symlink() and not path.is_symlink(), "invalid destination")
    payload = b"".join(canonical(frame) + b"\n" for frame in frames)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                           0o600), "ab") as f:
        require(os.fstat(f.fileno()).st_size + len(payload) <= 128 * 1024 * 1024, "rotate evidence spool")
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())


def _monitor(settings, tenant, system, domain, now, *, services=False):
    exact(settings, ("node", "contract", "port", "key_env"))
    require(type(settings["port"]) is int and 1 <= settings["port"] <= 65535)
    require(settings["key_env"].startswith("DI_MONITOR_") and HEX.fullmatch(settings["contract"]))
    key, nonce = secret(settings["key_env"]), secrets.token_hex(32)
    with closing(HTTPConnection("127.0.0.1", settings["port"], timeout=1)) as conn:
        conn.request("GET", "/status", headers={"X-DI-Nonce": nonce, "X-DI-Proof": mac(key, ["monitor-v1", nonce])})
        with conn.getresponse() as response:
            require(response.status == 200)
            packet = parse(response.read(4097), 4096)
    exact(packet, ("status", "mac"))
    data = packet["status"]
    require(hmac.compare_digest(packet["mac"], mac(key, ["health-v1", nonce, data])))
    expected = {"tenant": tenant, "system": system, "node": name(settings["node"]), "domain": domain,
                "contract": settings["contract"], "pilot": False, "mode": "gate"}
    require(all(data[k] == v for k, v in expected.items()))
    require(data["healthy"] is True and data["high"] == data["active"] and data["active"]
            and now - 30 <= data["health_at"] <= now + FUTURE)
    counts = data["observations"]
    recent = (counts.get("revision") == data["active"] and counts.get("total", 0) > 0 and
              now - WINDOW < counts.get("last_check", 0) <= now + FUTURE)
    require(not recent or not counts["drift"])
    result = {"revision": data["active"], "recent_checks": recent, "health_at": data["health_at"],
              "checks": counts["total"] if recent else 0, "denied": counts["denied"] if recent else 0}
    # A legacy monitor can report aggregate checks without naming any particular operation.
    if recent:
        times = counts.get("target_at", {})
        require(isinstance(times, dict) and all(t in TARGETS and t.startswith(domain+".") and type(at) is int
                and 0 < at <= counts["last_check"] for t, at in times.items()))
        result.update(target_at={k: v for k, v in times.items() if now-WINDOW < v},
                      object_checked_at=counts["last_check"], node=data["node"],
                      expires=counts["last_check"] + WINDOW)
    if "targets" in data:
        targets = data["targets"]
        require(isinstance(targets, list) and targets and all(
            t in TARGETS and t.startswith(domain + ".") for t in targets))
        checked = result.get("target_at", {})
        require(checked.keys() <= set(targets))
        result["unchecked_targets"] = sorted(set(targets) - checked.keys())
    if services:
        result["services"] = counts.get("services", {}) if counts.get("revision") == data["active"] else {}
    return result


def _verify_monitor(report, asset, tenant, engine):
    if "monitor" in asset and report["stage"] in GOOD:
        observed = report["stage"]
        report["stage"] = "gate_unverified"
        report["gate"] = _monitor(asset["monitor"], tenant, asset["id"], report["domain"], int(engine.clock()))
        report["stage"] = observed if report["gate"]["recent_checks"] else "awaiting_checks"
    return report


def _validate(asset):
    require(set(asset) <= {"id", "source", "domain", "design", "max_age", "monitor", "projection"})
    require(isinstance(asset["source"], dict))
    if "projection" in asset:
        exact(asset, ("id", "source", "domain", "projection", "max_age"))
        custom.validate(asset["projection"])
        require(set(asset["source"]) <= {"file", "url", "envelope", "key_env"}
                and ("file" in asset["source"]) != ("url" in asset["source"]))
    if "domain" in asset:
        require(asset["domain"] in OPERATIONS)
    age = asset.get("max_age", WINDOW)
    require(type(age) is int and 10 <= age <= 31_536_000)
    return age


def _remote(root, tenant, asset):
    _validate(asset)
    return sources.read(root, asset["source"], tenant, asset["id"], {})


def _shared_design(engine, outbox, root, tenant, asset, provider, designs, group):
    """One reviewed shadow candidate per approved role, with no new veto authority on join."""
    if group not in designs:
        designs[group] = None
        policy, result = enrollment.design(engine, outbox, root, tenant, dict(asset, id=group), provider)
        require(result["mode"] == "observe")
        designs[group] = policy, dict(result, shared=group)
        return designs[group]
    require(designs[group] is not None, "role design needs review")
    policy, result = designs[group]
    return policy, dict(result, model_calls=0)


def _sync(engine, outbox, root, tenant, asset, forwarding, provider, reviewed, pending, batch, plan=None):
    store, system = engine.store, asset["id"]
    now = int(engine.clock())
    slot = "connector_" + digest([tenant, system])
    state = store.get(slot, {})
    attached = plan.attachments.get(system) if plan else None
    role = batch.members[system].profile if batch else ""
    profile = batch.cfg["profiles"][role] if role else {}
    channel = profile["signal"]["channel"] if "signal" in profile else system
    signal = forwarding.get("sources", {}).get(channel)
    member_ref = membership.reference(tenant, system, asset["source"]["scope"]) if role else None
    review_name = system + ".json"
    auto = reviewed and not role and not attached and "design" not in asset
    panel = reviewed / review_name if auto else None
    if panel and not panel.exists():
        panel = None
    binding = digest([str(root), asset, signal, str(panel) if panel else None])
    if attached:
        binding = digest([binding, attached.shared, attached.generation, attached.since])
    if state.get("binding") != binding:
        state = {"binding": binding}
    report = {"id": system, "stage": "source_error", "at": now, "reachable": False,
              "records": 0, "last_success": state.get("last_success"), "emitted": 0}
    try:
        max_age = _validate(asset)
        if attached:
            require(not signal and not batch)
            report["auto_enrolled"] = True
            if attached.generation:
                report["directory_revision"] = attached.generation
        if batch is not None:
            member = batch.members[system]
            if member.directory_revision:
                report["directory_revision"] = member.directory_revision
            report.update(catalog=batch.group, level=member.level, reachable=not batch.failed)
            if batch.cfg["kind"] == "telemetry":
                telemetry.report(batch, asset, report, now, max_age)
                return _verify_monitor(report, asset, tenant, engine)
            if member.backup:
                report.update(backup=member.backup)
            if member.database:
                report.update(database=member.database, domain="database", format="sql", records=len(member.rows))
                panel = None
            if member.guest:
                report.update(guest=member.guest, domain="virtualization", format="libvirt")
            if member.desktop:
                report.update(desktop=dict(member.desktop), domain="vdi", format="guacamole")
            if member.mesh:
                report.update(mesh=member.mesh, domain="service", format=batch.cfg["kind"])
            if batch.cfg["kind"] == "host-audit":
                report.update(host=member.host, domain="host", format="native", records=len(member.rows),
                              reachable=bool(member.host) and member.stage != "agent_stale")
                panel = None
            if role:
                report.update(domain=profile["domain"], assigned=True)
                if signal:
                    report["channel"] = channel
            if member.stage:
                report["stage"] = member.stage
                return report
            current = member.guest or member.desktop or member.mesh
            if current:
                report.update(stage="observing", latest=current["at"], last_success=now)
                return report
            if member.database and not member.rows:
                activity = member.database.get("activity")
                report.update(stage="observing" if activity else "idle", latest=member.database["at"], last_success=now)
                if activity and outbox and activity["surge"]:
                    outbox.notify("control", "Database activity increased",
                                  f"Check {system} locally. Aggregate activity exceeded the configured minimum "
                                  "and four times the recent median.", severity="warning",
                                  dedupe="database-rate-" + digest([tenant, system, now // 3600]))
                return report
            if member.host and not member.rows:
                report.update(stage="idle", latest=member.host["at"], last_success=member.host["at"])
                return _verify_monitor(report, asset, tenant, engine)
            rows, cursor, rejected = member.rows, {} if member.backup or member.host else batch.cursor, 0
        else:
            rows, cursor, rejected = (pending.result() if pending else
                                      sources.read(root, asset["source"], tenant, system, state.get("cursor", {})))
        report.update(reachable=True, records=len(rows), rejected=rejected, stage="mapping_required")
        if "projection" in asset:
            report.update(stage="schema_drift", mode="observe", adapter=digest(asset))
            require(not rejected and not signal and not batch)
            projected = custom.project(asset["projection"], rows)
        policy = None
        if "design" in asset or panel:
            report["stage"] = "design_error"
            design_root = root
            if "design" not in asset:
                design_root = reviewed
                asset = dict(asset, design={"training": review_name})
                if "projection" in asset:
                    asset["design"].update({k: asset["projection"][k] for k in ("actor", "time")})
            live_source = asset["source"] if batch is None else batch.cfg["source"]
            if "file" in live_source:
                live = sources.local(root, live_source["file"])
                for kind in ("training", "feedback"):
                    if kind in asset["design"]:
                        require(not live.samefile(sources.local(design_root, asset["design"][kind])),
                                "training and live input overlap")
            if role or attached:
                group = attached.shared if attached else "profile." + digest([tenant, batch.group, role])[:32]
                designs = plan.designs if attached else batch.designs
                policy, report["design"] = _shared_design(
                    engine, outbox, design_root, tenant, asset, provider, designs, group)
            else:
                policy, report["design"] = enrollment.design(engine, outbox, design_root, tenant, asset, provider)
            if "projection" in asset:
                mapping = asset["projection"]
                require(report["design"]["mode"] == "observe" and policy["mapping"]["actor"] == mapping["actor"]
                        and policy["mapping"]["time"] == [mapping["time"], mapping["milliseconds"]],
                        "reviewed examples disagree with the observed identity or clock")
            report["stage"] = "mapping_required"
        if signal and not policy and rows:
            # Native feeds can contain several record types. For example, a
            # PostgreSQL log can include ordinary messages between pgAudit rows.
            # Skip nonmatches just as 'control collect' does. Do not let them
            # refresh the observed timestamp or conceal drift in a learned schema.
            selected = [row for row in rows if adapters.extract(signal, row) is not None]
            report.update(filtered=len(rows) - len(selected), records=len(selected))
            rows = selected
        since = attached.since if attached else member.since if role else 0
        if since and rows:
            # A snapshot may include earlier records from a prior owner of the same directory ID.
            if policy and not signal:
                from .adapter import decode
                rows = [row for row in rows if decode(
                    policy["mapping"], policy["targets"], row)["time"] >= since]
            else:
                rows = [row for row in rows if _inspect(asset, [row], signal)[0]["latest"] >= since]
            report["prior_events"] = report["records"] - len(rows)
            report["records"] = len(rows)
        if rows:
            if policy:
                replay = enrollment.shadow(policy, rows)
                report["shadow"] = replay
                if replay["unrecognized"] or replay["drift"]:
                    report["stage"] = "schema_drift"
                    return report
            if "projection" in asset:
                kinds = [r["event"] for r in projected]
                details = {"format": "projection", "domain": asset["domain"],
                           "latest": max(v["time"] for v in projected)}
                shape = digest(asset["projection"])
            elif signal or not policy:
                details, shape, kinds = _inspect(asset, rows, signal)
            else:
                from .adapter import decode
                values = [decode(policy["mapping"], policy["targets"], row) for row in rows]
                clocks = [v["time"] for v in values]
                kinds = [v["target"] for v in values]
                details = {"format": policy["mapping"]["format"], "domain": report["design"]["domain"],
                           "latest": max(clocks)}
                shape = digest(["design", report["design"]["contract"]])
            if signal and policy:
                require(details["domain"] == report["design"]["domain"], "design and signal domains differ")
            if state.get("shape", shape) != shape:
                report["stage"] = "schema_drift"
                return report
            require(details["latest"] <= now + FUTURE, "future event")
            state.update(shape=shape, details=details)
            report["activity"] = _observe(state, rows, kinds)
            if signal:
                report["stage"] = "delivery_error"
                # Each destination uses the same approved mapping and identity
                # key. Only the audience and signature change between files.
                events = [event for row in rows if (event := adapters.normalize(
                    forwarding, channel, row, member=member_ref)) is not None]
                report["unmapped"] = len(rows) - len(events)
                destinations = [forwarding]
                routes = forwarding.get("fleet_sites" if role else "individual_sites", {})
                destinations.extend(v for v in routes.values() if channel in v["sources"])
                for destination in destinations:
                    audience = destination["audience"]
                    key = "sent" if audience == "central" else "sent:" + audience
                    try:
                        count, stale, state[key] = _send(engine, destination, events, now, state.get(key, {}))
                    except FAILURES as exc:
                        report.setdefault("delivery_errors", {})[audience] = type(exc).__name__
                        continue
                    if audience == "central":
                        report.update(emitted=count, stale_skipped=stale)
                    else:
                        report.setdefault("site_emitted", {})[audience] = count
                if report.get("delivery_errors"):
                    store.put(slot, state)
                    return report
        if rejected:
            report["stage"] = "invalid_records"
        elif not rows and (not cursor or not cursor["offset"] or not state.get("details") or
                           cursor["file"] != state.get("cursor", {}).get("file")):
            report["stage"] = "waiting_for_events"
            state.pop("details", None)
        else:
            report.update(state["details"])
            if batch and member.host:
                report["latest"] = member.host["at"]
            if batch and member.database:
                report["latest"] = member.database["at"]
            if now - report["latest"] >= max_age:
                report["stage"] = "stale"
            else:
                report["stage"] = "observing" if rows else "idle"
                report["last_success"] = state["last_success"] = now
        state["cursor"] = cursor
        store.put(slot, state)
        if batch and system in batch.receipts and report["stage"] in GOOD:
            observed = report["stage"]
            report["stage"] = "gate_unverified"
            proof = batch.receipts[system]
            if batch.gate and proof["revision"] == batch.gate["revision"]:
                recent = batch.gate["recent_checks"] and now - WINDOW < proof["at"] <= now + FUTURE
                report["gate"] = {"revision": proof["revision"], "recent_checks": recent,
                                  "health_at": batch.gate["health_at"], "object_checked_at": proof["at"]}
                target = {"kubernetes": "cloud.write", "haproxy": "network.connect"}.get(batch.cfg["kind"])
                if target and recent:
                    report["gate"]["target_at"] = {target: proof["at"]}
                if "checks" in proof:
                    report["gate"].update(checks=proof["checks"], denied=proof["denied"])
                report["stage"] = observed if recent else "awaiting_checks"
        else:
            _verify_monitor(report, asset, tenant, engine)
        if outbox and report.get("activity", {}).get("new_types"):
            outbox.notify("control", "New operations observed", f"Review new activity on {system} locally.",
                          severity="info", dedupe="activity-" + system)
    except FAILURES as exc:
        report["error"] = type(exc).__name__
    return report


def reconcile(engine, path, tenant=None, provider="local", outbox=None, interval=None, reviewed=None,
              require_gates=False, *, listeners=None, scope=None, peers=()):
    root, cfg = sources.inventory(path, tenant)
    if reviewed:
        reviewed = Path(reviewed).resolve(strict=True)
        require(reviewed.is_dir() and reviewed != root, "keep reviewed cases separate from audit exports")
    tenant = name(cfg["tenant"])
    require(scope or not peers, "provide --scope to read other observers")
    assets = cfg["systems"]
    require(isinstance(assets, list) and len(assets) <= 4096, "invalid inventory")
    ids = {name(a["id"]) for a in assets}
    require(len(ids) == len(assets), "duplicate system id")
    with engine.store.atomic():
        previous = engine.store.get("connections", {"tenant": tenant, "systems": []})
        require(previous["tenant"] == tenant and engine.store.get("adapter_home_role") in (None, "designer"),
                "use a separate inventory home")
        if not engine.store.get("connections"):
            engine.store.put("connections", previous)
    if listeners:
        from .receiver import KINDS
        routes = {c["id"]: catalogs.source_binding(root, tenant, c) for c in cfg["catalogs"] if c["kind"] in KINDS}
        require(routes == {k: queue.binding for k, queue in listeners.items()}, "restart changed listener configuration")
    extra, owners, groups, batches = catalogs.load(root, cfg, engine.store, int(engine.clock()), FAILURES,
                                                  listeners, _monitor)
    plan = Scope(engine, scope, tenant, root) if scope else None
    if plan:
        require(not plan.claims or Path(path).is_file(), "use a manifest for automatic observation")
        added = list(plan.enroll(root, ids | set(owners)))
        assets = assets + added
        ids.update(plan.attachments)
    for (_, batch), summary in zip(batches, groups):
        if batch.cfg["kind"] == "telemetry":
            telemetry.validate(batch.cfg)
        if "admission" in batch.cfg and not batch.failed:
            settings = dict(batch.cfg["admission"])
            system = settings.pop("system")
            try:
                batch.gate = _monitor(settings, tenant, system, "cloud", int(engine.clock()))
            except FAILURES:
                summary["stage"] = "gate_unverified"
    assets = assets + extra
    require(len(assets) <= 4096 and len(ids | set(owners)) == len(assets), "duplicate or excessive catalog assets")
    forwarding = _forward(root, cfg, ids | set(owners)) if "forward" in cfg else {}
    require(not any("projection" in a and a["id"] in forwarding.get("sources", {}) for a in assets),
            "custom audit mappings cannot sign signals")
    require(not any(k in forwarding.get("sources", {}) for k, b in owners.items()
                    if b.cfg["kind"] in fleet.MANAGED),
            "use the approved fleet channels for directory members")
    require(not any(k in forwarding.get("sources", {}) for k, b in owners.items() if b.cfg["kind"] == "telemetry"),
            "telemetry does not attest identities or supply signed facts")
    before = {a["id"]: a["stage"] for a in previous["systems"]}
    # Bound simultaneous network reads and memory. All model calls, cursors and spool writes stay serialized.
    systems = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for offset in range(0, len(assets), 8):
            group = assets[offset:offset + 8]
            pending = {a["id"]: pool.submit(_remote, root, tenant, a) for a in group
                       if isinstance(a.get("source"), dict) and {"url", "spec"}.intersection(a["source"])}
            systems.extend(_sync(engine, outbox, root, tenant, a, forwarding, provider, reviewed,
                                 pending.get(a["id"]), owners.get(a["id"]), plan)
                           for a in group)
    removed = sorted(set(before) - ids - set(owners) - (plan.suspended if plan else set()))
    guards = []
    if forwarding.get("guards"):
        require(interval is None or interval < membership.TTL, "poll more often than the signed membership lifetime")
        dynamic = [(spec, batch) for spec, (_, batch) in zip(cfg["catalogs"], batches)
                   if spec["kind"] == "envoy" and "discovery" in spec]
        guards = membership.publish(engine, forwarding, systems, assets, owners, dynamic=dynamic)
        failed = {r["id"] for guard in guards for r in guard.get("mesh_routes", []) if r.get("error")}
        for record in systems:
            if record.get("catalog") in failed:
                record.pop("gate", None)
                record["stage"] = "mesh_publication_failed"
    now = int(engine.clock())
    window_now = int(engine.clock()*1000)
    for item, asset in zip(systems, assets):
        gate = item.get("gate", {})
        if gate.get("target_at"):
            gate["expires"] = min(gate.get("expires", now + WINDOW), min(gate["target_at"].values()) + WINDOW)
        if item.get("sql_window", {}).get("until_ms", 0) <= window_now:
            item.pop("sql_window", None)
        sample = item.get("backup", {})
        if item["stage"] in GOOD and sample.get("valid_until", now + 1) <= now:
            item["stage"] = "backup_expired"
            item.pop("gate", None)
        if sample.get("check") == "verified" and sample["expires"] <= now:
            sample.update(check="expired")
            item["stage"] = "sample_pending"
            item.pop("gate", None)
        if item["stage"] in (*GOOD, "awaiting_checks", "gate_unverified") and (
                item["latest"] <= now - asset.get("max_age", WINDOW)):
            item.pop("gate", None)
            item["stage"] = "stale"
        elif (item.get("gate", {}).get("health_at", now) < now - 30
              or item.get("gate", {}).get("expires", now + 1) <= now):
            item.pop("gate")
            item["stage"] = "gate_unverified"
        elif require_gates and item["stage"] in GOOD and not item.get("gate", {}).get("recent_checks"):
            item["stage"] = "gate_unverified"
        if item.get("format") == "stream":
            if not item.get("gate") or item.get("command_checks", {}).get("expires", 0) <= now:
                item.pop("command_checks", None)
            access = owners[item["id"]].cfg["access"]
            rule = access["plan"].get("inspection", {}).get(item.get("channel"))
            if rule and item.get("gate"):
                gate["unchecked_targets"] = sorted(set(commands.operation_scope(rule)) - gate["target_at"].keys())
            if not item.get("gate") or item.get("stream_backend", {}).get("expires", 0) <= now:
                item.pop("stream_backend", None)
            if item["stage"] in GOOD and "stream_backend" in item and not item["stream_backend"]["opened"]:
                item["stage"] = "stream_backend_error"
            elif require_gates and item["stage"] in GOOD and "stream_backend" not in item:
                item["stage"] = "awaiting_backend"
            elif rule and item["stage"] in GOOD:
                counts = item.get("command_checks", {})
                if counts.get("adapter_unavailable"):
                    item["stage"] = "command_policy_unavailable"
                elif require_gates and (not counts.get("seen") or gate.get("unchecked_targets")
                                        or (rule["mode"] == "gate" and not counts.get("verified"))):
                    item["stage"] = "awaiting_commands"
    stages = Counter(r["stage"] for r in systems)
    healthy = sum(stages[k] for k in GOOD)
    observed = healthy + sum(stages[key] for key in (
        "gate_unverified", "awaiting_checks", "awaiting_backend", "awaiting_commands"))
    expires = min([now + max(60, 2 * (interval or 30))] +
                  [r["telemetry"]["expires"] for r in systems if "telemetry" in r] +
                  [r["backup"]["valid_until"] for r in systems if r["stage"] in GOOD and
                   "valid_until" in r.get("backup", {})] +
                  [r["backup"]["expires"] for r in systems if r.get("backup", {}).get("check") == "verified"] +
                  [min(s["gate"]["health_at"] + 31, s["gate"].get("expires", now + 31))
                   for s in systems if "gate" in s] +
                  [s["stream_backend"]["expires"] for s in systems if "stream_backend" in s] +
                  [s["command_checks"]["expires"] for s in systems if "command_checks" in s] +
                  [r["latest"] + a.get("max_age", WINDOW) for r, a in zip(systems, assets)
                   if r["stage"] in (*GOOD, "gate_unverified", "awaiting_checks", "awaiting_backend",
                                     "stream_backend_error", "awaiting_commands", "command_policy_unavailable")])
    problems = sum(g["stage"] != "ready" for g in groups)
    guest_reports = [g["guest_feedback"] for g in guards if "guest_feedback" in g]
    delivery_errors = sum(bool(g.get("error")) for g in guest_reports)
    desktop_reports = [g["desktop_feedback"] for g in guards if "desktop_feedback" in g]
    mesh_reports = [g["mesh_feedback"] for g in guards if "mesh_feedback" in g]
    stream_reports = [g["stream_feedback"] for g in guards if "stream_feedback" in g]
    routes = [entry for g in guards for entry in g.get("mesh_routes", [])]
    signals = Counter(k for r in systems for k in r.get("telemetry", {}).get("fresh", []))
    checked = Counter(t for r in systems if r.get("gate", {}).get("recent_checks")
                      for t in r["gate"].get("target_at", {}))
    unchecked = Counter(t for r in systems for t in r.get("gate", {}).get("unchecked_targets", []))
    report = {"tenant": tenant, "at": now, "expires": expires, "catalogs": groups, "catalog_errors": problems,
              "telemetry_logs": signals["logs"], "telemetry_metrics": signals["metrics"],
              "telemetry_traces": signals["traces"], "telemetry_gaps": stages["telemetry_gap"],
              "telemetry_errors": stages["telemetry_errors"],
              "reporting_hosts": sum(bool(s.get("host")) and s["reachable"] for s in systems),
              "database_listed": sum(bool(s.get("database")) and s["reachable"] for s in systems),
              "database_metrics": sum("activity" in s.get("database", {}) and s["stage"] in
                                      (*GOOD, "gate_unverified") for s in systems),
              "database_surges": sum(bool(s.get("database", {}).get("activity", {}).get("surge"))
                                     for s in systems if s["stage"] in (*GOOD, "gate_unverified")),
              "database_feeds": sum(bool(s.get("database", {}).get("authorized")) and s["stage"] in
                                    (*GOOD, "gate_unverified") for s in systems),
              "database_checked": sum(bool(s.get("database")) and bool(s.get("gate", {}).get("recent_checks"))
                                      for s in systems),
              "database_window_reports": sum("sql_window" in s for s in systems),
              "host_readers_down": stages["reader_unavailable"], "host_gaps": stages["audit_gap"],
              "host_stale": stages["agent_stale"], "host_waiting": stages["awaiting_agent"],
              "backup_attempts": sum(g.get("backup", {}).get("attempts", 0) for g in groups),
              "backup_verified": sum(s.get("backup", {}).get("check") == "verified" for s in systems),
              "backup_failed": stages["sample_failed"],
              "backup_missing": stages["snapshot_missing"], "backup_regressed": stages["snapshot_regressed"],
              "backup_job_failures": stages["backup_failed"], "backup_expired": stages["backup_expired"],
              "guests": sum(bool(s.get("guest")) for s in systems),
              "guests_checked": sum(bool(s.get("guest")) and bool(s.get("gate")) for s in systems),
              "guests_running": sum(s.get("guest", {}).get("state") == "running" for s in systems),
              "guests_paused": sum(s.get("guest", {}).get("state") == "paused" for s in systems),
              "guests_crashed": stages["guest_crashed"],
              "guest_attempts": sum(g.get("emitted", 0) for g in guest_reports),
              "guest_pending": sum(g.get("pending", 0) for g in guest_reports),
              "guest_delivery_errors": delivery_errors,
              "desktops": sum(bool(s.get("desktop")) for s in systems),
              "desktops_checked": sum(bool(s.get("desktop")) and bool(s.get("gate")) for s in systems),
              "desktops_opened": sum("last_opened" in s.get("desktop", {}) for s in systems),
              "desktop_emitted": sum(g.get("emitted", 0) for g in desktop_reports),
              "desktop_pending": sum(g.get("pending", 0) for g in desktop_reports),
              "desktop_delivery_errors": sum(bool(g.get("error")) for g in desktop_reports),
              "mesh_listed": sum(s.get("format") == "envoy" for s in systems),
              "stream_listed": sum(s.get("format") == "stream" for s in systems),
              "stream_checked": sum(s.get("format") == "stream" and "gate" in s for s in systems),
              "stream_opened": sum(s.get("stream_backend", {}).get("opened", False) for s in systems),
              "stream_command_observers": sum(s.get("command_checks", {}).get("mode") == "observe"
                                               and bool(s["command_checks"]["seen"]) for s in systems),
              "stream_command_gates": sum(s.get("command_checks", {}).get("mode") == "gate"
                                          and bool(s["command_checks"]["verified"])
                                          and not s["command_checks"]["adapter_unavailable"]
                                          and bool(set(s["gate"]["target_at"]) - {"service.access"})
                                          for s in systems),
              "stream_backend_errors": stages["stream_backend_error"],
              "stream_emitted": sum(g.get("emitted", 0) for g in stream_reports),
              "stream_pending": sum(g.get("pending", 0) for g in stream_reports),
              "stream_delivery_errors": sum(bool(g.get("error")) for g in stream_reports),
              "mesh_published": sum(r.get("published", 0) for r in routes),
              "mesh_publication_errors": sum(bool(r.get("error")) for r in routes),
              "mesh_http_checked": sum(s.get("mesh", {}).get("mode") == "http" and "gate" in s for s in systems),
              "mesh_tcp_checked": sum(s.get("mesh", {}).get("mode") == "tcp" and "gate" in s for s in systems),
              "mesh_emitted": sum(g.get("emitted", 0) for g in mesh_reports),
              "mesh_pending": sum(g.get("pending", 0) for g in mesh_reports),
              "mesh_delivery_errors": sum(bool(g.get("error")) for g in mesh_reports),
              "restore_job_failures": stages["restore_failed"],
              "listed": stages["listed"], "metric_sources": sum(s.get("level") == "metric" for s in systems),
              "catalog_events": sum(s.get("level") in ("event", "audit")
                                    and s["stage"] in (*GOOD, "gate_unverified", "awaiting_checks") for s in systems),
              "catalog_metrics": sum(s.get("level") == "metric"
                                     and s["stage"] in (*GOOD, "gate_unverified", "awaiting_checks") for s in systems),
              "total": len(assets), "observing": observed, "attention": len(assets) - healthy,
              "reachable": sum(r["reachable"] for r in systems), "stages": dict(stages), "systems": systems,
              "removed": removed, "monitored": sum("monitor" in a or (a["id"] in owners and
                   ("admission" in owners[a["id"]].cfg or owners[a["id"]].cfg["kind"] == "haproxy")) for a in assets),
              "healthy_gates": sum("gate" in r for r in systems),
              "recent_gate_checks": sum(bool(r.get("gate", {}).get("recent_checks")) for r in systems),
              "checked_by_target": dict(checked), "unchecked_by_target": dict(unchecked),
              "stage": "connected" if assets and healthy == len(assets) and not problems else "attention"}
    if guards:
        report["guards"] = guards
        report["monitored"] += sum("guard_site" in item for item in systems)
        if (delivery_errors or report["desktop_delivery_errors"] or report["mesh_delivery_errors"]
                or report["mesh_publication_errors"] or report["stream_delivery_errors"]):
            report["stage"] = "attention"
        elif any(report[k+"_pending"] for k in ("guest", "desktop", "mesh", "stream")) and report["stage"] == "connected":
            report["stage"] = "draining"
    with engine.store.atomic():
        if outbox:
            old = {g["id"]: g["stage"] for g in previous.get("catalogs", [])}
            if report["mesh_publication_errors"]:
                outbox.notify("control", "Service routing update failed",
                              "Check the private Envoy discovery directory and approved route limits. "
                              "The affected directory has been withdrawn from admission.",
                              severity="warning", dedupe="mesh-publication-" + tenant)
            for product, title in (("guest", "Virtual machine"), ("desktop", "Desktop"), ("mesh", "Gateway"),
                                   ("stream", "TCP session")):
                field = product + "_feedback"
                old_losses = {g["node"]: g.get(field, {}).get("lost", 0) for g in previous.get("guards", [])}
                for guard in guards:
                    feed = guard.get(field, {})
                    if feed.get("error") or feed.get("lost", 0) > old_losses.get(guard["node"], 0):
                        outbox.notify("control", title + " evidence needs review",
                                      "Check site receipt integrity, the queue and the central evidence spool.",
                                      severity="warning", dedupe=product + "-feedback-" + guard["node"])
            publishing = {s["id"] for s in previous["systems"] if "sql_window" in s}
            for system in systems:
                if system["id"] in publishing and "sql_window" not in system:
                    outbox.notify("control", "Database permission updates need review",
                                  f"Check the SQL worker and signed site reports for {system['id']}.",
                                  severity="warning", dedupe="sql-window-" + digest([tenant, system["id"]]))
            counts = {g["id"]: g.get("receiver", {}) for g in previous.get("catalogs", [])}
            for g in groups:
                stats = g.get("receiver", {})
                if any(stats.get(k, 0) > counts.get(g["id"], {}).get(k, 0) for k in ("full", "rejected")):
                    outbox.notify("control", "Inbound records need review", f"Inspect receiver {g['id']} locally.",
                                  severity="warning", dedupe="inbound-" + g["id"])
                if g["stage"] != "ready" and old.get(g["id"]) != g["stage"]:
                    outbox.notify("control", "Inventory catalog needs review", f"Check catalog {g['id']} locally.",
                                  severity="warning", dedupe="catalog-" + digest([tenant, g["id"], now]))
            for key, stage in [(s["id"], s["stage"]) for s in systems] + [(k, "removed") for k in removed]:
                if stage != before.get(key) and (stage not in GOOD or before.get(key) not in (*GOOD, None)):
                    outbox.notify("control", "Inventory connection changed", f"Check {key} locally. State {stage}.",
                                  severity="info" if stage in GOOD else "warning",
                                  dedupe="connection-" + digest([tenant, key, stage, now]))
        retry = {s["catalog"] for s in systems if "catalog" in s and s["stage"] == "delivery_error"}
        pending = {s["id"] for s in systems if s["stage"] not in (*GOOD, "stale", "gate_unverified",
                                                                  "awaiting_checks")}
        for slot, batch in batches:
            if listeners and batch.group in listeners and listeners[batch.group].cfg["kind"] == "host-audit":
                from .host_receiver import publish
                publish(listeners[batch.group], batch)
            if not batch.failed and listeners and batch.group in listeners:
                if batch.cfg["kind"] == "host-audit":
                    batch.delivery_retry = {s["id"] for s in systems if s["stage"] == "delivery_error"
                                            and s.get("catalog") == batch.group}
                listeners[batch.group].finish(batch, pending)
            if not batch.failed and (batch.group not in retry or batch.cfg["kind"] == "host-audit"):
                engine.store.put(slot, batch.state())
        if listeners:
            report["telemetry_pending"] = sum(g.get("receiver", {}).get("pending", 0)
                                              for g in groups if g["id"] in listeners and
                                              listeners[g["id"]].cfg["kind"] == "telemetry")
            report["host_pending"] = sum(g.get("receiver", {}).get("pending", 0)
                                         for g in groups if g["id"] in listeners and
                                         listeners[g["id"]].cfg["kind"] == "host-audit")
            if (report["telemetry_pending"] or report["host_pending"]) and report["stage"] == "connected":
                report["stage"] = "draining"
        if plan:
            coverage.persist(engine, plan, report, peers, outbox)
            if not assets and peers and not problems and report["coverage"]["stage"] == "met":
                report["stage"] = "connected"
        elif previous.get("coverage"):
            engine.store.put("coverage_summary", None)
            engine.store.put("coverage_detail", None)
        engine.store.put("connections", report)
        engine.store.put("inventory_invalid", False)
        engine.store.put("receiver_stopped", False)
        history = engine.store.get("connection_history", [])
        sample = {k: v for k, v in report.items() if k not in ("systems", "removed", "catalogs")}
        engine.store.put("connection_history", ([sample] + history)[:256])
        day = now // 86400
        daily = {k: v for k, v in engine.store.get("connection_daily", {}).items() if int(k) > day - 90}
        bucket = daily.setdefault(str(day), {"polls": 0, "utc_start": day * 86400})
        bucket["polls"] += 1
        for key in ("total", "observing", "attention", "monitored", "healthy_gates", "recent_gate_checks",
                    "database_listed", "database_metrics", "database_surges", "database_feeds", "database_checked",
                    "database_window_reports",
                    "guests", "guests_checked", "guests_running", "guests_paused", "guests_crashed",
                    "guest_attempts", "guest_pending", "guest_delivery_errors",
                    "desktops", "desktops_checked", "desktops_opened", "desktop_emitted",
                    "desktop_pending", "desktop_delivery_errors",
                    "mesh_listed", "mesh_http_checked", "mesh_tcp_checked", "mesh_emitted",
                    "mesh_published", "mesh_publication_errors",
                    "mesh_pending", "mesh_delivery_errors",
                    "stream_listed", "stream_checked", "stream_opened", "stream_backend_errors",
                    "stream_command_observers", "stream_command_gates",
                    "stream_emitted", "stream_pending", "stream_delivery_errors",
                    "reporting_hosts", "host_readers_down", "host_gaps", "host_stale", "host_waiting",
                    "telemetry_logs", "telemetry_metrics", "telemetry_traces", "telemetry_gaps", "telemetry_errors",
                    "backup_attempts", "backup_verified", "backup_failed", "backup_missing", "backup_regressed",
                    "backup_job_failures", "backup_expired", "restore_job_failures",
                    "listed", "metric_sources", "catalog_events", "catalog_metrics", "catalog_errors"):
            bucket[key] = bucket.get(key, 0) + report[key]
        engine.store.put("connection_daily", daily)
    return report


def status(engine, history=False):
    report = engine.store.get("connections")
    require(report and "expires" in report, "no completed inventory pass")
    invalid = engine.store.get("inventory_invalid")
    stopped = engine.store.get("receiver_stopped")
    now = engine.clock()
    now_ms = int(now * 1000)
    expired = invalid or stopped or not coverage.current(report, now)
    for item in report["systems"]:
        if expired or item.get("sql_window", {}).get("until_ms", 0) <= now_ms:
            item.pop("sql_window", None)
        if expired or item.get("stream_backend", {}).get("expires", 0)*1000 <= now_ms:
            item.pop("stream_backend", None)
    report["database_window_reports"] = sum("sql_window" in item for item in report["systems"])
    if (summary := report.get("coverage")) and (expired or not coverage.current(summary, now)):
        coverage.expire(summary, "expired")
        if report["stage"] == "connected":
            report["stage"] = "attention"
    for guard in report.get("guards", []):
        if expired or guard.get("streams", {}).get("until", 0)*1000 <= now_ms:
            guard.pop("streams", None)
    if expired:
        report.update(stage="inventory_error" if invalid else "receiver_stopped" if stopped else "expired", observing=0,
                      reachable=0, attention=report["total"], healthy_gates=0,
                      recent_gate_checks=0, checked_by_target={}, unchecked_by_target={},
                      catalog_events=0, catalog_metrics=0, backup_verified=0,
                      telemetry_logs=0, telemetry_metrics=0, telemetry_traces=0, reporting_hosts=0,
                      guests=0, guests_checked=0, guests_running=0, guests_paused=0, guests_crashed=0,
                      desktops=0, desktops_checked=0, desktops_opened=0,
                      mesh_listed=0, mesh_http_checked=0, mesh_tcp_checked=0, mesh_published=0,
                      stream_listed=0, stream_checked=0, stream_opened=0, stream_backend_errors=0,
                      stream_command_observers=0, stream_command_gates=0,
                      database_listed=0, database_metrics=0, database_surges=0, database_feeds=0, database_checked=0)
        report["stages"] = {report["stage"]: report["total"]}
        for guard in report.get("guards", []):
            guard.update(receipt_verified=False, recent_checks=0, eligible=0)
        for item in report["systems"]:
            item.update(previous_stage=item["stage"], stage=report["stage"], reachable=False)
            item.pop("gate", None)
            item.pop("command_checks", None)
            if "desktop" in item:
                item["desktop"].pop("last_opened", None)
                item["desktop"].pop("openings", None)
            if "telemetry" in item:
                item["telemetry"].update(fresh=[], expired=True)
            if item.get("backup", {}).get("check") == "verified":
                item["backup"]["check"] = "expired"
        for group in report.get("catalogs", []):
            if "backup" in group:
                group["backup"]["verified"] = 0
    if history:
        report["history"] = engine.store.get("connection_history", [])
        report["daily"] = list(engine.store.get("connection_daily", {}).values())
    return report
