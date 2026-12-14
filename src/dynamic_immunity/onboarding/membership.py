"""Short-lived signed lists of eligible directory members and independent site check receipts."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from ..control import gates, service
from ..control.model import HEX, TARGETS, WINDOW, canonical, digest, exact, mac, name, require, secret

TTL = 30
MAX_SPOOL = 128 * 1024 * 1024
ROSTER = "di.roster.v1"
RECEIPT = "di.checks.v1"


def grants(tenant, destinations, sites):
    result = {}
    assigned = set()
    for node in sites:
        require(node in destinations and node not in result and re.fullmatch("[a-z][a-z0-9_-]{0,30}", node))
        channels = destinations[node]["sources"]
        require(not assigned.intersection(channels), "choose one accountable guard per channel")
        assigned.update(channels)
        suffix = digest([name(tenant), node])[:16].upper()
        result[node] = {"roster_env": "DI_ROSTER_" + suffix, "receipt_env": "DI_RECEIPT_" + suffix}
    return result


def credentials(cfg):
    configured = cfg.get("guards", {})
    require(isinstance(configured, dict) and configured == grants(cfg["tenant"], cfg.get("fleet_sites", {}), configured))
    if not configured:
        return
    used = {secret(cfg["identity_env"])}
    for grant in (cfg, *cfg["fleet_sites"].values()):
        used.update(secret(src["key_env"]) for src in grant["sources"].values())
    for auth in configured.values():
        for env in auth.values():
            value = secret(env)
            require(value not in used, "independent directory and receipt keys required")
            used.add(value)


def reference(tenant, identifier, scope):
    return digest([tenant, identifier, scope])


def seal(path, purpose, auth, value):
    data = canonical({"payload": value, "signature": mac(secret(auth), [purpose, value])})
    require(len(data) <= service.FILE_LIMIT and not path.is_symlink())
    gates.atomic_write(path, data)


def read(path, purpose, auth, tenant, node, now):
    require(not path.is_symlink())
    packet = service.read(path)
    exact(packet, ("payload", "signature"))
    value = packet["payload"]
    require(hmac.compare_digest(mac(secret(auth), [purpose, value]), packet["signature"]))
    require(value["tenant"] == tenant and value["node"] == node and type(value["at"]) is int
            and 0 <= now - value["at"] < TTL, "stale directory or receipt")
    return value


def watermark(path):
    """Bind the full evidence file to this roster, including the state before the first event."""
    require(not path.is_symlink())
    checksum, length = hashlib.sha256(), 0
    if path.exists():
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                length += len(block)
                require(length <= MAX_SPOOL)
                checksum.update(block)
    return [length, checksum.hexdigest()]


def _receipt(packet, expected, now):
    require(packet["roster"] == expected and HEX.fullmatch(expected))
    require(type(packet["revision"]) is int and packet["revision"] > 0)
    require(type(packet["health_at"]) is int and 0 <= now - packet["health_at"] < TTL)
    require(type(packet["until"]) is int and now < packet["until"] <= packet["at"] + TTL)
    require(isinstance(packet["checks"], dict))
    require(isinstance(packet.get("target_times", {}), dict))
    require(isinstance(packet.get("sql_windows", {}), dict))
    require(isinstance(packet.get("desktop_openings", {}), dict))
    require(isinstance(packet.get("stream_backends", {}), dict))
    require(isinstance(packet.get("command_checks", {}), dict))
    return packet


def _attach_window(proof, item, key, ref, now_ms):
    report = proof["sql_windows"][key]
    exact(report, ("ref", "plan", "revision", "from_ms", "until_ms", "hidden", "read_only", "editable"))
    require(report["ref"] == ref and HEX.fullmatch(report["plan"]) and report["revision"] == proof["revision"])
    start, end = report["from_ms"], report["until_ms"]
    require(type(start) is int and type(end) is int and start <= now_ms < end <= start + 5000)
    counts = [report[k] for k in ("hidden", "read_only", "editable")]
    require(all(type(value) is int and value >= 0 for value in counts) and 1 <= sum(counts) <= 32)
    item["sql_window"] = {k: v for k, v in report.items() if k != "ref"}
    item["sql_window"]["until_ms"] = min(end, 1000 * proof["until"])


def _attach_commands(proof, item, key, policy, now):
    from ..control.command_guard import COUNTS, LEGACY_COUNTS

    at, values = proof["command_checks"][key]
    require(type(at) is int and now-WINDOW < at <= now)
    require(isinstance(values, list) and len(values) in (*LEGACY_COUNTS, len(COUNTS)))
    if len(values) in LEGACY_COUNTS:
        values = values + [0] * (len(COUNTS) - len(values))
    require(all(type(v) is int and v >= 0 for v in values))
    counts = dict(zip(COUNTS, values))
    require(counts["adapter_unavailable"] <= 1 and counts["adapter_denied"] <= counts["adapter_checks"])
    require(all(counts[k] <= counts["seen"] for k in COUNTS
                if k != "invalid_frames" and not k.startswith("response_")))
    require(counts["response_denied"] <= counts["response_matches"] <= counts["response_checks"])
    require(counts["parameter_rejected"] <= counts["parameter_checks"] and counts["commit_prevented"] <= counts["response_denied"])
    require(policy["mode"] == "gate" or not counts["verified"])
    item["command_checks"] = dict(counts, at=at, expires=min(proof["until"], at + WINDOW),
                                  protocol=policy["protocol"], mode=policy["mode"])


def _attach(info, item, key, seq, now):
    ref, checked, total, denied, targets = info["checks"][key]
    require(ref == seq and type(checked) is int and now - WINDOW < checked <= now)
    require(type(total) is int and type(denied) is int and total > 0 and 0 <= denied <= total)
    require(isinstance(targets, list) and targets and all(
        t in TARGETS and t.startswith(item["domain"] + ".") for t in targets))
    times = info.get("target_times", {}).get(key, [checked] if len(targets) == 1 else None)
    target_at = {}
    if times is not None:
        require(isinstance(times, list) and len(set(targets)) == len(targets) == len(times))
        require(all(type(at) is int and 0 < at <= checked for at in times) and max(times) == checked)
        target_at = {t: at for t, at in zip(targets, times) if now-WINDOW < at}
    item["gate"] = {"revision": info["revision"], "health_at": info["health_at"], "recent_checks": True,
                    "object_checked_at": checked, "checks": total, "denied": denied, "targets": targets,
                    "target_at": target_at,
                    "node": info["node"], "expires": min(info["until"], checked + WINDOW)}


def publish(engine, forwarding, systems, assets, owners, *, dynamic=()):
    """One observer per home. Publish no membership for missing, unhealthy, stale or unassigned assets."""
    folder = engine.home / "connections"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not folder.is_symlink())
    now, tenant = int(engine.clock()), forwarding["tenant"]
    summaries = []
    for node, auth in forwarding["guards"].items():
        slot = "roster_" + digest([tenant, node])
        previous = engine.store.get(slot, {})
        grant = forwarding["fleet_sites"][node]
        try:
            packet = read(folder / ("checks-" + node + ".json"), RECEIPT, auth["receipt_env"], tenant, node, now)
            proof = _receipt(packet, previous.get("digest"), now)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            proof = None
        eligible, observed = {}, set()
        for item, asset in zip(systems, assets):
            channel, key = item.get("channel"), item["id"]
            if channel not in grant["sources"] or not item.get("assigned"):
                continue
            item["guard_site"] = node
            if item["stage"] not in ("observing", "idle") or not item["reachable"]:
                continue
            until = min(now + TTL, item["latest"] + asset.get("max_age", WINDOW))
            member = owners[key].members[key]
            if now >= until or now < member.since:
                continue
            ref = reference(tenant, key, member.scope)
            eligible[key] = [channel, ref, member.since, until]
            if proof and member.database and key in proof.get("sql_windows", {}):
                try:
                    _attach_window(proof, item, key, ref, int(engine.clock()*1000))
                except (ValueError, KeyError, TypeError, AttributeError):
                    pass
            if proof and key in proof["checks"]:
                try:
                    _attach(proof, item, key, ref, now)
                    observed.add(key)
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                if item.get("format") == "stream" and key in proof.get("command_checks", {}):
                    try:
                        policy = owners[key].cfg["access"]["plan"]["inspection"][channel]
                        _attach_commands(proof, item, key, policy, now)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        pass
                try:
                    if item.get("format") == "stream" and key in proof.get("stream_backends", {}):
                        current, at, opened = proof["stream_backends"][key]
                        require(current == ref and type(at) is int and now-WINDOW < at <= now and type(opened) is bool)
                        item["stream_backend"] = {"at": at, "opened": opened,
                                                  "expires": min(at + WINDOW, proof["until"])}
                    if member.desktop and key in proof.get("desktop_openings", {}):
                        current, at, total = proof["desktop_openings"][key]
                        require(current == ref and type(at) is int and now-WINDOW < at <= now)
                        require(type(total) is int and total > 0)
                        item["desktop"].update(last_opened=at, openings=total)
                except (ValueError, KeyError, TypeError, AttributeError):
                    pass
        nonce = secrets.token_hex(32)
        value = {"tenant": tenant, "node": node, "at": now, "seq": previous.get("seq", 0) + 1,
                 "channels": digest(grant["sources"]), "nonce": nonce, "members": eligible,
                 "identity": mac(secret(forwarding["identity_env"]), ["roster-identity-v1", tenant, node, nonce]),
                 "spool": watermark(folder / ("site-" + node + ".jsonl"))}
        # Plain service aliases are opt-in, local to this site's signed file, and never returned in receipts.
        names = {key: owners[key].mesh_names[key] for key in eligible
                 if owners[key].cfg["kind"] == "stream" and "readers" in owners[key].cfg["access"]["plan"]}
        if names:
            value["stream_names"] = names
        feedback = {}
        for product in ("guest", "desktop", "mesh", "stream"):
            field = product + "_feedback"
            if not proof or field not in proof:
                continue
            from ..control import guest_feedback
            try:
                value[product+"_ack"], feedback[field] = guest_feedback.collect(
                    engine, proof, eligible, owners, forwarding, grant, now, product=product)
            except (ValueError, KeyError, OSError, TypeError, IndexError, AttributeError):
                feedback[field] = {"error": True}
        if proof and isinstance(proof.get("streams"), dict):
            from ..control.stream_access import METRICS
            stats = proof["streams"]
            if set(stats) == set(METRICS) and all(type(v) is int and v >= 0 for v in stats.values()):
                feedback["streams"] = dict(stats, at=proof["at"], until=proof["until"])
        routes = []
        for cfg, batch in dynamic:
            if cfg["mesh"]["node"] != node:
                continue
            from . import mesh_routes
            try:
                count = mesh_routes.publish(folder, cfg, batch, eligible)
                routes.append({"id": cfg["id"], "published": count})
            except (ValueError, KeyError, OSError, TypeError, IndexError, AttributeError):
                # A proxy may retain its last valid LDS/CDS pair. Revoke this group in the signed list.
                for key in list(eligible):
                    if key.partition(".")[0] == cfg["id"]:
                        del eligible[key]
                routes.append({"id": cfg["id"], "error": True})
        seal(folder / ("roster-" + node + ".json"), ROSTER, auth["roster_env"], value)
        engine.store.put(slot, {"seq": value["seq"], "digest": digest(value)})
        summaries.append({"node": node, "eligible": len(eligible), "recent_checks": len(eligible.keys() & observed),
                          **feedback,
                          **({"mesh_routes": routes} if routes else {}),
                          "receipt_verified": bool(proof), "expires": now + TTL})
    return summaries

def prepare(inventory, site, output, exchange, listener, *, sensors=None):
    """Write only a private copy of the trusted site config. Never provision a CA, identity, policy or listener."""
    import ssl
    from pathlib import Path

    from ..control import release
    from ..control.model import IMMUTABLE, RECOVERY, TARGETS
    from . import fleet, receiver, sources

    base, target = Path(site).resolve(strict=True), Path(output)
    parent = base.parent
    require(target.parent.resolve(strict=True) == parent)
    cfg = service.read(base)
    release.pins(cfg)
    node = name(cfg["node"])
    require(node == cfg["audience"] and node not in ("central", cfg["canary"]) and
            not {"registration", "spool", "fleet_gate"}.intersection(cfg))
    root, manifest = sources.inventory(inventory, cfg["tenant"])
    forward = service.read(sources.local(root, manifest["forward"]))
    require(forward["tenant"] == cfg["tenant"] and forward["audience"] == "central")
    destinations = forward["fleet_sites"]
    require(forward["guards"] == grants(cfg["tenant"], destinations, forward["guards"]))
    auth = forward["guards"][node]
    pins = fleet.channels(manifest, root)
    grant = destinations[node]
    require(grant == fleet._destination(cfg["tenant"], node, list(grant["sources"]), pins))
    routes, streams = {}, {}
    for catalog in manifest["catalogs"]:
        if catalog["kind"] not in fleet.MANAGED or "profiles" not in catalog:
            continue
        if catalog["kind"] == "host-audit":
            from .host_receiver import validate
            validate(catalog)
        for role in catalog["profiles"].values():
            channel = role.get("signal", {}).get("channel")
            if channel not in grant["sources"]:
                continue
            require(re.fullmatch(r"[a-z][a-z0-9-]{0,30}", catalog["id"]), "use a DNS-safe inventory group")
            targets = sorted(t for t in cfg["targets"] if t in TARGETS and t not in IMMUTABLE + RECOVERY
                             and t.startswith(role["domain"] + "."))
            require(targets, "no eligible operation in the existing site scope")
            routes[channel] = {"catalog": catalog["id"], "targets": targets}
            if catalog["kind"] == "sql":
                routes[channel]["sql_views"] = True
            if catalog["kind"] == "libvirt":
                from . import virtualization
                hook = catalog["roster"]["hook"]
                require(node == hook["node"])
                required = sorted({virtualization.target(p) for p in hook["permissions"]})
                require(set(required) <= set(targets), "the site must cover every selected libvirt operation")
                routes[channel].update(targets=required, hypervisor=hook)
            if catalog["kind"] == "guacamole":
                from . import guacamole
                require(node == catalog["broker"]["node"] and "vdi.connect" in targets)
                routes[channel].update(targets=["vdi.connect"], broker=catalog["broker"],
                                       binding=guacamole.binding(cfg["tenant"], catalog))
            if catalog["kind"] == "envoy":
                require(node == catalog["mesh"]["node"] and "service.access" in targets)
                routes[channel].update(targets=["service.access"], gateway=catalog["mesh"])
            if catalog["kind"] == "stream":
                from ..control import commands
                from . import stream_access
                access = catalog["access"]
                stream_access.validate_access(access, {listener["port"]})
                required = commands.operation_scope(access["plan"].get("inspection", {}).get(channel))
                require(node == access["node"] and set(required) <= set(targets),
                        "the site must cover every configured stream operation")
                streams[catalog["id"]] = access
                routes[channel].update(targets=required, stream=stream_access.binding(access))
    require(set(routes) == set(grant["sources"]))
    for key, src in grant["sources"].items():
        require(cfg.setdefault("sources", {}).setdefault(key, src) == src, "conflicting site channel")
    receiver._trust(parent, listener)
    require(cfg.get("identity_env") and Path(exchange).resolve(strict=True).is_dir())
    options = {"exchange": str(Path(exchange).resolve()), "credentials": auth, "routes": routes, "source": listener}
    if streams:
        stream_access.validate_groups(streams, options)
        options["streams"] = streams
    if sensors:
        rules = service.read(sources.local(parent, sensors))
        require(isinstance(rules, list) and 1 <= len(rules) <= 128)
        options["sensors"] = {}
        for rule in rules:
            exact(rule, ("source", "cert", "channels"))
            require(rule["source"] in cfg["sources"] and rule["source"] not in routes)
            require(rule["channels"] and set(rule["channels"]) <= set(routes))
            cert = sources.local(parent, rule["cert"]).read_text(encoding="ascii")
            fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
            require(fingerprint not in options["sensors"])
            options["sensors"][fingerprint] = {"source": rule["source"], "channels": rule["channels"]}
    cfg["fleet_gate"] = options
    fleet._write(target, cfg)
    return {"stage": "prepared", "active": False, "channels": sorted(routes), "node": node,
            "sensors": len(options.get("sensors", {}))}
