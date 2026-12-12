"""Bind structured advisory references to inventory for defensive evaluation only.

No URLs, advisory prose, instruction text, code, or remote route suggestions
can be used by this bridge. Only operator mappings name application routes.
"""
from __future__ import annotations

import hashlib
import json
import re
from email.parser import BytesHeaderParser
from pathlib import Path

from . import kev, osv
from .. import outcomes

MAX_ASSETS = 512
TTL = outcomes.DAY
REGISTRIES = {"https://pypi.org": "PyPI", "https://registry.npmjs.org": "npm",
              "https://crates.io": "crates.io", "https://rubygems.org": "RubyGems",
              "https://repo.maven.apache.org/maven2": "Maven"}


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _name(eco, name):
    return re.sub(r"[-_.]+", "-", name.lower()) if eco == "PyPI" else name


def response(engine, evidence, verdict, recovery):
    """Associate a verified action with one exact inventory coordinate, never with an ecosystem."""
    if not evidence or not all(isinstance(evidence.get(k), str) for k in ("ecosystem", "package", "version")):
        return
    key = _digest([evidence[k] for k in ("ecosystem", "package", "version")])
    saved = engine.store.get("asset_responses", {})
    saved.pop(key, None)
    saved[key] = {"ts": engine.clock(), "outcome": verdict, "recovery": recovery}
    engine.store.put("asset_responses", dict(list(saved.items())[-512:]))


def installed_python(directory):
    """Read explicitly selected distribution metadata without importing any installed packages."""
    root = Path(directory)
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("missing metadata directory")
    packages = []
    for path in sorted(root.glob("*.dist-info")):
        metadata = path / "METADATA"
        if path.is_symlink() or metadata.is_symlink() or not metadata.is_file():
            raise ValueError("invalid distribution metadata")
        with metadata.open("rb") as stream:
            headers = BytesHeaderParser().parsebytes(stream.read(65536))
        name, version = headers.get("Name", ""), headers.get("Version", "")
        if (len(headers.get_all("Name", [])) != 1 or len(headers.get_all("Version", [])) != 1
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,127}", version)):
            raise ValueError("invalid distribution coordinate")
        packages.append({"ecosystem": "PyPI", "name": _name("PyPI", name), "version": version,
                         "source": "installed"})
    if not packages:
        raise ValueError("no installed distributions")
    return packages


def _exact(doc):
    """Accept only exact affected versions. A range needs an ecosystem-aware resolver."""
    if doc.get("dataType") == "CVE_RECORD":
        meta = doc["cveMetadata"]
        if meta["state"] == "REJECTED":
            return
        if meta["state"] != "PUBLISHED" or not kev.CVE.fullmatch(meta["cveId"]):
            raise ValueError("invalid CVE record")
        for row in doc["containers"]["cna"]["affected"]:
            eco = REGISTRIES[row["collectionURL"].rstrip("/")]
            for version in row["versions"]:
                if any(k in version for k in ("lessThan", "lessThanOrEqual", "changes")):
                    raise ValueError("unsupported version range")
                if version["status"] == "affected":
                    yield eco, row["packageName"], version["version"], meta["cveId"], []
        return
    if doc.get("withdrawn"):
        return
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", doc["id"]):
        raise ValueError("invalid advisory identifier")
    for row in doc["affected"]:
        package = row["package"]
        if not isinstance(row.get("versions"), list) or not row["versions"]:
            raise ValueError("no explicit versions")
        for version in row["versions"]:
            yield package["ecosystem"], package["name"], version, doc["id"], kev.cve_ids([doc])


def vendor_matches(engine, inventory, errors):
    coords = {(p["ecosystem"], _name(p["ecosystem"], p["name"]), p["version"]): p for p in inventory}
    for i, filename in enumerate(engine.config["feeds"].get("vendor_files", [])):
        try:
            path = Path(filename)
            if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
                raise ValueError("invalid local record")
            doc = json.loads(path.read_bytes())
            for eco, name, ver, identifier, aliases in _exact(doc):
                item = coords.get((eco, _name(eco, name), ver))
                if item:
                    yield {"id": identifier, "aliases": aliases, "ecosystem": eco, "package": item["name"],
                           "version": ver, "source": "vendor"}
        except (OSError, TypeError, ValueError, AttributeError, KeyError, RecursionError):
            errors.append(f"vendor record {i} incomplete or unsupported")


def snapshot(engine, rows, inventory, priority, errors):
    now = engine.clock()
    previous = engine.store.get("asset_exposure", {})
    previous_map = {r["key"]: r for r in previous.get("assets", [])}
    installed = {(p["ecosystem"], p["name"], p["version"]) for p in inventory if p.get("source") == "installed"}
    listed = set(priority.get("cves", [])) if priority.get("status") == "available" else set()
    grouped = {}
    for row in rows:
        coordinate = (row["ecosystem"], row["package"], row["version"])
        key = _digest(coordinate)
        source = "vendor" if row.get("source") == "vendor" or coordinate[0] == "nginx" else "osv"
        prior = previous_map.get(key, {})
        item = grouped.setdefault(key, {"key": key, "ecosystem": coordinate[0], "package": coordinate[1],
                                        "version": coordinate[2], "first_seen": prior.get("first_seen", now),
                                        "last_seen": now, "installed": coordinate in installed,
                                        "sources": [], "ids": [], "cves": [], "kev": [], "priority": 1})
        cves = kev.cve_ids([row])
        item["sources"] = sorted(set(item["sources"]) | {source})
        item["ids"] = sorted(set(item["ids"]) | {row["id"]})[:50]
        item["cves"] = sorted(set(item["cves"]) | set(cves))[:50]
        item["kev"] = sorted(set(item["kev"]) | (listed & set(cves)))[:50]
        urgent = source == "vendor" or str(row.get("severity", "")).upper() in ("HIGH", "CRITICAL")
        rank = 3 if item["kev"] or osv.malicious_id(row) else 2 if urgent else 1
        item["priority"] = max(rank, item["priority"])
    if len(grouped) > MAX_ASSETS:
        errors.append("asset learning limit reached")
    current = sorted(grouped.values(), key=lambda r: (-r["priority"], r["key"]))[:MAX_ASSETS]
    # Incomplete scans cannot be used as evidence that an exposure has closed.
    stale = []
    if errors:
        stale = [r for key, r in previous_map.items() if key not in grouped and 0 <= now - r["last_seen"] < TTL]
    data = {"ts": now, "complete": not errors, "assets": current, "unconfirmed": stale[:MAX_ASSETS]}
    if errors:
        missing = {r["key"] for r in stale}
        data["unconfirmed"].extend(r for r in previous.get("unconfirmed", [])
                                   if r["key"] not in grouped and r["key"] not in missing
                                   and 0 <= now - r["last_seen"] < TTL)
        data["unconfirmed"] = data["unconfirmed"][:MAX_ASSETS]
    data["digest"] = _digest([[r["key"], r["priority"], r["ids"], r["cves"], r["kev"]] for r in current])
    engine.store.put("asset_exposure", data)
    return {"matched_assets": len(current), "urgent_assets": sum(r["priority"] >= 2 for r in current),
            "unconfirmed": len(data["unconfirmed"]), "changed": data["digest"] != previous.get("digest")}


def context(engine):
    doc = engine.store.get("asset_exposure", {})
    if not doc or not 0 <= engine.clock() - doc.get("ts", 0) < TTL:
        return {}, {"status": "expired" if doc else "unavailable", "matched": 0, "urgent": 0}
    responses = engine.store.get("asset_responses", {})
    assets = []
    pending = 0
    for asset in doc["assets"]:
        action = responses.get(asset["key"], {})
        if action.get("outcome") == "failed" and 0 <= engine.clock() - action.get("ts", 0) < 90 * TTL:
            pending += 1
            asset = dict(asset, priority=3)
        assets.append(asset)
    weights = {}
    for binding in engine.config.get("learning", {}).get("asset_routes", []):
        if not isinstance(binding, dict) or not isinstance(binding.get("routes"), list):
            continue
        for asset in assets:
            if (binding.get("ecosystem") != asset["ecosystem"] or not isinstance(binding.get("package"), str)
                    or _name(asset["ecosystem"], binding["package"]) != _name(asset["ecosystem"], asset["package"])):
                continue
            for route in binding["routes"]:
                if isinstance(route, str) and route.startswith("/"):
                    weights[route] = max(asset["priority"], weights.get(route, 0))
    return weights, {"status": "current" if doc["complete"] else "partial", "matched": len(assets),
                     "urgent": sum(r["priority"] >= 2 for r in assets), "bound_routes": len(weights),
                     "unconfirmed": len(doc.get("unconfirmed", [])), "prior_failures": pending, "snapshot": doc["digest"]}
