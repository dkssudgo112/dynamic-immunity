"""Advisory feed: which published vulnerabilities affect the software this operator runs.

Dependencies are read from the usual manifest files, checked against
OSV.dev, and every new match is stored and handed to the AI defender, which
drafts a temporary rule. Only package names and versions leave the machine.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .. import project
from ..engine import Engine
from . import sbom

API = "https://api.osv.dev"
Fetch = Callable[[str, dict[str, Any] | None], dict[str, Any]]
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")
_LOCK = re.compile(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"')


def inventory(root: Path) -> list[dict[str, str]]:
    """Pinned dependencies found under ``root``: Python and npm manifests, plus an explicit inventory file."""
    found: dict[tuple[str, str, str], dict[str, str]] = {}
    for ecosystem, name, version, path in pins(root):
        found.setdefault((ecosystem, name.lower(), version), {"name": name, "version": version, "ecosystem": ecosystem,
                                                              "source": path.name})
    return list(found.values())


def pins(root: Path) -> list[tuple[str, str, str, Path]]:
    """Every place under ``root`` that names one version of a package: ecosystem, name, version, file."""
    found: list[tuple[str, str, str, Path]] = []

    def add(name: str, version: str, ecosystem: str, source: Path) -> None:
        found.append((ecosystem, name, version, source))

    for path in sorted(project.files(root)):
        name = path.name.lower()
        try:
            if name.startswith("requirements") and name.endswith(".txt"):
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    match = _PIN.match(line)
                    if match:
                        add(match.group(1), match.group(2), "PyPI", path)
            elif name in ("poetry.lock", "uv.lock"):
                for pkg, version in _LOCK.findall(path.read_text(encoding="utf-8", errors="replace")):
                    add(pkg, version, "PyPI", path)
            elif name == "package-lock.json":
                data = json.loads(path.read_text(encoding="utf-8"))
                for key, info in (data.get("packages") or {}).items():
                    if key.startswith("node_modules/") and info.get("version"):
                        add(key.rsplit("node_modules/", 1)[-1], str(info["version"]), "npm", path)
            elif name == "package.json":
                data = json.loads(path.read_text(encoding="utf-8"))
                for pkg, version in {**data.get("dependencies", {}), **data.get("devDependencies", {})}.items():
                    if re.match(r"^\d+\.\d+\.\d+", str(version)):
                        add(pkg, str(version), "npm", path)
            elif name == "immunity.inventory.json":
                for item in json.loads(path.read_text(encoding="utf-8")):
                    add(str(item["name"]), str(item["version"]), str(item.get("ecosystem", "")), path)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return found


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _http(url: str, body: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
    from ..control.model import parse, require
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                              "User-Agent": "dynamic-immunity"})
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:
        require(response.status == 200)
        result = parse(response.read(4194305), 4194304)
        require(isinstance(result, dict))
        return result


def _fixes(vuln: dict[str, Any], name: str, ecosystem: str = ""):
    for affected in vuln.get("affected", []):
        package = affected.get("package") or {}
        if package.get("name", "").lower() != name.lower() or (ecosystem and package.get("ecosystem", ecosystem) != ecosystem):
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    yield str(event["fixed"])


def _fixed(vuln: dict[str, Any], name: str, ecosystem: str = "") -> str:
    return next(_fixes(vuln, name, ecosystem), "")


def _severity(vuln: dict[str, Any]) -> str:
    label = (vuln.get("database_specific") or {}).get("severity")
    if label:
        return str(label)
    scores = vuln.get("severity") or []
    return str(scores[0].get("score", "")) if scores else ""


def malicious_id(row: dict[str, Any]) -> str:
    """Only an explicit malicious-package identifier or alias can trigger the incident route."""
    return next((key for key in [row["id"], *row.get("aliases", [])]
                 if isinstance(key, str) and re.fullmatch(r"MAL-[0-9]{4}-[0-9]+", key)), "")


def incident_key(ecosystem: str, name: str, version: str) -> str:
    data = json.dumps([ecosystem, name, version]).encode()
    return "supply-chain:" + hashlib.sha256(data).hexdigest()


def query(packages: list[dict[str, str]], fetch: Fetch | None = None, max_details: int = 25,
          errors: list[str] | None = None,
          on_incident: Callable[[list[dict[str, Any]]], None] | None = None,
          progress: dict[str, Any] | None = None, *, include_fixes: bool = False) -> list[dict[str, Any]]:
    """Ask OSV which of the given package versions have known vulnerabilities."""
    fetch = fetch or (lambda url, body=None: _http(url, body))
    unique = {}
    seen = set()
    advisories: list[dict[str, Any]] = []
    for package in packages:
        unique[(package["ecosystem"], package["name"], package["version"])] = package
    packages = list(unique.values())
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        pending = [(p, "") for p in chunk]
        for _ in range(10):
            queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"],
                        **({"page_token": token} if token else {})} for p, token in pending]
            try:
                results = fetch(f"{API}/v1/querybatch", {"queries": queries}).get("results", [])
                if errors is not None and len(results) != len(pending):
                    errors.append("OSV incomplete response")
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                if errors is not None:
                    errors.append("OSV unavailable")
                break
            page = []
            for (package, _token), result in zip(pending, results):
                if not isinstance(result, dict):
                    if errors is not None:
                        errors.append("OSV invalid result")
                    continue
                for vuln in (result or {}).get("vulns", []):
                    identifier = vuln.get("id")
                    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", identifier):
                        if errors is not None:
                            errors.append("OSV invalid identifier")
                        continue
                    key = (package["ecosystem"], package["name"], package["version"], identifier)
                    if key not in seen:
                        seen.add(key)
                        advisories.append({"id": identifier, "package": package["name"],
                                           "ecosystem": package["ecosystem"], "version": package["version"],
                                           **({"installed_python": True} if package.get("source") == "installed" else {})})
                token = (result or {}).get("next_page_token")
                if token:
                    page.append((package, token))
            if not page:
                break
            pending = page
        else:
            if errors is not None:
                errors.append("OSV page limit reached")
    # A direct MAL match is actionable even when other records exhaust the detail
    # budget. Never mix an unrelated vulnerability's fix into a compromise notice.
    def coordinate(row: dict[str, Any]) -> tuple[str, str, str]:
        return row["ecosystem"], row["package"], row["version"]

    compromised = {coordinate(row) for row in advisories if malicious_id(row)}
    if on_incident and compromised:
        # Publish direct matches before slow or failing per-advisory enrichment.
        by_package: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for row in advisories:
            if coordinate(row) in compromised:
                by_package.setdefault(coordinate(row), []).append(row)
        for batch in by_package.values():
            on_incident(batch)
        advisories = [row for row in advisories if coordinate(row) not in compromised]
    details = [row for row in advisories if coordinate(row) not in compromised]
    # Never skip the inventory or delay direct incident delivery. Rotate only
    # the bounded detail requests, without saving external page tokens.
    if progress is not None:
        offset = 0
        if len(details) > max_details:
            details.sort(key=lambda row: (*coordinate(row), row["id"]))
            offset = int(progress.get("detail_offset", 0)) % len(details)
            details = details[offset:] + details[:offset]
        progress["detail_offset"] = (offset + max_details) % len(details) if len(details) > max_details else 0
        progress["details"] = min(max_details, len(details))
    for advisory in details[:max_details]:
        try:
            vuln = fetch(f"{API}/v1/vulns/{advisory['id']}", None)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            if errors is not None:
                errors.append("OSV details unavailable")
            continue
        if not isinstance(vuln, dict) or vuln.get("id", advisory["id"]) != advisory["id"] or vuln.get("withdrawn"):
            if errors is not None:
                errors.append("OSV stale or mismatched advisory")
            continue
        advisory.update(summary=str(vuln.get("summary", ""))[:400], details=str(vuln.get("details", ""))[:6000],
                        fixed=_fixed(vuln, advisory["package"], advisory["ecosystem"]), severity=_severity(vuln),
                        aliases=[a for a in vuln.get("aliases", []) if isinstance(a, str)])
        if include_fixes:
            advisory["releases"] = sorted(set(_fixes(vuln, advisory["package"], advisory["ecosystem"])))
    if errors is not None and len(details) > max_details:
        errors.append("OSV detail limit reached; additional IDs reported without enrichment")
    return advisories


def configured(engine: Engine, *, errors: list[str] | None = None) -> list[dict[str, str]]:
    settings = engine.config.get("feeds") or {}
    roots = [Path(p) for p in settings.get("paths", [])]
    profile = engine.store.get("self_profile") or {}
    if profile.get("root"):
        roots.append(Path(profile["root"]))
    patch = engine.config.get("patch") or {}
    if patch.get("versions") is True and patch.get("source"):
        roots.append(Path(patch["source"]))
    packages = []
    for root in dict.fromkeys(roots):
        if root.is_dir():
            packages.extend(inventory(root))
        elif errors is not None:
            errors.append("configured inventory directory unavailable")
    for index, filename in enumerate(settings.get("sboms", [])):
        try:
            entries, skipped = sbom.read(Path(filename))
            packages.extend(entries)
            if skipped and errors is not None:
                errors.append(f"SBOM {index}: {skipped} unmapped components")
        except (OSError, ValueError, TypeError, RecursionError):
            if errors is not None:
                errors.append(f"SBOM {index}: unreadable or invalid input")
    from .exposure import installed_python
    for index, directory in enumerate(settings.get("installed_python", [])):
        try:
            packages.extend(installed_python(directory))
        except (OSError, ValueError, TypeError):
            if errors is not None:
                errors.append(f"installed Python inventory {index} incomplete")
    return packages


def sync(engine: Engine, packages: list[dict[str, str]] | None = None,
         fetch: Fetch | None = None) -> list[dict[str, Any]]:
    """Check the operator's dependencies and return advisories not seen before."""
    if packages is None:
        packages = configured(engine)
    if not packages:
        return []
    fresh = []
    for advisory in query(packages, fetch):
        if engine.store.save_advisory(advisory):
            fresh.append(advisory)
    return fresh
