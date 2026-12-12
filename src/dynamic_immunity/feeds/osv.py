"""Advisory feed: which published vulnerabilities affect the software this operator runs.

Dependencies are read from the usual manifest files, checked against
OSV.dev, and every new match is stored and handed to the AI defender, which
drafts a temporary rule. Only package names and versions leave the machine.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from ..engine import Engine

API = "https://api.osv.dev"
SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".immunity"}
Fetch = Callable[[str, dict[str, Any] | None], dict[str, Any]]
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")
_LOCK = re.compile(r'name\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"')


def inventory(root: Path) -> list[dict[str, str]]:
    """Pinned dependencies found under ``root``: Python and npm manifests, plus an explicit inventory file."""
    found: dict[tuple[str, str, str], dict[str, str]] = {}

    def add(name: str, version: str, ecosystem: str, source: Path) -> None:
        key = (ecosystem, name.lower(), version)
        found.setdefault(key, {"name": name, "version": version, "ecosystem": ecosystem,
                               "source": source.name})

    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in SKIP for part in path.parts):
            continue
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
    return list(found.values())


def _http(url: str, body: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                              "User-Agent": "dynamic-immunity"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _fixed(vuln: dict[str, Any], name: str) -> str:
    for affected in vuln.get("affected", []):
        if (affected.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if event.get("fixed"):
                    return str(event["fixed"])
    return ""


def _severity(vuln: dict[str, Any]) -> str:
    label = (vuln.get("database_specific") or {}).get("severity")
    if label:
        return str(label)
    scores = vuln.get("severity") or []
    return str(scores[0].get("score", "")) if scores else ""


def query(packages: list[dict[str, str]], fetch: Fetch | None = None, max_details: int = 25,
          errors: list[str] | None = None) -> list[dict[str, Any]]:
    """Ask OSV which of the given package versions have known vulnerabilities."""
    fetch = fetch or (lambda url, body=None: _http(url, body))
    advisories: list[dict[str, Any]] = []
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
                   for p in chunk]
        try:
            results = fetch(f"{API}/v1/querybatch", {"queries": queries}).get("results", [])
            if errors is not None and len(results) != len(chunk):
                errors.append("OSV incomplete response")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            if errors is not None:
                errors.append("OSV unavailable")
            continue
        for package, result in zip(chunk, results):
            for vuln in (result or {}).get("vulns", []):
                advisories.append({"id": vuln["id"], "package": package["name"], "ecosystem": package["ecosystem"],
                                   "version": package["version"]})
    detailed = 0
    for advisory in advisories:
        if detailed >= max_details:
            break
        try:
            vuln = fetch(f"{API}/v1/vulns/{advisory['id']}", None)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            if errors is not None:
                errors.append("OSV details unavailable")
            continue
        detailed += 1
        advisory.update(summary=str(vuln.get("summary", ""))[:400], details=str(vuln.get("details", ""))[:6000],
                        fixed=_fixed(vuln, advisory["package"]), severity=_severity(vuln),
                        aliases=[a for a in vuln.get("aliases", []) if isinstance(a, str)][:5])
    return advisories


def configured(engine: Engine) -> list[dict[str, str]]:
    roots = [Path(p) for p in (engine.config.get("feeds") or {}).get("paths", [])]
    profile = engine.store.get("self_profile") or {}
    if profile.get("root"):
        roots.append(Path(profile["root"]))
    return [p for root in dict.fromkeys(roots) if root.is_dir() for p in inventory(root)]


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
