"""Read explicitly configured CycloneDX or SPDX JSON inventories without executing package tools."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# Only send the package coordinates. Do not forward supplier, repository, qualifiers or local paths.
ECOSYSTEMS = {
    "cargo": "crates.io", "composer": "Packagist", "gem": "RubyGems", "golang": "Go", "hex": "Hex",
    "maven": "Maven", "npm": "npm", "nuget": "NuGet", "pub": "Pub", "pypi": "PyPI",
}


def _coordinate(purl: str, fallback: str) -> tuple[str, str, str] | None:
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    raw = purl[4:].split("#", 1)[0].split("?", 1)[0]
    kind, _, rest = raw.partition("/")
    kind = kind.lower()
    if kind not in ECOSYSTEMS or not rest:
        return None
    name, sep, version = rest.rpartition("@")
    if not sep or not name:
        name, version = rest, fallback
    if not isinstance(version, str) or not version:
        return None
    name, version = unquote(name), unquote(version)
    if not name or len(name) > 512 or len(version) > 128 or any(
            c.isspace() or not c.isprintable() or c in "?#\\" for c in name + version):
        return None
    if kind == "maven":
        if name.count("/") != 1:
            return None
        name = name.replace("/", ":")
    return ECOSYSTEMS[kind], name, version


def read(path: Path) -> tuple[list[dict[str, str]], int]:
    """Return unique versioned coordinates and the number of unrecognized components."""
    with path.open("rb") as handle:
        raw = handle.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError("inventory exceeds the size limit")
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON SBOM")
    cyclone = doc.get("bomFormat") == "CycloneDX"
    if not cyclone and not str(doc.get("spdxVersion", "")).startswith("SPDX-2."):
        raise ValueError("expected CycloneDX or SPDX 2.x")
    entries: list[Any] = doc.get("components" if cyclone else "packages")
    if not isinstance(entries, list):
        raise ValueError("missing components")
    stack = list(reversed(entries))
    found: dict[tuple[str, str, str], dict[str, str]] = {}
    skipped = 0
    while stack:
        item = stack.pop()
        if not isinstance(item, dict):
            skipped += 1
            continue
        if cyclone:
            if isinstance(item.get("components"), list):
                stack.extend(reversed(item["components"]))
            purls = [item.get("purl", "")]
        else:
            purls = [ref.get("referenceLocator", "") for ref in item.get("externalRefs", [])
                     if isinstance(ref, dict) and ref.get("referenceType") == "purl"]
        version = item.get("version" if cyclone else "versionInfo", "")
        coordinates = {v for purl in purls if (v := _coordinate(purl, version))}
        if len(coordinates) != 1:
            skipped += 1
            continue
        key = coordinates.pop()
        ecosystem, name, resolved = key
        if version and version != resolved:
            skipped += 1
            continue
        found[key] = dict(ecosystem=ecosystem, name=name, version=resolved, source=path.name)
    return list(found.values()), skipped
