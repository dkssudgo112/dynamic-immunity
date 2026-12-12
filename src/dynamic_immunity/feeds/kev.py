"""Optional notification-only CVE correlation. No policy, command, model or inventory leaves here."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from datetime import date
from typing import Any

from .. import notify
from ..engine import Engine

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
LIMIT = 8 * 1024 * 1024
REFRESH = 3600
MAX_STALE = 86400


def cve_ids(rows: list[dict[str, Any]]) -> list[str]:
    return sorted({v for row in rows for v in (row["id"], *row.get("aliases", []))
                   if isinstance(v, str) and CVE.fullmatch(v)})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def download() -> bytes:
    request = urllib.request.Request(URL, headers={"User-Agent": "dynamic-immunity/kev"})
    with urllib.request.build_opener(_NoRedirect()).open(request, timeout=10) as response:
        return response.read(LIMIT + 1)


def validate(data: bytes, previous: str = "") -> dict[str, Any]:
    if len(data) > LIMIT:
        raise ValueError("oversized catalog")
    doc = json.loads(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise ValueError("malformed catalog")
    version = doc.get("catalogVersion")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}", version):
        raise ValueError("invalid catalog version")
    date.fromisoformat(version.replace(".", "-"))
    if version < previous:
        raise ValueError("older catalog")
    rows = doc["vulnerabilities"]
    ids = {v["cveID"] for v in rows if isinstance(v, dict) and isinstance(v.get("cveID"), str)
           and CVE.fullmatch(v["cveID"])}
    if type(doc.get("count")) is not int or not ids or len(ids) != len(rows) or doc["count"] != len(ids):
        raise ValueError("incomplete catalog")
    # Discard external free text, URLs, dates and remediation instructions.
    return {"version": version, "ids": sorted(ids)}


def correlate(engine: Engine, outbox: Any, rows: list[dict[str, Any]], errors: list[str]) -> dict[str, Any]:
    now = engine.clock()
    store = engine.store
    catalog = store.get("kev_catalog", {})
    age = now - catalog.get("fetched", 0)
    stale = False
    if not catalog or not 0 <= age < REFRESH:
        try:
            catalog = {**validate(download(), catalog.get("version", "")), "fetched": now}
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"CISA KEV refresh failed ({type(exc).__name__})")
            if not catalog or not 0 <= age < MAX_STALE:
                return {"status": "unavailable", "matches": None}
            stale = True
        else:
            store.put("kev_catalog", catalog)
    published = set(catalog["ids"])
    matches = set()
    for row in rows:
        for cve in published.intersection(cve_ids([row])):
            matches.add((row["ecosystem"], row["package"], row["version"], cve))
    for eco, package, version, cve in sorted(matches):
        key = "kev-notified:" + hashlib.sha256(json.dumps([eco, package, version, cve]).encode()).hexdigest()
        with store.atomic():
            if not store._run("INSERT OR IGNORE INTO kv (key,value) VALUES (?, 'true')", (key,)).rowcount:
                continue
            if outbox is not None:
                outbox.notify("security.kev", f"Known exploitation reported for {cve}",
                              "Review this inventory match urgently. Local exploitation is unconfirmed.",
                              severity="critical", fields={"ecosystem": eco, "package": package,
                                                           "version": version, "catalog": catalog["version"]})
        notify.emit(engine.home, "security.kev", {"cve": cve, "ecosystem": eco, "package": package,
                                                  "version": version, "catalog": catalog["version"]})
    return {"status": "stale" if stale else "available", "catalog": catalog["version"],
            "matches": len(matches), "cves": sorted({m[-1] for m in matches})}
