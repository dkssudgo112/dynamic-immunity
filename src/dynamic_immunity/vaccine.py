"""Vaccine packs: share antibodies that proved themselves, as plain files.

A pack is one JSON file plus its SHA-256. It carries rules only: no client
addresses, no request samples, nothing from the audit trail. Distribute it
however you distribute files; a git repository gives review and history for
free.

The receiver does not trust a pack because it arrived. The hash is pinned on
first import (a later pack under the same name with a different hash is
refused unless the new hash is given explicitly), every rule is linted, and
every rule goes through the receiver's own replay check and observation period
before it blocks anything. A rule that fits one site and would hurt another is
dropped where it would hurt.

Two things keep a bad pack from travelling. A site exports only rules it
learned from its own attacks, that stopped something here and that no client
in good standing has disputed: a rule that arrived in a pack is never passed
on. And every imported rule remembers its pack, so one command withdraws
everything a pack brought.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any

from .engine import Engine
from .immune import lifecycle
from .rules import lint

FORMAT = "dynamic-immunity/vaccine@1"
KEEP = ("title", "surface", "match", "action", "danger", "taxonomy")
# Rules written here from attacks recorded here. A rule from a pack, an advisory or a code review is not
# passed on: this site has no evidence of its own for it.
EXPORTABLE = ("learned", "defender")


def _canonical(document: dict[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def export_pack(engine: Engine, path: Path, name: str = "") -> dict[str, Any]:
    """Write active learned antibodies to ``path`` and its hash to ``path + '.sha256'``."""
    antibodies = []
    for record in engine.store.antibodies(states=("active",)):
        if record["origin"] not in EXPORTABLE or record["hostile_matches"] < 1 or record["benign_matches"] > 0:
            continue
        rule = {key: record["rule"][key] for key in KEEP if key in record["rule"]}
        antibodies.append({"rule": rule, "origin": record["origin"],
                           "proven": {"hostile_matches": record["hostile_matches"],
                                      "normal_matches": record["benign_matches"],
                                      "scope": record["rule"].get("scope", "all")}})
    document = {"format": FORMAT, "name": name or path.stem, "created": int(time.time()),
                "antibodies": antibodies}
    data = _canonical(document)
    digest = hashlib.sha256(data).hexdigest()
    path.write_bytes(data)
    Path(str(path) + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return {"antibodies": len(antibodies), "sha256": digest, "name": document["name"]}


def import_pack(engine: Engine, path: Path, expect_sha256: str = "") -> dict[str, Any]:
    """Verify, lint and submit every rule of a pack. Nothing in it blocks until it has passed here too."""
    try:
        data = path.read_bytes()
        document = json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"cannot read pack: {type(exc).__name__}"}
    if document.get("format") != FORMAT or not isinstance(document.get("antibodies"), list):
        return {"ok": False, "error": "not a vaccine pack this version understands"}
    digest = hashlib.sha256(data).hexdigest()
    name = str(document.get("name", path.stem))[:80]
    if expect_sha256 and expect_sha256.lower() != digest:
        return {"ok": False, "error": "hash does not match the one you gave", "sha256": digest}
    pins = engine.store.get("vaccine_pins", {})
    pinned = pins.get(name)
    if pinned and pinned != digest and not expect_sha256:
        return {"ok": False, "sha256": digest,
                "error": f"a different pack named '{name}' was imported before; pass --sha256 to accept this one"}
    pins[name] = digest
    engine.store.put("vaccine_pins", pins)

    results = []
    for entry in document["antibodies"][:500]:
        rule = dict(entry.get("rule") or {}) if isinstance(entry, dict) else {}
        rule = {key: rule[key] for key in KEEP if key in rule}
        rule["id"] = "vx-" + uuid.uuid4().hex[:10]
        problems = lint({**rule, "origin": "vaccine"})
        if problems:
            results.append({"title": str(rule.get("title", ""))[:80], "accepted": False,
                            "reason": "; ".join(problems)})
            continue
        rule["title"] = f"[{name}] {str(rule.get('title', 'shared rule'))[:100]}"
        rule["pack"] = name
        outcome = lifecycle.propose(engine, rule, origin="vaccine", evidence=[], preventive=True,
                                    note=f"imported from pack '{name}'")
        results.append({"title": rule["title"], "accepted": outcome["accepted"], "reason": outcome["reason"]})
    accepted = sum(1 for r in results if r["accepted"])
    return {"ok": True, "name": name, "sha256": digest, "rules": len(results), "observing": accepted,
            "dropped": len(results) - accepted, "details": results}


def revoke_pack(engine: Engine, name: str) -> dict[str, Any]:
    """Withdraw every rule that a pack brought, in whatever state it is now, and forget the pack's hash."""
    withdrawn = []
    for record in engine.store.antibodies(states=("observing", "active")):
        if record["origin"] == "vaccine" and record["rule"].get("pack") == name:
            lifecycle.retire(engine, record["id"], reason=f"pack '{name}' was revoked")
            withdrawn.append(record["id"])
    pins = engine.store.get("vaccine_pins", {})
    known = pins.pop(name, None) is not None
    engine.store.put("vaccine_pins", pins)
    return {"pack": name, "known": known, "withdrawn": withdrawn}

