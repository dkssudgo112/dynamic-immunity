"""Periodic bulletin triage. Input never selects plans, commands, model routes or test results."""
from __future__ import annotations

from .. import config
from ..control.model import digest, exact, name, require
from ..feeds import exposure, news
from ..feeds.response import IDENTIFIER
from . import response, update, virtual_patch as virtual

LAST = "watch:last"


def _matches(hints, ids):
    return {label: sorted(values.intersection(ids)) for label, values in hints.items()
            if not values.isdisjoint(ids)}


def _inventory(engine, hints):
    """A recent SBOM/installed asset match is a lead, never a deployment observation."""
    snapshot = engine.store.get("asset_exposure", {})
    if not snapshot or not 0 <= engine.clock() - snapshot["ts"] < exposure.TTL:
        return dict(state="unavailable", matches=[])
    rows = []
    for asset in snapshot["assets"]:
        ids = {s.upper() for s in asset["ids"] + asset["cves"] if IDENTIFIER.fullmatch(s)}
        matches = _matches(hints, ids)
        if matches:
            rows.append(dict(asset=asset["key"], sources=matches, installed=asset["installed"]))
    return dict(state="current" if snapshot["complete"] else "partial", at=snapshot["ts"], matches=rows)


def _protection(defender, key, plan, case):
    engine = defender.engine
    item = dict(name=key, mode=plan["mode"], target=plan["target"])
    prior = virtual.status(engine, key)
    if prior["state"] in virtual.BUSY:
        # Only the regular monitor/approval worker advances an existing pilot.
        previous = prior.get("record", {}).get("context", {}).get("incident")
        if previous and previous != case["case"]:
            return dict(item, state="prior_protection_unresolved", prior=previous)
        row = prior
    elif not plan.get("automatic"):
        return dict(item, state="manual")
    elif not case.get("corroborated") or case["state"] in ("incident_response_required", "exposure_unconfirmed"):
        return dict(item, state="awaiting_verification")
    else:
        try:
            row = virtual.prepare(defender, key, focus=case["corroborated"], scheduled=True)
        except virtual.ERRORS:
            return dict(item, state="qualification_unavailable")
    item.update(state=row["state"])
    if row.get("approval"):
        item["approval"] = row["approval"]
    if row.get("record"):
        item["author"] = row["record"]["proposal"]["author"]
        item["independent"] = row["record"]["checks"]["validation"]
    return item


def _asset(defender, key, hints):
    engine = defender.engine
    # Never limit the authoritative lookup to IDs or fixes suggested by the bulletin.
    row, = response.run(engine, defender.outbox, name=key, automated=True)["results"]
    result = dict(name=key, update=row["state"])
    if row.get("approval"):
        result["approval"] = row["approval"]
    if "case" not in row:
        if row["state"].startswith("witness_"):
            result["witness"] = row["state"]
        return result
    case = row["case"]
    ids = [s for s in case["ids"] if IDENTIFIER.fullmatch(s)]
    result.update(case=case["case"], service=case["service"], version=case["version"], target=case["target"],
                  package=case["package"], exposure=case["exposure"], advisories=ids,
                  sources=_matches(hints, ids), witness=case["witness"], fixes=case["fixed"],
                  priority=case["priority"], missed=case["detections"].get("missed"),
                  findings=len(case["source"]["findings"]), virtual=[])
    for slot, plan in engine.config.get("virtual_patches", {}).items():
        if isinstance(plan, dict) and plan.get("update") == key:
            try:
                item = _protection(defender, name(slot), plan, case)
            except virtual.ERRORS:
                item = dict(state="unavailable")
            result["virtual"].append(item)
    return result


def run(defender):
    engine = defender.engine
    watch = engine.config.get("advisory_watch")
    exact(watch, ("sources",))
    require(digest(watch) == digest(config.load(engine.home).get("advisory_watch")), "reload changed configuration")
    hints, health = news.fetch(engine, watch["sources"])
    assets = []
    for key, entry in update.registered(engine).items():
        if not isinstance(entry, dict) or not isinstance(entry.get("response"), dict):
            continue
        if entry["response"].get("automatic") not in ("scan", "prepare"):
            continue
        try:
            assets.append(_asset(defender, name(key), hints))
        except virtual.ERRORS:
            assets.append(dict(update="incomplete"))
    snapshot = dict(at=int(engine.clock()), feeds=health, inventory=_inventory(engine, hints), assets=assets)
    engine.store.put(LAST, snapshot)
    return snapshot


def status(engine):
    result = engine.store.get(LAST)
    if result is None:
        return dict(state="not_checked")
    return dict(result, age_seconds=int(engine.clock()) - result["at"])
