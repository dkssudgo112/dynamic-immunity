"""Prepare approved contracts before a listener is opened. No upstream calls or invented incident labels."""
from __future__ import annotations

import time
from collections.abc import Callable

from ..defender.providers import Roster
from ..engine import Engine
from . import evolution, lifecycle


def run(engine: Engine, wait: int = 0, *, surface="server", headers_only=False, check_only=False,
        pause: Callable = time.sleep, monotonic: Callable = time.monotonic, pinned: Callable = lambda: True):
    if surface not in ("server", "agent") or type(wait) is not int or not 0 <= wait <= 604800:
        raise ValueError("invalid preparation scope or wait")
    settings = engine.config["learning"]
    if engine.config.get("mode") != "enforce":
        return {"stage": "not_enforcing"}
    cases = [case for case in evolution.contracts(engine) if case.surface == surface]
    if not cases:
        return {"stage": "contracts_required"}
    if headers_only and any(isinstance(item, dict) and item.get("body") for group in settings["contracts"]
                            if group.get("surface", "server") == surface
                            for kind in ("allow", "deny") for item in group[kind]):
        return {"stage": "body_unavailable"}
    if not settings.get("enabled", True) and not check_only:
        return {"stage": "learning_disabled"}
    selected = {case.contract for case in cases}
    started = monotonic()
    rounds = 0
    report = {"surface": surface, "contracts": len(cases), "proposed": 0, "promoted": 0}
    hold = False if check_only else len(Roster(engine.config).providers) >= 2
    while True:
        if not pinned():
            return {"stage": "configuration_changed"}
        if not check_only:
            changed = lifecycle.cycle(engine, contract_surface=surface, hold_promotions=hold)
            report["promoted"] += len(changed["promoted"])
        engine.reload()
        checks = evolution._replay(engine, cases, "startup", persist=False)
        elapsed = max(0, monotonic() - started)
        observing = [r for r in engine.store.antibodies(states=("observing",))
                     if r["rule"].get("_contract") in selected and not r["evidence"]]
        report.update(checks=checks, observing=len(observing), rounds=rounds, elapsed_seconds=round(elapsed, 3))
        if not pinned():
            return {"stage": "configuration_changed"}
        if checks["normal_failed"]:
            return dict(report, stage="normal_conflict")
        if not checks["restricted_failed"]:
            return dict(report, stage="ready")
        if check_only:
            return dict(report, stage="incomplete")
        if changed["held"]:
            return dict(report, stage="review_required")
        if rounds < 6 and (rounds == 0 or elapsed < wait):
            result = evolution.run(engine, contract_surface=surface)
            rounds += 1
            report["proposed"] += len(result.get("proposed", ()))
            if rounds == 1 or result.get("proposed"):
                continue
        remaining = wait - (monotonic() - started)
        if remaining <= 0 or (rounds >= 6 and not observing):
            return dict(report, stage="observing" if observing else "incomplete", rounds=rounds)
        pause(min(10, remaining))
