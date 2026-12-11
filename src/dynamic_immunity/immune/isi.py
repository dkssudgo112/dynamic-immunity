"""Immune Strength Index: one number for "how well defended is this installation right now".

It is a summary for people, not a guarantee. Each part is something the
operator can act on:

    defender   is an AI model connected, and is there a second one for cross-checks
    memory     how many learned rules are active
    drill      how many harmless variants of past attacks the last drill stopped
    tolerance  how rarely learned rules had to be withdrawn for touching normal traffic
    coverage   how many attack categories have at least one active rule
"""

from __future__ import annotations

from typing import Any

from ..engine import Engine

WEIGHTS = {"defender": 0.30, "drill": 0.25, "coverage": 0.20, "memory": 0.15, "tolerance": 0.10}
GRADES = ((80, "healthy"), (60, "fair"), (40, "weak"), (0, "exposed"))


def compute(engine: Engine, models_connected: int | None = None) -> dict[str, Any]:
    store = engine.store
    if models_connected is None:
        from ..defender.providers import Roster
        models_connected = len(Roster(engine.config).providers)
    defender = {0: 0.0, 1: 75.0}.get(models_connected, 100.0)

    records = store.antibodies()
    active = [r for r in records if r["state"] == "active"]
    withdrawn = [r for r in records if r["state"] == "rejected" and r["benign_matches"] > 0]
    proven = len(active) + len(withdrawn)
    memory = min(100.0, 20.0 * len(active))
    tolerance = 100.0 if not proven else 100.0 * len(active) / proven

    last = store.get("drill_last") or {}
    drill = float(last.get("score", 0.0)) if last else 0.0

    families = {r.id.split(".")[2] for r in engine.rules if r.id.startswith("innate.") and r.id.count(".") >= 2}
    families |= {tag for r in active for tag in r["rule"].get("taxonomy", [])}
    coverage = min(100.0, 100.0 * len(families) / 24.0)

    parts = {"defender": defender, "drill": drill, "coverage": coverage, "memory": memory, "tolerance": tolerance}
    score = round(sum(parts[name] * weight for name, weight in WEIGHTS.items()), 1)
    grade = next(label for floor, label in GRADES if score >= floor)
    return {"score": score, "grade": grade, "parts": {k: round(v, 1) for k, v in parts.items()},
            "drilled": bool(last)}
