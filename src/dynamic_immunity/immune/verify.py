"""Replay verification: does a candidate rule stop the attack and leave normal traffic alone?

This is the gate every learned rule passes, whoever wrote it. It is fully
deterministic: recorded events are matched against the rule in memory. Nothing
is sent anywhere.

In immunology terms this is negative selection. A candidate that reacts to
"self" (the sample of normal traffic) is discarded before it can do harm.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

from ..rules import Rule
from ..store import Store

MIN_COVERAGE = 0.8


@dataclass
class Replay:
    attacks: int = 0
    attack_hits: int = 0
    benign: int = 0
    benign_hits: int = 0
    missed: list[str] = field(default_factory=list)
    benign_examples: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        return self.attack_hits / self.attacks if self.attacks else 0.0

    @property
    def passed(self) -> bool:
        if self.benign_hits or not self.attacks:
            return False
        return self.attack_hits >= max(1, math.ceil(self.attacks * MIN_COVERAGE))

    @property
    def reason(self) -> str:
        if not self.attacks:
            return "no recorded attack to test against"
        if self.benign_hits:
            return f"matches {self.benign_hits} of {self.benign} normal samples"
        if not self.passed:
            return f"stops only {self.attack_hits} of {self.attacks} recorded attacks"
        return f"stops {self.attack_hits} of {self.attacks} recorded attacks and none of {self.benign} normal samples"

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "reason": self.reason, "attacks": self.attacks,
                "attack_hits": self.attack_hits, "benign": self.benign, "benign_hits": self.benign_hits,
                "missed": self.missed[:10], "benign_examples": self.benign_examples[:3]}


def _view(payload: str) -> dict[str, Any]:
    try:
        return json.loads(payload).get("view", {})
    except (ValueError, AttributeError):
        return {}


def _describe(view: dict[str, Any]) -> str:
    return str(view.get("target") or view.get("command") or view.get("tool") or "")[:160]


def replay(rule: Rule, attack_views: list[tuple[str, dict[str, Any]]], benign_views: list[dict[str, Any]]) -> Replay:
    result = Replay(attacks=len(attack_views), benign=len(benign_views))
    for event_id, view in attack_views:
        if rule.matches(view):
            result.attack_hits += 1
        else:
            result.missed.append(event_id)
    for view in benign_views:
        if rule.matches(view):
            result.benign_hits += 1
            if len(result.benign_examples) < 3:
                result.benign_examples.append(_describe(view))
    return result


def replay_from_store(store: Store, rule: Rule, evidence: list[str]) -> Replay:
    """Replay a rule against stored evidence events and the stored sample of normal traffic."""
    attacks: list[tuple[str, dict[str, Any]]] = []
    for event_id in evidence:
        row = store.event(event_id)
        if row is not None:
            attacks.append((event_id, _view(row["payload"])))
    surface = None if rule.surface == "any" else rule.surface
    benign = [_view(payload) for payload in store.corpus(surface)]
    return replay(rule, attacks, benign)
