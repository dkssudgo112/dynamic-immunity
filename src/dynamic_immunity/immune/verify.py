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
    # Independent clients whose normal samples the rule matches, and how many of them were in good
    # standing when they sent the sample ("vouched"). A request that looks like the attack can be sent
    # ahead of the attack, also from an address that was kept clean for the purpose. So a match with
    # normal samples throws a rule out only when ``reject_quorum`` independent clients did it and they
    # did it at different times: in ``support_windows`` time windows, or in as many as the sample spans.
    # Anything less narrows whom the rule applies to; that is decided by the caller.
    benign_clients: int = 0
    vouched_clients: int = 0
    unvouched_clients: int = 0
    reject_quorum: int = 1
    vouched_rejects: bool = True
    windows: int = 1                    # time windows in which matching samples were seen
    span: int = 1                       # time windows the whole sample covers
    support_windows: int = 1
    by_hand: int = 0                    # matching samples nobody sent: an operator or a test put them there
    # Clients that were caught (a decoy, a decoy credential, a built-in rule) and whose requests are the
    # evidence. A campaign that goes unnoticed for days leaves its own requests in the sample, from many
    # addresses, at different times. They only count as normal use when they clearly outnumber the
    # addresses that were caught doing the same thing.
    hostile_clients: int = 0
    ratio: float = 0.0
    earlier: list[str] = field(default_factory=list)   # who sent matching requests before the rule existed
    # Normal samples on the route or tool the attack used ("the same capability"), and their clients.
    precedent: int = 0
    precedent_clients: int = 0
    precedent_examples: list[str] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        return self.attack_hits / self.attacks if self.attacks else 0.0

    @property
    def too_broad(self) -> bool:
        """The rule matches what several independent clients normally do."""
        if not self.vouched_rejects:
            # A rule that will only apply where standing is missing is judged by what it does there.
            return self.unvouched_clients >= self.reject_quorum
        if self.by_hand:
            return True
        needed = max(self.reject_quorum, math.ceil(self.ratio * self.hostile_clients))
        return self.benign_clients >= needed and self.windows >= min(self.support_windows, max(1, self.span))

    @property
    def passed(self) -> bool:
        if self.too_broad or not self.attacks:
            return False
        return self.attack_hits >= max(1, math.ceil(self.attacks * MIN_COVERAGE))

    @property
    def overlap(self) -> str:
        """How the rule overlaps with normal traffic, in words."""
        if self.by_hand or self.reject_quorum <= 1 or not self.vouched_rejects:
            return f"matches {self.benign_hits} of {self.benign} normal samples"
        return (f"matches {self.benign_hits} of {self.benign} normal samples: {self.benign_clients} independent "
                f"clients did this, at {self.windows} different time(s)")

    @property
    def reason(self) -> str:
        if not self.attacks:
            return "no recorded attack to test against"
        if self.too_broad:
            return self.overlap
        if not self.passed:
            return f"stops only {self.attack_hits} of {self.attacks} recorded attacks"
        if self.benign_hits:
            return (f"stops {self.attack_hits} of {self.attacks} recorded attacks; matches {self.benign_hits} normal "
                    f"sample(s) from {self.benign_clients} client(s)")
        return f"stops {self.attack_hits} of {self.attacks} recorded attacks and none of {self.benign} normal samples"

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "reason": self.reason, "attacks": self.attacks,
                "attack_hits": self.attack_hits, "benign": self.benign, "benign_hits": self.benign_hits,
                "benign_clients": self.benign_clients, "vouched_clients": self.vouched_clients,
                "windows": self.windows, "span": self.span, "earlier": self.earlier[:5],
                "precedent": self.precedent,
                "precedent_clients": self.precedent_clients, "precedent_examples": self.precedent_examples[:3],
                "missed": self.missed[:10], "benign_examples": self.benign_examples[:3]}


def _view(payload: str) -> dict[str, Any]:
    from ..events import more, upgrade_view

    try:
        data = json.loads(payload)
        view = upgrade_view(data.get("view", {}))
        return {**view, "_respelled": data.get("respelled") or [], "_more": more(view.get("args") or (), str(view.get("body") or ""))}
    except (ValueError, AttributeError, TypeError):
        return {}


def _describe(view: dict[str, Any]) -> str:
    return str(view.get("target") or view.get("command") or view.get("tool") or "")[:160]


def capability(view: dict[str, Any]) -> str:
    """The route or tool a request uses, without what it does with it."""
    return str(view.get("route") or view.get("path_template") or view.get("path_clean") or view.get("tool")
               or view.get("signal") or "")


def replay(rule: Rule, attack_views: list[tuple[str, dict[str, Any]]], benign_views: list[dict[str, Any]],
           benign_owners: list[tuple[str, bool]] | None = None, reject_quorum: int = 1,
           vouched_rejects: bool = True, *, stamps: list[float] | None = None, window: float = 0.0,
           support_windows: int = 1, hostile_clients: int = 0, ratio: float = 0.0) -> Replay:
    """Match a rule against recorded attacks and normal samples.

    ``benign_owners`` gives, for each normal sample in order, the client it came from and whether that
    client was in good standing. Without it every sample was put there by hand and is decisive.
    ``stamps`` gives the time of each sample; with ``window`` they say in how many separate time
    windows a behaviour was seen.
    """
    result = Replay(attacks=len(attack_views), benign=len(benign_views), reject_quorum=max(1, reject_quorum),
                    vouched_rejects=vouched_rejects, support_windows=max(1, support_windows),
                    hostile_clients=hostile_clients, ratio=ratio)
    timed = bool(stamps) and window > 0
    if timed:
        result.span = len({int(stamp // window) for stamp in stamps}) or 1
    hit_windows: set[int] = set()
    used = set()
    for event_id, view in attack_views:
        used.add(capability(view))
        if rule.matches(view):
            result.attack_hits += 1
        else:
            result.missed.append(event_id)
    used.discard("")
    owners = benign_owners or [("", True)] * len(benign_views)
    hit_clients: set[str] = set()
    vouched_hits: set[str] = set()
    near_clients: set[str] = set()
    for index, view in enumerate(benign_views):
        name, vouched = owners[index]
        owner = name or f"sample:{index}"
        if rule.matches(view):
            result.benign_hits += 1
            hit_clients.add(owner)
            if vouched:
                vouched_hits.add(owner)
            if not name:
                result.by_hand += 1
            elif len(result.earlier) < 5 and name not in result.earlier:
                result.earlier.append(name)
            if timed:
                hit_windows.add(int(stamps[index] // window))
            if len(result.benign_examples) < 3:
                result.benign_examples.append(_describe(view))
        elif vouched and capability(view) in used:
            result.precedent += 1
            near_clients.add(owner)
            if len(result.precedent_examples) < 3 and _describe(view) not in result.precedent_examples:
                result.precedent_examples.append(_describe(view))
    result.benign_clients = len(hit_clients)
    result.vouched_clients = len(vouched_hits)
    result.unvouched_clients = len(hit_clients - vouched_hits)
    result.precedent_clients = len(near_clients)
    result.windows = len(hit_windows) if timed else 1
    return result


def replay_from_store(store: Store, rule: Rule, evidence: list[str], reject_quorum: int = 1,
                      vouched_rejects: bool = True, *, window: float = 0.0, support_windows: int = 1,
                      ratio: float = 0.0, count_attacks: bool = True) -> Replay:
    """Replay a rule against stored evidence events and the stored sample of normal traffic.

    ``count_attacks=False`` is for a second look at normal traffic: the evidence then only says how many
    clients were caught, and is not replayed.
    """
    attacks: list[tuple[str, dict[str, Any]]] = []
    caught: set[str] = set()
    for event_id in evidence:
        row = store.event(event_id)
        if row is not None:
            caught.add(row["principal"])
            if count_attacks:
                attacks.append((event_id, _view(row["payload"])))
    surface = None if rule.surface == "any" else rule.surface
    rows = store.corpus_samples(surface)
    return replay(rule, attacks, [_view(row["payload"]) for row in rows],
                  [(row["principal"], row["vouched"]) for row in rows], reject_quorum, vouched_rejects,
                  stamps=[row["ts"] for row in rows], window=window, support_windows=support_windows,
                  hostile_clients=len(caught), ratio=ratio)


def example_view(surface: str, example: Any, agent_config: dict[str, Any] | None = None) -> tuple[str, dict[str, Any]] | None:
    """Turn a legitimate example into what a rule sees. Nothing is sent or run.

    A server example is ``"GET /path?query"`` or ``{"method": ..., "target": ..., "body": ...}``; an agent
    example is ``{"tool": ..., "input": {...}}``.
    """
    from ..events import beside, http_event, tool_event

    try:
        if surface == "agent":
            if not isinstance(example, dict) or not example.get("tool"):
                return None
            tool_input = example.get("input") if isinstance(example.get("input"), dict) else {}
            event = tool_event("example", str(example["tool"]), tool_input, agent_config=agent_config, dry_run=True)
            return f"{example['tool']} {json.dumps(tool_input, ensure_ascii=False)[:120]}", event.view
        headers: dict[str, str] = {}
        if isinstance(example, str):
            method, _, target = example.strip().partition(" ")
            if not target:
                method, target = "GET", method
            body = ""
        elif isinstance(example, dict):
            method, target, body = str(example.get("method", "GET")), str(example.get("target", "")), example.get("body", "")
            headers = {str(k): str(v) for k, v in example["headers"].items()} if isinstance(example.get("headers"), dict) else {}
        else:
            return None
        if not target.startswith("/"):
            return None
        event = http_event(method, target, headers, body if isinstance(body, (str, bytes)) else json.dumps(body),
                           "0.0.0.0", dry_run=True)
        return f"{method.upper()} {target}"[:160], {**event.view, **beside(event)}
    except (TypeError, ValueError):
        return None


def also_refuses(rule: Rule, examples: list[Any], agent_config: dict[str, Any] | None = None,
                 limit: int = 16) -> tuple[list[str], int]:
    """Which of the legitimate examples a rule would refuse, and how many examples could be read.

    This is the broadness check of a rule against requests that must keep working. The examples come
    from whoever wrote the rule, so they cost no traffic and cannot be planted by a client.
    """
    surface = "agent" if rule.surface == "agent" else "server"
    refused: list[str] = []
    usable = 0
    for example in examples[:limit]:
        built = example_view(surface, example, agent_config)
        if built is None:
            continue
        usable += 1
        if rule.matches(built[1]):
            refused.append(built[0])
    return refused, usable
