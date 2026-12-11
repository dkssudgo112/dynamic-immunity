"""Rule synthesis without a model.

The AI defender is the main author of antibodies. This module is what keeps
the immune cycle turning when no model is connected: it looks for tokens that
recur across recent hostile events and never appear in the sample of normal
traffic, and proposes a plain substring rule from them.

The result is cruder than what a model writes. It still has to pass the same
replay verification and observation period.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from ..engine import Engine
from ..normalize import tokens
from . import lifecycle

FIELDS = {"server": ("target", "body"), "agent": ("command", "input")}
STOP = {"http", "https", "html", "json", "true", "false", "null", "index", "page", "user", "name", "type", "data",
        "value", "search", "query", "limit", "offset", "sort", "order", "lang", "utf8", "file", "path", "text",
        "tool", "bash", "command", "input", "description", "content"}


def _views(rows: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    out = []
    for row in rows:
        try:
            out.append((row["id"], row["principal"], json.loads(row["payload"])["view"]))
        except (ValueError, KeyError):
            continue
    return out


def _covered(engine: Engine, view: dict[str, Any], surface: str) -> bool:
    """True if a learned rule (active or observing) already matches this event."""
    return any(r.origin not in ("innate", "operator") and r.applies_to(surface) and r.matches(view)
               for r in engine.rules)


def synthesize(engine: Engine, surface: str = "server", since: float = 0.0) -> list[dict[str, Any]]:
    """Propose rules for recent hostile events no learned rule covers yet. Returns propose() results."""
    learning = engine.config["learning"]
    support = int(learning["min_support"])
    rows = engine.store.events(flagged=True, surface=surface, since=since, drill=None, limit=400)
    # A rate limit or a raised stage makes a client suspect, not hostile. Learning a rule from what a
    # merely suspect client sent would turn one busy legitimate user into a rule against everyone.
    proven: dict[str, bool] = {}
    hostile = []
    for event_id, who, view in _views(rows):
        if who not in proven:
            proven[who] = bool(engine.store.principal(who)["labels"].get("_strong"))
        if proven[who] and not _covered(engine, view, surface):
            hostile.append((event_id, who, view))
    if len(hostile) < support:
        return []
    normal_tokens: set[str] = set()
    for payload in engine.store.corpus(surface):
        try:
            view = json.loads(payload)["view"]
        except (ValueError, KeyError):
            continue
        for name in FIELDS.get(surface, ()):
            normal_tokens.update(tokens(str(view.get(name, ""))))

    results = []
    for name in FIELDS.get(surface, ()):
        counts: Counter[str] = Counter()
        holders: dict[str, list[str]] = {}
        for event_id, _, view in hostile:
            for token in set(tokens(str(view.get(name, "")))):
                if len(token) < 5 or token in STOP or token in normal_tokens or token.isdigit():
                    continue
                counts[token] += 1
                holders.setdefault(token, []).append(event_id)
        ranked = sorted((t for t, c in counts.items() if c >= support), key=lambda t: (-counts[t], -len(t), t))
        used: set[str] = set()
        for token in ranked[:6]:
            if token in used:
                continue
            events = [e for e in holders[token] if any(e == h[0] for h in hostile)]
            if len(events) < support:
                continue
            conditions = [{"field": name, "op": "contains", "value": token}]
            label = token
            # A second token that travels with the first makes the rule narrower, which is the safe direction.
            for other in ranked:
                if other == token or other in used:
                    continue
                both = [e for e in events if e in set(holders[other])]
                if len(both) >= support:
                    conditions.append({"field": name, "op": "contains", "value": other})
                    events, label = both, f"{token} + {other}"
                    used.add(other)
                    break
            used.add(token)
            rule = {
                "title": f"Recurring hostile tokens '{label[:60]}' in {name}",
                "surface": surface,
                "match": {"all": conditions},
                "action": "deny",
                "danger": 30,
            }
            outcome = lifecycle.propose(engine, rule, origin="learned", evidence=events,
                                        note="synthesized from recurring hostile events")
            results.append(outcome)
            if outcome["accepted"]:
                done = set(events)
                hostile = [h for h in hostile if h[0] not in done]
    return results
