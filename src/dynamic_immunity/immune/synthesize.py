"""Rule synthesis without a model.

The AI defender is the main author of antibodies. This module is what keeps
the immune cycle turning when no model is connected. The result is cruder
than what a model writes, and it has to pass the same checks.

A learner that turns attack samples into rules can be led by the samples.
Two old attacks on automatic signature generators show how, and this module
is written around them:

* Red herring (Newsome, Karp and Song, RAID 2006). The attacker adds something
  the attack does not need to every sample. A learner that collects whatever
  the samples have in common makes it part of the rule, and the attacker then
  leaves it out. So a rule here is one request parameter, not a conjunction
  of everything the samples share, and a parameter the route is not known to
  take is not used when the route's real parameters are known.
* Allergy (Chung and Mok, RAID 2006 and 2007). The attacker chooses what the
  samples have in common so that the rule also matches legitimate traffic,
  preferably traffic that does not exist yet and is therefore in no sample of
  normal use. So every rule here is tied to the route or tool the attack
  used: whatever it gets wrong, it gets wrong there and nowhere else.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from ..engine import Engine
from ..events import upgrade_view
from ..normalize import tokens
from . import lifecycle

AGENT_FIELDS = ("command", "input")
MAX_RULES_PER_CAPABILITY = 3
STOP = {"http", "https", "html", "json", "true", "false", "null", "index", "page", "user", "name", "type", "data",
        "value", "search", "query", "limit", "offset", "sort", "order", "lang", "utf8", "file", "path", "text",
        "tool", "bash", "command", "input", "description", "content"}


def _views(rows: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    out = []
    for row in rows:
        try:
            out.append((row["id"], row["principal"], upgrade_view(json.loads(row["payload"])["view"])))
        except (ValueError, KeyError):
            continue
    return out


def _covered(engine: Engine, view: dict[str, Any], surface: str) -> bool:
    """True if a learned rule (active or observing) already matches this event."""
    return any(r.origin not in ("innate", "operator") and r.applies_to(surface) and r.matches(view)
               for r in engine.rules)


def _pairs(view: dict[str, Any]) -> set[str]:
    """The ``name=value`` parameters of a request, wherever they were sent (query, form body, JSON body)."""
    return {part for part in upgrade_view(view).get("args", []) if 3 <= len(part) <= 120}


def synthesize(engine: Engine, surface: str = "server", since: float = 0.0) -> list[dict[str, Any]]:
    """Propose rules for recent hostile events no learned rule covers yet. Returns propose() results."""
    support = int(engine.config["learning"]["min_support"])
    rows = engine.store.events(flagged=True, surface=surface, since=since, drill=None, limit=400)
    # A rate limit or a raised stage makes a client suspect, not hostile. Learning a rule from what a
    # merely suspect client sent would turn one busy legitimate user into a rule against everyone.
    proven: dict[str, bool] = {}
    hostile = []
    for event_id, who, view in _views(rows):
        if who not in proven:
            proven[who] = bool(engine.store.principal(who)["labels"].get("_strong"))
        if proven[who] and not _covered(engine, view, surface):
            hostile.append((event_id, view))
    if len(hostile) < support:
        return []
    key = "route" if surface == "server" else "tool"
    groups: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for event_id, view in hostile:
        if view.get(key):
            groups.setdefault(str(view[key]), []).append((event_id, view))
    results: list[dict[str, Any]] = []
    for capability, events in sorted(groups.items(), key=lambda item: -len(item[1])):
        if len(events) >= support:
            build = _server_rules if surface == "server" else _agent_rules
            for title, conditions, evidence in build(engine, capability, events, support):
                rule = {"title": title, "surface": surface, "match": {"all": conditions}, "action": "deny", "danger": 30}
                results.append(lifecycle.propose(engine, rule, origin="learned", evidence=evidence,
                                                 note="synthesized from recurring hostile events"))
    return results


def _server_rules(engine: Engine, template: str, events: list[tuple[str, dict[str, Any]]], support: int):
    """One rule per parameter that recurs in the attack on this route and is not part of its normal use."""
    known_names: set[str] = set()
    normal_pairs: set[str] = set()
    normal_tokens: set[str] = set()
    seen = 0
    for payload, _, vouched in engine.store.corpus_rows("server"):
        try:
            view = json.loads(payload)["view"]
        except (ValueError, KeyError):
            continue
        # Only clients in good standing say what normal use looks like here. A request that got through
        # unnoticed is in the sample too, as an unknown client's; if it counted, the part of a campaign
        # that was not caught would talk the learner out of the very parameter the campaign uses.
        if not vouched:
            continue
        normal_tokens.update(tokens(str(view.get("body", ""))))
        if upgrade_view(view).get("route") != template:
            continue
        pairs = _pairs(view)
        normal_pairs |= pairs
        seen += 1
        known_names.update(pair.split("=", 1)[0] for pair in pairs)
    anchor = {"field": "route", "op": "eq", "value": template}

    counts: Counter[str] = Counter()
    holders: dict[str, list[str]] = {}
    for event_id, view in events:
        for pair in _pairs(view):
            counts[pair] += 1
            holders.setdefault(pair, []).append(event_id)
    candidates = [p for p, n in counts.items() if n >= support and p not in normal_pairs]
    if known_names:
        # The route's parameters are known, so one it is not known to take does nothing there. It may have
        # been added only to be learned.
        candidates = [p for p in candidates if p.split("=", 1)[0] in known_names]
    ranked = sorted(candidates, key=lambda p: (-counts[p], p))[:MAX_RULES_PER_CAPABILITY]
    for pair in ranked:
        yield (f"Recurring hostile parameter '{pair[:60]}' on {template[:60]}",
               [anchor, {"field": "args", "op": "has", "value": pair}], holders[pair])
    if ranked:
        return

    body_counts: Counter[str] = Counter()
    body_holders: dict[str, list[str]] = {}
    for event_id, view in events:
        for token in set(tokens(str(view.get("body", "")))):
            if len(token) >= 5 and token not in STOP and token not in normal_tokens and not token.isdigit():
                body_counts[token] += 1
                body_holders.setdefault(token, []).append(event_id)
    for token, n in sorted(body_counts.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))[:1]:
        if n >= support:
            yield (f"Recurring hostile token '{token[:60]}' in requests to {template[:60]}",
                   [anchor, {"field": "body", "op": "contains", "value": token}], body_holders[token])
            return
    if not seen and not candidates:
        # Nothing tells these requests apart, and no client in good standing has ever used the route.
        # The rule names the route alone, so it only ever applies to clients without standing.
        yield (f"Route used only by hostile clients: {template[:80]}", [anchor], [e for e, _ in events])


def _agent_rules(engine: Engine, tool: str, events: list[tuple[str, dict[str, Any]]], support: int):
    normal_tokens: set[str] = set()
    for payload in engine.store.corpus("agent"):
        try:
            view = json.loads(payload)["view"]
        except (ValueError, KeyError):
            continue
        for name in AGENT_FIELDS:
            normal_tokens.update(tokens(str(view.get(name, ""))))
    anchor = {"field": "tool", "op": "eq", "value": tool}
    emitted = 0
    for name in AGENT_FIELDS:
        counts: Counter[str] = Counter()
        holders: dict[str, list[str]] = {}
        for event_id, view in events:
            for token in set(tokens(str(view.get(name, "")))):
                if len(token) < 5 or token in STOP or token in normal_tokens or token.isdigit():
                    continue
                counts[token] += 1
                holders.setdefault(token, []).append(event_id)
        for token, n in sorted(counts.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0])):
            if n < support or emitted >= MAX_RULES_PER_CAPABILITY:
                break
            emitted += 1
            yield (f"Recurring hostile token '{token[:60]}' in {name} of {tool[:60]}",
                   [anchor, {"field": name, "op": "contains", "value": token}], holders[token])
