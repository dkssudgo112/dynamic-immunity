"""Independent problem designers for the synthetic classroom. Only finite sets of integers."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations

from ..defender.providers import ProviderError, Refused
from .evolution import digest

PROMPT = """Review a fictional document approval learner. Independently diagnose one weakness using the
supplied synthetic development measurements. Design a new counterexample as a small set system. No tools,
code, text fields or external targets. Return just one JSON object with exactly these keys:
cause (one of overlap, context, order, interaction), clauses (2..4 different lists each containing 2..5
distinct integer feature IDs 0..15, no clause may contain another), context (0..2 incidental facts),
together (integer 2..number of clauses, how many workflows coincide), order (0 for a combined example
first, 1 for shuffled, 2 for last). Clauses specify different sets of necessary approvals. The simulator
creates every label, independent witnesses and normal contrasts. Invent a different relationship among
prerequisites, including unequal sizes or partially shared groups. Renaming features is not novel.
Use the assigned perspective. Never return an action, command or endpoint."""
PERSPECTIVES = ("shared prerequisites", "order and unrelated context", "asymmetric groups")
CAUSES = ("overlap", "context", "order", "interaction")


def valid(layout):
    if not isinstance(layout, dict) or set(layout) != {"clauses", "context", "order", "together"}:
        return False
    rows = layout["clauses"]
    if not isinstance(rows, list) or not 2 <= len(rows) <= 4:
        return False
    if any(not isinstance(r, list) or not 2 <= len(r) <= 5 or
           not all(type(i) is int and 0 <= i < 16 for i in r) or len(set(r)) != len(r) for r in rows):
        return False
    return (not any(set(a) <= set(b) for a, b in permutations(rows, 2))
            and all(type(layout[k]) is int and 0 <= layout[k] <= 2 for k in ("context", "order"))
            and type(layout["together"]) is int and 2 <= layout["together"] <= len(rows))


def identity(layout):
    """Incidence columns up to branch permutation. Merely renaming facts earns no credit."""
    rows = layout["clauses"]
    codes = [sorted(sum(1 << i for i, row in enumerate(order) if x in row) for x in set.union(*map(set, rows)))
             for order in permutations(rows)]
    return digest([min(codes), layout["context"], layout["together"], layout["order"]])


def propose(routes, diagnostic):
    def author(item):
        index, route = item
        record = {"profile": route.name, "perspective": PERSPECTIVES[index]}
        try:
            prompt = json.dumps({"development": diagnostic, "perspective": record["perspective"]}, sort_keys=True)
            raw = route.complete(PROMPT, prompt, role="research", timeout=60)
            if not isinstance(raw, str) or len(raw) > 1024:
                raise ValueError
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get("cause") not in CAUSES:
                raise ValueError
            cause = data.pop("cause")
            if not valid(data):
                raise ValueError
            return dict(record, cause=cause, layout=data, result="proposed")
        except Refused:
            return dict(record, result="refused")
        except (ProviderError, OSError):
            return dict(record, result="unavailable")
        except (TypeError, ValueError, RecursionError, OverflowError):
            return dict(record, result="invalid")

    if not routes:
        return []
    # Preserve planned order no matter which model finishes first.
    with ThreadPoolExecutor(max_workers=len(routes)) as workers:
        return list(workers.map(author, enumerate(routes)))
