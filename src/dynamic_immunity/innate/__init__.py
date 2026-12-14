"""Innate rules: shipped with the package, never changed by learning."""

from __future__ import annotations

import json
from pathlib import Path

from ..rules import Rule, lint

_HERE = Path(__file__).parent


def load_innate() -> list[Rule]:
    from . import extractors, http_signals, publication
    rules: list[Rule] = []
    for name in ("server.json", "agent.json"):
        for data in json.loads((_HERE / name).read_text(encoding="utf-8")):
            problems = lint(data)
            if problems:
                raise ValueError(f"innate rule {data.get('id')}: {'; '.join(problems)}")
            data.setdefault("origin", "innate")
            data.setdefault("state", "active")
            rules.append(Rule.from_dict(data))
    approved = publication.active("web")
    rules.extend(http_signals.deployed(rules, approved))
    rules.extend(d.trigger for d in extractors.published("web"))
    return rules
