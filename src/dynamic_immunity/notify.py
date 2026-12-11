"""Alerts: an append-only local record of things an operator should know.

Delivery to chat channels is the outbox's job (see ``outbox``). This module
only records, so that the engine can raise an alert from the request path
without doing network I/O there.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

STAGE_ORDER = {"normal": 0, "watch": 1, "quarantine": 2, "blocked": 3}


def emit(home: Path, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    record = {"ts": time.time(), "kind": kind, **payload}
    try:
        with open(home / "alerts.jsonl", "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass  # Recording an alert must never break request handling.
    return record


def recent(home: Path, limit: int = 20) -> list[dict[str, Any]]:
    path = home / "alerts.jsonl"
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
