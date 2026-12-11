"""Run the host sensors named in the configuration. Called by the defender's worker on a timer.

    "sensors": {
      "logs": [{"path": "/var/log/auth.log", "pattern": "sshd"}],
      "canaries": true
    }
"""

from __future__ import annotations

from typing import Any

from . import canary, logtail

_TAILS: dict[tuple[str, str], logtail.LogTail] = {}


def run_configured(engine: Any) -> dict[str, Any]:
    settings = engine.config.get("sensors") or {}
    result: dict[str, Any] = {"log_matches": 0, "stages": {}, "canaries_changed": 0}
    for entry in settings.get("logs") or []:
        path, pattern = str(entry.get("path", "")), str(entry.get("pattern", "sshd"))
        if not path:
            continue
        # The tail object remembers its position in the file, so it has to live as long as the worker does.
        tail = _TAILS.get((path, pattern))
        if tail is None:
            tail = _TAILS[(path, pattern)] = logtail.LogTail(path, pattern)
        matches = tail.poll()
        if matches:
            result["log_matches"] += len(matches)
            for match, stage in zip(matches, logtail.feed(engine, matches)):
                result["stages"][str(match.get("ip", "?"))] = stage
    if settings.get("canaries", True) and engine.store.get("canaries"):
        result["canaries_changed"] = len(canary.check(engine))
    return result
