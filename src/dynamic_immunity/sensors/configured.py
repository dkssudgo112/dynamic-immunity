"""Run the host sensors named in the configuration. Called by the defender's worker on a timer.

    "sensors": {
      "logs": [{"path": "/var/log/auth.log", "pattern": "sshd"}],
      "canaries": true
    }
"""

from __future__ import annotations

import os
from typing import Any

from .. import memory, notify
from . import canary, logtail


def _read(engine: Any, path: str, pattern: str, max_age: float, result: dict[str, Any]) -> None:
    key = memory.fingerprint([os.path.normcase(os.path.abspath(path)), pattern])
    saved = memory.source(engine.store, "sensor", key)
    old = saved["cursor"]
    stale = saved["last_ok"] is not None and engine.clock() - saved["last_ok"] > max_age
    try:
        # File I/O and pattern matching happen before the short write transaction.
        tail = logtail.LogTail(path, pattern, start_at_end=False)
        matches, cursor, gap, archived = tail.resume(old, stale=stale)
        status = "rotated" if gap else "historical" if archived else "ok"
    except OSError:
        matches, gap, archived = [], False, 0
        cursor = dict(old) or {"version": 1, "offset": 0, "head": [0, ""], "skipping": False}
        status = "unavailable"
    cursor.update(total=old.get("total", 0) + len(matches) + archived,
                  historical=old.get("historical", 0) + archived, gaps=old.get("gaps", 0) + int(gap))
    changed = status != saved.get("status")
    with engine._lock, engine.store.atomic():
        if not memory.advance(engine, "sensor", key, saved, status, cursor, complete=status != "unavailable"):
            return  # Another worker already committed this range.
        stages = logtail.feed(engine, matches) if matches else []
        if matches or archived or gap or changed:
            memory.record(engine, "sensor", key, status, matches=len(matches), historical=archived,
                          start=0 if gap else old.get("offset", cursor["offset"]), end=cursor["offset"],
                          backlog=cursor.get("backlog", 0))
    result["log_matches"] += len(matches)
    result["historical"] += archived
    result["gaps"] += int(gap)
    result["unavailable"] += int(status == "unavailable")
    for match, stage in zip(matches, stages):
        result["stages"][match["ip"]] = stage
    if gap or (changed and status in ("unavailable", "historical")):
        notify.emit(engine.home, "sensor.continuity", {"source": key[:16], "status": status, "historical": archived})


def run_configured(engine: Any) -> dict[str, Any]:
    settings = engine.config.get("sensors") or {}
    result: dict[str, Any] = {"log_matches": 0, "stages": {}, "canaries_changed": 0,
                              "historical": 0, "gaps": 0, "unavailable": 0}
    for entry in settings.get("logs") or []:
        path, pattern = str(entry.get("path", "")), str(entry.get("pattern", "sshd"))
        if path:
            _read(engine, path, pattern, max(0, float(settings.get("max_resume_age_seconds", 3600))), result)
    if settings.get("canaries", True) and engine.store.get("canaries"):
        result["canaries_changed"] = len(canary.check(engine))
    return result
