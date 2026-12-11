"""Security updates: run a command the operator registered, after a person approved it.

The AI defender can notice that an update is needed and ask for it. It cannot
write the command. Commands live in the operator's configuration:

    "updates": {
      "gitlab": {
        "description": "Upgrade GitLab to the latest patch release",
        "command": ["apt-get", "install", "-y", "gitlab-ee"],
        "rollback": ["gitlab-ctl", "restart"],
        "timeout": 3600
      }
    }

A request carries a hash of the command as it was when the person approved
it. If the configuration changed in between, nothing runs.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from typing import Any

from .. import notify
from ..engine import Engine


def registered(engine: Engine) -> dict[str, Any]:
    return dict(engine.config.get("updates") or {})


def _digest(entry: dict[str, Any]) -> str:
    material = json.dumps({"command": entry.get("command"), "rollback": entry.get("rollback"),
                           "cwd": entry.get("cwd", "")}, sort_keys=True)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def request(engine: Engine, outbox: Any, name: str, reason: str = "") -> dict[str, Any]:
    entry = registered(engine).get(name)
    if not entry or not isinstance(entry.get("command"), list) or not entry["command"]:
        return {"ok": False, "error": f"no update named '{name}' is registered",
                "registered": sorted(registered(engine))}
    if outbox is None:
        return {"ok": False, "error": "no approval channel is available"}
    command = " ".join(str(part) for part in entry["command"])
    body = (f"{entry.get('description', name)}\nCommand, exactly as registered by the operator:\n  {command}\n"
            f"It runs on the machine where Dynamic Immunity runs, after approval.")
    payload = {"action": "update", "name": name, "command_sha256": _digest(entry)}
    approval = outbox.request_approval("update", f"Run the registered update '{name}'?", body, payload,
                                       untrusted=reason[:800])
    return {"ok": True, "approval": approval, "state": "waiting for a person"}


def _run(argv: list[str], cwd: str | None, timeout: float) -> tuple[int, str]:
    try:
        done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, errors="replace",
                              cwd=cwd or None, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {int(timeout)}s"
    except OSError as exc:
        return 127, f"could not start: {exc}"
    return done.returncode, (done.stdout + done.stderr)[-2000:]


def run_registered(engine: Engine, payload: dict[str, Any]) -> dict[str, Any]:
    """Run an approved update. Called only from the approval path."""
    name = str(payload.get("name", ""))
    entry = registered(engine).get(name)
    if not entry:
        return {"done": False, "error": f"update '{name}' is no longer registered"}
    if _digest(entry) != payload.get("command_sha256"):
        notify.emit(engine.home, "update-refused", {"name": name, "why": "command changed after approval"})
        return {"done": False, "error": "the registered command changed after it was approved; ask again"}
    started = time.time()
    code, tail = _run(entry["command"], entry.get("cwd"), float(entry.get("timeout", 3600)))
    result: dict[str, Any] = {"done": code == 0, "name": name, "exit_code": code,
                              "seconds": round(time.time() - started, 1), "output_tail": tail}
    if code != 0 and isinstance(entry.get("rollback"), list) and entry["rollback"]:
        rollback_code, rollback_tail = _run(entry["rollback"], entry.get("cwd"), float(entry.get("timeout", 3600)))
        result.update(rolled_back=rollback_code == 0, rollback_tail=rollback_tail[-800:])
    notify.emit(engine.home, "update", {"name": name, "ok": code == 0, "exit_code": code})
    return result
