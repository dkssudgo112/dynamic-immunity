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
import math
import subprocess
import time
from typing import Any

from .. import notify
from ..engine import Engine
from ..feeds import exposure, nginx, osv


def registered(engine: Engine) -> dict[str, Any]:
    return dict(engine.config.get("updates") or {})


def _digest(entry: dict[str, Any]) -> str:
    material = json.dumps(entry, sort_keys=True, allow_nan=False)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _valid(entry: Any) -> bool:
    if not isinstance(entry, dict) or not entry.get("command"):
        return False
    if "verify_recovery" in entry and "rollback" not in entry:
        return False
    for field in ("command", "verify", "rollback", "verify_recovery"):
        if field not in entry:
            continue
        args = entry[field]
        if not isinstance(args, list) or not args or not all(isinstance(x, str) and "\x00" not in x for x in args):
            return False
    timeout = entry.get("timeout", 3600)
    return (isinstance(timeout, (int, float)) and math.isfinite(timeout) and timeout > 0
            and isinstance(entry.get("cwd", ""), str))


def _disk_digest(engine: Engine, name: str) -> str:
    path = engine.home / "config.json"
    config = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    return _digest({"update": config.get("updates", {}).get(name), "feeds": config.get("feeds")})


def request(engine: Engine, outbox: Any, name: str, reason: str = "", *,
            advisory: dict[str, Any] | None = None) -> dict[str, Any]:
    entry = registered(engine).get(name)
    if isinstance(entry, dict) and "response" in entry:
        return {"ok": False, "error": "this plan requires isolation and tests via immunity respond prepare"}
    if not _valid(entry):
        return {"ok": False, "error": f"no update named '{name}' is registered",
                "registered": sorted(registered(engine))}
    if outbox is None:
        return {"ok": False, "error": "no approval channel is available"}
    command = json.dumps(entry["command"], ensure_ascii=False)
    body = (f"{entry.get('description', name)}\nCommand, exactly as registered by the operator:\n  {command}\n"
            f"It runs on the machine where Dynamic Immunity runs, after approval.")
    for key in ("verify", "rollback", "verify_recovery", "cwd", "timeout"):
        if key in entry:
            body += f"\n{key} = {json.dumps(entry[key], ensure_ascii=False)}"
    try:
        payload = {"action": "update", "name": name, "command_sha256": _digest(entry),
                   "disk_sha256": _disk_digest(engine, name)}
    except (ValueError, TypeError, AttributeError, OSError):
        return {"ok": False, "error": "cannot bind the update to its on-disk configuration"}
    if advisory:
        if not entry.get("verify"):
            return {"ok": False, "error": "an advisory update needs a registered verification command"}
        payload["advisory"] = advisory
        payload["feeds_sha256"] = _digest(engine.config.get("feeds", {}))
    title = f"Run the registered update '{name}'?"
    if advisory and advisory.get("event") == "malicious-package":
        title = f"Run incident response '{name}' for a malicious package match?"
    if advisory and entry.get("watch", {}).get("event"):
        body += "\nReceives the approved package coordinates and advisory IDs on standard input."
    if len(body) > 1500:
        return {"ok": False, "error": "the registered plan is too long to display safely"}
    approval = outbox.request_approval("update", title, body, payload,
                                       untrusted=reason[:800])
    return {"ok": True, "approval": approval, "state": "waiting for a person"}


def _run(argv: list[str], cwd: str | None, timeout: float, context: str = "", env=None) -> tuple[int, str]:
    try:
        done = subprocess.run([str(a) for a in argv], input=context, capture_output=True,
                              text=True, errors="replace",
                              cwd=cwd or None, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {int(timeout)}s"
    except OSError as exc:
        return 127, f"could not start: {exc}"
    return done.returncode, (done.stdout + done.stderr)[-2000:]


def run_registered(engine: Engine, payload: dict[str, Any]) -> dict[str, Any]:
    """Run an approved update. Called only from the approval path."""
    name = str(payload.get("name", ""))
    entry = registered(engine).get(name)
    if "response" in payload or (isinstance(entry, dict) and "response" in entry):
        return {"done": False, "error": "qualified response approval required"}
    if not entry:
        return {"done": False, "error": f"update '{name}' is no longer registered"}
    try:
        unchanged = (_valid(entry) and _digest(entry) == payload.get("command_sha256")
                     and _disk_digest(engine, name) == payload.get("disk_sha256"))
        if payload.get("advisory"):
            unchanged = unchanged and _digest(engine.config.get("feeds", {})) == payload.get("feeds_sha256")
    except (OSError, TypeError, ValueError, AttributeError):
        unchanged = False
    if not unchanged:
        notify.emit(engine.home, "update-refused", {"name": name, "why": "command changed after approval"})
        return {"done": False, "error": "the registered command changed after it was approved; ask again"}
    evidence = payload.get("advisory") or {}
    if evidence.get("source") == "https://osv.dev/":
        if evidence.get("installed_python"):
            errors = []
            current = osv.configured(engine, errors=errors)
            if errors or not any(p.get("source") == "installed" and p["ecosystem"] == evidence["ecosystem"]
                                 and p["name"] == evidence["package"] and p["version"] == evidence["version"]
                                 for p in current):
                return {"done": False, "error": "installed distribution changed or could not be confirmed"}
        signals = engine.store.get(osv.incident_key(evidence["ecosystem"], evidence["package"], evidence["version"]), [])
        if signals != evidence.get("signals", []):
            return {"done": False, "error": "supply-chain status changed; review the current incident"}
    probe = engine.config.get("feeds", {}).get("nginx") if evidence.get("source") == nginx.URL else None
    if evidence.get("source") == nginx.URL:
        try:
            if not probe or nginx.installed(probe) != evidence["version"]:
                return {"done": False, "error": "nginx version changed since the advisory"}
        except (ValueError, OSError, subprocess.SubprocessError):
            return {"done": False, "error": "nginx version check failed"}
    context = ""
    if evidence and entry.get("watch", {}).get("event"):
        # No interpolated argv, environment, or shell. Feed prose never enters the process.
        context = json.dumps({k: evidence[k] for k in ("event", "ecosystem", "package", "version", "ids", "signals")},
                             sort_keys=True, ensure_ascii=True) + "\n"

    def invoke(key: str) -> tuple[int, str]:
        return _run(entry[key], entry.get("cwd"), float(entry.get("timeout", 3600)), context)

    started = time.time()
    code, tail = invoke("command")
    result: dict[str, Any] = {"done": code == 0, "name": name, "exit_code": code,
                              "seconds": round(time.time() - started, 1), "output_tail": tail}
    if code == 0 and entry.get("verify"):
        verification, _ = invoke("verify")
        result.update(verified=verification == 0, done=verification == 0, verification_exit_code=verification)
        if result["done"] and probe and probe.get("binary"):
            try:
                version = nginx.installed(probe)
                result["version"] = version
                result["verified"] = result["done"] = all(
                    nginx.patched(version, fixes) for fixes in evidence["fixes"])
            except (ValueError, OSError, subprocess.SubprocessError):
                result.update(verified=False, done=False)
    if not result["done"] and entry.get("rollback"):
        recovery_started = time.monotonic()
        rollback_code, rollback_tail = invoke("rollback")
        result.update(rolled_back=rollback_code == 0, rollback_tail=rollback_tail[-800:])
        if rollback_code == 0 and entry.get("verify_recovery"):
            health, _ = invoke("verify_recovery")
            result["recovered"] = health == 0
        result["recovery_seconds"] = time.monotonic() - recovery_started
    notify.emit(engine.home, "update", {"name": name, "ok": result["done"], "exit_code": code})
    return result


def execute_once(engine: Engine, outbox: Any, approval: dict[str, Any]) -> dict[str, Any]:
    """Durably claim before invoking an external process. Never replay an uncertain side effect."""
    identifier = approval["id"]
    stored = outbox.get(identifier) if outbox is not None else None
    if (not stored or stored["decision"] != "approved" or not outbox.verify(stored)
            or stored["payload"] != approval.get("payload") or stored["kind"] != "update"):
        return {"done": False, "error": "no matching approved update"}
    key = "update-run:" + identifier
    if not engine.store._run("INSERT OR IGNORE INTO kv (key, value) VALUES (?, ?)",
                             (key, json.dumps({"state": "started"}))).rowcount:
        return {"done": False, "duplicate": True, "previous": engine.store.get(key)}
    from .. import outcomes
    payload = stored["payload"]
    started = engine.clock()
    try:
        if "response" in payload:
            from . import response
            if engine.clock() >= stored["expires"]:
                result = {"done": False, "error": "qualification approval expired"}
            else:
                result = response.deploy(engine, outbox, payload, identifier)
        else:
            result = run_registered(engine, payload)
    except Exception as exc:
        result = {"done": False, "error": type(exc).__name__}
    # Process output can contain credentials. Publish only status, never stdout/stderr.
    public = {k: v for k, v in result.items() if not k.endswith("_tail")}
    public.update(approval=identifier, name=payload["name"], state="completed" if result["done"] else "failed")
    with engine.store.atomic():
        engine.store.put(key, public)
        engine.store.put("update_last", public)
        evidence = payload.get("advisory", {})
        family = "vendor" if evidence.get("source") == nginx.URL else evidence.get("event", "manual")
        if family not in outcomes.FAMILIES:
            family = "unknown"
        created = stored.get("created", started)
        resolved = stored.get("resolved_at") or started
        outcomes.record(engine, "runtime", "approval", identifier, "ok", family=family,
                        seconds=max(0, resolved - created))
        if "exit_code" in result:
            outcomes.record(engine, "runtime", "action", identifier, "ok" if result["done"] else "failed",
                            family=family, seconds=max(0, started - created))
        verdict = "failed" if not result["done"] else "ok" if result.get("verified") else "unknown"
        outcomes.record(engine, "runtime", "update", identifier, verdict, family=family,
                        seconds=max(0, engine.clock() - started))
        recovery = None
        if "rolled_back" in result:
            outcomes.record(engine, "runtime", "rollback", identifier, "ok" if result["rolled_back"] else "failed",
                            family=family)
            recovery = ("failed" if not result["rolled_back"] or result.get("recovered") is False
                        else "ok" if result.get("recovered") else "unknown")
            outcomes.record(engine, "runtime", "recovery", identifier, recovery, family=family,
                            seconds=result["recovery_seconds"])
        exposure.response(engine, evidence, verdict, recovery)
        body = f"Approval {identifier}. Verification: {public.get('verified', 'not run')}."
        if "rolled_back" in public:
            body += f" Rollback command successful: {public['rolled_back']}."
        incident = payload.get("advisory", {}).get("event") == "malicious-package"
        subject = "Incident response step" if incident else "Update"
        if incident:
            body += " Confirm containment and credential exposure separately."
        outbox.notify("update.result", f"{subject} {payload['name']} {public['state']}", body,
                      severity="warning" if result["done"] and not incident else "critical", fields=public)
    notify.emit(engine.home, "update.result", public)
    if "response" in payload and engine.config.get("virtual_patches"):
        from . import virtual_patch
        virtual_patch.after_update(engine, outbox, payload["name"])
    return public
