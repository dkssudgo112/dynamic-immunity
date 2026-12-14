"""Advisory account history from post-authentication integrations.

The application supplies a tenant and an opaque account identifier. Network
addresses and request headers cannot create identities. Only confirmed outcomes
teach the baseline. A deviation cannot expand a mature baseline on its own.
"""
from __future__ import annotations

from collections import Counter
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import tempfile

from .. import memory, notify
from ..innate.web_profile import require

DAY = 86400
RETENTION = 90
WARM = 7
MAX_SUBJECTS = 50000
FORMS = 64
RULES = {"operation": "Operation outside this account's established history",
         "schedule": "Operation outside this account's usual time of day",
         "volume": "Daily activity above this account's usual range"}


def _key(home):
    # Keep the HMAC key outside backups of the SQLite tables. Publish the complete
    # file atomically when several web workers handle their first requests.
    path = Path(home) / "immunity.db.users-key"
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=home, prefix="immunity.db.users-", delete=False) as handle:
            tmp = Path(handle.name)
            handle.write(secrets.token_bytes(32))
        try:
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass
        finally:
            tmp.unlink()
    require(not path.is_symlink() and path.is_file())
    if os.name != "nt":
        require(not (path.stat().st_mode & 0o077))
    key = path.read_bytes()
    require(len(key) == 32)
    return key


def _mac(key, values):
    raw = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode()
    return hmac.digest(key, raw, "sha256").hex()[:32]


def reference(engine, tenant, subject):
    """Resolve an account locally. Do not pass these values on command lines or in HTTP headers."""
    require(all(type(v) is str and v.isprintable() and v.strip() == v and 1 <= len(v) <= 256
                for v in (tenant, subject)))
    if getattr(engine, "_account_secret", None) is None:
        engine._account_secret = _key(engine.home)
    return _mac(engine._account_secret, ["subject-v1", tenant, subject])


def action_reference(engine, ref, view):
    """Resolve a trusted operator's example to a review ID without disclosing the URL in the report."""
    require(isinstance(ref, str) and re.fullmatch(r"[0-9a-f]{32}", ref))
    if getattr(engine, "_account_secret", None) is None:
        engine._account_secret = _key(engine.home)
    names = sorted({v.partition("=")[0] for v in view.get("args", ())[:32]})
    return _mac(engine._account_secret, ["action-v1", ref, view["method"][:32], view["route"][:512], names])


def _day(engine):
    return int(engine.clock() // DAY)


def _load(engine, ref):
    require(isinstance(ref, str) and re.fullmatch(r"[0-9a-f]{32}", ref))
    rows = engine.store._all("SELECT * FROM web_users WHERE ref=?", (ref,))
    if not rows:
        return None
    row = rows[0]
    day = _day(engine)
    if row["touched"] <= day-RETENTION:
        return None
    require(day >= row["touched"])
    profile = json.loads(row["data"])
    profile["days"] = {k: v for k, v in profile["days"].items() if day-RETENTION < int(k) <= day}
    return profile


def _save(engine, ref, profile):
    engine.store._run("INSERT INTO web_users(ref,touched,oldest,data) VALUES(?,?,?,?) ON CONFLICT(ref) DO UPDATE SET "
                      "touched=excluded.touched,oldest=excluded.oldest,data=excluded.data",
                      (ref, _day(engine), min(map(int, profile["days"])), json.dumps(profile, separators=(",", ":"))))


def _write_lock(store, ref):
    # Reserve the writer before reading the previous version, including when the row is absent.
    store._run("UPDATE web_users SET touched=touched WHERE ref=?", (ref,))


def _counts(days):
    forms, slots = Counter(), Counter()
    for day in days:
        forms.update(day["forms"])
        slots.update(day["slots"])
    return forms, slots


def _learn(profile, today):
    if profile["baseline"] is not None:
        return
    days = [r for d, r in profile["days"].items() if int(d) < today and r["success"]]
    if len(days) < WARM:
        return
    forms, slots = _counts(days)
    stable = sorted(k for k, count in forms.most_common(FORMS) if count >= 3)
    if stable:
        profile["baseline"] = {
            "forms": stable, "slots": sorted(k for k, count in slots.items() if count >= 2),
            "limit": max(20, 3 * max(r["success"] for r in days)), "since": today,
        }


def _candidate(ref, profile):
    baseline = profile["baseline"]
    if not baseline:
        return None
    days = [r for d, r in profile["days"].items() if int(d) >= baseline["since"] and r["success"]]
    forms, slots = _counts(days)
    changes = {"forms": {k: v for k, v in forms.items() if v >= 3 and k not in baseline["forms"]},
               "slots": {k: v for k, v in slots.items() if v >= 3 and k not in baseline["slots"]}}
    if not any(changes.values()):
        return None
    return dict(changes, proof=memory.fingerprint([ref, profile["generation"], baseline, changes]))


def note(engine, event, decision, identity):
    """Attach advisory evidence without changing an existing allow/deny verdict."""
    if identity is None or event.surface != "server" or event.dry_run or decision.shed or not engine.config["learning"]["enabled"]:
        return
    require(type(identity) is tuple and len(identity) == 2)
    ref = reference(engine, *identity)
    action = action_reference(engine, ref, event.view)
    now = engine.clock()
    today, slot = int(now // DAY), str(int(now % DAY) // 21600)
    store = engine.store
    causes, alerts = [], []
    with engine._lock, store.atomic():
        _write_lock(store, ref)
        if store.get("web_users_pruned", -1) < today:
            prune(engine)
        profile = _load(engine, ref)
        if profile is None:
            if store._all("SELECT count(*) n FROM web_users")[0]["n"] >= MAX_SUBJECTS:
                return
            profile = {"generation": secrets.token_hex(16), "days": {}, "baseline": None}
        _learn(profile, today)
        daily = profile["days"].setdefault(str(today), {"requests": 0, "success": 0, "flags": {},
                                                       "forms": [], "slots": []})
        daily["requests"] += 1
        base = profile["baseline"]
        if base:
            if action not in base["forms"]:
                causes.append("operation")
            if base["slots"] and slot not in base["slots"]:
                causes.append("schedule")
            if daily["requests"] > base["limit"]:
                causes.append("volume")
        for reason in causes:
            if not daily["flags"].get(reason):
                alerts.append(reason)
            daily["flags"][reason] = daily["flags"].get(reason, 0) + 1
        _save(engine, ref, profile)
        pending = engine._pending.get(event.id)
        if pending and pending["benign"] and decision.action == "allow" and decision.stage == "normal" and not (
                decision.observed or decision.spared or decision.disputed or decision.reasons):
            pending["account_receipt"] = (ref, profile["generation"], today, action, slot)
        if pending and causes:
            pending["benign"] = False
    from ..engine import Reason
    for cause in causes:
        decision.reasons.append(Reason("web.user." + cause, RULES[cause], "tag", 0.0, "behavior"))
    for cause in alerts:
        notify.emit(engine.home, "web-user-change", {"account": ref, "signal": cause, "day": today})


def complete(engine, ticket, status, ok):
    if type(status) is not int or not 200 <= status < 300 or ok is False:
        return
    ref, generation, day, action, slot = ticket
    if day != _day(engine):
        return
    with engine.store.atomic():
        _write_lock(engine.store, ref)
        profile = _load(engine, ref)
        if not profile or profile["generation"] != generation:
            return
        daily = profile["days"][str(day)]
        daily["success"] += 1
        if len(daily["forms"]) < FORMS and action not in daily["forms"]:
            daily["forms"].append(action)
        if slot not in daily["slots"]:
            daily["slots"].append(slot)
        _save(engine, ref, profile)


def review(engine, ref=None):
    if ref is None:
        day = _day(engine)
        result = engine.store._all("SELECT ref,touched FROM web_users WHERE touched>? "
                                   "ORDER BY touched DESC,ref LIMIT 50", (day-RETENTION,))
        return {"retention_days": RETENTION, "recent": [dict(r) for r in result]}
    profile = _load(engine, ref)
    require(profile is not None)
    return {"account": ref, "baseline": profile["baseline"], "candidate": _candidate(ref, profile),
            "days": {d: {k: row[k] for k in ("requests", "success", "flags")} for d, row in profile["days"].items()}}


def accept(engine, ref, proof):
    with engine.store.atomic():
        _write_lock(engine.store, ref)
        profile = _load(engine, ref)
        require(profile is not None)
        update = _candidate(ref, profile)
        require(update and update["proof"] == proof)
        base = profile["baseline"]
        for key in ("forms", "slots"):
            base[key] = sorted(set(base[key]).union(update[key]))
        require(len(base["forms"]) <= FORMS)
        _save(engine, ref, profile)
    return review(engine, ref)


def forget(engine, ref):
    with engine.store.atomic():
        require(engine.store._run("DELETE FROM web_users WHERE ref=?", (ref,)).rowcount)
        engine.store._run("DELETE FROM workflow_runs WHERE account=?", (ref,))
    return {"forgotten": ref}


def prune(engine):
    today = _day(engine)
    cutoff = today - RETENTION
    with engine.store.atomic():
        engine.store._run("DELETE FROM web_users WHERE touched<=?", (cutoff,))
        for row in engine.store._all("SELECT ref,data FROM web_users WHERE oldest<=?", (cutoff,)):
            data = json.loads(row["data"])
            data["days"] = {k: v for k, v in data["days"].items() if int(k) > cutoff}
            if data["days"]:
                engine.store._run("UPDATE web_users SET data=?, oldest=? WHERE ref=?",
                                  (json.dumps(data, separators=(",", ":")), min(map(int, data["days"])), row["ref"]))
        engine.store.put("web_users_pruned", today)
