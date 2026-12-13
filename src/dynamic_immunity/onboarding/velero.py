"""Namespace-limited, read-only Velero schedule, backup and restore observations."""
from __future__ import annotations

import re

from ..control import adapters
from ..control.model import FUTURE, digest, require
from .backups import STAMP

GROUP = "velero.io/v1"
LABEL = "velero.io/schedule-name"
RESOURCE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
FAILED = {"Failed", "FailedValidation", "PartiallyFailed", "WaitingForPluginOperationsPartiallyFailed",
          "FinalizingPartiallyFailed"}


def _timestamp(value, limit=None):
    require(isinstance(value, str) and STAMP.fullmatch(value))
    stamp = adapters._time(re.sub(r"\.\d+", "", value))
    require(0 < stamp and (limit is None or stamp <= limit + FUTURE))
    return stamp


def _list(namespace, kind, get):
    from .catalogs import MAX_MEMBERS
    # The server may include hooks, annotations and provider settings. Project locally and never follow them.
    path = f"/apis/{GROUP}/namespaces/{namespace}/{kind.lower()}s"
    params = {"limit": 64}
    seen, names, version = set(), set(), None
    for _ in range(64):
        page = get(path, params)
        require(page["kind"] == kind + "List" and page["apiVersion"] == GROUP)
        meta = page["metadata"]
        if version is None:
            version = meta["resourceVersion"]
        require(version and version == meta["resourceVersion"] and isinstance(page["items"], list))
        for obj in page["items"]:
            require(obj["kind"] == kind and obj["apiVersion"] == GROUP)
            data = obj["metadata"]
            name = data["name"]
            require(data["namespace"] == namespace and RESOURCE.fullmatch(name) and data["uid"]
                    and name not in names and len(names) < MAX_MEMBERS)
            names.add(name)
            yield name, obj
        cursor = meta.get("continue")
        if not cursor:
            return
        require(isinstance(cursor, str) and len(cursor) <= 4096 and cursor not in seen)
        seen.add(cursor)
        params["continue"] = cursor
    raise ValueError("too many Velero pages")


def _result(obj, now, backup):
    data, status = obj["metadata"], obj.get("status") or {}
    phase = status.get("phase", "New")
    kind = "backup" if backup else "restore"
    stamp = _timestamp(data["creationTimestamp"], now)
    result = {"created": stamp, "version": digest(data["uid"])}
    counts = ("errors", "backupItemOperationsFailed") if backup else ("errors", "restoreItemOperationsFailed")
    for key in (*counts, "warnings"):
        require(type(status.get(key, 0)) is int and status.get(key, 0) >= 0)
    if data.get("deletionTimestamp") or phase == "Deleting":
        stage = kind + "_deleting"
    elif phase in FAILED or status.get("validationErrors") or any(status.get(k) for k in counts):
        stage = kind + "_failed"
    elif phase != "Completed":
        stage = kind + "_pending"
    elif not status.get("completionTimestamp") or (backup and not status.get("expiration")):
        stage = kind + "_unconfirmed"
    else:
        completed = _timestamp(status["completionTimestamp"], now)
        require(completed >= stamp)
        result["completed"] = completed
        stage = kind + "_warnings" if status.get("warnings") else ""
        if backup:
            result["valid_until"] = _timestamp(status["expiration"])
            if result["valid_until"] <= now:
                stage = "backup_expired"
    return stage, result


def load(batch, get, now):
    from .catalogs import COMMON, MAX_MEMBERS, NAMESPACE, Member, identifier
    cfg, group = batch.cfg, batch.group
    namespace = cfg["namespace"]
    require(set(cfg) <= COMMON | {"namespace"} and NAMESPACE.fullmatch(namespace))
    require(type(cfg["max_age"]) is int and 10 <= cfg["max_age"] <= 31_536_000)
    if cfg["kind"] == "velero-restores":
        for label, obj in _list(namespace, "Restore", get):
            parts = [namespace, "restore", label]
            stage, result = _result(obj, now, False)
            key = identifier(batch.tenant, group, parts)
            batch.put(parts, {"asset": key, "time": result.get("completed", now), "event": "restore"},
                      scope=result["version"], stage=stage, level="metric")
            batch.members[key].backup = result
        return

    schedules, jobs, ties = {}, {}, set()
    for label, obj in _list(namespace, "Schedule", get):
        data, status = obj["metadata"], obj.get("status") or {}
        paused = obj["spec"].get("paused", False)
        require(type(paused) is bool)
        stage = ""
        if paused:
            stage = "schedule_paused"
        elif data.get("deletionTimestamp") or status.get("phase") != "Enabled" or status.get("validationErrors"):
            stage = "schedule_unavailable"
        schedules[label] = (stage, data["uid"], _timestamp(data["creationTimestamp"], now))
    for _, obj in _list(namespace, "Backup", get):
        data = obj["metadata"]
        label = (data.get("labels") or {}).get(LABEL)
        if label not in schedules:
            continue
        _, uid, started = schedules[label]
        owners = [ref["uid"] for ref in data.get("ownerReferences", []) if ref.get("kind") == "Schedule"]
        if owners and owners != [uid]:
            continue
        stage, result = _result(obj, now, True)
        if result["created"] < started:
            continue
        prior = jobs.get(label, ("", {}))[1].get("created", 0)
        if result["created"] > prior:
            jobs[label] = (stage, result)
            ties.discard(label)
        elif result["created"] == prior:
            ties.add(label)
    for label, (stage, uid, _) in schedules.items():
        parts = [namespace, "schedule", label]
        key = identifier(batch.tenant, group, parts)
        last = batch.prior.get("cursor", {}).get(key, {})
        scope = digest(uid)
        prior = last if last.get("scope") == scope else {}
        outcome, result = jobs.get(label, ("snapshot_missing", {}))
        if label in ties:
            outcome = "backup_ambiguous"
        elif result and (result["created"] < prior.get("created", 0) or
                         (result["created"] == prior.get("created") and result["version"] != prior["version"])):
            outcome = "snapshot_regressed"
        batch.cursor[key] = prior
        if result and outcome not in ("snapshot_regressed", "backup_ambiguous"):
            batch.cursor[key] = {"scope": scope, "created": result["created"], "version": result["version"]}
        batch.put(parts, {"asset": key, "time": result.get("completed", now), "event": "backup"},
                  level="metric", stage=stage or outcome, scope=scope)
        batch.members[key].backup = {**result, "outcome": outcome or "completed"}
    for key in set(batch.prior.get("members", [])) - set(batch.members):
        batch.members[key] = Member(level="metric", stage="schedule_missing")
        batch.cursor[key] = batch.prior["cursor"].get(key, {})
    require(len(batch.members) <= MAX_MEMBERS)
