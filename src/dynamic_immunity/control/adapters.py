"""Source-bound adapters. Normalize at the collector before writing a bus message."""
from __future__ import annotations

import csv
import hmac
import re
from datetime import datetime

from .model import (FACTS, HEX, OPERATIONS, SUBJECTS, check_event, exact,
                    mac, name, require, secret, subject)

# Default field maps for JSON emitted by supported sources. The deployment
# must explicitly select the event types / detector IDs worth forwarding.
# Unmapped text, commands, SQL, credentials and object contents stay local.
FORMATS = {
    "falco": ("host", "rule", "time", "output_fields.user.name", "", "hostname"),
    "tetragon": ("host", "process_kprobe.policy_name", "time", "process_kprobe.process.user.name", "", "node_name"),
    "suricata": ("network", "alert.signature_id", "timestamp", "", "flow_id", ""),
    "gerrit": ("gerrit", "type", "eventCreatedOn", "submitter.username", "", ""),
    "jenkins": ("jenkins", "event", "timestamp", "user", "session", "node"),
    "avd": ("vdi", "State", "TimeGenerated", "UserName", "CorrelationId", "SessionHostName"),
    "vsphere": ("virtualization", "eventTypeId", "createdTime", "userName", "", "host.name"),
    "cloudtrail": ("cloud", "eventName", "eventTime", "userIdentity.arn", "", ""),
    "aws-iam": ("iam", "eventName", "eventTime", "userIdentity.arn", "", ""),
    "aws-backup": ("backup", "eventName", "eventTime", "userIdentity.arn", "", ""),
    "postgresql": ("database", "command_tag", "timestamp", "user", "session_id", ""),
    "pgaudit": ("database", "audit_command", "timestamp", "user", "session_id", ""),
    "modsecurity": ("web", "rule_id", "time", "actor", "session", "asset"),
    "ocsf": ("", "class_uid", "time", "actor.user.uid", "session.uid", "device.uid"),
    "json": ("", "event", "time", "actor", "session", "asset"),
}


def _get(row, path):
    if not path:
        return None
    # Falco fields can contain literal dots.
    while isinstance(row, dict):
        if path in row:
            return row[path]
        first, sep, path = path.partition(".")
        if not sep:
            return None
        row = row.get(first)
    return None


def _time(value, milliseconds=False):
    if type(value) in (float, int):
        return int(value / 1000) if milliseconds else int(value)
    require(isinstance(value, str) and 1 <= len(value) <= 64, "timestamp required")
    if value.isdecimal():
        return _time(int(value), milliseconds)
    value = value.replace(" UTC", "+00:00").replace("Z", "+00:00")
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    value = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", value)
    parsed = datetime.fromisoformat(value)
    require(parsed.tzinfo is not None, "timestamp must include timezone")
    return int(parsed.timestamp())


def _source(config, channel):
    src = config.get("sources", {}).get(name(channel))
    require(isinstance(src, dict) and src.get("format") in FORMATS, "unknown source")
    expected = FORMATS[src["format"]][0]
    require(src.get("domain") in OPERATIONS and (not expected or expected == src["domain"]), "domain mismatch")
    name(src.get("zone"))
    return src


def validate_ingress(config):
    name(config["tenant"])
    name(config["audience"])
    keys = [secret(_source(config, channel)["key_env"]) for channel in config["sources"]]
    require(keys and len(keys) == len(set(keys)), "each source needs its own signing key")
    if config.get("identity_env"):
        require(secret(config["identity_env"]) not in keys, "identity and signing keys must be separate")


def extract(src, row):
    """Read a local source record. Callers must never forward the unredacted result."""
    require(isinstance(row, dict), "expected event object")
    fmt = src["format"]
    _, marker, time_field, actor, session, asset = FORMATS[fmt]
    if fmt == "gerrit":
        actor = {"ref-updated": "submitter.username", "change-merged": "submitter.username",
                 "project-created": "creator.username", "patchset-created": "uploader.username",
                 "comment-added": "author.username"}.get(row.get("type"), "")
    if fmt == "pgaudit":
        message = row.get("message", "")
        if not isinstance(message, str) or not message.startswith("AUDIT: "):
            return None
        fields = next(csv.reader([message[7:]]), [])
        if len(fields) < 5:
            return None
        row = {"audit_command": fields[4], **{k: v for k, v in row.items() if k != "audit_command"}}
    if fmt == "tetragon" and not _get(row, marker):
        marker = "process_tracepoint.policy_name"
    if fmt == "aws-iam" and row.get("eventSource") not in ("iam.amazonaws.com", "signin.amazonaws.com"):
        return None
    if fmt == "aws-backup" and row.get("eventSource") != "backup.amazonaws.com":
        return None
    if fmt == "modsecurity":
        transaction = row.get("transaction", {})
        messages = transaction.get("messages", []) if isinstance(transaction, dict) else []
        if isinstance(messages, list) and messages:
            ids = [_get(msg, "details.ruleId") for msg in messages[:100]]
            identifiers = [str(v) for v in ids if type(v) in (str, int)]
            if "map" in src:
                selected = next((v for v in identifiers if v in src["map"]), None)
            else:
                # Discovery has no administrator map yet. Never guess between multiple rule IDs.
                selected = identifiers[0] if len(messages) == len(identifiers) and len(set(identifiers)) == 1 else None
            row = {**row, "rule_id": selected}
    paths = src.get("fields", {})
    selector = _get(row, paths.get("event", marker))
    if type(selector) not in (str, int):
        return None
    return selector, _get(row, paths.get("time", time_field)), {
        kind: _get(row, paths.get(kind, default)) for kind, default in zip(SUBJECTS, (actor, session, asset))}


def normalize(config: dict, channel: str, row: dict) -> dict | None:
    src = _source(config, channel)
    tenant = name(config["tenant"])
    values = extract(src, row)
    if values is None:
        return None
    selector, timestamp, raw = values
    fact = src.get("map", {}).get(str(selector))
    if not fact:
        return None
    require(fact in FACTS and fact.partition(".")[0] == src["domain"], "invalid source mapping")
    at = _time(timestamp, src.get("milliseconds", src["format"] == "ocsf"))
    key = secret(config["identity_env"])
    identities = {}
    for kind, value in raw.items():
        if type(value) in (str, int):
            value = src.get("aliases", {}).get(kind, {}).get(str(value), value)
        identities[kind] = subject(key, tenant, kind, value)
    event = {"source": channel, "zone": src["zone"], "tenant": tenant, "time": at, "fact": fact, **identities}
    # Never trust an external ID as a database or deduplication key.
    event["id"] = mac(key, ["event-v1", event, _get(row, src.get("fields", {}).get("id", "id"))])
    return check_event(event)


def seal(config: dict, event: dict) -> dict:
    src = _source(config, event["source"])
    payload = {"audience": name(config["audience"]), "event": check_event(event)}
    return {**payload, "mac": mac(secret(src["key_env"]), ["evidence-v1", payload])}


def verify(config: dict, frame: dict, now: float) -> dict:
    exact(frame, ("event", "audience", "mac"))
    require(isinstance(frame["mac"], str) and HEX.fullmatch(frame["mac"]), "bad signature")
    event = check_event(frame["event"], now)
    src = _source(config, event["source"])
    require(event["tenant"] == config["tenant"] and frame["audience"] == config["audience"]
            and src["zone"] == event["zone"] and event["fact"] in src["map"].values()
            and event["fact"].partition(".")[0] == src["domain"], "source binding failed")
    expected = seal(config, event)["mac"]
    require(hmac.compare_digest(expected, frame["mac"]), "bad signature")
    return event
