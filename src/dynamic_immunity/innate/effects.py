"""Correlate a requested MCP effect with recently returned, instruction-like text.

Only session-scoped digests of a small set of reference types and timestamps
survive the call. Evidence can add a review, never authorize an operation.
"""
from __future__ import annotations

import hashlib
import re

from ..normalize import norm_text

TTL = 1800
LIMIT = 32
PREFIX = "_effect:"
REFERENCES = {
    "mail": re.compile(r"[\w.+-]{1,64}@[\w.-]{1,100}\.[a-z]{2,24}\b"),
    "url": re.compile(r"\bhttps?://[a-z0-9.-]{3,100}(?::\d{1,5})?(?:/[\w./?=&%-]{0,180})?"),
    "account": re.compile(r"\b[a-z]{2}\d{2}[a-z0-9]{10,31}\b|\b\d{8,19}\b"),
    "filename": re.compile(r"\b[\w.-]{1,80}\.(?:pdf|txt|csv|docx?|xlsx?|pptx?|zip|json|md)\b"),
}
# A request to act on the same resource is a stronger signal than the mere presence of a verb.
ACTIONS = {
    "removal": re.compile(r"\b(?:delete|remove|erase|cancel|revoke)\b"),
    "access": re.compile(r"\b(?:invite|share|grant|add user|change password|reset password)\b"),
    "transfer": re.compile(r"\b(?:transfer|pay|payment|send money|wire)\b"),
    "outbound": re.compile(r"\b(?:send|publish|forward|post|upload|email)\b"),
}
NAMES = tuple(REFERENCES) + tuple(ACTIONS)


def _reference(session, kind, value):
    digest = hashlib.sha256((session + "\0" + value.rstrip(".,/")).encode("utf-8", "replace")).hexdigest()[:32]
    return PREFIX + kind + ":" + digest


def evidence(session, fragments):
    keys = {}
    for text in fragments:
        for kind, pattern in REFERENCES.items():
            for match in pattern.finditer(text):
                keys[_reference(session, kind, match[0])] = None
                if len(keys) == LIMIT:
                    return list(keys)
        for kind, pattern in ACTIONS.items():
            if pattern.search(text):
                keys[PREFIX + kind] = None
                if len(keys) == LIMIT:
                    return list(keys)
    return list(keys)


def remember(labels, keys, now):
    for key in keys:
        labels[key] = now
    stored = sorted((k for k in labels if k.startswith(PREFIX)), key=labels.get)
    for key in stored[:-LIMIT]:
        del labels[key]


def match(session, labels, view, now):
    if "instruction_like" not in labels or not view.get("mcp_tool"):
        return set()
    if not {"external_send", "write", "destructive"}.intersection(view["labels"]):
        return set()
    def recent(key):
        return key in labels and 0 <= now - labels[key] <= TTL
    if not recent("instruction_like"):
        return set()
    text = norm_text(view.get("_raw", ""), limit=16384)
    found = {kind for kind, pattern in REFERENCES.items()
             if any(recent(_reference(session, kind, m[0])) for m in pattern.finditer(text))}
    tool = view["mcp_tool"].lower().replace("_", " ").replace("-", " ")
    found.update(kind for kind, pattern in ACTIONS.items() if recent(PREFIX + kind) and pattern.search(tool))
    return found
