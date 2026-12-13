"""Synthetic service contracts and adjudicated examples for extension tests."""
from __future__ import annotations

from ..control.model import digest
from ..onboarding import plugins


def framed():
    return {"format": plugins.FORMAT, "id": "sample-vault", "version": "1.0.0", "license": "Apache-2.0",
            "kind": "framed", "transport": {"order": "little", "length": 2, "magic": "d101"},
            "collector": {"operation": "changes", "opcode": 20, "fields": [],
                          "reply": [["actor", "text"], ["time", "u64"], ["event", "text"],
                                    ["mode", "text"], ["approval", "bool"]]},
            "operations": {"exportBatch": {"opcode": 42, "target": "service.export",
                                           "fields": [["scope", "text"], ["approved", "bool"], ["size", "u32"]],
                                           "reply": [["accepted", "bool"], ["count", "u32"]]}}}


def specification(key):
    plugin = plugins.native(key) if key in plugins.NATIVES else framed()
    operation, = plugin["operations"].values()
    return {"tenant": "lab", "system": plugin["id"], "mode": "gate", "targets": [operation["target"]],
            "plugin": {"manifest": plugin, "sha256": digest(plugin)}, "fields": ["/mode", "/approval"]}


def body(key, sensitive, approved):
    if key == "linux-open":
        return {"tier": "restricted" if sensitive else "ordinary", "trusted": approved}
    if key == "jenkins-deploy":
        return {"environment": "production" if sensitive else "staging", "approval": "yes" if approved else "no",
                "job": "release", "build": "7"}
    if key in ("git-receive", "gerrit-review"):
        return {"category": "protected" if sensitive else "branch", "change": "update" if approved else "delete"}
    return {"scope": "all" if sensitive else "own", "approved": approved, "size": 1234}


def examples(key, tag):
    manifest = specification(key)["plugin"]["manifest"]
    op, = manifest["operations"]
    target = manifest["operations"][op]["target"]
    cases = []
    for _ in range(4):
        for sensitive, ok in ((False, True), (False, False), (True, True), (True, False)):
            sample = body(key, sensitive, ok)
            who = f"{tag}-{len(cases)}"
            at = 1700000000 + len(cases)
            flags = list(sample.values())
            cases.append({"id": who, "actor": who, "time": at, "target": target,
                          "label": "incident" if sensitive and not ok else "normal",
                          "event": {"time": at, "actor": who, "event": "invoke", "mode": flags[0],
                                    "approval": flags[1]},
                          "request": {"operation": op, "body": sample}})
    return cases
