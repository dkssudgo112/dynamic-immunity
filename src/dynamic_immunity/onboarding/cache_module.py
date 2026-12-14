"""Compile a reviewed Redis/Valkey channel to private, inert module inputs. No server or compiler access."""
from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path

from ..control import commands
from ..control.model import name, require

GRANTS = {"GET": 1, "MGET": 2, "SET": 4, "DEL": 8}


def _literal(value):
    # No source text or preprocessor directives from a plan are interpolated into the C template.
    return '"' + "".join(f"\\x{byte:02x}" for byte in value.encode()) + '"'


def prepare(policy, user, directory):
    commands.validate(policy)
    require(name(user) != "default" and policy["protocol"] in commands.RESP and policy["mode"] == "gate")
    require("responses" in policy and "requests" in policy and "adapter" not in policy,
            "provide request and response limits and keep externally checked operations on the managed path")
    grants, scopes = [], []
    for namespace in policy["namespaces"].values():
        prefix = namespace["prefix"]
        require(re.fullmatch(r"[a-zA-Z0-9:._/-]+", prefix), "use a literal key prefix")
        verbs = sorted(set(namespace["commands"]) & GRANTS.keys())
        if not verbs:
            continue
        grants.append("(~" + prefix + "* " + " ".join("+di." + v.lower() for v in verbs) + ")")
        mask = sum(GRANTS[v] for v in verbs)
        scopes.append(f"    {{{_literal(prefix)}, {len(prefix.encode())}, {mask}}},")
    require(grants, "no supported native operations")
    lines = [f"static const char account[] = {_literal(user)};",
             f'#define MAX_BATCH {policy["max_batch"]}', f'#define READ_LIMIT {policy["reads_per_second"]}',
             f'#define MAX_REQUEST {policy["requests"]["max_bytes"]}',
             f'#define MAX_REPLY {policy["responses"]["max_bytes"]}',
             f'#define MAX_ITEMS {policy["responses"]["max_items"]}',
             "static const Scope scopes[] = {", *scopes, "    {NULL, 0, 0}", "};"]
    for section in ("request", "response"):
        lines.append("static const Marker " + section + "_markers[] = {")
        for marker in policy[section+"s"]["deny_contains"]:
            lines.append(f"    {{{_literal(marker)}, {len(marker.encode())}}},")
        lines.extend(("    {NULL, 0}", "};"))
    acl = " ".join(["user", user, "reset", "off", "-@all", "+ping", *grants])
    target = Path(directory)
    require(not target.exists() and not target.is_symlink(), "use a new private directory")
    source = Path(__file__).with_name("di_guard.c").read_bytes()
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        folder = Path(tmp)/"native"
        folder.mkdir(mode=0o700)
        for filename, text in (("policy.h", "\n".join(lines)), ("account.acl", acl)):
            path = folder/filename
            path.write_bytes((text+"\n").encode("ascii"))
            path.chmod(0o600)
        (folder/"di_guard.c").write_bytes(source)
        (folder/"di_guard.c").chmod(0o600)
        folder.rename(target)
    return {"active": False, "protocol": policy["protocol"], "scopes": len(scopes),
            "operations": sorted({v for rule in policy["namespaces"].values()
                                  for v in rule["commands"] if v in GRANTS}),
            "files": ["di_guard.c", "policy.h", "account.acl"],
            "source_sha256": hashlib.sha256(source).hexdigest(), "unsupported": "other verbs, scripts and transactions denied"}
