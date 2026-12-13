"""Versioned data manifests and built-in native hooks. An installed bundle contains no executable input."""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..control import gates, service
from ..control.model import IMMUTABLE, RECOVERY, TARGETS, canonical, digest, exact, name, require
from . import wire

FORMAT = "di.plugin.v1"
NATIVES = {
    "git-receive": ("pre-receive", "push", "service.write"),
    "gerrit-review": ("ref-update", "push", "gerrit.push"),
    "jenkins-deploy": ("di-jenkins", "deploy", "jenkins.deploy"),
    "linux-open": ("di-file-gate", "openFile", "host.file"),
}


def native(identifier):
    require(identifier in NATIVES, "unknown bundled plugin")
    filename, operation, target = NATIVES[identifier]
    return {"format": FORMAT, "id": identifier, "version": "1.0.0", "license": "Apache-2.0",
            "kind": "native", "entry": filename, "operations": {operation: {"target": target}}}


def _operation(key):
    require(isinstance(key, str) and wire.FIELD.fullmatch(key), "invalid plugin operation ID")


def _frame(record, opcodes):
    opcode = record["opcode"]
    require(type(opcode) is int and 1 <= opcode <= 255 and opcode not in opcodes)
    opcodes.add(opcode)
    wire.schema(record["fields"])
    wire.schema(record["reply"])


def inspect(manifest):
    kind = manifest["kind"]
    identifier = name(manifest["id"])
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,47}", identifier))
    keys = ("format", "id", "version", "kind", "operations", "license")
    require(manifest["format"] == FORMAT and len(canonical(manifest)) <= 32768)
    require(re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}", manifest["version"]))
    require(re.fullmatch("[A-Za-z0-9.+-]{1,64}", manifest["license"]))
    if kind == "native":
        require(manifest == native(identifier), "native bindings are bundled and immutable")
    else:
        require(identifier not in NATIVES and kind in ("framed", "hook"), "unsupported plugin type")
        exact(manifest, (*keys, "collector", "transport") if kind == "framed" else keys)
    operations = manifest["operations"]
    require(type(operations) is dict and 1 <= len(operations) <= 16)
    opcodes, domains = set(), set()
    for key, route in operations.items():
        _operation(key)
        target = route["target"]
        require(target in TARGETS and target not in IMMUTABLE + RECOVERY)
        domains.add(target.partition(".")[0])
        if kind == "framed":
            exact(route, ("target", "opcode", "fields", "reply"))
            _frame(route, opcodes)
        else:
            exact(route, ("target",))
    require(len(domains) == 1, "a plugin must address a single domain")
    capabilities = ["before"]
    if kind == "framed":
        wire.validate(manifest["transport"])
        collector = manifest["collector"]
        exact(collector, ("operation", "opcode", "fields", "reply"))
        _operation(collector["operation"])
        require(collector["operation"] not in operations and collector["reply"])
        _frame(collector, opcodes)
        capabilities += ["collect", "dispatch"]
    return {"id": identifier, "version": manifest["version"], "kind": kind, "license": manifest["license"],
            "capabilities": capabilities, "operations": sorted(operations), "sha256": digest(manifest)}


def catalog(path=None):
    if path is not None:
        if Path(path).is_dir():
            installed = []
            for entry in sorted(Path(path).glob("*/*/plugin.json")):
                require(len(installed) < 128 and not entry.is_symlink() and not entry.parent.is_symlink()
                        and not entry.parent.parent.is_symlink(), "invalid registry path")
                details = inspect(service.read(entry))
                require(entry.parent.name == details["version"] and entry.parent.parent.name == details["id"])
                require(service.read(entry.with_name("pin.json")) == {"sha256": details["sha256"]},
                        "installed plugin changed, verify it out of band")
                installed.append({**details, "active": False})
            return installed
        return inspect(service.read(path))
    return [inspect(native(key)) for key in sorted(NATIVES)]


def pin(identifier, expected=None):
    bundled = identifier in NATIVES
    manifest = native(identifier) if bundled else service.read(identifier)
    details = inspect(manifest)
    require((bundled and not expected) or expected == details["sha256"], "plugin digest mismatch")
    return {"manifest": manifest, "sha256": details["sha256"]}


def install(source, directory, expected):
    pinned = pin(source, expected)
    details = inspect(pinned["manifest"])
    path = Path(directory) / details["id"] / details["version"]
    require(not path.parent.is_symlink())
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    gates.atomic_write(path / "plugin.json", (json.dumps(pinned["manifest"], indent=2, sort_keys=True)+"\n").encode())
    gates.atomic_write(path / "pin.json", canonical({"sha256": details["sha256"]}))
    return {**details, "stage": "installed", "active": False, "path": str(path / "plugin.json")}


def plan(spec):
    pinned = spec["plugin"]
    exact(pinned, ("manifest", "sha256"))
    manifest = pinned["manifest"]
    details = inspect(manifest)
    require(details["sha256"] == pinned["sha256"], "pinned plugin content changed")
    require({route["target"] for route in manifest["operations"].values()} == set(spec["targets"]))
    framed = details["kind"] == "framed"
    interface = {"plugin": details, "fields": {}, "operations": {
        k: dict(route, method="FRAME" if framed else "HOOK", path="") for k, route in manifest["operations"].items()}}
    if framed:
        interface.update(collector=dict(manifest["collector"], method="STREAM", path=""),
                         transport=manifest["transport"])
    return interface
