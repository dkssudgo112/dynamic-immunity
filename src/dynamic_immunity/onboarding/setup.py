"""Create operator-editable worker templates, without private keys or active enforcement."""
from __future__ import annotations

import json
from pathlib import Path

from ..control import gates, release
from ..control.model import exact, name, require
from . import discovery, workflow


def templates(intent):
    exact(intent, ("spec", "trust", "node"))
    spec, trust, node = intent["spec"], intent["trust"], name(intent["node"])
    profile = discovery.contract(spec)
    require(isinstance(trust, dict) and set(trust) <= {"tenant", "canary", "keys", "soak_seconds"})
    release.pins(trust)
    require(trust["tenant"] == profile["tenant"] and node != trust["canary"])
    configs = {}
    for role in workflow.ROLES:
        cfg = {"role": role, "spec": spec, "exchange": "exchange", "trust": trust}
        if role in ("designer", "validator"):
            cfg["training"] = "training.json"
        if role == "designer":
            cfg["provider"] = "local"
        if role == "validator":
            cfg.update(evaluation="review.json", key="validation.key", panel_env="DI_PANEL_KEY")
        if role == "publisher":
            cfg.update(key="publication.key")
        if role in ("site", "pilot"):
            cfg.update(probes=role + "-cases.json", health=role + "-health.json",
                       node=trust["canary"] if role == "pilot" else node, panel_env="DI_PANEL_KEY",
                       clients={"DI_" + role.upper() + "_CLIENT": profile["targets"]})
            if role == "pilot":
                cfg["key"] = "witness.key"
        configs[role] = cfg
    return configs


def prepare(intent, directory):
    configs = templates(intent)
    path = Path(directory)
    path.mkdir(mode=0o700, parents=True, exist_ok=False)
    for role, config in configs.items():
        gates.atomic_write(path / (role + ".json"), (json.dumps(config, indent=2, sort_keys=True) + "\n").encode())
    if {"integration", "plugin"}.intersection(intent["spec"]):
        from . import kit
        kit.generate(intent["spec"], path / "sdk")
    return {"stage": "prepared", "roles": list(configs), "active": False}


def session_config(inventory, site, output, zone=None):
    """Prepare a read-only copy beside a trusted site file. No secret resolution or network access."""
    import os

    from ..control import service
    from ..control.model import digest
    from ..control.session_products import KINDS, Directory
    from . import catalogs, sources

    base = Path(site).resolve(strict=True)
    target = Path(output)
    require(target.parent.resolve(strict=True) == base.parent, "keep the private copy beside its site configuration")
    cfg = service.read(base)
    release.pins(cfg)
    require(name(cfg["node"]) == cfg["audience"] and cfg["node"] != "central" and
            "session_response" not in cfg and "registration" not in cfg, "use a fresh site configuration")
    root, manifest = sources.inventory(inventory, cfg["tenant"])
    groups, seen, channels = [], set(), []
    for record in manifest["catalogs"]:
        identifier = record["id"]
        require(catalogs.GROUP.fullmatch(identifier) and identifier not in seen)
        seen.add(identifier)
        if record["kind"] not in KINDS:
            continue
        catalog = {k: v for k, v in record.items() if k not in ("bindings", "max_age")}
        directory = Directory(root, catalog)
        require("ca" not in directory.source or base.parent == root, "keep relative CAs beside the site file")
        if zone:
            require(identifier not in cfg.setdefault("sources", {}) and directory.target in cfg["targets"]
                    and cfg.get("identity_env"), "use a new channel and an existing site target and identity")
            key = "DI_SESSION_" + digest([cfg["tenant"], identifier])[:16].upper()
            cfg["sources"][identifier] = {"domain": directory.domain, "format": "json", "zone": name(zone),
                                          "map": {"active": directory.domain + ".active"}, "key_env": key}
            channels.append({"source": identifier, "key_env": key})
        groups.append({"catalog": catalog, "mode": "observe"})
    require(1 <= len(groups) <= 16, "select between 1 and 16 session groups")
    cfg["session_response"] = {"directories": groups, "max_pending": 8, "max_per_hour": 2}
    data = (json.dumps(cfg, indent=2, sort_keys=True) + "\n").encode()
    require(len(data) <= service.FILE_LIMIT)
    with open(target, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
        file.write(data)
    return {"stage": "prepared", "mode": "observe", "directories": len(groups), "evidence_sources": channels}
