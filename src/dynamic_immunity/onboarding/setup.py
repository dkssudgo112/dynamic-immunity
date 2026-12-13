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
