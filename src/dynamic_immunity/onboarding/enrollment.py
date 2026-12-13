"""Turn reviewed panels into continuously tested, local shadow adapters for an inventory."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ..control import gates, service
from ..control.model import canonical, digest, require
from . import adapter, discovery, kit, learning, plugins, setup, sources, wizard, workflow


def _binding(spec, rows):
    operations = {}
    for row in rows:
        op, target = row["request"]["operation"], row["target"]
        require(operations.setdefault(op, {"target": target})["target"] == target, "conflicting operations")
    for identifier, (_, op, target) in plugins.NATIVES.items():
        if operations == {op: {"target": target}}:
            return plugins.pin(identifier)
    # The product still calls this callback after authenticating and authorizing its own caller.
    manifest = {"format": plugins.FORMAT, "kind": "hook", "id": "local-callback", "version": "1.0.0",
                "license": "LicenseRef-Local", "operations": operations}
    plugins.inspect(manifest)
    return {"manifest": manifest, "sha256": digest(manifest)}


def _prepare(root, tenant, system, settings):
    require(isinstance(settings, dict) and set(settings) <= {
        "training", "feedback", "fields", "openapi", "source", "intent", "actor", "time"
    })
    training = sources.local(root, settings["training"])
    rows = service.read(training)
    require(isinstance(rows, list) and 0 < len(rows) <= discovery.LIMIT)
    intent = None
    if "intent" in settings:
        require(set(settings) <= {"training", "feedback", "intent"})
        intent = service.read(sources.local(root, settings["intent"]))
        spec = intent["spec"]
        require(spec["tenant"] == tenant and spec["system"] == system, "intent scope mismatch")
    else:
        spec = {"tenant": tenant, "system": system, "targets": sorted({item["target"] for item in rows}),
                "mode": "observe", **{k: settings[k] for k in ("fields", "actor", "time") if k in settings}}
        if "openapi" in settings:
            spec["openapi"] = service.read(sources.local(root, settings["openapi"]))
        if "request" in rows[0]:
            if "openapi" in spec:
                spec["integration"] = wizard.paired_contract(spec, rows, settings.get("source"))
            else:
                spec["plugin"] = _binding(spec, rows)
        require("source" not in settings or "integration" in spec)
    discovery.capabilities(spec)
    profile = discovery.contract(spec)
    learning.split(discovery.samples(rows, profile))
    config = {"role": "designer", "spec": spec, "training": str(training.resolve())}
    if "feedback" in settings:
        config["feedback"] = str(sources.local(root, settings["feedback"]).resolve())
    return profile, config, intent


def _save(dest, cfg, intent, profile):
    if not dest.exists():
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            stage = Path(tmp) / "kit"
            if intent:
                setup.prepare(intent, stage)
            else:
                stage.mkdir(mode=0o700)
                if "interface" in profile:
                    kit.generate(cfg["spec"], stage / "sdk")
            gates.atomic_write(stage / "spec.json", canonical(cfg["spec"]))
            gates.atomic_write(stage / "designer.json", canonical(cfg))
            os.rename(stage, dest)
    require(service.read(dest / "designer.json") == cfg, "designer configuration changed")


def design(engine, outbox, root, tenant, asset, provider):
    """This watcher owns its own schedule. Removal stops work without touching other Defender jobs."""
    system = asset["id"]
    profile, cfg, intent = _prepare(root, tenant, system, asset["design"])
    require("domain" not in asset or profile["domain"] == asset["domain"], "design domain mismatch")
    if intent:
        cfg.update(trust=intent["trust"])
    require("reviewer" not in profile or provider != "local", "select an author to opt into external review")
    cfg.update(provider=provider, calls_per_day=4)
    dest = engine.home / "connections" / system / digest(cfg)
    _save(dest, cfg, intent, profile)
    # Do not execute a file in the output directory. Use the validated, in-memory configuration.
    worker = workflow.Worker(engine, dict(cfg, exchange=str(dest / "exchange")), outbox)
    require(worker.scope not in engine.store.get("adapter_registry", {}), "another designer owns this system")
    result = worker.tick()
    policy = engine.store.get(worker.prefix + "candidate")["policy"]
    learning.check(policy, profile)
    return policy, {"stage": result["stage"], "revision": policy["revision"], "contract": profile["contract"],
                    "model_calls": result.get("model_calls", 0),
                    "mode": profile["mode"], "author": policy["mapping"]["author"],
                    "domain": profile["domain"], "kit": "interface" in profile,
                    "plugin": profile.get("interface", {}).get("plugin", {}).get("id"),
                    "directory": dest.relative_to(engine.home).as_posix()}


def shadow(policy, rows):
    """Aggregate only. A shadow match never calls a product or changes a training label."""
    denied, novel, drift, rejected = 0, 0, 0, 0
    for row in rows:
        try:
            data = adapter.decode(policy["mapping"], policy["targets"], row)
            result = learning.evaluate(policy, row, data["actor"], data["target"], data["time"])
            denied += int(result["would_deny"])
            novel += int(result["novel"])
            drift += int(result["schema_drift"])
        except discovery.UNSAFE:
            rejected += 1
    return {"decoded": len(rows) - rejected, "would_deny": denied, "novel": novel, "drift": drift,
            "unrecognized": rejected}
