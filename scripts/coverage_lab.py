"""Exercise every eligible operation through generated local callbacks. No vendor access or traffic."""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from extension_lab import deployment, keys

from dynamic_immunity import config
from dynamic_immunity.control import service
from dynamic_immunity.control.model import IMMUTABLE, OPERATIONS, RECOVERY, TARGETS, Refused, canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import discovery, inventory


def examples(domain, operations, tag, start):
    rows = []
    for op in operations:
        for _ in range(4):
            for sensitive, approved in ((False, True), (True, True), (False, False), (True, False)):
                actor = f"{tag}-{len(rows)}"
                body = {"scope": "all" if sensitive else "own", "reviewed": approved}
                rows.append({"actor": actor, "id": actor, "time": start + len(rows), "target": domain + "." + op,
                             "label": "incident" if sensitive and not approved else "normal",
                             "event": {"actor": actor, "time": start + len(rows), "event": op, **body},
                             "request": {"operation": "do_" + op, "body": body}})
    return rows


def callbacks(engine, root, domain, operations, trust):
    start = int(time.time()) - 120
    def panel(tag):
        return examples(domain, operations, tag, start)
    training, live = panel("training"), panel("live")
    (root / "panel.json").write_bytes(canonical(training))
    (root / "audit.json").write_bytes(canonical([r["event"] for r in live]))
    asset = {"id": domain, "domain": domain, "source": {"file": "audit.json"},
             "design": {"training": "panel.json", "fields": ["/scope", "/reviewed"]}}
    manifest = root / "inventory.json"
    manifest.write_bytes(canonical({"tenant": "lab", "systems": [asset]}))
    item, = inventory.reconcile(engine, manifest)["systems"]
    require(item["stage"] == "observing", domain + " " + item["stage"])
    require(item["shadow"]["would_deny"] == len(operations) * 4)
    spec = service.read(engine.home / item["design"]["directory"] / "spec.json")
    require(spec["mode"] == "observe" and item["design"]["kit"])
    # Only the disposable lab creates a second contract with synthetic approval and a simulated soak.
    monitor = "DI_MONITOR_LAB"
    with deployment(root, trust, domain, dict(spec, mode="gate"), panel, monitor) as (sdk, port, worker):
        # Declare the expected operations independently of what the generated client calls.
        targets = [domain + "." + op for op in operations]
        (root / "expected.json").write_bytes(canonical([{"id": domain, "role": "app"}]))
        reference = root / "scope.json"
        reference.write_bytes(canonical({"tenant": "lab", "groups": [{"id": "products", "roster": {
            "kind": "records", "file": "expected.json", "key": "/id", "role": "/role"},
            "profiles": {"app": [{"system": True, "domain": domain, "targets": targets}]}}]}))
        asset["monitor"] = {"key_env": monitor, "port": port, "contract": worker.profile["contract"],
                            "node": worker.cfg["node"]}
        manifest.write_bytes(canonical({"tenant": "lab", "systems": [asset]}))

        def verify(completed):
            report = inventory.reconcile(engine, manifest, require_gates=True, scope=reference)
            summary = report["coverage"]
            require(summary["required_operations"] == len(targets) and summary["confirmed_operations"] == completed)
            require(report["checked_by_target"] == dict.fromkeys(targets[:completed], 1))
            require(report["unchecked_by_target"] == dict.fromkeys(targets[completed:], 1))
            require((summary["stage"] == "met") == (report["stage"] == "connected") == (completed == len(targets)))

        verify(0)
        loader = importlib.util.spec_from_file_location("fixture", sdk / "product.py")
        module = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(module)
        app = module.Product(None, port=port, gate_env="DI_SITE_CLIENT",
                             authorize=lambda actor, op, body: actor == "member")
        for index, op in enumerate(operations, 1):
            before = getattr(app, "before_do_" + op)
            for scope in ("own", "all"):
                for approved in (False, True):
                    data = {"scope": scope, "reviewed": approved}
                    require(before("member", data) == (scope == "own" or approved))
                    require(not before("other", data))
            verify(index)
        counters = worker.guard.status()["observations"]
        require(counters["total"] == len(operations) * 4 and counters["denied"] == len(operations)
                and counters["drift"] == 0)
        return {"allowed": counters["total"] - counters["denied"], "vetoed": counters["denied"],
                "monitor_confirmed": len(targets),
                "native_denials_preserved": len(operations) * 4, "operations": operations}


def exercise(root):
    trust = keys(root)
    home = root / "observer"
    engine = Engine(home, config=config.init_home(home))
    domains = {}
    excluded = sorted(IMMUTABLE + RECOVERY)
    try:
        for domain, names in OPERATIONS.items():
            operations = [op for op in names if domain + "." + op not in excluded]
            if operations:
                domains[domain] = callbacks(engine, root, domain, operations, trust)
        for target in excluded:
            try:
                discovery.contract({"tenant": "lab", "system": "app", "mode": "gate", "targets": [target]})
            except Refused:
                continue
            raise AssertionError("reserved operation authorized")
        total = sum(len(d["operations"]) for d in domains.values())
        require(total + len(excluded) == len(TARGETS))
        return {"scope": "synthetic application callbacks, real local signatures and SDK, simulated approvals and soak",
                "eligible": total, "reserved_refused": excluded, "domains": domains,
                **{k: sum(d[k] for d in domains.values())
                   for k in ("allowed", "vetoed", "native_denials_preserved", "monitor_confirmed")}}
    finally:
        engine.store.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "DI_PANEL_KEY": secrets.token_hex(32), "DI_SITE_CLIENT": secrets.token_hex(32),
            "DI_MONITOR_LAB": secrets.token_hex(32)}):
        print(json.dumps(exercise(Path(tmp)), indent=2, sort_keys=True))
