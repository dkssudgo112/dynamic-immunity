"""Isolated inventory timing, fault recovery and signed cross-domain delivery. Synthetic exports only."""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import statistics
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control import service, stream
from dynamic_immunity.control.model import SIGNALS, canonical, require
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, learning, site
from dynamic_immunity.store import Store


def scale(engine, root, size, rounds):
    assets = []
    payload = canonical({"event": "work", "time": int(engine.clock()), "actor": "example"})
    for i in range(size):
        system = f"asset-{i}"
        asset = {"id": system, "source": {"file": system + ".json"}}
        assets.append(asset)
        (root / asset["source"]["file"]).write_bytes(payload)
    manifest = root / "inventory.json"
    manifest.write_bytes(canonical({"tenant": "lab", "systems": assets}))
    latency = []
    for n in range(rounds + 1):
        start = time.perf_counter()
        report = inventory.reconcile(engine, manifest)
        latency.append((time.perf_counter() - start) * 1000)
        require(report["observing"] == size and report["recent_gate_checks"] == 0)
        require(all(row["activity"]["new_records"] == int(n == 0) for row in report["systems"]))
    files = [root / "asset-0.json", root / "asset-1.json", root / "asset-2.json"]
    files[0].unlink()
    files[1].write_bytes(b"broken")
    files[2].write_bytes(canonical({"event": "work", "time": 1, "actor": "example"}))
    fault = inventory.reconcile(engine, manifest)
    require(fault["observing"] == size - 3 and fault["attention"] == 3)
    for path in files:
        path.write_bytes(payload)
    recovery = inventory.reconcile(engine, manifest)
    require(recovery["observing"] == size)
    return {"assets": size, "rounds": rounds, "initial_ms": round(latency[0], 2),
            "repeat_median_ms": round(statistics.median(latency[1:]), 2),
            "repeat_max_ms": round(max(latency[1:]), 2), "new_on_repeat": 0,
            "during_faults": fault["stages"], "after_repair": recovery["observing"]}


def signals(engine, root):
    cfg = {"tenant": "lab", "identity_env": "DI_LAB_ID", "audience": "central", "sources": {}}
    keys, assets = {"DI_LAB_ID": secrets.token_hex(32)}, []
    for domain, facts in SIGNALS.items():
        env = "DI_TEST_" + domain.upper()
        keys[env] = secrets.token_hex(32)
        cfg["sources"][domain] = {"format": "json", "domain": domain, "zone": domain, "key_env": env,
                                  "map": {"review": domain + "." + facts[0]}}
        path = domain + ".json"
        (root / path).write_bytes(canonical({"event": "review", "time": int(engine.clock()), "actor": "lab-user"}))
        assets.append({"id": domain, "source": {"file": path}})
    (root / "collector.json").write_bytes(canonical(cfg))
    manifest = root / "signals.json"
    manifest.write_bytes(canonical({"tenant": "lab", "systems": assets, "forward": "collector.json"}))
    with patch.dict(os.environ, keys):
        result = inventory.reconcile(engine, manifest)
        require(result["observing"] == len(assets))
        receiver = Store(root / "central.db")
        del cfg["identity_env"]
        cfg["spool"] = str(engine.home / "connections/central.jsonl")
        try:
            accepted = service.spool(receiver, cfg, engine.clock())
            require(accepted["accepted"] == len(assets))
            stream.process(receiver, "lab", engine.clock())
            case, = stream.cases(receiver, "lab")
            require(len(case["facts"]) == len(assets))
            again = inventory.reconcile(engine, manifest)
            require(not any(r["emitted"] for r in again["systems"]))
            return {"domains": sorted(SIGNALS), "accepted": accepted["accepted"], "linked": len(case["facts"]),
                    "frames_on_repeat": 0}
        finally:
            receiver.close()


def shadow(engine, root, provider):
    live, reviewed = root / "audit", root / "reviewed"
    live.mkdir()
    reviewed.mkdir()
    revisions = []
    for gen in (1, 2):
        kwargs = {"generation": gen, "start": int(engine.clock()) - 150, "schema_change": gen == 2}
        replay = panel("independent", **kwargs)
        (reviewed / "ledger.json").write_bytes(canonical(panel("reviewed", **kwargs)))
        (live / "ledger.json").write_bytes(canonical([row["event"] for row in replay]))
        report = inventory.reconcile(engine, live, "lab", provider=provider, reviewed=reviewed)
        entry, = report["systems"]
        require(entry["stage"] == "observing", "adapter failed " + entry["stage"])
        require(entry["design"]["revision"] == gen and entry["design"]["mode"] == "observe")
        require(not entry["shadow"]["unrecognized"] and not entry["shadow"]["drift"])
        scope = site.identity({"tenant": "lab", "system": "ledger"})
        policy = engine.store.get("onboard_" + scope + "_candidate")["policy"]
        results = [learning.evaluate(policy, r["event"], r["actor"], r["target"], r["time"]) for r in replay]
        require(all(r["decision"] == "pass" for r in results))
        false_positives = sum(dec["would_deny"] and r["label"] == "normal" for dec, r in zip(results, replay))
        misses = sum(not dec["would_deny"] and r["label"] == "incident" for dec, r in zip(results, replay))
        revisions.append({"revision": gen, "author": entry["design"]["author"],
                          "model_calls": entry["design"]["model_calls"], "rows": len(replay),
                          "false_positives": false_positives, "misses": misses,
                          "expected_incidents": sum(r["label"] == "incident" for r in replay),
                          "would_deny": entry["shadow"]["would_deny"]})
    return {"mode": "observe", "revisions": revisions, "requested": provider}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--size", type=int, default=1024)
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--provider", choices=("local", "openai", "anthropic"), default="local",
                   help="explicitly opt in to paid inference on synthetic data")
    args = p.parse_args()
    require(3 <= args.size <= 4096 and 1 <= args.rounds <= 100)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        home = root / "lab"
        engine = Engine(home, config=config.init_home(home))
        try:
            report = {"scope": "synthetic local JSON files, SQLite, no product APIs or enforcement",
                      "os": platform.system(), "python": platform.python_version(),
                      "timing": scale(engine, root, args.size, args.rounds), "signals": signals(engine, root),
                      "shadow": shadow(engine, root, args.provider)}
            print(json.dumps(report, indent=2, sort_keys=True))
        finally:
            engine.store.close()


if __name__ == "__main__":
    main()
