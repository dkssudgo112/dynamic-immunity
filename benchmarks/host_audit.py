"""Time host directory reconciliation and bounded ingestion on disk. TLS and live readers are measured separately."""
from __future__ import annotations

import argparse
import json
import platform
import tempfile
import time
from pathlib import Path

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import catalogs, host_agent, inventory, receiver


def run(root, size):
    clock = int(time.time())
    home = root/"observer"
    engine = Engine(home, config=config.init_home(home), clock=lambda: clock)
    inputs = {"system": {"os": "windows", "channel": "System"},
              "unit": {"os": "linux", "unit": "work.service"},
              "unified": {"os": "macos", "subsystem": "lab.example"}}
    source = {"id": "endpoints", "kind": "host-audit", "streams": inputs, "source": {"dns_suffix": "clients.invalid"},
              "format": "native", "group_by": "certificate", "zone": "branch", "max_age": 60, "member_limit": size,
              "roster": {"kind": "records", "file": "machines.json", "key": "/id", "role": "/role",
                         "incarnation": "/generation"}, "profiles": {"machines": {"domain": "host"}}}
    manifest = root/"listener.json"
    manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [source]}))
    roster = root/"machines.json"
    assets = [{"id": f"pc-{i}", "role": "machines", "generation": 1} for i in range(size)]
    roster.write_bytes(canonical(assets))
    binding = catalogs.source_binding(root, "lab", source)
    queue = receiver.Queue(engine, "lab", source, binding, root=root)
    def poll():
        return inventory.reconcile(engine, manifest, listeners={"endpoints": queue})
    def send(index, phase):
        alias = list(inputs)[index % len(inputs)]
        packet = {"protocol": host_agent.PROTOCOL, "tenant": "lab", "group": "endpoints",
                  "platform": inputs[alias]["os"], "profile": digest(inputs), "at": clock,
                  "nonce": digest([index, phase]), "gap": False, "channels": {alias: {
                      "status": "ready", "events": [{"time": clock, "id": digest([phase,index]), "code": "info"}]}}}
        return queue.accept(f"pc-{index}.clients.invalid", canonical([packet]), issued=clock)
    def drain():
        start = time.perf_counter()
        for step in range(size//128 + 2):
            result = poll()
            if not result["host_pending"]:
                return result, step+1, round(1000*(time.perf_counter()-start), 2)
        raise RuntimeError("queue did not empty")
    try:
        require(poll()["host_waiting"] == size)
        timings = []
        for phase in range(2):
            clock += 10
            start = time.perf_counter()
            for i in range(size):
                require(send(i, phase)["accepted"] == 1)
            elapsed = round(1000*(time.perf_counter()-start), 2)
            report, steps, drained = drain()
            require(report["catalog_events"] == size and report["reporting_hosts"] == size)
            require(report["stage"] == "connected" and not report["recent_gate_checks"])
            timings.append({"ingest_ms": elapsed, "passes": steps, "inventory_ms": drained})
        require(send(0, 1)["duplicates"] == 1)
        send(1, 3)
        assets[1]["generation"] = 2
        roster.write_bytes(canonical(assets[1:]))
        result = poll()
        require(result["total"] == size-1 and len(result["removed"]) == 1 and result["host_waiting"] == 1)
        require(result["catalogs"][0]["rejected"] == 1)
        clock += 2
        send(1, 4)
        require(poll()["reporting_hosts"] == size-1)
        clock += 61
        expired = poll()
        require(expired["host_stale"] == size-1 and not expired["reporting_hosts"])
        return {"scope": "Synthetic records and peer identities, simulated time, on-disk SQLite, no network",
                "python": platform.python_version(), "assets": size, "observations": size*2,
                "rounds": timings, "duplicate_suppressed": 1, "removed": 1, "old_generation_dropped": 1,
                "after_rejoin": size-1, "stale_after_silence": expired["host_stale"]}
    finally:
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=4096)
    args = parser.parse_args()
    require(3 <= args.size <= 4096)
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(run(Path(temp).resolve(), args.size), sort_keys=True, indent=2))
