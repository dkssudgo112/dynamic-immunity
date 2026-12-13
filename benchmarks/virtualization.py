"""Measure read-only inventory, membership signing and refusal on partial snapshots without running a hypervisor."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from statistics import median
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import fleet, inventory, membership, virtualization


def measure(root, size, rounds):
    require(2 <= size <= 4096 and 1 <= rounds <= 20)
    data = [[str(uuid.UUID(int=i+1)), digest(["synthetic", i]), 1, 1] for i in range(size)]
    hook = {"node": "site", "channel": "local", "unix_group": "ops", "cert_sha256": "c"*64,
            "permissions": ["suspend"], "share_attempts": False}
    spec = {"id": "guests", "kind": "libvirt", "max_age": 60, "zone": "guests",
            "source": {"libvirt": "qemu:///system"}, "group_by": "domain_uuid",
            "roster": {"uri": "qemu:///system", "prefix": "", "hook": hook},
            "profiles": {"guest": {"domain": "virtualization", "signal": {"channel": "local",
                                    "map": {"suspend": "virtualization.configuration"}}}}}
    path = root/"inventory.json"
    path.write_bytes(canonical({"tenant": "office", "catalogs": [spec], "forward": "collector.json"}))
    draft = fleet.prepare(path, root/"collector.json", ["site=local"], ["site"])
    keys = [draft["identity_env"], *draft["channels"].values(), *draft["sites"]["site"].values(),
            *draft["guards"]["site"].values()]
    home = root/"observer"
    engine = Engine(home, config=config.init_home(home))
    try:
        with patch.dict(os.environ, {key: secrets.token_hex(32) for key in keys}), \
                patch.object(virtualization, "read", return_value=data) as reader:
            elapsed = []
            for i in range(rounds+1):
                data[i % size][2] = 3
                started = time.perf_counter_ns()
                result = inventory.reconcile(engine, path, require_gates=True)
                elapsed.append(round((time.perf_counter_ns()-started)/1e6, 3))
                require(result["guests"] == result["guards"][0]["eligible"] == size)
                require(result["guests_paused"] == min(size, i+1) and result["guests_checked"] == 0)
                require(result["stage"] == "attention")
            roster = home/"connections/roster-site.json"
            packet = membership.read(roster, membership.ROSTER, draft["guards"]["site"]["roster_env"],
                                     "office", "site", int(engine.clock()))
            require(len(packet["members"]) == size)
            length = roster.stat().st_size
            reader.return_value = [data[0], data[0]]
            error = inventory.reconcile(engine, path)
            require(error["total"] == size and not error["removed"] and not error["guards"][0]["eligible"])
            reader.return_value = data[1:]
            recovered = inventory.reconcile(engine, path)
            require(recovered["guests"] == size-1 and len(recovered["removed"]) == 1)
        return {"scope": "Synthetic UUIDs and state, disk SQLite and signed roster. Excludes libvirt and operation time.",
                "guests": size, "initial_ms": elapsed[0], "median_warm_ms": median(elapsed[1:]),
                "warm_rounds": rounds, "signed_bytes": length, "native_checks": result["guests_checked"],
                "eligible_during_invalid_snapshot": 0, "confirmed_removals_after_recovery": 1}
    finally:
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=4096)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(Path(tmp).resolve(), args.size, args.rounds), sort_keys=True, indent=2))
