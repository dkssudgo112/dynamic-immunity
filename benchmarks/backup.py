"""Time inventory processing of synthetic backup metadata. No storage, cryptography or network timings."""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import backup_store, inventory


def run(root, size, rounds):
    home = root / "state"
    observer = Engine(home, config=config.init_home(home))
    spec = {"id": "test", "kind": "restic", "max_age": 3600, "tag": "lab",
            "source": {"id": digest("fixture"), "repository": "unused", "password_env": "DI_PRODUCT_LAB"}}
    manifest = root / "inventory.json"
    manifest.write_bytes(canonical({"tenant": "lab", "catalogs": [spec]}))
    snapshots = []
    now = int(time.time())
    for generation in range(3):
        stamp = datetime.fromtimestamp(now - generation * 1800, timezone.utc).isoformat()
        for index in range(size):
            sid = digest([generation, index])
            snapshots.append({"id": sid, "short_id": sid[:8], "hostname": f"device-{index}",
                              "time": stamp, "paths": ["/volume"], "tags": ["lab"]})
    durations = []
    try:
        with patch.object(backup_store, "Repository") as fixture:
            repo = fixture.return_value.__enter__.return_value
            repo.identity = spec["source"]["id"]
            repo.list.return_value = snapshots
            for i in range(rounds + 1):
                start = time.perf_counter()
                report = inventory.reconcile(observer, manifest)
                durations.append(1000 * (time.perf_counter() - start))
                require(report["observing"] == size and report["backup_verified"] == 0)
                require(all(s["activity"]["new_records"] == int(i == 0) for s in report["systems"]))
            repo.list.return_value = [s for i, s in enumerate(snapshots) if i % size and i != 1]
            changed = inventory.reconcile(observer, manifest)
            require(changed["backup_regressed"] == changed["backup_missing"] == 1)
            repo.list.side_effect = OSError
            failed = inventory.reconcile(observer, manifest)
            require(failed["stages"] == {"catalog_error": size} and not failed["removed"])
            repo.list.side_effect = None
            repo.list.return_value = snapshots
            resumed = inventory.reconcile(observer, manifest)
            require(resumed["observing"] == size and not repo.read.called)
    finally:
        observer.store.close()
    return {"input": "synthetic metadata", "python": platform.python_version(), "assets": size,
            "snapshots": len(snapshots), "initial_ms": round(durations[0], 2), "rounds": rounds,
            "repeat_median_ms": round(statistics.median(durations[1:]), 2),
            "repeat_max_ms": round(max(durations[1:]), 2), "new_on_repeat": 0,
            "during_change": changed["stages"], "during_outage": failed["stages"],
            "after_reconnect": resumed["observing"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", default=4096, type=int)
    parser.add_argument("--rounds", default=5, type=int)
    args = parser.parse_args()
    require(2 <= args.size <= 4096 and 1 <= args.rounds <= 50)
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(run(Path(temp), args.size, args.rounds), sort_keys=True, indent=2))
