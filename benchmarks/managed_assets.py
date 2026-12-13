"""Measure directory joins and authenticated delivery across all configured domains using synthetic OTLP."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import statistics
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control import service
from dynamic_immunity.control.model import SIGNALS, canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import fleet, inventory
from dynamic_immunity.store import Store


def run(root, count, rounds):
    domains = list(SIGNALS)
    require(len(domains) <= count <= 4096 and 1 <= rounds <= 25)
    profiles = {d: {"domain": d, "signal": {"channel": d, "map": {"review": d + "." + SIGNALS[d][0]}}}
                for d in domains}
    roster = [{"class": domains[i % len(domains)], "id": str(i)} for i in range(count)]
    stamp = str(time.time_ns())
    events = [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "application"}},
              {"key": "service.instance.id", "value": {"stringValue": member["id"]}}]},
              "scopeLogs": [{"logRecords": [{"eventName": "review", "timeUnixNano": stamp}]}]} for member in roster]
    catalog = {"kind": "fleet", "id": "managed", "zone": "operations", "profiles": profiles,
               "source": {"file": "feed.json"}, "format": "otlp", "group_by": "service.instance.id",
               "roster": {"kind": "records", "file": "roster.json", "key": "/id", "role": "/class"}}
    path = root / "inventory.json"
    path.write_bytes(canonical({"tenant": "lab", "catalogs": [catalog], "forward": "collector.json"}))
    (root / "roster.json").write_bytes(canonical(roster))
    (root / "feed.json").write_bytes(canonical({"resourceLogs": events}))
    plan = fleet.prepare(path, root / "collector.json", ["site=" + ",".join(domains)])
    env = [plan["identity_env"], *plan["channels"].values(), *plan["sites"]["site"].values()]
    home = root / "observer"
    engine = Engine(home, config=config.init_home(home))
    try:
        with patch.dict(os.environ, {k: secrets.token_hex(32) for k in env}):
            measurements = []
            for i in range(rounds+1):
                start = time.perf_counter()
                result = inventory.reconcile(engine, path)
                measurements.append(round((time.perf_counter()-start)*1000, 2))
                require(result["observing"] == result["total"] == count and result["stage"] == "connected")
                require({r["domain"] for r in result["systems"]} == set(domains))
                require(sum(r["emitted"] for r in result["systems"]) == (count if not i else 0))
                require(sum(r["site_emitted"]["site"] for r in result["systems"]) == (count if not i else 0))
            pins = service.read(root / "collector.json")
            for receiver, filename in ((pins, "central"), (pins["fleet_sites"]["site"], "site-site")):
                receiver["spool"] = str(home / "connections" / (filename + ".jsonl"))
                store = Store(":memory:")
                try:
                    total = 0
                    for _ in range(1 + (count+255)//256):
                        receipt = service.spool(store, receiver, time.time())
                        require(not receipt["duplicates"] and not receipt["rejected"])
                        total += receipt["accepted"]
                    require(total == count)
                finally:
                    store.close()
            (root / "roster.json").write_bytes(canonical(roster + [roster[-1]]))
            failed = inventory.reconcile(engine, path)
            require(failed["attention"] == count and not failed["removed"])
            return {"scope": "synthetic local directory and OTLP snapshot, SQLite, no product or model calls",
                    "members": count, "domains": len(domains), "initial_ms": measurements[0],
                    "warm_rounds": rounds, "median_warm_ms": statistics.median(measurements[1:]),
                    "verified_central": count, "verified_site": count, "repeat_deliveries": 0,
                    "retired_from_invalid_snapshot": 0, "gate_checks": result["recent_gate_checks"]}
    finally:
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", type=int, default=4096)
    parser.add_argument("--rounds", type=int, default=5)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(run(Path(folder), options.size, options.rounds), indent=2, sort_keys=True))
