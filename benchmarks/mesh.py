"""Measure inventory, signing and private Envoy config publication for a synthetic Ansible directory."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
import time
from pathlib import Path
from statistics import median
from unittest.mock import patch

from dynamic_immunity import config
from dynamic_immunity.control.model import canonical, require
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import inventory, mesh, mesh_routes


def measure(root, size=1024, rounds=5):
    require(2 <= size <= mesh_routes.MAX_ROUTES and 1 <= rounds <= 25)
    output = root/"private"
    roster = {"kind": "ansible", "file": "hosts.json", "group": "managed"}
    (root/"roster.json").write_bytes(canonical(roster))
    rule = {"listen": "127.0.0.1", "port": 8443,
            "channels": {"portal": {"suffix": "backend.example.invalid", "port": 443, "loopback": False},
                         "sql": {"socket_dir": "/run/approved"}}}
    (root/"scope.json").write_bytes(canonical(rule))
    args = argparse.Namespace(tenant="lab", group="systems", directory=output, roster=root/"roster.json",
                              namespace=None, api=None, ca=None, key_env=None, role_label=mesh.LABEL,
                              role=["frontend=portal:http", "storage=sql:tcp"], node="office", zone="services",
                              proxy_cert=None, service_suffix="apps.example.invalid", clients="staff.example.invalid",
                              origin="https://site.example.invalid:9444", tls_dir="/private/tls",
                              discovery=root/"scope.json", share_attempts=False)
    with patch.object(mesh.virtualization, "fingerprint", return_value="a"*64):
        result = mesh.prepare(args)
    keys = [result["identity_env"], *result["guards"]["office"].values(), *result["channels"].values(),
            *result["sites"]["office"].values()]
    apps = [f"service-{i}" for i in range(size)]
    hosts = {"_meta": {"hostvars": {apps[0]: {"ansible_host": "excluded.invalid"}}},
             "managed": {"children": ["frontend", "storage"]},
             "frontend": {"hosts": apps[::2]}, "storage": {"hosts": apps[1::2]}}
    home = root/"observer"
    engine = Engine(home, config=config.init_home(home))
    directory = home/"connections/envoy-systems"
    try:
        with patch.dict(os.environ, {k: secrets.token_hex(32) for k in keys}):
            def refresh():
                (output/"hosts.json").write_bytes(canonical(hosts))
                start = time.perf_counter_ns()
                report = inventory.reconcile(engine, output/"inventory.json", require_gates=True)
                return report, round((time.perf_counter_ns()-start)/1e6, 3)
            first, cold = refresh()
            require(first["mesh_published"] == size and first["recent_gate_checks"] == 0)
            require(first["stage"] == "attention", "publication cannot count as live coverage")
            files = [directory/"lds.json", directory/"cds.json"]
            initial = [f.stat().st_mtime_ns for f in files]
            length = sum(f.stat().st_size for f in files)
            require(not any(b"excluded.invalid" in f.read_bytes() for f in files))
            warm = []
            for _ in range(rounds):
                current, duration = refresh()
                require(current["mesh_published"] == size and [f.stat().st_mtime_ns for f in files] == initial)
                warm.append(duration)
            hosts["storage"]["hosts"].append(apps[0])
            conflict, update = refresh()
            require(conflict["mesh_published"] == size-1 and conflict["catalogs"][0]["fleet"]["conflicts"] == 1)
            hosts["managed"]["children"].append("managed")
            stale, _ = refresh()
            require(stale["mesh_published"] == stale["guards"][0]["eligible"] == 0)
            require(stale["total"] == size and not stale["removed"])
            return {"scope": "Generated ansible-inventory JSON, disk SQLite, signed roster and xDS file publication. "
                             "Excludes Envoy configuration loading, network traffic and request time.",
                    "members": size, "cold_ms": cold, "warm_rounds": rounds, "median_warm_ms": median(warm),
                    "xds_bytes": length, "unchanged_files_rewritten": 0, "role_conflict_update_ms": update,
                    "published_after_conflict": size-1, "eligible_during_bad_directory": 0,
                    "retained_during_bad_directory": size, "real_checks": 0}
    finally:
        engine.store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--size", type=int, default=1024)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(Path(tmp).resolve(), args.size, args.rounds), indent=2, sort_keys=True))
