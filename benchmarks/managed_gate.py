"""Cross-role contract coverage and local mTLS timing. Use PYTHONPATH=src:scripts and OpenSSH/OpenSSL."""
from __future__ import annotations

import argparse
import json
import os
import statistics
import tempfile
import time
from pathlib import Path

from managed_gate_lab import deployment

from dynamic_immunity.control.model import IMMUTABLE, RECOVERY, SIGNALS, TARGETS, require

ELIGIBLE = sorted(set(TARGETS) - set(IMMUTABLE + RECOVERY))
DOMAINS = sorted({t.partition(".")[0] for t in ELIGIBLE})
FACTS = {d: d + "." + SIGNALS[d][0] for d in DOMAINS}
SECOND = "recovery.change"


def panel(prefix):
    rows = []
    for fact in FACTS.values():
        for i in range(8):
            subject = prefix + str(len(rows))
            rows.append({"id": subject, "owner": subject, "time": 1000 + len(rows),
                         "facts": [fact, SECOND] if i < 4 else [[fact, SECOND][i % 2]],
                         "label": "incident" if i < 4 else "normal"})
    return rows


def measure(root, rounds):
    require(1 <= rounds <= 10)
    active = {key: key for key in DOMAINS}
    with deployment(root, roles=FACTS, active=active, peers=DOMAINS, sensor_fact=SECOND,
                    targets=ELIGIBLE, examples=panel) as trial:
        _, _, poll, app, gate, clock, _ = trial
        clients = {key: app(key, key) for key in DOMAINS}
        latencies = []
        def check(target, *, actor="operator", session="login"):
            start = time.perf_counter_ns()
            result = clients[target.partition(".")[0]].check(target, actor=actor, session=session)
            latencies.append((time.perf_counter_ns() - start) / 1e6)
            return result["decision"]

        for _ in range(rounds):
            for target in ELIGIBLE:
                require(check(target) == "pass")
        for domain in DOMAINS:
            peer = app("review", domain)
            record = {"event": "alert", "actor": "operator", "session": "login", "time": clock()}
            require(peer.signal(domain, record)["accepted"] == 1)
        for _ in range(rounds):
            for target in ELIGIBLE:
                require(check(target) == "deny")
        adjacent = 0
        for target in ELIGIBLE:
            if not target.startswith("host."):
                require(check(target, actor="other", session="another") == "pass")
                adjacent += 1
        for target in IMMUTABLE + RECOVERY:
            # This interface has no recovery signature or permission to bypass immutability.
            require(not clients["backup"].permits(target, actor="operator"))
        require(gate.refresh()["checked"] == len(DOMAINS))
        verified = poll()
        require(verified["stage"] == "connected" and verified["recent_gate_checks"] == len(DOMAINS))
        checked = sorted(t for entry in verified["systems"] for t in entry["gate"]["targets"])
        require(checked == ELIGIBLE)
        require(sum(r["gate"]["denied"] for r in verified["systems"]) == rounds * len(ELIGIBLE))
        return {"scope": "one local guard, real mTLS requests, synthetic product calls and evidence, simulated soak",
                "domains": len(DOMAINS), "targets": checked, "permitted": rounds * len(ELIGIBLE),
                "denied": rounds * len(ELIGIBLE), "unrelated_permitted": adjacent,
                "reserved_refused": len(IMMUTABLE + RECOVERY), "verified_members": verified["recent_gate_checks"],
                "latency": {"scope": "new TLS connection for each decision, in-memory site DB",
                            "count": len(latencies), "p50_ms": round(statistics.median(latencies), 3),
                            "p95_ms": round(sorted(latencies)[(95*len(latencies)+99)//100-1], 3),
                            "max_ms": round(max(latencies), 3)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", default=3, type=int)
    opts = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(Path(tmp).resolve(), opts.rounds), indent=2, sort_keys=True))
