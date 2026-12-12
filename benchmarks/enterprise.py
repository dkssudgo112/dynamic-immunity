"""Offline enterprise regression and on-disk enforcement benchmark, using only temporary state."""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import statistics
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from dynamic_immunity.control import adapters, arena, node, policy, release, stream
from dynamic_immunity.control.model import require
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import hyper
from dynamic_immunity.outbox import Outbox
from dynamic_immunity.store import Store


def percentiles(values):
    ordered = sorted(values)
    return {"samples": len(ordered), "p50_us": round(statistics.median(ordered) / 1000, 2),
            "p95_us": round(ordered[int(len(values) * .95)] / 1000, 2),
            "p99_us": round(ordered[int(len(values) * .99)] / 1000, 2)}


def replay(seeds):
    results = [arena.evaluate(seed) for seed in range(seeds)]
    totals = {}
    for stage in ("baseline", "evolved"):
        rows = [v[stage] for v in results]
        counts = {k: sum(r[k] for r in rows) for k in
                  ("incidents", "detected", "contained", "normal", "interruptions", "downtime_seconds",
                   "data_preserved", "backup_preserved", "affected_systems")}
        counts.update({k: round(statistics.mean(r[k] for r in rows), 4)
                       for k in ("detected_rate", "contained_rate", "mean_affected_systems")})
        for k in ("detection", "response", "isolation"):
            values = [v for r in rows if (v := r[k + "_median_seconds"]) is not None]
            counts["median_of_seed_medians_" + k + "_seconds"] = statistics.median(values) if values else None
        totals[stage] = counts
    return {"source": "synthetic", "seeds": [0, seeds - 1], "episodes": sum(v["episodes"] for v in results),
            "domains": results[0]["domains"], "distinct_policies": len({v["policy_digest"] for v in results}),
            "per_seed_contained": [v["evolved"]["contained"] for v in results], **totals}


def field(root, stack, calls):
    """Real OpenSSH and on-disk SQLite. Virtual time advances only for soak and lease expiry."""
    keys, pins = {}, {}
    for role in release.ROLES:
        path = root / role
        subprocess.run([release.signing_tool(), "-q", "-t", "ed25519", "-N", "", "-C", "benchmark", "-f", path.as_posix()],
                       check=True, capture_output=True)
        keys[role] = path
        pins[role] = " ".join(path.with_suffix(".pub").read_text(encoding="ascii").split()[:2])
    now = int(time.time())
    def clock():
        return now
    trust = {"tenant": "lab", "canary": "pilot", "keys": pins}
    secrets_env = {"DI_LAB_ID": secrets.token_hex(32)}
    def site(name):
        settings = {**trust, "node": name, "identity_env": "DI_LAB_ID", "audience": name,
                    "targets": arena.TARGETS, "sources": {}}
        for fact in arena.WORK["workspace"][0]:
            domain = fact.split(".")[0]
            env = "DI_LAB_" + name.upper() + "_" + domain.upper()
            settings["sources"][domain] = {"format": "json", "domain": domain, "zone": domain, "key_env": env,
                                           "map": {"observed": fact}}
            secrets_env[env] = secrets.token_hex(32)
        store = Store(root / (name + ".db"))
        stack.callback(store.close)
        return node.Node(store, settings, clock)
    pilot, live = site("pilot"), site("production")
    stack.enter_context(patch.dict(os.environ, secrets_env))
    engine = Engine.open(root / "central")
    stack.callback(engine.store.close)
    outbox = Outbox(engine.home, {}, engine.store, clock=clock)
    training, external, probes = [arena.panel(["workspace"], group, 17) for group in ("train", "review", "trial")]
    start = time.perf_counter_ns()
    candidate = policy.learn("lab", training, arena.TARGETS, 1, learner=hyper.current(engine))
    validated = release.validate(candidate, external, trust, keys["validation"], now)
    ticket = release.request(validated, trust, outbox, now)
    require(outbox.decide(ticket, "approved", "synthetic-reviewer"))
    approved = release.approve(validated, trust, outbox, ticket, keys["approval"], now)
    pilot.install(release.publish(approved, trust, keys["publication"], now))
    pilot.probe(probes)
    now += 61
    pilot.probe(probes)
    proof = pilot.attest(keys["witness"])
    live.install(release.publish(approved, trust, keys["publication"], now, proof))
    rollout_ms = (time.perf_counter_ns() - start) / 1e6
    engine.store.close()
    # Separate subjects with identical patterns. No central process is involved after deployment.
    ingest, checks = [], []
    for i in range(100):
        start = time.perf_counter_ns()
        row = {"event": "observed", "time": now, "actor": f"user-{i}", "asset": f"host-{i}", "session": str(i)}
        batch = [adapters.seal(live.cfg, adapters.normalize(live.cfg, channel, row))
                 for channel in live.cfg["sources"]]
        stream.accept(live.store, live.cfg, batch, now)
        live.drain()
        ingest.append(time.perf_counter_ns() - start)
    guarded = node.Node(live.store, live.cfg, clock)
    for i in range(calls):
        op = {"target": "database.export", "actor": f"user-{(i // 2) % 100}" if i % 2 else "normal"}
        start = time.perf_counter_ns()
        answer = guarded.check(op)
        checks.append(time.perf_counter_ns() - start)
        require(answer["decision"] == ("deny" if i % 2 else "pass"), "unexpected local check")
    now += 121
    require(guarded.check({"target": "database.export", "actor": "user-0"})["decision"] == "pass")
    return {"runtime": platform.python_version(), "os": platform.system(), "arch": platform.machine(),
            "source": "temporary stores, synthetic data, one worker", "authors": candidate["authors"],
            "rollout_cpu_and_io_ms_excluding_virtual_soak": round(rollout_ms, 2),
            "three_events_to_lease": percentiles(ingest), "warm_local_decision": percentiles(checks),
            "unexpected_decisions": 0, "after_restart": True, "expiry_passed": True}


def run(seeds, calls):
    require(1 <= seeds <= 100 and 100 <= calls <= 100000)
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        return {"arena": replay(seeds), "enforcement": field(Path(directory), stack, calls)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=20)
    parser.add_argument("--calls", type=int, default=10000)
    args = parser.parse_args()
    print(json.dumps(run(args.seeds, args.calls), sort_keys=True, indent=2))
