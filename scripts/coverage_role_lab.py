"""Two generations of role-wide enrollment, schema drift and recovery using only synthetic examples."""
from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from contextlib import closing
from pathlib import Path

from dynamic_immunity import config
from dynamic_immunity.control import arena, service
from dynamic_immunity.control.model import canonical, digest, require
from dynamic_immunity.demo.onboarding import panel
from dynamic_immunity.engine import Engine
from dynamic_immunity.onboarding import coverage, inventory, scope, trial
from dynamic_immunity.store import Store


def exercise(root, provider="local", model=""):
    base = root/"bundle"
    roster = root/"reference.json"
    roster.write_bytes(canonical({"kind": "records", "key": "/id", "role": "/role",
                                  "incarnation": "/created", "file": "assets.csv"}))
    draft = scope.configure(argparse.Namespace(tenant="lab", group="office", directory=base, roster=roster,
        role=["reports=service"], require=[], learn=True, exports=True, catalog=None))
    require(not draft["active"])
    home = root/"observer"
    now = int(time.time())
    settings = config.init_home(home)
    if provider != "local":
        require(provider in ("openai", "anthropic") and model)
        settings["defender"]["models"] = {provider: model}
    with closing(Store(home/"immunity.db")) as store:
        engine = Engine(home, config=settings, store=store, clock=lambda: now)
        if provider != "local":
            from dynamic_immunity.defender.experiments import attach
            attach(engine)
        members = ["branch-a", "branch-b", "branch-c"]
        manifest = base/"inventory.json"

        def sample(tag, generation):
            return panel(tag, generation, start=now-120, schema_change=True)

        def files(count, generation):
            for alias in members[:count]:
                rows = sample(alias, generation)
                (base/"audit"/(alias+".json")).write_bytes(canonical([row["event"] for row in rows]))

        def review(generation):
            (base/"reviewed/reports.json").write_bytes(canonical(sample("train", generation)))

        def poll():
            report = inventory.reconcile(engine, manifest, provider=provider, scope=base/"scope.json")
            require(not report["recent_gate_checks"], "an audit file cannot prove a gate")
            require(all(item["auto_enrolled"] for item in report["systems"]))
            return report

        def assess(report, revision):
            designs = [item["design"] for item in report["systems"]]
            require({d["author"] for d in designs} == {provider} and {d["mode"] for d in designs} == {"observe"})
            require(len({d["directory"] for d in designs}) == 1 and {d["revision"] for d in designs} == {revision})
            path, = (home/designs[0]["directory"]/"exchange").glob("*/candidate.json")
            result = service.read(path)
            require(trial.good(result["holdout"]))
            validation = arena.replay_adapter(result["policy"], sample("independent", revision))
            require(trial.good(validation))
            return {"connected_exports": len(designs), "calls": sum(d["model_calls"] for d in designs),
                    "author": provider, "revision": revision, "adapter": digest(result["policy"]["mapping"]),
                    "holdout": result["holdout"], "independent": validation}

        (base/"assets.csv").write_text("id,role,created\n"+"".join(f"{key},reports,one\n" for key in members))
        review(1)
        files(2, 1)
        initial = poll()
        require(initial["coverage"]["gaps"] == {"missing_export": 1}, "first enrollment failed")
        first = assess(initial, 1)
        files(3, 1)
        joined = poll()
        require(joined["stage"] == "connected" and joined["coverage"]["recovered"] == 1)
        require(all(item["design"]["model_calls"] == 0 for item in joined["systems"]))
        files(3, 2)
        changed = poll()
        require(changed["coverage"]["gaps"] == {"schema_drift": 3} and changed["coverage"]["regressed"] == 3)
        require(all(item["design"]["model_calls"] == 0 for item in changed["systems"]))
        review(2)
        corrected = poll()
        require(corrected["coverage"]["observe_only"] == corrected["coverage"]["recovered"] == 3)
        second = assess(corrected, 2)
        require(first["adapter"] != second["adapter"])
        require(all(item["design"]["model_calls"] == 0 for item in poll()["systems"]))
        require(not coverage.status(engine, gaps=True)["assets"])
        summary = coverage.status(engine)["summary"]
        require(not summary["checked"] and not summary["confirmed_operations"])
        require(store.get("adapter_calls", {}).get("calls", 0) == first["calls"]+second["calls"])
        return {"scope": "Isolated SQLite observer, three synthetic exports, independent labels, no site or deployment",
                "model": model or None, "first_missing": 1, "reused_for_new_member": True,
                "schema_changes_reported": changed["coverage"]["regressed"], "live_gate_claims": summary["checked"],
                "recovered_after_review": corrected["coverage"]["recovered"], "unreviewed_model_calls": 0,
                "repeated_calls_after_recovery": 0, "generations": [first, second]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("local", "openai", "anthropic"), default="local")
    parser.add_argument("--model", default="")
    opts = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(exercise(Path(folder).resolve(), opts.provider, opts.model), sort_keys=True, indent=2))
