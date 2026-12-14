"""Run one budgeted external study from a local checkout. Never publishes a policy."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from dynamic_immunity import memory
from dynamic_immunity.defender.loop import Defender
from dynamic_immunity.engine import Engine
from dynamic_immunity.immune import benchmarks

ROOT = Path(__file__).resolve().parents[2]


def evaluate(python, surface, root, study=None):
    """Only the trusted parent has the installation and the model route."""
    with TemporaryDirectory() as tmp:
        env = {"HOME": tmp, "TMPDIR": tmp, "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
               "PATH": os.defpath, "PYTHONPATH": str(ROOT / "src")}
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        command = [python, ROOT / "benchmarks/external/transfer.py", surface, root.resolve()]
        if study is not None:
            frozen = Path(tmp) / "study.json"
            frozen.write_text(json.dumps(study), encoding="utf-8")
            command.extend(["--study", frozen])
        process = subprocess.run(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1800)
        if process.returncode or len(process.stdout) > 65536:
            raise ValueError("isolated evaluator failed, check the checkout, hashes and dependencies")
        return json.loads(process.stdout)


def run(engine, surface, development, holdout, python):
    basis = evaluate(python, surface, development)
    benchmarks.validate(basis)
    if basis["surface"] != surface:
        raise ValueError("unexpected scorecard")
    first = benchmarks.ingest(engine, basis)["id"]
    defender = Defender(engine)
    keys = [first]
    # Both algorithms must be frozen before either has access to independent measurements.
    for attempt in range(2):
        key = keys[-1]
        row = engine.store._all("SELECT state FROM benchmark_studies WHERE id=?", (key,))[0]
        if row["state"] in ("queued", "writing"):
            result = defender.invent(manual=True, study_id=key)
            if result.get("state") != "proposed":
                return {"paused": result.get("skipped", result.get("state")), "id": key}
        study = benchmarks.report(engine, key)
        choices = benchmarks.verify(study)
        if attempt:
            break
        revision = dict(basis, revision={"parent": key,
                                       "indices": [publication_index(surface, name) for name in choices]})
        child = memory.fingerprint(revision)
        if not engine.store._all("SELECT 1 FROM benchmark_studies WHERE id=?", (child,)):
            break
        keys.append(child)
    observations = {}
    for key in keys:
        study = benchmarks.report(engine, key)
        row = engine.store._all("SELECT state FROM benchmark_studies WHERE id=?", (key,))[0]
        if row["state"] == "proposed":
            panel = evaluate(python, surface, holdout, study)
            benchmarks.observe(engine, key, panel)
        observations[key] = benchmarks.results(engine, key)
    return {"observations": observations, "published": False}


def publication_index(surface, name):
    from dynamic_immunity.innate.publication import names
    return names(surface).index(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("surface", choices=("web", "agent"))
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--development", type=Path, required=True)
    parser.add_argument("--holdout", type=Path, required=True)
    parser.add_argument("--evaluator-python", type=Path, required=True)
    args = parser.parse_args()
    if not (args.home / "config.json").is_file():
        parser.error("select an initialized research home")
    engine = Engine.open(args.home)
    try:
        outcome = run(engine, args.surface, args.development, args.holdout, args.evaluator_python.absolute())
        print(json.dumps(outcome, indent=2))
        return int("paused" in outcome)
    except (ValueError, KeyError, OSError, TypeError, RecursionError, subprocess.TimeoutExpired):
        print("Research stopped. Inspect the local queue and evaluator inputs.", file=sys.stderr)
        return 2
    finally:
        engine.store.close()


if __name__ == "__main__":
    sys.exit(main())
