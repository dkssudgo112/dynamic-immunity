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


def evaluate(python, surface, root, study=None, *, signals=False, web=False):
    """Only the trusted parent has the installation and the model route."""
    with TemporaryDirectory() as tmp:
        env = {"HOME": tmp, "TMPDIR": tmp, "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
               "PATH": os.defpath, "PYTHONPATH": str(ROOT / "src")}
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        scorer = "features.py" if signals else "transfer.py"
        if web:
            command = [python, ROOT / "benchmarks/external/web_study.py", root.resolve()]
        else:
            command = [python, ROOT / "benchmarks/external" / scorer, surface, root.resolve()]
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


def discover(engine, surface, root, python):
    """Resume the last durable handoff. One assessment, at most two authorized turns."""
    from dynamic_immunity.immune import discovery
    card = evaluate(python, surface, root, signals=True)
    discovery.validate_card(card)
    if card["surface"] != surface:
        raise ValueError("unexpected development panel")
    key = discovery.ingest(engine, card)
    defender = Defender(engine)
    for _ in range(discovery.ROUNDS * 2 + 2):
        state = discovery.report(engine, key)
        phase = state["phase"]
        if phase == "queued":
            response = defender.invent(manual=True, study_id=key, signals=True)
            if response.get("phase") != "grading":
                return {"id": key, "paused": response.get("skipped", "writer unavailable")}
        elif phase == "grading":
            discovery.grade(engine, key, evaluate(python, surface, root, state, signals=True))
        elif phase == "frozen":
            discovery.observe(engine, key, evaluate(python, surface, root, state, signals=True))
        else:
            return {"id": key, "phase": phase, "findings": state["data"].get("findings", {}), "published": False}
    raise ValueError("unexpected research phase")


def representations(engine, directory, python):
    """Run or resume the web learner. No untrusted HTTP text is passed to the parent process."""
    from dynamic_immunity.immune import web_research as research
    card = evaluate(python, "web", directory, web=True)
    key = research.register(engine, card)
    defender = Defender(engine)
    for _ in range(research.ROUNDS * 2 + 2):
        state = research.report(engine, key)
        if state["phase"] == "queued":
            result = defender.invent(manual=True, web=True, study_id=key)
            if result.get("phase") != "grading":
                return {"id": key, "paused": result.get("skipped", "research paused")}
        elif state["phase"] in ("grading", "frozen"):
            rows = evaluate(python, "web", directory, state, web=True)
            research.observe(engine, key, rows)
        else:
            return {"id": key, "phase": state["phase"], "published": False,
                    "findings": state["data"].get("findings", {})}
    raise ValueError("unexpected study phase")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("surface", choices=("web", "agent"))
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--development", type=Path)
    parser.add_argument("--holdout", type=Path)
    parser.add_argument("--discover", type=Path, metavar="ROOT", help="author new features using pinned local data")
    parser.add_argument("--representations", type=Path, metavar="CACHE",
                        help="author encodings and analysis methods using the local web corpus")
    parser.add_argument("--evaluator-python", type=Path, required=True)
    args = parser.parse_args()
    if args.representations and (args.surface != "web" or args.discover or args.development or args.holdout):
        parser.error("use web --representations CACHE on its own")
    if args.discover and (args.development or args.holdout):
        parser.error("use a single data root with --discover")
    if not (args.discover or args.representations) and not (args.development and args.holdout):
        parser.error("provide --development and --holdout or use --discover ROOT")
    if not (args.home / "config.json").is_file():
        parser.error("select an initialized research home")
    engine = Engine.open(args.home)
    try:
        if args.representations:
            outcome = representations(engine, args.representations, args.evaluator_python.absolute())
        elif args.discover:
            outcome = discover(engine, args.surface, args.discover, args.evaluator_python.absolute())
        else:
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
