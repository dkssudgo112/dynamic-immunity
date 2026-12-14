"""Re-run the service offline. With --data also recompute external results from pinned corpora."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from guide import HASH, require

from dynamic_immunity import memory
from dynamic_immunity.immune import meaning
from dynamic_immunity.immune.program import Program

BASE = Path(__file__).resolve().parents[1]
HERE = BASE / "results/reasoning"
sys.path.insert(0, str(BASE))
from workflow_service import run  # noqa: E402


def read(name):
    return json.loads((HERE / (name + ".json")).read_bytes())


def study():
    result = read("business")
    history = result["history"]
    turns = history["turns"]
    require(result["counts"] == {"fit": 3483, "dev": 1109, "test": 1198})
    require(len(turns) == 4 and history["checkpoint"] == memory.fingerprint(turns[:3]))
    require(
        history["frozen"]
        == memory.fingerprint({k: v for k, v in history.items() if k not in ("frozen", "independent")})
    )
    require(history["selected"] == meaning.select(history) and history["selected"] not in meaning.STATIC)
    require(len(history["grounding"]["observations"]) == 2)
    for turn in turns[1:]:
        Program(turn["code"], "encode").run([3, 9, 1], [0, 23, 1], fuel=meaning.FUEL)
    score = history["independent"]
    require(score["supported"])
    results = [*score["baselines"], score["selected"]]
    require([r["correct"] for r in results] == [960, 1150, 1175])
    for r in results:
        require(sum(a for a, b in r["by_goal"].values()) == r["correct"])
        require(sum(b for a, b in r["by_goal"].values()) == r["n"] == 1198)
    return result


def replay_business(directory):
    from business import prefixes

    result = study()
    splits = {p: [] for p in meaning.PARTS}
    for part, row in prefixes(directory / "bpi.xes.gz"):
        splits[part].append(row)
    data = meaning.dataset(**splits, facts=meaning.read(BASE / "external/bpi_facts.jsonl"), share=True)
    require(memory.fingerprint(data) == result["study"])
    h = result["history"]
    state = {
        "baseline": [meaning.grade(meaning.train(data["fit"], code), data["dev"]) for code in meaning.STATIC],
        "turns": [],
    }
    for i, turn in enumerate(h["turns"]):
        answer = {k: turn[k] for k in ("question", "queries", "concepts", "code") if k in turn}
        measured = meaning.round_result(data, state, json.dumps(answer))
        require(memory.fingerprint(measured) == memory.fingerprint(turn))
        state["turns"].append(measured)
        if i == 2:
            require(meaning.grounding(data, state) == h["grounding"])
    state["selected"] = meaning.select(state)
    require(state["baseline"] == h["baseline"] and state["selected"] == h["selected"])
    require(meaning.assess(data, state) == h["independent"])


def check():
    study()
    associations, triage = read("guide"), read("triage")
    require(associations["dataset_sha256"] == triage["sha256"] == HASH)
    held = associations["folds"]["Test"]
    require(held["alerts"] == triage["counts"]["test"] == 158417)
    require(triage["counts"]["fit"] + triage["counts"]["dev"] == associations["folds"]["Train"]["alerts"])
    require(associations["results"]["five_minutes"]["multiday_incidents"] == 0)
    for values in associations["results"].values():
        require(
            0 <= values["multiday_incidents"] <= associations["reachable_multiday"] <= held["multiday_detectors"]
        )
        require(values["multiday_same"] <= values["same"] and values["multiday_different"] <= values["different"])
    for group, n in (("all", held["alerts"]), ("first_per_incident", held["cases"]), ("unseen_detector", 17539)):
        scores = triage["panels"][group]
        require(all(sum(r.values()) == n for r in scores.values()))
        require(len({r["tp"] + r["fn"] for r in scores.values()}) == 1)
        require(triage["auc"][group]["same_threshold"] == triage["auc"][group]["history"])
    require(run() == read("service"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path)
    parser.add_argument("--business-only", action="store_true")
    args = parser.parse_args()
    check()
    if args.data:
        replay_business(args.data)
        if not args.business_only:
            import association
            import guide
            import triage

            guide.prepare(args.data)
            require(association.run(args.data, guide.collapse(args.data)) == read("guide"))
            require(triage.run(args.data) == read("triage"))
    print("Workflow, incident and correction checks passed.")
