"""An offline research campaign with an untouched GUIDE alert partition and no activation path."""

from __future__ import annotations

import heapq
import json
import sys
from pathlib import Path

from guide import database, require
from observations import load, source, stream

from dynamic_immunity import memory
from dynamic_immunity.immune import observer
from dynamic_immunity.immune import observer_model as model
from dynamic_immunity.immune import research_lab as lab

OUT = Path(__file__).resolve().parents[1] / "results/observations"
WHERE = """org%10=8 AND (org,alert) NOT IN (SELECT (org,alert) FROM evidence_Train)"""


def sample(root, name, size):
    rows = (r for r in load(root, name) if name == "dev" or r[0] % 5 in (1, 2))
    chosen = heapq.nsmallest(size, enumerate(rows), key=lambda pair: memory.fingerprint([name, pair[0]]))
    return [row for _, row in sorted(chosen)]


def first_plan():
    templates = json.loads((OUT / "proposals.json").read_bytes())
    return {
        "problem": "Can a reusable evidence measurement complement a service history in small cohorts?",
        "allocator": "def allocate(state):\n    score = state[0] * 10 + 180 * state[10]\n    if state[3] > 0:\n        score = score // 2\n    return [score, min(4, 2 + state[10])]",
        "tools": {
            "mix": "def observe(counts):\n    return [counts[2], min(255, 8 * counts[1] // max(1, counts[2]))]"
        },
        "finish": False,
        "experiments": [
            {**templates[1], "family": "time", "priority": 85},
            {**templates[0], "family": "shape", "priority": 78},
            {
                "name": "density",
                "family": "shape",
                "topic": "triage",
                "concepts": ["evidence", "diversity"],
                "hypothesis": "Service and network evidence density can identify otherwise rare events.",
                "tools": ["mix"],
                "code": "def observe(counts):\n    return [counts[25], counts[26], counts[7], counts[9]]",
                "priority": 76,
            },
        ],
    }


def launch(root):
    fit, dev = sample(root, "fit", 1800), sample(root, "dev", 700)
    baseline = model.fit(fit, model.ZERO)
    predictions = list(model.classify(dev, baseline))
    cut = model.choose_cut(predictions)
    study = {
        "parts": [fit, dev, None],
        "sizes": [len(fit), len(dev)],
        "phase": "queued",
        "trials": [],
        "baseline": {"model": baseline, "cut": cut, "dev": model.panels(predictions, cut)},
    }
    bank = lab.initial()
    lab.execute(study, bank, first_plan(), [])
    return study, bank


def results(study):
    return [(r["name"], r.get("gain"), r.get("units"), r.get("rejected")) for r in study["trials"]]


def second_plan():
    mixed = json.loads((OUT / "proposals.json").read_bytes())[2]
    return {
        "problem": "Can process evidence and recent concentration recover errors across two time horizons?",
        "allocator": None,
        "tools": {},
        "finish": True,
        "experiments": [
            {**mixed, "family": "joint", "priority": 95, "after": ["typed_evidence", "actor_context"]},
            {
                "name": "reuse",
                "topic": "context",
                "family": "composed",
                "priority": 72,
                "hypothesis": "Reuse the two best feature families with finer short-term actor timing.",
                "concepts": ["process", "history", "actor"],
                "tools": ["lib_6a2765242d15b27a", "lib_56bd838f4afeeed2"],
                "code": "def observe(counts):\n    return [counts[26],counts[27],counts[28],counts[30],counts[32],counts[34],counts[35],counts[36],counts[39],counts[43],counts[45],counts[48]]",
            },
            {
                "name": "process_support",
                "topic": "triage",
                "family": "shape",
                "priority": 76,
                "hypothesis": "Give more weight to training cases containing process evidence.",
                "concepts": ["process", "evidence"],
                "tools": ["lib_6a2765242d15b27a"],
                "code": "def observe(counts):\n    return [counts[35], counts[26], counts[28], counts[34], counts[36], counts[11], counts[14], counts[16], counts[24]]",
                "sample": "def sample(row):\n    if row[5] > 0:\n        return [2]\n    return [1]",
            },
        ],
    }


def freeze(root):
    study, bank = launch(root)
    lab.execute(study, bank, second_plan(), [])
    check = next(t for t in study["trials"] if t["name"] == study["selected"])
    require(
        study["phase"] == "frozen"
        and memory.fingerprint(observer._trial(study, check["job"])) == check["measurement"]
    )
    record = {
        "plans": study["rounds"],
        "selected": study["selected"],
        "seal": study["selection"],
        "policy_promotions": bank["promotions"],
        "units": study["spent"],
        "sizes": study["sizes"],
        "trials": [
            {k: r[k] for k in ("name", "gain", "units", "signature", "dev", "method", "rejected") if k in r}
            for r in study["trials"]
        ],
    }
    return record, study["baseline"], check


def assess(root, record, base, selected):
    db = database(root)
    rows = list(stream(source(db, "Test", WHERE)))
    db.close()
    before = list(model.classify(rows, base["model"]))
    after = list(model.classify(rows, selected["model"]))
    return {
        "frozen": memory.fingerprint(record),
        "cases": len(rows),
        "organizations": len({r[0] for r in rows}),
        "baseline": model.panels(before, base["cut"]),
        "winner": model.panels(after, selected["cut"]),
        "paired": model.gate(before, after, base["cut"], selected["cut"]),
    }


if __name__ == "__main__":
    root = Path(sys.argv[1])
    record, base, best = freeze(root)
    require(record == json.loads((OUT / "campaign_selection.json").read_bytes()))
    require(assess(root, record, base, best) == json.loads((OUT / "campaign_panel.json").read_bytes()))
    print("Research campaign reproduced.")
