"""Offline decision and work comparisons for one installed learner. Run identically against each release."""
from __future__ import annotations

import argparse
import json

from field_evolution import evaluate_matrix
from strategy_search import sparse_exam

from dynamic_immunity.control import arena
from dynamic_immunity.immune import evolution, hyper, induction


def measure(quick=False, *, source=None):
    if source is None:
        source = hyper.bootstrap()["champion"]["learn"]
    learner = (evolution.digest(source)[:16], hyper.Program(source, "learn"))
    scores = []
    for seed in range(32):
        grade = hyper.grade(source, hyper.deck("replay", seed))
        scores.append(grade)
    panels = {"phase": "replay", "decks": len(scores), "hits": sum(len(s.hits) for s in scores),
              "misses": sum(sum(s.misses) for s in scores), "harm": sum(s.harm for s in scores),
              "invalid": sum(s.invalid for s in scores), "steps": sum(s.steps for s in scores),
              "decisions": evolution.digest([sorted(s.hits) for s in scores])}
    decisions = []
    runs = [arena.evaluate(seed=i, learner=learner, decisions=decisions)["evolved"] for i in range(20)]
    enterprise = {"seeds": len(runs), "metrics": evolution.digest(runs), "decisions": evolution.digest(decisions)}
    for field in ("incidents", "detected", "contained", "normal", "interruptions"):
        enterprise[field] = sum(r[field] for r in runs)
    methods = {"installed": {"learner": learner}}
    categorical = evaluate_matrix(methods)["installed"]
    # The development range exposed a false positive. The two evaluation ranges use disjoint later seeds.
    ranges = [("development", 94098210, 12, 200), ("evaluation", 101031300, 12, 3000),
              ("evaluation", 102843200, 40, 3000)]
    sparse = []
    for purpose, start, normals, size in ranges:
        decisions = []
        check = sparse_exam("+".join(induction.OPERATORS), min(32, size) if quick else size, normals, start,
                            additions=methods, decisions=decisions)
        sparse.append({"purpose": purpose, "start": start, "tasks": check["seeds"], "normals": normals,
                       "decisions": evolution.digest(decisions),
                       **check["results"]["installed"]})
    return {"source": "synthetic, fixed learner and current context validation, no traffic or model calls",
            "learner": learner[0], "classroom": panels, "enterprise": enterprise, "categorical": categorical,
            "sparse": sparse}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="smoke test with shorter sparse samples")
    print(json.dumps(measure(parser.parse_args().quick), indent=2, sort_keys=True))
