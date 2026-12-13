"""Offline reproduction of the code-authoring experiments. No model, keys, traffic or site database."""
from __future__ import annotations

import argparse
import itertools
import json
import random
from pathlib import Path

from dynamic_immunity.immune import evolution, hyper, induction, methods
from dynamic_immunity.rules import Rule
from strategy_search import event, sparse_exam

LINEAGE = Path(__file__).parent / "results" / "agent-lineage.json"


def archive():
    record = json.loads(LINEAGE.read_text(encoding="utf-8"))
    parent = {k: "".join(v) for k, v in record["earlier"].items()}
    control = {k: "".join(v) for k, v in record["control_child"].items()}
    # Replay the exact historical winner. New installations can ship a newer learner.
    frozen = json.loads(LINEAGE.with_name("agent-cli-lineage.json").read_bytes())["previous"]
    champion = {k: "".join(frozen[k]) for k in hyper.NAMES}
    for agent, expected in zip((control, champion), record["rounds"][-1]["children"]):
        if hyper.identifier(agent) != expected["child"]:
            raise ValueError("the stored program does not match its evaluation")
        for panel in ("selection", "audit"):
            if hyper.grade(agent["learn"], hyper.deck(panel, 3)).row() != expected[panel]:
                raise ValueError("the independent measurements changed")
    return {"prior": parent, "control_child": control, "published_child": champion}


def crosscheck(agents):
    totals = {}
    for label, agent in agents.items():
        count = misses = hits = harm = steps = errors = 0
        for seed in range(30):
            panel = hyper.deck("holdback-v1", seed)
            score = hyper.grade(agent["learn"], panel)
            count += sum(not y for f, _, rows in panel if f != "conflict" for _, y in rows)
            hits += len(score.hits)
            misses += sum(score.misses)
            harm += score.harm
            steps += score.steps
            errors += score.invalid
        totals[label] = dict(hits=hits, misses=misses, normal=count, harm=harm, steps=steps, invalid=errors)
    return totals


def matrix(seed, size, dimensions):
    """A separate HTTP workflow with categorical values and a matching condition across columns."""
    rng = random.Random(seed + 10000)
    categories = ["north", "south", "east", "west", "central", "remote"][:size]
    keys = rng.sample(["department", "office", "view", "group", "schedule", "service"], dimensions)
    def render(values, n):
        pairs = [key + "=" + val for key, val in zip(keys, values)] + [f"page={n}"]
        rng.shuffle(pairs)
        return event("GET /subscriptions?" + "&".join(pairs)).view
    positive, normal = [], []
    for label in categories:
        for _ in range(3):
            positive.append(render([label] * dimensions, len(positive)))
        for i in range(dimensions):
            contrast = [label] * dimensions
            contrast[i] = "general"
            normal.append(render(contrast, len(normal) + 50))
    rng.shuffle(positive)
    rng.shuffle(normal)
    normal.append(render(["general"] * dimensions, 98))
    grid = [(render(v, i + 100), len(set(v)) == 1 and v[0] != "general")
            for i, v in enumerate(itertools.product([*categories, "general"], repeat=dimensions))]
    return evolution.Case("server", "/subscriptions", positive, normal, [], "subscriptions"), grid


def evaluate_matrix(options):
    totals = {name: dict(solved=0, covered=0, normal=0, errors=0, missed=0) for name in options}
    for seed, size, width in itertools.product(range(10), (4, 5, 6), (2, 3)):
        case, exam = matrix(seed, size, width)
        for name, kwargs in options.items():
            data, _ = evolution.evaluate(case, [], policy=induction.OPERATORS, **kwargs)
            result = totals[name]
            rule = Rule.from_dict(dict(data, id="test")) if data else None
            solved = True
            for view, expected in exam:
                matched = bool(rule and rule.matches(view))
                solved &= matched == expected
                result["normal"] += not expected
                result["covered"] += matched and expected
                result["missed"] += not matched and expected
                result["errors"] += matched and not expected
            result["solved"] += solved
    return totals


def compare():
    agents = archive()
    method = {}
    trajectory = []
    for n in range(1, 7):
        method, report = methods.advance(method, n, [], {}, 0)
        trajectory.append({k: report[k] for k in ("active", "solved", "result", "before", "after")})
    options = {"prior_release": {}, "additional_local": {"program": method["active"]}}
    agent = agents["published_child"]
    learner = (hyper.identifier(agent), hyper.Program(agent["learn"], "learn"))
    options["full"] = {"program": method["active"], "learner": learner}
    return {"code_recheck": crosscheck(agents), "categorical_tasks": 60, "categorical": evaluate_matrix(options),
            "method_trajectory": trajectory,
            "sparse": [sparse_exam("+".join(induction.OPERATORS), seeds, normals, start, additions=options)
                       for seeds, start in ((500, 900000), (1000, 4026100), (1000, 8723010), (1500, 11831920))
                       for normals in (12, 40)]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    rendered = json.dumps(compare(), sort_keys=True, indent=2)
    if args.json:
        args.json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
