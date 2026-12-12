"""Reproducible policy-selection ablations. All inputs are fictitious business rules.

Optional --openai runs only the normal header planner. No request data, policy,
logs, file contents, or API responses are sent to or read from other projects.
"""
from __future__ import annotations

import argparse
import copy
import itertools
import json
import os
import random
from pathlib import Path
from typing import Any

from dynamic_immunity.defender.providers import OpenAICompatible
from dynamic_immunity.immune import evolution, normal_check
from dynamic_immunity.immune.verify import example_view
from dynamic_immunity.rules import Rule

NAMES = ("edition", "format", "group", "mode", "region", "scope")


def business_case(seed: int, width: int, *, route: str, ambiguous: bool = False):
    required = set(random.Random(seed).sample(NAMES, width))

    def view(enabled, batch):
        args = [name + "=" + ("full" if name in enabled else "limited") for name in NAMES]
        return example_view("server", "GET " + route + "?" + "&".join(args) + f"&batch={batch}")[1]

    deny = [view(NAMES, n) for n in range(3)]
    allow = [view(set(NAMES) - {key}, 10 + i) for i, key in enumerate(sorted(required))]
    allow += [view([], 20), view(NAMES if ambiguous else [], 21)]
    case = evolution.Case("server", route, deny, allow, [], "synthetic")
    # The separate evaluation grid does not enter candidate construction, ranking or memory.
    exam = []
    for i, bits in enumerate(itertools.product((False, True), repeat=len(NAMES))):
        enabled = {key for key, bit in zip(NAMES, bits) if bit}
        exam.append((view(enabled, 100 + i), required <= enabled))
    return case, exam


def confounder(seeds: int) -> dict[str, Any]:
    """A staff-only training batch. Who ran a report is irrelevant to the expected outcome."""
    results = {}
    for mode in ("pick_first", "abstain", "matched_unpruned", "matched_normal"):
        totals = dict(abstained=0, false_positives=0, missed=0, normal=0, denies=0)
        for seed in range(seeds):
            case, exam = business_case(seed, 2, route="/reports")
            for v in case.deny:
                v["args"].append("cohort=staff")
            for v in case.allow:
                v["args"].append("cohort=other")
            if mode.startswith("matched"):
                # Independent counterexamples: same normal task with the staff flag.
                matched = copy.deepcopy(case.allow[:2])
                for v in matched:
                    v["args"][-1] = "cohort=staff"
                case.allow[-1:-1] = matched
            data, receipt = evolution.evaluate(case, [], abstain=mode != "pick_first",
                                                strategy="unpruned" if mode == "matched_unpruned" else "contrast4")
            totals["abstained"] += receipt["result"] == "ambiguous"
            rule = Rule.from_dict(dict(data, id="test")) if data else None
            for cohort in ("staff", "other"):
                for view, expected in exam:
                    other = dict(view, args=view["args"] + ["cohort=" + cohort])
                    match = bool(rule and rule.matches(other))
                    totals["normal" if not expected else "denies"] += 1
                    totals["false_positives"] += match and not expected
                    totals["missed"] += expected and not match
        results[mode] = totals
    return results


def compare(seeds: int = 20) -> dict[str, Any]:
    experiments = {}
    for mode, strategy, budget, reuse in (
        ("single", "single", 24, False), ("ordered", "ordered", 24, False),
        ("diverse", "diverse", 24, False), ("transferred", "diverse", 24, True),
        ("full", "diverse", 256, False), ("contrast", "contrast", 24, False),
        ("contrast4", "contrast4", 24, False), ("contrast4_single_trial", "contrast4", 1, False),
    ):
        counts = {"accepted": [0] * 4, "false_positives": 0, "missed": 0, "denies": 0, "normal": 0,
                  "trials": 0, "prior_trials": 0, "exam_cases": 0, "holdout_rejections": 0}
        for width in (1, 2, 3, 4):
            for seed in range(seeds):
                memory = []
                if reuse:
                    old, _ = business_case(seed, width, route="/other")
                    prior, receipt = evolution.evaluate(old, [], budget=256)
                    counts["prior_trials"] += len(receipt["trials"])
                    if prior:
                        memory.append(receipt["selected"]["recipe"])
                case, exam = business_case(seed, width, route="/reports")
                data, report = evolution.evaluate(case, memory, strategy=strategy, budget=budget)
                counts["trials"] += len(report["trials"])
                rule = Rule.from_dict(dict(data, id="candidate")) if data else None
                counts["accepted"][width-1] += bool(rule)
                for v, expected in exam:
                    decision = bool(rule and rule.matches(v))
                    counts["exam_cases"] += 1
                    counts["denies" if expected else "normal"] += 1
                    counts["false_positives"] += decision and not expected
                    counts["missed"] += expected and not decision
                ambiguous, _ = business_case(seed, width, route="/reports", ambiguous=True)
                _, denied = evolution.evaluate(ambiguous, memory, strategy=strategy, budget=budget)
                counts["holdout_rejections"] += denied["result"] == "failed_holdout"
        experiments[mode] = counts
    return {"seeds": seeds, "widths": [1, 2, 3, 4], "fields": list(NAMES), "experiments": experiments,
            "confounder": confounder(seeds)}


def profiles(model: str, runs: int) -> dict[str, Any]:
    provider = OpenAICompatible({"model": model, "max_tokens": 1024, "base_url": "https://api.openai.com/v1"},
                                {"OPENAI_API_KEY": os.environ["OPENAI_API_KEY"]})
    selected = [normal_check.model_plan(provider) for _ in range(runs)]
    indices = [[evolution.CATALOG.index(profile) for profile in one] for one in selected]
    unique = set(itertools.chain.from_iterable(indices))
    return {"model": model, "runs": runs, "profile_ids": indices, "unique": len(unique),
            "round_robin_unique_same_budget": min(len(evolution.CATALOG), sum(map(len, indices)))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openai", help="optional model ID, reads OPENAI_API_KEY")
    parser.add_argument("--runs", type=int, choices=range(1, 6), default=3)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    result = compare()
    if args.openai:
        result["normal_profile_planning"] = profiles(args.openai, args.runs)
    output = json.dumps(result, indent=2)
    if args.json:
        args.json.write_text(output + "\n", encoding="utf-8")
    print(output)
