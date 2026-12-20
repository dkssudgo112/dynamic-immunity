"""Verify sealed rankings against explicit per-record refits. No model or network is needed."""
from __future__ import annotations

from collections import defaultdict
import json
import re

from dynamic_immunity.immune.event_review import DEFAULT_RANK, Policy, Study
from dynamic_immunity.immune.program import Program
from dynamic_immunity.immune.transfer_support import SupportStudy
from dynamic_immunity.innate.web_profile import require
from event_review import RESULT, digest, load

STUDY = RESULT.with_name("support-study.json")
TRANSFER = RESULT.with_name("support-transfer.json")
SIDES = ("fixed", "blind", "revised")


class Refits(Study):
    """Check the production single-pass counts via explicit refits and different set operations."""

    metrics = SupportStudy.metrics
    max_offers = 6

    def _eligible(self, stats):
        return stats["captures"] > 1 and stats["distinct_sources"] > 1 and not stats["false_without_capture"]

    def _holdout(self, values, gain, before):
        stable, false = super()._holdout(values, gain, before)
        counts = [0] * 4
        for omitted in self.groups:
            positive = defaultdict(set)
            normal = set()
            for i, (record, actor, y, _) in enumerate(self.cases):
                if record != omitted:
                    if y:
                        positive[values[i]].add((record, actor))
                    else:
                        normal.add(values[i])
            for i, (record, _, y, _) in enumerate(self.cases):
                v = values[i]
                if record != omitted or not v or v in normal or i in before:
                    continue
                pairs = positive[v]
                groups = {g for g, _ in pairs}
                if len(groups) >= 2 and len(pairs) >= 3:
                    continue
                if i in gain:
                    counts[0 if len(groups) >= 2 else 1 if len(pairs) >= 3 else 2] += 1
                if not y and len(pairs) >= 2:
                    counts[3] += 1
        require(sum(counts[:3]) + stable == len(gain))
        return stable, false, *counts


class Hidden(Refits):
    def _holdout(self, values, gain, before):
        return (*super()._holdout(values, gain, before)[:2], 0, 0, 0, 0)


def _compiled(expression):
    offsets = {"v": -1, "s": 5, "f": 17}
    text = re.sub(r"\b([vsf])(\d+)\b", lambda m: f"counts[{offsets[m[1]] + int(m[2])}]", expression)
    text = re.sub(r"\b[A-H]\b", lambda m: f"counts[{30 + ord(m[0]) - ord('A')}]", text)
    return f"def observe(counts):\n    return [max(0,min(255,{text}))]"


def _quartiles(rows):
    if len(rows) < 5:
        return []
    bins = []
    for i in (0, 1, 2, 6, 9, 13, 17, 18, 19, 21, 25, 29, *range(30, 38)):
        values = sorted(x[i] for x in rows)
        bins.append([values[(len(rows) - 1) * j // 4] for j in (1, 2, 3)])
    return bins


def _history(name, term, report, metrics=SupportStudy.metrics):
    stats = (report["values"][k] for k in metrics)
    return [name, term, [n if n >= 5 else 0 for n in stats], int(report["eligible"])]


def _requests(cases, history, current, authors, methods, stage, order):
    missed = {}
    for side in SIDES:
        parent = Policy(current[side])
        missed[side] = _quartiles([x for _, _, label, x in cases if label and not parent(x)])
    common = dict(new_count=6 if stage == 1 else 2, stage=stage, missed=missed,
                  normal=_quartiles([x for _, _, label, x in cases if not label]))
    for side, item in zip(SIDES, authors):
        hidden = side == "blind"
        visible = [[n, s, row[:-4] + [0] * 4, flag] for n, s, row, flag in history] if hidden else history
        view = dict(common, history=visible, detailed=not hidden)
        require(digest(common) == item["common"] and digest(view) == item["visible"])
        if side in methods:
            features = [v[2] + [i] for i, v in enumerate(visible)]
            pick, direction = Program(methods[side], "revise").run(features, fuel=14500).value
            require(visible[pick][0] == item["focus"] and direction == item["direction"])
        else:
            require(item["focus"] == "ref0")
        request = dict(view, focus=item["focus"], direction=item["direction"], current=order[side])
        require(digest(json.dumps(request, sort_keys=True, separators=(",", ":"))) == item["request"])


def _check_steps(model, withheld, trial, policies, history):
    current = {k: [] for k in (*SIDES, *(s + "_own" for s in SIDES))}
    order = dict.fromkeys(SIDES, DEFAULT_RANK)
    methods = {}
    require(len(trial["steps"]) == 4 and len(trial["authors"]) == trial["calls"] == 10)
    require(all(x["usage"]["calls"] == 1 and "failure" not in x for x in trial["authors"]))
    require(sum(x["usage"]["cost_usd"] for x in trial["authors"]) <= 1.5)
    for i, step in enumerate(trial["steps"], 1):
        authors = trial["authors"][:1] if i == 1 else trial["authors"][3*i-5:3*i-2]
        names = ["seed"] if i == 1 else [str(i) + k[0] for k in SIDES]
        require([x["name"] for x in authors] == names)
        require(authors[0]["direction"] == trial["authors"][0]["direction"])
        require(len({x["common"] for x in authors}) == 1 and authors[0]["visible"] == authors[-1]["visible"])
        require(i == 1 or authors[1]["visible"] != authors[-1]["visible"])
        require(step["accepted"] and step["generation"] == i and step["ranks"] == order)
        require(step["old"] == {k: digest(v) for k, v in current.items()})
        _requests(model.cases, history, current, authors, methods, i, order)
        pool = [k + "_" + str(j) for k in names for j in range(6 if i == 1 else 2)]
        require(set(step["offers"]) == set(pool))
        codes = [step["offers"][k] for k in pool]
        expressions = [term for author in authors for term in author["terms"]]
        require([_compiled(x) for x in expressions] == codes)
        require(model.select(codes, [])[2] == step["base"])
        history.extend(_history(k, expr, result) for k, expr, result in zip(pool, expressions, step["base"], strict=True))
        new = {}
        for path in ("same", "masked", *current):
            src = "revised" if path in ("same", "masked") else path
            choice = step["decisions"][path]
            keys = [k for k in pool if i == 1 or not path.endswith("_own") or k[1] == path[0]]
            require(keys == choice["pool"])
            rank = order["fixed" if path == "same" else src.split("_")[0]]
            engine = withheld if path == "masked" or path.startswith("blind") else model
            policy, winner, reports = engine.select([step["offers"][k] for k in keys], current[src], rank)
            require(choice["chosen"] == (keys[winner] if winner is not None else None))
            require(choice["reports"] == reports and choice["policy"] == policy)
            if path in current:
                new[path] = policy
            if not path.endswith("_own"):
                require(policies[path + str(i)] == policy)
        current = new
        require(step["selected"] == {k: digest(v) for k, v in current.items()})
        order.update(blind=authors[0 if i == 1 else 1]["next_rank"], revised=authors[-1]["next_rank"])
        methods.update(blind=authors[0 if i == 1 else 1]["next_method"], revised=authors[-1]["next_method"])
    require(trial["paths"] == current and all(current[k] == policies[k] for k in current))
    require(policies["first_ai"] == policies["fixed1"] and not policies["confirmed"])


def verify_study(data, cases):
    seal, trial = data["seal"], data["trial"]
    prior = load(RESULT)
    require(seal["previous"] == prior["seal"] and seal["study"] == digest(trial))
    require(seal["policies"]["prior_fixed"] == prior["policies"]["fixed"])
    require(digest(cases) == seal["training"] == prior["training"])
    model = Refits(cases)
    require(len(cases) == 1798 and len(model.base) == 1536 and sum(1 - r[2] for r in cases) == 200)
    require(trial["controls"] == digest(data["controls"]))
    policy = []
    for i, control in enumerate(data["controls"], 1):
        codes = data["control_codes"][i - 1]
        require(len(codes) == 6 and codes == [_compiled(k) for k in control["terms"]])
        policy, winner, reports = model.select(codes, policy)
        require(control["results"] == reports and winner == control["choice"])
        require(control["model"] == policy == seal["policies"]["nonai" + str(i)])
    require(len(data["controls"]) == 4 and policy == seal["policies"]["nonai"])
    group = data["controls"][2]
    initial = model.select(data["control_codes"][2], [])[2]
    history = [_history("ref" + str(i), term, initial[i]) for i, term in enumerate(group["terms"])]
    _check_steps(model, Hidden(cases), trial, seal["policies"], history)
    print("Verified 1798 reviews, explicit refits and all four generations.", flush=True)
