"""Reference fits, including parent-only evidence and an abstained generation."""
from __future__ import annotations

from collections import defaultdict

from dynamic_immunity.immune.event_review import DEFAULT_RANK
from dynamic_immunity.immune.incremental_support import IncrementalStudy
from dynamic_immunity.innate.web_profile import require
from event_review import digest, load
from support_study import Refits, SIDES, STUDY as PREVIOUS, _compiled, _history, _requests

STUDY = PREVIOUS.with_name("incremental-study.json")
TRANSFER = PREVIOUS.with_name("incremental-transfer.json")


class ResidualRefits(Refits):
    """Compute support by explicit sets, then refit each withheld recording separately."""

    metrics = IncrementalStudy.metrics

    def _fit(self, values, before):
        matching = defaultdict(set)
        unsafe = {0}
        for i, value in enumerate(values):
            if self.cases[i][2]:
                matching[value].add(i)
            else:
                unsafe.add(value)

        def eligible(indices):
            return len({self.owners[i] for i in indices}) >= 3 and len({self.cases[i][0] for i in indices}) >= 2

        cells, sizes = [], []
        removed = borrowed = near = 0
        for value in matching.keys() - unsafe:
            all_matches = matching[value]
            fresh = all_matches - before
            size = len({self.owners[i] for i in fresh})
            if size == 2:
                near += len(fresh)
            if eligible(fresh):
                cells.append(value)
                sizes.append(size)
            elif eligible(all_matches):
                borrowed += len(fresh)
                removed += 1
        evidence = [v if i not in before or not self.cases[i][2] else 0 for i, v in enumerate(values)]
        return evidence, sorted(cells), (borrowed, removed, near, min(sizes, default=0))


class MaskedRefits(ResidualRefits):
    def _fit(self, values, before):
        evidence, cells, _ = super()._fit(values, before)
        return evidence, cells, (0, 0, 0, 0)


def _verify_selection(model, trial, policies, history):
    general = Refits(model.cases)
    masked = MaskedRefits(model.cases)
    branches = [*SIDES, *(s + "_own" for s in SIDES), "original"]
    current = {k: [] for k in branches}
    order = dict.fromkeys(SIDES, DEFAULT_RANK)
    methods = {}
    require(len(trial["steps"]) == 4 and len(trial["authors"]) == trial["calls"] == 10)
    require(all(x["usage"]["calls"] == 1 for x in trial["authors"]))
    require(sum(x["usage"]["cost_usd"] for x in trial["authors"]) <= 1.5)
    failed = [row for row in trial["authors"] if "failure" in row]
    require([(r["name"], r["failure"]) for r in failed] == [("3f", "Invalid")])
    for i, step in enumerate(trial["steps"], 1):
        authors = trial["authors"][:1] if i == 1 else trial["authors"][3*i-5:3*i-2]
        names = ["seed"] if i == 1 else [str(i) + k[0] for k in SIDES]
        require([x["name"] for x in authors] == names)
        require(authors[0]["direction"] == trial["authors"][0]["direction"])
        require(step["generation"] == i and step["ranks"] == order)
        require(step["old"] == {k: digest(v) for k, v in current.items()})
        _requests(model.cases, history, current, authors, methods, i, order)
        if not step["accepted"]:
            require(i == 3 and "decisions" not in step and "offers" not in step)
            require(step["selected"] == step["old"])
            for key in (*SIDES, "original", "same", "masked", "old_parent"):
                parent = "fixed" if key == "old_parent" else "revised" if key in ("same", "masked") else key
                require(policies[key + str(i)] == current[parent])
            continue
        require(i != 3)
        pool = [k + "_" + str(j) for k in names for j in range(6 if i == 1 else 2)]
        expressions = [term for author in authors for term in author["terms"]]
        codes = [_compiled(x) for x in expressions]
        require(len(pool) == len(codes) and step["offers"] == dict(zip(pool, codes, strict=True)))
        require(model.select(codes, [])[2] == step["base"])
        history.extend(_history(k, expr, result, model.metrics)
                       for k, expr, result in zip(pool, expressions, step["base"], strict=True))
        new = {}
        for path in ("same", "masked", "old_parent", *branches):
            parent = "fixed" if path == "old_parent" else "revised" if path in ("same", "masked") else path
            saved = step["decisions"][path]
            keys = [k for k in pool if i == 1 or not path.endswith("_own") or k[1] == path[0]]
            require(keys == saved["pool"])
            side = "fixed" if path in ("same", "old_parent", "original") else parent.split("_")[0]
            engine = general if path in ("original", "old_parent") else masked if side == "blind" or path == "masked" else model
            policy, winner, reports = engine.select([step["offers"][k] for k in keys], current[parent], order[side])
            require(saved["chosen"] == (keys[winner] if winner is not None else None))
            require(saved["reports"] == reports and saved["policy"] == policy)
            if path in current:
                new[path] = policy
            if not path.endswith("_own"):
                require(policies[path + str(i)] == policy)
        current = new
        require(step["selected"] == {k: digest(v) for k, v in current.items()})
        for side, author in (("blind", authors[0 if i == 1 else 1]), ("revised", authors[-1])):
            order[side] = author["next_rank"]
            methods[side] = author["next_method"]
    require(trial["paths"] == current and all(current[k] == policies[k] for k in current))
    require(policies["first_ai"] == policies["fixed1"] and not policies["confirmed"])


def verify_study(data, cases):
    seal, trial = data["seal"], data["trial"]
    previous = load(PREVIOUS)["seal"]
    require(seal["previous"] == digest(previous) and seal["study"] == digest(trial))
    require(digest(cases) == seal["training"] == previous["training"])
    model = ResidualRefits(cases)
    require(len(cases) == 1798 and len(model.base) == 1536 and sum(1 - r[2] for r in cases) == 200)
    require(trial["controls"] == digest(data["controls"]) and len(data["controls"]) == 4)
    policies = seal["policies"]
    for key in ("fixed", "revised"):
        frozen = previous["policies"][key]
        require(policies["prior_" + key] == frozen)
        replay = []
        for step, output in zip(frozen, seal["refit"][key], strict=True):
            replay, _, reports = model.select([step["code"]], replay)
            require(reports == [output])
        require(replay == policies["refit_" + key])
    policy = []
    for i, control in enumerate(data["controls"], 1):
        codes = [_compiled(term) for term in control["terms"]]
        require(len(codes) == 6)
        policy, winner, reports = model.select(codes, policy)
        require(control["results"] == reports and winner == control["choice"])
        require(control["model"] == policy == policies["nonai" + str(i)])
    require(policy == policies["nonai"])
    group = data["controls"][2]
    codes = [_compiled(k) for k in group["terms"]]
    initial = model.select(codes, [])[2]
    history = [_history("ref" + str(i), term, initial[i], model.metrics) for i, term in enumerate(group["terms"])]
    _verify_selection(model, trial, policies, history)
    print("Verified training, incremental fits, masked selection, previous rules and abstention.", flush=True)
