"""Freeze each method before judging it on temporally later and disjoint subjects."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.control.refinement import RefinedPolicy, branch, candidates, confirm, covers, seed
from dynamic_immunity.immune.episode_order import OrderPolicy
from dynamic_immunity.immune.invariance import counts, separated
from dynamic_immunity.immune.rehearsal import eligible
from corroboration_replay import RESULTS, changes, load
from refinement_sources import INPUTS, PAST, FRESH, kyoto, bgl
from refinement_study import baseline, flatten, local_seed, run, train

SEAL = "6a664ab32d33fdd15331b0c757422e997d116512739e0ba42f36b12346f03012"


def frozen():
    data = load(RESULTS / "refinement-study.json")
    require(data["seal"] == SEAL == digest({k: v for k, v in data.items() if k != "seal"}))
    require(data["inputs"] == digest(load(INPUTS)))
    require(data["usage"]["calls"] == len(data["answers"]) == data["trial"]["calls"] <= 7)
    require(data["usage"]["cost_usd"] <= 1.5)
    return data


def replay(sets):
    data = frozen()
    replies = data["answers"].copy()
    result = run(sets, lambda tag, *_: replies.pop(tag))
    require(not replies and result == data["trial"])
    return result


def gate(trial, review):
    parent = OrderPolicy(*baseline())
    original = seed(trial["seed"])
    local, _ = candidates(parent, review, original)
    every = eligible(parent, review)
    batches = []
    for step in trial["steps"]:
        outcomes = {}
        for name, value in step["paths"].items():
            draft = tuple(branch(b, original) for b in value["rules"])
            kept, checks = confirm(draft, every if name == "restart" else local)
            outcomes[name] = dict(draft=value["rules"], rules=[b.export() for b in kept], checks=checks)
        batches.append(outcomes)
    return dict(seed=trial["seed"], grades=counts(local), stages=batches)


def transfer(trial, sets, *, system=False):
    arrived = [flatten(g) for g in sets]
    first = local_seed(arrived[0]) if system else seed(trial["seed"])
    if first is None:
        return dict(seed=None, grades=[0, 0, 0], stages=[], history=[])
    methods = [s["response"] for s in trial["steps"]]
    result = train(arrived[:4], answers=methods, candidate=first)
    decisions = gate(result, arrived[4])
    decisions["history"] = [s["paths"] for s in result["steps"]]
    return decisions


def score(decisions, groups):
    stages, extensions = baseline()
    parent = OrderPolicy(stages, extensions)
    original = seed(decisions["seed"]) if decisions["seed"] else None
    rows = flatten(groups)
    pool = eligible(parent, rows)
    original_rows = [r for r in pool if original and original.matches(r.values)]
    primary = [{(t.key, line) for t in groups for line, y in t.warnings.items() if y == v} for v in (1, 0, 2)]
    first = {(t.key, a): at for t in groups for a, at in t.first.items()}
    require(len({g.key for g in groups}) == len(groups))
    require(len({(r.source, r.line) for r in rows}) == len(rows))
    require(not set().union(*primary) & {(r.source, r.line) for r in rows})
    inherited = [r for r in rows if parent.match(r.values)]
    targets = separated(pool)
    mixed = {(r.source, r.line) for r in pool if r.values in targets}
    results, states, catalog = {}, {}, {}

    def measure(kind, rules):
        key = kind if not rules else digest([kind, rules])[:16]
        require(catalog.setdefault(key, (kind, rules)) == (kind, rules))
        if key in states:
            return key
        if kind == "original":
            extra = original_rows
        elif kind == "restart":
            path = tuple(branch(b, original) for b in rules)
            extra = [r for r in pool if covers(path, r)]
        elif rules:
            policy = RefinedPolicy(stages, extensions, decisions["seed"], rules)
            extra = [r for r in pool if policy.match(r.values)]
            require(all(original.matches(r.values) for r in extra))
        else:
            extra = []
        labels = [v.copy() for v in primary]
        times, selected = first.copy(), []
        for r in inherited + extra:
            labels[(1, 0, 2).index(r.verdict)].add((r.source, r.line))
            selected.append((r.source, r.line, r.observed))
            if r.verdict == 1:
                who = r.source, r.actor
                times[who] = min(times.get(who, r.observed), r.observed)
        states[key] = (*labels, times)
        delta = changes(states[key], states["base"])
        require(all(a <= b for a, b in zip(states["base"][:3], labels)))
        require(not any(delta[k] for k in ("lost", "lost_actors", "later")))
        require(delta["gain"] == sum(r.verdict == 1 for r in extra))
        results[key] = dict(total=list(map(len, labels)), subjects=len(times), change=delta,
                            separated=len(labels[0] & mixed), alerts=digest(sorted(selected)),
                            first=digest(sorted(times.items())))
        return key

    previous = measure("base", [])
    measure("original", [])
    steps = []
    for paths in decisions["stages"]:
        def indices(field):
            return {k: measure("restart" if k == "restart" else "repair", a[field])
                    if a[field] else "base" for k, a in paths.items()}
        keys, draft = indices("rules"), indices("draft")
        current = keys["revised"]
        fixed_start = steps[0]["paths"]["revised"] if steps else current
        contrasts = {}
        for k, ref in dict(keys, previous=previous, first=fixed_start, original="original").items():
            a, b = states[current][0], states[ref][0]
            contrasts[k] = dict(changes(states[current], states[ref]),
                                gained_mixed=len((a - b) & mixed), lost_mixed=len((b - a) & mixed))
        steps.append(dict(paths=keys, draft=draft, contrasts=contrasts))
        previous = current
    return dict(events=sum(t.events for t in groups), reviews=sum(len(t.picks) for t in groups),
                primary=list(map(len, primary)), opportunities=len(rows), remaining=counts(pool),
                candidate=counts(original_rows), targets=len(mixed), results=results, steps=steps,
                dispatch=digest(sorted((t.key, i, ts) for t in groups for i, ts in t.picks.items())),
                evidence=digest(sorted((r.source, r.line, r.observed, r.verdict, r.values) for r in rows)))


def report(selection, tests):
    outcomes = {}
    for name, groups in tests.items():
        cut = 6 if name == "system" else 12
        later = [r for r in groups if int(r.key.removeprefix("kyoto").removeprefix("bgl")) < cut]
        reserved = [r for r in groups if int(r.key.removeprefix("kyoto").removeprefix("bgl")) >= cut]
        outcomes[name] = dict(later=score(selection[name], later), reserved=score(selection[name], reserved))
    prior = load(RESULTS / "invariance-transfer.json")["transfer"]["regression"]
    for k, v in outcomes["regression"].items():
        require(v["dispatch"] == prior[k]["dispatch"] and v["evidence"] == prior[k]["evidence"])
        require(v["results"]["base"] == prior[k]["results"]["base"])
    return dict(seal=SEAL, selection=selection, transfer=outcomes)


def explain(trial, sets, selection):
    """Diagnostics computed after the last response; no new selection or rule."""
    from dynamic_immunity.control.refinement import Repair

    parent = OrderPolicy(*baseline())
    original = seed(trial["seed"])
    history, before = [], ()
    groups = [flatten(g) for g in sets]
    pool, targets = candidates(parent, groups[0], original)
    for i, item in enumerate(trial["steps"]):
        lab = Repair(parent, original, groups[:i + 1])
        method = item["methods"]["revised"]
        fixed = item["methods"]["same_parent"]
        rank = lab.score_report(before, method)
        control = lab.score_report(before, fixed)
        before = tuple(branch(b, original) for b in item["paths"]["revised"]["rules"])
        adopted = tuple(branch(b, original) for b in selection["stages"][i]["revised"]["rules"])
        retained = [r for r in pool if covers(adopted, r)]
        history.append(dict(ranking=rank, same_parent=control,
                            same_rule=item["paths"]["revised"]["rules"] == item["paths"]["same_parent"]["rules"],
                            initial=counts(retained), initial_mixed=sum(r.values in targets for r in retained)))
    return history


def lookup(selection, records, tests, cut):
    """Separate high-capacity control. Never use a test outcome to admit a signature."""
    from dynamic_immunity.immune.invariance import safe

    if selection["seed"] is None:
        return []
    original = seed(selection["seed"])
    parent = OrderPolicy(*baseline())
    known, forbidden = set(), set()
    normal = False
    gate_rows, _ = candidates(parent, flatten(records[4]), original)
    outputs = []
    for stage in records[:4]:
        rows, _ = candidates(parent, flatten(stage), original)
        for r in rows:
            (known if r.verdict == 1 else forbidden).add(r.values)
            normal |= r.verdict == 0
        cells = known - forbidden if normal else set()
        support = counts(r for r in gate_rows if r.values in cells)
        admitted = safe(support) and any(r.verdict == 0 for r in gate_rows)
        result = dict(cells=len(cells), check=support, accepted=admitted)
        for name, group in (("later", tests[:cut]), ("reserved", tests[cut:])):
            pool, mixed = candidates(parent, flatten(group), original)
            selected = [r for r in pool if admitted and r.values in cells]
            result[name] = dict(added=counts(selected), separated=sum(r.values in mixed for r in selected),
                                signature=digest(sorted((r.source, r.line) for r in selected)))
        outputs.append(result)
    return outputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("scratch", type=Path)
    args = parser.parse_args()

    def month(key):
        return kyoto(args.directory, key, args.scratch)

    development = [month(k) for k in PAST[:4]]
    trial = replay(development)
    series = dict(regression=development + [month(PAST[4])],
                  separate=[month(k) for k in FRESH[:5]], system=bgl(args.directory, False))
    choices = dict(regression=gate(trial, flatten(series["regression"][4])),
                   separate=transfer(trial, series["separate"]),
                   system=transfer(trial, series["system"], system=True))
    expected = load(RESULTS / "refinement-transfer.json")
    require(choices == expected["selection"])
    tests = dict(regression=month(PAST[5]), separate=month(FRESH[5]), system=bgl(args.directory, True)[0])
    result = report(choices, tests)
    result["diagnostics"] = explain(trial, development, choices["regression"])
    result["lookup"] = {d: lookup(choices[d], series[d], tests[d], 6 if d == "system" else 12) for d in tests}
    require(result == expected)
    print("Verified repair programs, pre-test gates and all three chronological evaluations.")


if __name__ == "__main__":
    main()
