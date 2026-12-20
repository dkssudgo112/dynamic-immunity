"""Rebuild the frozen curricula before opening later events and held-out subjects."""
from __future__ import annotations

import argparse
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.episode_order import OrderPolicy
from dynamic_immunity.immune.rehearsal import ReplayPolicy, eligible
from corroboration_replay import RESULTS, changes, load
from rehearsal_sources import INPUTS, panels
from rehearsal_study import baseline, flatten, run

SEAL = "0842791760d265e0c21eb2b790bc841abde52d56507c909b33cacd5ffcffb8e5"
NAMES = ("kyoto", "payment")


def frozen():
    bundle = load(RESULTS / "rehearsal-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)))
    require(len(bundle["answers"]) == bundle["trial"]["calls"] == bundle["usage"]["calls"] <= 7)
    require(bundle["usage"]["cost_usd"] <= 1.5)
    return bundle


def replay(domains):
    bundle = frozen()
    answers = bundle["answers"].copy()
    trial = run(domains, lambda tag, *_: answers.pop(tag))
    require(not answers and trial == bundle["trial"])
    return trial


def routes(trial, idx):
    for step in trial["steps"]:
        yield {k: v["rules"] for k, v in step["results"][idx].items()}


def score(trial, idx, groups):
    stages, extensions = baseline()
    parent = OrderPolicy(stages, extensions)
    rows = flatten(groups)
    remaining = eligible(parent, rows)
    normal = {r.values[:32] for r in remaining if r.verdict == 0}
    veto = {r.values for r in remaining if r.verdict != 1}
    mixed = [r for r in remaining if r.verdict == 1 and r.values[:32] in normal]
    separated = {(r.source, r.line) for r in mixed if r.values not in veto}
    primary = [{(g.key, i) for g in groups for i, y in g.warnings.items() if y == v} for v in (1, 0, 2)]
    first = {(g.key, a): t for g in groups for a, t in g.first.items()}
    require(len({g.key for g in groups}) == len(groups))
    require(len({(r.source, r.line) for r in rows}) == len(rows))
    require(not set().union(*primary) & {(r.source, r.line) for r in rows})
    results, states = {}, {}

    def measure(name, rules):
        if name in states:
            return name
        model = ReplayPolicy(stages, extensions, rules) if rules else parent
        counts = [v.copy() for v in primary]
        times, selected = first.copy(), []
        for row in rows:
            if not model.match(row.values):
                continue
            counts[(1, 0, 2).index(row.verdict)].add((row.source, row.line))
            selected.append((row.source, row.line, row.observed))
            if row.verdict == 1:
                who = row.source, row.actor
                times[who] = min(times.get(who, row.observed), row.observed)
        states[name] = (*counts, times)
        delta = changes(states[name], states["base"])
        require(all(a <= b for a, b in zip(states["base"][:3], counts)))
        require(not any(delta[k] for k in ("lost", "lost_actors", "later")))
        results[name] = dict(total=list(map(len, counts)), subjects=len(times), change=delta,
                             separated=len(counts[0] & separated), alerts=digest(sorted(selected)),
                             first=digest(sorted(times.items())))
        return name

    previous = measure("base", [])
    steps = []
    for routes_by_arm in routes(trial, idx):
        keys = {k: measure(digest(rules)[:16] if rules else "base", rules) for k, rules in routes_by_arm.items()}
        current = keys["revised"]
        require(states[previous][0] <= states[current][0])
        contrasts = {k: changes(states[current], states[key]) for k, key in dict(keys, previous=previous).items()}
        steps.append(dict(paths=keys, contrasts=contrasts))
        previous = current
    return dict(events=sum(g.events for g in groups), reviews=sum(len(g.picks) for g in groups),
                primary=list(map(len, primary)), opportunities=len(rows),
                remaining=[sum(r.verdict == v for r in remaining) for v in (1, 0, 2)],
                mixed=len(mixed), separated=len(separated), results=results, steps=steps,
                dispatch=digest(sorted((g.key, i, t) for g in groups for i, t in g.picks.items())),
                evidence=digest(sorted((r.source, r.line, r.observed, r.verdict, r.values) for r in rows)))


def evaluate(trial, groups, idx):
    require(len(groups) == 16)
    return {"later": score(trial, idx, groups[:12]), "reserved": score(trial, idx, groups[12:])}


def diagnose(domains, trial, groups, idx):
    """Post-selection attribution. This cannot supply a ranking or change a policy."""
    from dynamic_immunity.immune.episode_order import FIELDS
    from dynamic_immunity.immune.rehearsal import Path as Track, signature
    from rehearsal_study import prepare

    lab, _ = prepare(domains[idx])
    pool = eligible(OrderPolicy(*baseline()), flatten(groups))
    old = {k[0] for k in lab.anchors}
    normals = {r.values[:32] for r in pool if r.verdict == 0}
    blocked = {r.values for r in pool if r.verdict != 1}
    targets = [signature(r.values)[0] for r in pool if r.verdict == 1
               and r.values[:32] in normals and r.values not in blocked]
    distance = []
    for prefix in sorted(set(targets)):
        changes = [(prefix ^ prior) for prior in sorted(old)]
        distance.append(dict(rows=targets.count(prefix),
                             differences=[[FIELDS[j] for j in range(32) if v & (1 << j)] for v in changes]))
    path, attempts = Track(), []
    for step in trial["steps"]:
        method = step["methods"]["revised"]
        options = list(lab.options(path, method)) if lab.ready else []
        control, _ = lab.advance(path, step["methods"]["same_parent"])
        path, _ = lab.advance(path, method)
        require(path.export() == step["results"][idx]["revised"]["rules"])
        attempts.append(dict(options=len(options), projections=len({o[2] for o in options}),
                             changed_selection=control.tried != path.tried, changed_policy=control.rules != path.rules))
    return dict(training_patterns=len(old), separated=len(targets), reachable_upper_bound=sum(x in old for x in targets),
                differences=distance, attempts=attempts)


def report(domains, trial, tests):
    result = {}
    for idx, name in enumerate(NAMES):
        groups = tests[idx]
        result[name] = evaluate(trial, groups, idx)
        for key, subset in (("later", groups[:12]), ("reserved", groups[12:])):
            info = diagnose(domains, trial, subset, idx)
            require(result[name][key]["separated"] == info["separated"])
            result[name][key]["diagnostic"] = info
    return dict(seal=SEAL, transfer=result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    root = parser.parse_args().directory
    domains = [(panels(root, d, "fit"), panels(root, d, "check")) for d in NAMES]
    trial = replay(domains)
    tests = [panels(root, d, "test") for d in NAMES]
    require(report(domains, trial, tests) == load(RESULTS / "rehearsal-transfer.json"))
    print("Frozen rehearsal decisions, reviews, warnings and first times agree.")


if __name__ == "__main__":
    main()
