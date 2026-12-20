"""Replay all authors on earlier data before measuring later and disjoint subjects."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.corroboration import Policy
from dynamic_immunity.immune.episode_order import OrderPolicy, OrderStudy, FIELDS, ORIGINAL
from corroboration_replay import RESULTS, changes, load
from order_sources import INPUTS, panels
from order_study import run

SEAL = "f17a9af771ef2418058ed5e7c395863e8a32ac12a6474436f3dacbcefa50d03a"


class OldProjection(Policy):
    fields = ORIGINAL


def frozen():
    bundle = load(RESULTS / "order-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)))
    require(len(bundle["answers"]) == bundle["trial"]["calls"] == bundle["usage"]["calls"] <= 7)
    require(bundle["usage"]["cost_usd"] <= 1.5 and bundle["trial"]["fields"] == list(FIELDS))
    return bundle


def score(trial, groups):
    require(len(groups) == len({r.key for r in groups}))
    cases = [c for t in groups for c in t.cases]
    primary = [{(t.key, line) for t in groups for line, y in t.warnings.items() if y == v} for v in (1, 0, 2)]
    first = {(t.key, a): at for t in groups for a, at in t.first.items()}
    require(len({(c.source, c.line) for c in cases}) == len(cases))
    require(not set().union(*primary) & {(c.source, c.line) for c in cases})
    report, states = {}, {}
    for code, rules in {"primary": [], **trial["policies"]}.items():
        original = rules and all(max(d["features"]) < 32 for d in rules)
        model = OrderPolicy(trial["stages"], [] if original else rules)
        old = OldProjection(rules) if original else None
        labels = [s.copy() for s in primary]
        times, selected = first.copy(), []
        split = Counter()
        for row in cases:
            if code == "primary":
                break
            v = row.values
            if not model.match(v) and not (old and (v[16] or v[22]) and old.match(v)):
                continue
            labels[(1, 0, 2).index(row.verdict)].add((row.source, row.line))
            selected.append((row.source, row.line, row.observed))
            split[row.late, row.verdict] += 1
            if row.verdict == 1:
                key = row.source, row.actor
                times[key] = min(times.get(key, row.observed), row.observed)
        states[code] = (*labels, times)
        report[code] = dict(warnings=list(map(len, labels)), subjects=len(times),
                            added=[len(a - b) for a, b in zip(labels, primary)],
                            halves=[[split[flag, y] for y in (1, 0, 2)] for flag in (False, True)],
                            signature=digest(sorted(selected)), first=digest(sorted(times.items())))

    def delta(k, parent):
        return changes(states[k], states[parent])

    for k, row in report.items():
        row["basic"] = delta(k, "primary")
        row["change"] = delta(k, "seed")
        if k != "primary":
            require(not any(row["change"][v] for v in ("lost", "later", "lost_actors")))
            require(all(a <= b for a, b in zip(states["seed"][:3], states[k][:3])))
    contrasts, paths = [], {}
    for step in trial["steps"]:
        chosen = step["chosen"]
        paths.update({k + str(step["generation"]): code for k, code in chosen.items()})
        contrasts.append(dict(previous=delta(chosen["revised"], step["parents"]["revised"]),
                              **{k: delta(chosen["revised"], code) for k, code in chosen.items()}))
    return dict(records=len(groups), events=sum(t.events for t in groups), reviews=sum(len(t.picks) for t in groups),
                warnings=list(map(len, primary)), pending=sum(t.pending for t in groups), opportunities=len(cases),
                grades=[sum(c.verdict == y for c in cases) for y in (1, 0, 2)],
                dispatch=digest(sorted((t.key, i, ts) for t in groups for i, ts in t.picks.items())),
                primary=digest(sorted((t.key, i, y) for t in groups for i, y in t.warnings.items())),
                evidence=digest(sorted((c.source, c.line, c.observed, c.verdict, c.values) for c in cases)),
                results=report, contrasts=contrasts, paths=paths)


def replay(bundle, records):
    cases = [c for t in records for c in t.cases]
    trial = run(cases, lambda label, n, message: bundle["answers"][label])
    require(trial == bundle["trial"])
    return score(trial, records)


def posthoc(bundle, training, evaluation):
    """Aggregate impossibility check. Never return a preferred condition or policy."""
    trial = bundle["trial"]
    lab = OrderStudy(training, trial["stages"])
    bank = [bundle["answers"][str(s["generation"]) + "o"]["output"][side]
            for s in trial["steps"] if s["accepted"] for side in ("left", "right")]
    options = list(lab.options(bank))
    base = OrderPolicy(trial["stages"], [])
    held = [r for r in evaluation if not base.match(r.values)]
    changes = Counter()
    for option in options:
        rule = OrderPolicy(trial["stages"], [option.rule()])
        affected = [r.verdict for r in held if rule.match(r.values)]
        changes["harmful" if any(y != 1 for y in affected) else "productive" if affected else "inactive"] += 1
    collisions = {}
    for width in (32, 60, 64):
        positives = Counter(tuple(c.values[:width]) for c in held if c.verdict == 1)
        normals = Counter(tuple(c.values[:width]) for c in held if c.verdict == 0)
        shared = positives.keys() & normals.keys()
        collisions[str(width)] = dict(mixed=len(shared), risks=sum(positives[v] for v in shared),
                                      normals=sum(normals[v] for v in shared))
    return dict(offers=len(bank), distinct=len(set(map(tuple, bank))), eligible=len(options),
                contributed=sum(len(c.features) > 2 for c in options), collisions=collisions,
                **{k: changes[k] for k in ("harmful", "productive", "inactive")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    args = parser.parse_args()
    bundle = frozen()
    result = load(RESULTS / "order-transfer.json")
    require(result["seal"] == SEAL)
    training = [r for name in ("card", "log") for r in panels(args.data, name, True)]
    require(replay(bundle, training) == result["development"])
    test = []
    for name in ("card", "log"):
        records = panels(args.data, name, False)
        test.extend(c for t in records for c in t.cases)
        for part, rows in (("later", records[:12]), ("separate", records[12:])):
            require(score(bundle["trial"], rows) == result["transfer"][name][part])
    require(posthoc(bundle, (c for t in training for c in t.cases), test) == result["posthoc"])
    print("Verified ordered evidence, common choices, individual alerts and first-warning clocks.")


if __name__ == "__main__":
    main()
