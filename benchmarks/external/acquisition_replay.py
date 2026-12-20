"""Replay the committed acquisition procedure with full chronological feedback isolation."""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.episode_order import OrderPolicy, OrderWitness
from dynamic_immunity.immune.hourly import HOUR
from acquisition_sources import INPUTS, streams, compact
from acquisition_study import paired, report, run, compare, shifts
from corroboration_replay import RESULTS, load
from order_replay import frozen as previous

SEAL = "4b44890acff511b5a6686b6f607930fe9e544cb89878f34fd6500b6cf4d22ca7"


def frozen():
    bundle = load(RESULTS / "acquisition-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)))
    require(len(bundle["answers"]) == bundle["trial"]["calls"] == bundle["usage"]["calls"] <= 7)
    require(bundle["usage"]["cost_usd"] <= 1.5)
    return bundle


def development(path):
    bundle = frozen()
    rows = [[compact(k, t, r) for k, t, r in streams(path, name)] for name in ("ieee", "bgl")]
    require(run(rows, lambda tag, n, prompt: bundle["answers"][tag]) == bundle["trial"])


def opportunities(indices, picks, alerts, events, policy):
    witness = OrderWitness()
    rows = {}
    for line, i in enumerate(indices, 1):
        t, actor, peer, action, y = events[i - 1]
        if i in picks and y != 2:
            witness.submit(actor, peer, action, line, str(i), picks[i] + HOUR, y == 1)
        if i in alerts and y != 2:
            witness.submit(actor, peer, action, line, str(i), t + HOUR, y == 1, warning=True)
        proof = witness.observe(t, actor, peer, action, existing=i in alerts)
        if proof is not None:
            stage = policy.match(proof.values)
            rows[i] = (t, actor, y, proof.values, stage, len(policy.parent.rules))
    return rows


def augment(record, events, paths, policy):
    """Only inspect streams of subjects with an actual confirmed review in this arm."""
    key = record["key"]
    wanted = {v[1] for s in paths.values() for v in s["picked"].values() if v[2] == 1}
    indices = defaultdict(list)
    for i, (_, actor, _, _, _) in enumerate(events, 1):
        if actor in wanted:
            indices[actor].append(i)
    cache = {}
    for state in paths.values():
        picked, alerts = defaultdict(dict), defaultdict(set)
        subjects = set()
        for (_, i), (issued, actor, y, _, _) in state["picked"].items():
            if actor in wanted:
                picked[actor][i] = issued
                if y == 1:
                    subjects.add(actor)
        for _, i in state["alerts"]:
            alerts[events[i - 1][1]].add(i)
        result = {}
        for actor in subjects:
            token = actor, tuple(picked[actor].items()), tuple(sorted(alerts[actor]))
            if token not in cache:
                cache[token] = opportunities(indices[actor], picked[actor], alerts[actor], events, policy)
            result.update({(key, i): v for i, v in cache[token].items()})
        state["cases"] = result


def segment(paths, scope, boundary):
    def keep(t):
        return (scope == "all" or scope == "separate" or (scope == "early") == (t < boundary))

    out = {}
    for key, raw in paths.items():
        picks = {r: v for r, v in raw["picked"].items() if keep(v[0])}
        alerts = {r: v for r, v in raw["alerts"].items() if keep(v[0])}
        cases = {r: v for r, v in raw["cases"].items() if keep(v[0])}
        first, earliest = {}, {}
        for (source, _), (t, actor, y, _, _) in picks.items():
            if y == 1:
                first.setdefault((source, actor), t)
        for r, (t, y) in alerts.items():
            if y == 1:
                actor = raw["owners"][r]
                earliest[actor] = min(earliest.get(actor, t), t)
        out[key] = dict(picked=picks, alerts=alerts, cases=cases, first=first, warn_first=earliest,
                        anchors={r: t for r, t in raw["anchors"].items() if keep(t)}, support=raw["support"])
    return out


def supplemental(state):
    groups = [set(), set(), set()]
    first = dict(state["warn_first"])
    for r, (_, y) in state["alerts"].items():
        groups[y].add(r)
    for r, (t, actor, y, _, stage, _) in state["cases"].items():
        if stage:
            groups[y].add(r)
            if y == 1:
                subject = r[0], actor
                first[subject] = min(first.get(subject, t), t)
    return groups, first


def extra_report(state, baseline):
    """A retrospective check with the same frozen v4 policy, never feedback to the chooser."""
    values = state["cases"]
    held = [r for r in values.values() if not r[4] or r[4] > r[5]]

    def mixed(width):
        normals = {r[3][:width] for r in held if r[2] == 0}
        return {i for i, r in enumerate(held) if r[2] == 1 and r[3][:width] in normals}

    old, new = mixed(32), mixed(64)
    (a, b, c), times = supplemental(state)
    (d, e, f), previous = supplemental(baseline)
    return dict(rows=len(values), grades=[sum(x[2] == y for x in values.values()) for y in (1, 0, 2)],
                evidence=digest(sorted((k, i, t, y, bits, stage) for (k, i), (t, _, y, bits, stage, _) in values.items())),
                mixed=[len(old), len(new)], resolved_alerted=sum(bool(held[i][4]) for i in old - new),
                combined=[len(b), len(a), len(c)], gain=len(b - e), lost=len(e - b), new_normal=len(a - d),
                removed_normal=len(d - a), new_unknown=len(c - f), subjects=shifts(times, previous))


def summarize(trial, paths, *, partial=False):
    baseline = paths["base"]
    results = {}
    for key, state in paths.items():
        row = report(state, baseline)
        if partial:
            del row["choices"]
        row["followup"] = extra_report(state, baseline)
        results[key] = row
    comparisons = []
    for step in trial["steps"]:
        chosen = step["chosen"]
        current = paths[chosen["revised"]]
        refs = dict(chosen, previous=step["parents"]["revised"], risk="risk", contrast="contrast")
        comparisons.append({k: compare(current, paths[v]) for k, v in refs.items() if k != "revised"})
    return dict(results=results, comparisons=comparisons)


def _cardinality(edges):
    """Maximum distinct new follow-ups, with at most one replacement per eligible hour."""
    assigned, owner = {}, {}
    for root in edges:
        queue = [root]
        seen, via = {root}, {}
        for hour in queue:
            for line in sorted(edges[hour]):
                if line in via:
                    continue
                via[line] = hour
                if line not in owner:
                    while line is not None:
                        k = via[line]
                        owner[line] = k
                        line, assigned[k] = assigned.get(k), line
                    break
                prior = owner[line]
                if prior not in seen:
                    seen.add(prior)
                    queue.append(prior)
            else:
                continue
            break
    return len(assigned)


def ceiling(record, baseline):
    """Post hoc only. No selected alternative, features or policy leave this diagnostic."""
    counts = dict(tied=0, protected_risk=0, normal=0, new_review_possible=0, new_alert_possible=0)
    edges = defaultdict(set)
    for hour, _, offers, _ in record["rounds"]:
        if len(offers) < 2:
            continue
        counts["tied"] += 1
        if offers[0][3] != 0:
            counts["protected_risk"] += int(offers[0][3] == 1)
            continue
        counts["normal"] += 1
        alternatives = [row for row in offers[1:] if row[3] == 1]
        counts["new_review_possible"] += int(bool(alternatives))
        for row in alternatives:
            follow = row[4]
            if follow and follow[2] == 1 and (record["key"], follow[0]) not in baseline["alerts"]:
                edges[hour].add(follow[0])
        counts["new_alert_possible"] += int(hour in edges)
    counts["distinct_alerts"] = _cardinality(edges)
    return counts


def transfer(path, name, *, progress=None):
    trial = frozen()["trial"]
    root = previous()["trial"]
    extra = OrderPolicy(root["stages"], root["policies"][root["steps"][-1]["chosen"]["revised"]])
    collected = defaultdict(dict)
    sizes, audit = {}, defaultdict(int)
    for key, boundary, events in streams(path, name):
        record = compact(key, boundary, events)
        paths = {tag: paired([record], policy) for tag, policy in trial["policies"].items()}
        augment(record, events, paths, extra)
        for field, count in ceiling(record, paths["base"]).items():
            audit[field] += count
        for tag, state in paths.items():
            state["owners"] = {r: (key, events[r[1] - 1][1]) for r in state["alerts"]}
            sizes[key] = record["events"]
            if progress is not None:
                progress(record, tag, state)
        for scope in ("all", *(("early", "later") if boundary is not None else ("separate",))):
            for tag, part in segment(paths, scope, boundary).items():
                total = collected[scope].setdefault(tag, {k: type(v)() for k, v in part.items()})
                for field, values in part.items():
                    total[field].update(values)
    return dict(sizes=sizes, posthoc=dict(audit),
                **{k: summarize(trial, v, partial=k != "all") for k, v in collected.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("past", type=Path)
    parser.add_argument("external", type=Path)
    args = parser.parse_args()
    expected = load(RESULTS / "acquisition-transfer.json")
    require(expected["seal"] == SEAL)
    development(args.past)
    for name in ("aml", "kyoto"):
        require(transfer(args.external, name) == expected["transfer"][name])
    print("Verified delayed acquisitions, displacement, follow-up alerts, first times and held-out subjects.")


if __name__ == "__main__":
    main()
