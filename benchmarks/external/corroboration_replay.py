"""Replay sealed policies on every eligible event. Keep the original warnings intact."""
from __future__ import annotations

import argparse
from collections import Counter
from itertools import chain
import json
from pathlib import Path

from dynamic_immunity.control.model import digest, require
from dynamic_immunity.immune.corroboration import Contrasts, FIELDS, Policy, project
from corroboration_sources import INPUTS, collect, development, holdout, network_regression
from corroboration_study import run
from event_transfer import ordered
from hourly_sources import payments
from incremental_sources import INPUTS as PRIOR, profiles

RESULTS = Path(__file__).resolve().parents[1] / "results"
SEAL = "d73dee1c0e6fbc98f714ae2d703df07867a25da3c3169eb1706205cec79f117e"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def frozen():
    bundle = load(RESULTS / "corroboration-study.json")
    require(bundle["seal"] == SEAL == digest({k: v for k, v in bundle.items() if k != "seal"}))
    require(bundle["inputs"] == digest(load(INPUTS)) and bundle["trial"]["fields"] == list(FIELDS))
    require(bundle["usage"]["calls"] == len(bundle["answers"]) == 7 and bundle["usage"]["cost_usd"] <= 1.5)
    return bundle


def review_plan(trial, key, missing_action=None):
    return dict(format="di.corroboration.v1", fields=list(FIELDS), missing_action=missing_action,
                stages=trial["policies"][key])


def changes(current, previous):
    hits, normal, unknown, first = current
    a, b, c, times = previous
    shared = first.keys() & times.keys()
    return dict(gain=len(hits - a), lost=len(a - hits), new_normal=len(normal - b),
                new_unknown=len(unknown - c), actors=len(first.keys() - times.keys()),
                lost_actors=len(times.keys() - first.keys()), earlier=sum(first[k] < times[k] for k in shared),
                later=sum(first[k] > times[k] for k in shared))


def score(trial, traces, *, compile_policy=None):
    samples = list(chain.from_iterable(x.cases for x in traces))
    require(len(set(t.key for t in traces)) == len(traces))
    protected = [{(t.key, i) for t in traces for i, y in t.warnings.items() if y == j} for j in (1, 0, 2)]
    times = {(t.key, a): when for t in traces for a, when in t.first.items()}
    answers, raw = {}, {}
    paths = {k + str(step["generation"]): code for step in trial["steps"] for k, code in step["chosen"].items()}
    paths["first"] = paths["fixed1"]
    for name, stages in {**trial["policies"], "all": []}.items():
        policy = Policy(stages) if compile_policy is None else compile_policy(name, stages)
        outcomes = [s.copy() for s in protected]
        patterns, buckets = Contrasts(), Contrasts()
        first = times.copy()
        selected, lag, extra_actors = [], 0, set()
        missing, prior, by_stage = [0] * 3, [0] * 3, [0] * len(stages)
        for case in samples:
            index = policy.match(case.values)
            if not index and name != "all":
                continue
            patterns.add(tuple(case.values), case.verdict)
            if index:
                bucket = project(case.values, stages[index - 1]["features"])
                buckets.add((index, bucket), case.verdict)
                by_stage[index - 1] += 1
            key = case.source, case.line
            require(not any(key in s for s in outcomes))
            chosen = (1, 0, 2).index(case.verdict)
            outcomes[chosen].add(key)
            selected.append([*key, case.observed])
            missing[chosen] += case.values[4]
            prior[chosen] += int(bool(case.values[16] or case.values[17]))
            if case.verdict == 1:
                subject = case.source, case.actor
                first[subject] = min(first.get(subject, case.observed), case.observed)
                extra_actors.add(subject)
                lag += case.observed - case.ready
        result = (*outcomes, first)
        raw[name] = result
        answers[name] = dict(warnings=list(map(len, outcomes)),
                             added=[len(v - base) for v, base in zip(outcomes, protected, strict=True)],
                             missing=missing, previous_verdict=prior, stages=by_stage, actors=len(first),
                             added_actors=len(extra_actors), positive_seconds_after_ready=lag,
                             signature=digest(sorted(selected)), full=patterns.report(),
                             rules=buckets.report() if stages else None)
    for k, v in raw.items():
        for key, base in (("original", "base"), ("first", paths["first"]), ("nonai", paths["nonai4"])):
            answers[k]["vs_" + key] = changes(v, raw[base])
        require(not answers[k]["vs_original"]["lost"] and not answers[k]["vs_original"]["later"])
    differentials = []
    for step in trial["steps"]:
        chosen = step["chosen"]
        parent = raw[step["parents"]["revised"]]
        revised = raw[chosen["revised"]]
        delta = changes(revised, parent)
        require(not delta["lost"] and not delta["later"])
        differentials.append(dict(prior=delta, **{
            k: changes(revised, raw[chosen[k]]) for k in ("fixed", "same_parent", "fixed_support", "fixed_order")
        }))
    return dict(records=len(traces), events=sum(t.events for t in traces),
                grades=[sum(t.labels[i] for t in traces) for i in range(3)],
                reviews=sum(len(t.picks) for t in traces), opportunities=len(samples),
                opportunity_grades=[sum(x.verdict == k for x in samples) for k in (1, 0, 2)],
                missing=sum(x.values[4] for x in samples), pending=sum(r.pending for r in traces),
                dispatch=digest(sorted((t.key, i, at) for t in traces for i, at in t.picks.items())),
                original=digest(sorted((t.key, i) for t in traces for i in t.warnings)),
                paths=paths, results=answers, contrasts=differentials)


def regression(trial, previous, transactions, scratch):
    lab = [collect(key, ((x[0], x[1], x[2], x[3], x[-1]) for x in ordered(items, scratch)))
           for key, items in profiles(previous, load(PRIOR)["tqh"])]
    test = collect("test", sorted(payments(transactions, False), key=lambda r: r[0]))
    return dict(tqh=score(trial, lab), sparkov=score(trial, [test]))


def transfer(trial, source):
    return {k: score(trial, [collect(k, items)]) for k, items in holdout(source)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("history", "transactions", "previous", "source", "scratch"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--webids", type=Path, help="also replay the full earlier WEB-IDS23 recording")
    args = parser.parse_args()
    bundle = frozen()
    traces = development(args.history, args.transactions, args.scratch)
    trial = run(list(chain.from_iterable(t.cases for t in traces)),
                lambda tag, before, prompt: bundle["answers"][tag])
    require(trial == bundle["trial"])
    regenerated = dict(seal=SEAL, development=score(trial, traces), transfer=transfer(trial, args.source),
                       regression=regression(trial, args.previous, args.transactions, args.scratch))
    reference = load(RESULTS / "corroboration-transfer.json")
    network = reference.pop("webids")
    require(regenerated == reference)
    if args.webids is not None:
        require(score(trial, [network_regression(args.webids, args.scratch)]) == network)
        print("Verified protected reviews, original warnings and supplemental WEB-IDS23 outcomes.")
    print("Verified development, two transfers and two regression sets.")


if __name__ == "__main__":
    main()
