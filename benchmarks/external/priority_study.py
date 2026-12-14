"""Select mature and first-slice rankers without consulting any held-out queue."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import time

from dynamic_immunity.control.incident_priority import (
    CONTROLS,
    baseline,
    compile_score,
    tie,
)
from flow_independent import arithmetic, check, load
from flow_prepare import write
from priority_data import DEV, ROOT, labels
from prospective import digest

ROUNDS = 6
VIEWS = ("full", "opening")
GROUPS = ("hit", "omitted", "outside")
DEPTHS = (1, 5, 10, 20)


def dataset(work, panel):
    meta = load(work / (panel + ".json"))
    _, mapping, truth = labels(work / "source", panel)
    check(meta["grades"] == digest(truth) and meta["split"] == digest(list(mapping)))
    queues = {v: defaultdict(dict) for v in VIEWS}
    h = sha256()
    with (work / (panel + ".jsonl")).open("rb") as f:
        for line in f:
            h.update(line)
            view, org, key, w, vectors = json.loads(line)
            check(view in VIEWS and key not in queues[view][org] and vectors)
            queues[view][org][key] = (w, tuple(tuple(x) for x in vectors))
    check(h.hexdigest() == meta["observations"])
    check(set(queues["full"]) == set(queues["opening"]) == set(truth))
    for org, q in queues["full"].items():
        check(q.keys() == queues["opening"][org].keys() and set(truth[org]) <= set(q))
    return queues, truth


def parse_pair(text):
    check(type(text) is str and len(text) <= 1800 and text.isascii())
    parts = text.strip().split("\ndef observe(")
    check(len(parts) == 2 and parts[0].startswith("def rank(counts):"))
    spec = {"rank": parts[0].rstrip(), "probe": "def observe(" + parts[1]}
    compile_score(spec["rank"])
    compile_score(spec["probe"], "observe")
    return spec


def checked(text, kind="rank"):
    official = compile_score(text, kind)
    alternate = arithmetic(text.replace("def observe(", "def rank(", 1))

    def calculate(values):
        a = official(values)
        check(a == alternate(values))
        return a

    return calculate


def choose(queues, fn):
    picks = {}
    for org, items in queues.items():
        scores = [
            (sum(fn(x) for x in rows), tie(key), key, w)
            for key, (w, rows) in items.items()
        ]
        scores.sort(reverse=True)
        # No later arrivals compete for an earlier slot. Each group is its own clock.
        first = {}
        for _, _, key, w in scores:
            first.setdefault(w, key)
        picks[org] = ([k for _, _, k, _ in scores[:20]], dict(sorted(first.items())))
    return picks


def totals(values):
    return {k: sum(m[k] for m in values) for k in values[0]}


def measure(queues, truth, picks, live):
    metrics = {}
    for org, (chosen, first) in picks.items():
        ranks = truth[org]
        stats = {
            "at" + str(k): sum(ranks.get(c, 21) <= k for c in chosen[:k])
            for k in DEPTHS
        }
        stats["top20_in_ten"] = sum(k in ranks for k in chosen[:10])
        if live:
            counts = Counter(w for w, _ in queues[org].values())
            check(first.keys() == counts.keys())
            opportunities = Counter(
                queues[org][k][0] for k, v in ranks.items() if v <= 10
            )
            stats.update(
                tickets=len(first),
                action_windows=sum(n > 1 for n in counts.values()),
                high_in_competition=sum(
                    n for w, n in opportunities.items() if counts[w] > 1
                ),
                contested_capacity=sum(counts[w] > 1 for w in opportunities),
                actionable=sum(
                    ranks.get(k, 21) <= 10 for w, k in first.items() if counts[w] > 1
                ),
                delivered=sum(ranks.get(k, 21) <= 10 for k in first.values()),
            )
        metrics[org] = stats
    receipt = [
        [org, row[0], list(row[1].items()) if live else []]
        for org, row in sorted(picks.items())
    ]
    return dict(counts=totals(list(metrics.values())), order=digest(receipt)), metrics


def evaluate(data, fn):
    queues, truth = data
    summary = {}
    outputs = {}
    for view in VIEWS:
        q = queues[view]
        picks = choose(q, fn)
        summary[view], stats = measure(q, truth, picks, view == "opening")
        outputs[view] = (picks, stats)
    return summary, outputs


def quality(view, score):
    row = score[view]["counts"]
    if view == "full":
        return 4 * row["at10"] + 2 * row["at5"]
    return 3 * row["at10"] + 6 * row["actionable"]


def better(view, new, old):
    important = ("at10",) if view == "full" else ("at10", "actionable")
    return quality(view, new) > quality(view, old) and all(
        new[view]["counts"][k] >= old[view]["counts"][k] for k in important
    )


def initial(controls):
    return {v: max(CONTROLS, key=lambda k: quality(v, controls[k])) for v in VIEWS}


def comparable(summary):
    a = summary["full"]["counts"]
    b = summary["opening"]["counts"]
    return [a["at10"], a["at5"], b["at10"], b["actionable"], b["contested_capacity"]]


def groups_for(data, view, picks, fn):
    pool = defaultdict(list)
    for org, (chosen, _) in picks.items():
        relevant = {k for k, v in data[1][org].items() if v <= 10}
        selected = set(chosen[:10])
        for key in sorted(selected | relevant):
            group = (
                "hit"
                if key in selected and key in relevant
                else "omitted"
                if key in relevant
                else "outside"
            )
            terms = data[0][view][org][key][1]
            pool[group].append(max(terms, key=lambda v: (fn(v), v)))
    return pool


def summarize(pool):
    return {
        name: [len(rows), [sum(k) // len(rows) for k in zip(*rows)]]
        for name, rows in pool.items()
    }


def response(pool, fn):
    result = []
    for group in GROUPS:
        hist = Counter(fn(r) for r in pool.get(group, ()))
        result.append([hist[i] for i in range(5)])
    return result


def program(name, catalog):
    if name in CONTROLS:
        return baseline(name)
    return compile_score(catalog[name]["rank"])


def packet(n, data, leaders, catalog, scores, raw, trajectory, recent):
    examples = {}
    for view, k in leaders.items():
        fn = program(k, catalog)
        pool = groups_for(data, view, raw[k][view][0], fn)
        examples[view] = dict(
            name=k,
            rank=catalog[k]["rank"] if k in catalog else "",
            results=comparable(scores[k]),
            terms=summarize(pool),
        )
    return dict(round=n, examples=examples, history=list(trajectory), prior=recent)


def acquire(work, n, brief):
    root = work / "packets"
    root.mkdir(mode=0o700, exist_ok=True)
    request = root / f"request-{n}.json"
    reply = root / f"answer-{n}.json"
    if not request.exists():
        write(request, brief)
    check(load(request) == brief)
    until = time.monotonic() + 1200
    print("ready", n, flush=True)
    while not reply.exists():
        if time.monotonic() > until:
            raise TimeoutError("research call not received")
        time.sleep(1)
    return load(reply)


def study(work, verify):
    data = dataset(work, DEV)
    proof = load(ROOT / "trajectory.json") if verify else None
    scores, raw, catalog = {}, {}, {}
    for k in CONTROLS:
        scores[k], raw[k] = evaluate(data, baseline(k))
        print(k, comparable(scores[k]), flush=True)
    leaders = initial(scores)
    state = dict(
        input=load(work / (DEV + ".json")),
        controls=scores.copy(),
        initial=leaders.copy(),
        turns=[],
    )
    trajectory = []
    recent = []
    for n in range(1, ROUNDS + 1):
        brief = packet(n, data, leaders, catalog, scores, raw, trajectory, recent)
        if verify:
            item = proof["turns"][n - 1]
            answer = {k: item[k] for k in ("author", "proposals", "request", "usage")}
        else:
            answer = acquire(work, n, brief)
        check(answer["request"] == digest(brief) and 1 <= len(answer["proposals"]) <= 2)
        results = {}
        recent = []
        for j, text in enumerate(answer["proposals"], 1):
            key = f"g{n}_{j}"
            spec = parse_pair(text)
            catalog[key] = spec
            fn = checked(spec["rank"])
            probe = checked(spec["probe"], "observe")
            scores[key], raw[key] = evaluate(data, fn)
            investigation = {
                v: response(groups_for(data, v, raw[key][v][0], fn), probe)
                for v in VIEWS
            }
            results[key] = dict(score=scores[key], answers=investigation)
            recent.append(
                dict(
                    source=text, results=comparable(scores[key]), answers=investigation
                )
            )
            print(key, comparable(scores[key]), flush=True)
        old = leaders.copy()
        for view in VIEWS:
            eligible = [
                k for k in results if better(view, scores[k], scores[old[view]])
            ]
            if eligible:
                leaders[view] = max(eligible, key=lambda k: quality(view, scores[k]))
        row = [quality(v, scores[leaders[v]]) for v in VIEWS]
        record = dict(**answer, results=results, winners=leaders.copy(), merit=row)
        state["turns"].append(record)
        trajectory.append(row)
        if verify:
            check(record == item)
        else:
            dest = work / "results" / f"turn-{n}.json"
            if not dest.exists():
                write(dest, state)
            check(load(dest) == state)
        print("selected", n, leaders["full"], leaders["opening"], *row, flush=True)
    if verify:
        check(proof == state)
    return state


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    study(args.work, args.verify)
