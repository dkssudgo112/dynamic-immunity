"""Study early coverage with previous network evidence as development only.

The research process is offline. Only the separate author process receives a scoped credential.
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
from itertools import groupby
from pathlib import Path
import time

from dynamic_immunity.control.flow_review import HISTORY, study
from dynamic_immunity.control.flow_timeline import CONTEXT, PeerHistory, rule
from dynamic_immunity.control.model import require
from flow_prepare import ROOT as PRIOR, digest, write
from flow_study import load, inputs

ROOT = PRIOR.parent / "network-transfer"
TURNS = 6
SITES = tuple(str(i) for i in range(1, 14))


def source(work):
    # Use only the previous experiment's now-spent recordings. Never take labels from evaluation media.
    expected = {**load(PRIOR / "frozen.json")["inputs"], **load(PRIOR / "audit.json")["inputs"]}
    compare = study()
    observations = {}
    for s in SITES:
        cases, receipts = inputs(work / "source", [int(s)])
        require(receipts[s] == expected[s])
        state = PeerHistory()
        rows = []
        for w, group in groupby(cases[s], lambda r: r[0]):
            batch = list(group)
            vectors = {a: x for _, a, _, x in batch}
            require(len(batch) == len(vectors))
            richer = state.extend(w, vectors)
            for _, a, y, x in batch:
                rows.append((w, a, y, richer[a], compare(x)[-1]))
        observations[s] = rows
    return observations, expected


def criteria(data):
    out = {}
    for s, rows in data.items():
        last = {}
        opened = set()
        marked = set()
        normal = set()
        source_hits = defaultdict(set)
        early = set()
        first = {}
        for j, (w, a, y, _, _) in enumerate(rows):
            if y == 1:
                first.setdefault(a, w)
                if w <= first[a] + 2:
                    early.add(j)
                if a not in last or w - last[a] > HISTORY:
                    opened.add(j)
                last[a] = w
                marked.add(j)
                source_hits[a].add(j)
            elif y == 2:
                normal.add(j)
        out[s] = (source_hits, opened, early, marked, normal)
    return out


def report(criteria, picks):
    result = {}
    for s, (actors, opened, early, marked, normal) in criteria.items():
        selected = picks[s]
        result[s] = dict(
            marked=len(marked),
            tp=len(selected & marked),
            actors=len(actors),
            found=sum(bool(hits & selected) for hits in actors.values()),
            early=sum(bool(hits & selected & early) for hits in actors.values()),
            episodes=len(opened),
            starts=len(selected & opened),
            fp=len(selected & normal),
            unknown=len(selected - marked - normal),
            reviewed=len(selected),
            queue=digest(sorted(selected)),
        )
    return result


def utility(stats):
    # Give an entire recording one vote rather than weighting it by duration or alert volume.
    values = [
        (
            2 * (x["found"] + x["early"]) * 1_000_000 // x["actors"]
            + 2 * x["starts"] * 1_000_000 // x["episodes"]
            + x["tp"] * 1_000_000 // x["marked"]
        )
        // 7
        for x in stats.values()
        if x["marked"]
    ]
    require(values)
    return sum(values) // len(values)


def cutoff(data, current, scores, turns):
    # One shared threshold. Protect every previously adjudicated normal. Bound each new increment.
    threshold = -1
    for s, rows in data.items():
        unknown = []
        count = 0
        for j, (_, _, y, _, _) in enumerate(rows):
            if y not in (1, 2):
                count += 1
            if j in current[s]:
                continue
            if y == 2:
                threshold = max(threshold, scores[s][j])
            if y not in (1, 2):
                unknown.append(scores[s][j])
        room = turns * max(1, count // 1000)
        if len(unknown) > room:
            threshold = max(threshold, sorted(unknown, reverse=True)[room])
    return threshold


def propose(data, criteria, current, method, turns=1):
    scores = {
        s: [method(x) if j not in current[s] else -1 for j, (_, _, _, x, _) in enumerate(rows)]
        for s, rows in data.items()
    }
    limit = cutoff(data, current, scores, turns)
    proposed = {s: current[s] | {j for j, v in enumerate(values) if v > limit} for s, values in scores.items()}
    stats = report(criteria, proposed)
    return limit, stats, proposed


def simple(x):
    # Fixed control. Equal allowance for all six additions, using one new-peer count score.
    return x[19] * 1000 + x[30]


def begin(data, criteria, receipts):
    base = {s: {j for j, (_, _, _, _, selected) in enumerate(rows) if selected} for s, rows in data.items()}
    threshold, stats, _ = propose(data, criteria, base, simple, TURNS)
    return {
        "schema": 1,
        "inputs": receipts,
        "features": list(CONTEXT),
        "base": report(criteria, base),
        "control": {"cut": threshold, "stats": stats},
        "turns": [],
    }, base


def vector_summary(rows):
    return [len(rows), [sum(col) // len(col) for col in zip(*rows, strict=True)]] if rows else None


def brief(data, criteria, state, current):
    # Summaries of *development* errors. One representative per source for persistent misses.
    groups = defaultdict(list)
    for s, rows in data.items():
        actors, opened, _, marked, normal = criteria[s]
        for hits in actors.values():
            j = min(hits)
            kind = "missed_source" if hits.isdisjoint(current[s]) else "seen_source"
            groups[kind].append(rows[j][3])
        for j in sorted(opened - current[s]):
            groups["missed_episode"].append(rows[j][3])
        for j in sorted(normal):
            groups["normal"].append(rows[j][3])
        for j in sorted(current[s] - normal - marked):
            groups["unknown_alert"].append(rows[j][3])
    past = [p for turn in state["turns"] for p in turn["proposals"] if "code" in p]
    winners = {turn["winner"] for turn in state["turns"]}
    kept = [p for p in past if p["name"] in winners]
    others = [p for p in past if p["name"] not in winners]
    examples = [
        dict(code=p["code"], cut=p["cut"], kept=p["name"] in winners, merit=p["merit"])
        for p in kept[-1:] + others[-1:]
    ]
    stats = report(criteria, current)
    gaps = sorted(
        stats.values(), key=lambda r: (r["found"] * 10000 // r["actors"], r["tp"] * 10000 // r["marked"])
    )
    return dict(
        turn=len(state["turns"]) + 1,
        groups={k: vector_summary(v) for k, v in groups.items()},
        history=[t["merit"] for t in state["turns"]],
        examples=examples,
        weakest=[
            [r[k] for k in ("actors", "found", "early", "episodes", "starts", "marked", "tp")] for r in gaps[:5]
        ],
    )


def step(data, criteria, state, current, answer):
    n = len(state["turns"]) + 1
    require(n <= TURNS and answer["request"] == digest(brief(data, criteria, state, current)))
    require(1 <= len(answer["proposals"]) <= 2 and answer["usage"]["calls"] == 1)
    turn = dict(
        generation=n,
        request=answer["request"],
        author=answer["author"],
        usage=answer["usage"],
        proposals=[],
        winner=None,
        merit=utility(report(criteria, current)),
    )
    existing = {p["identity"] for t in state["turns"] for p in t["proposals"] if "identity" in p}
    best = current
    for j, code in enumerate(answer["proposals"], 1):
        name = f"t{n}_{j}"
        try:
            method = rule(code)
            identifier = digest(ast.dump(ast.parse(code)))
            require(identifier not in existing)
            cut, stats, candidate = propose(data, criteria, current, method)
            existing.add(identifier)
            merit = utility(stats)
            record = dict(name=name, identity=identifier, code=code, cut=cut, stats=stats, merit=merit)
            if merit > turn["merit"]:
                best = candidate
                turn.update(winner=name, merit=merit)
        except (ValueError, ArithmeticError, TypeError, KeyError, IndexError, RecursionError):
            record = {"name": name, "rejected": digest(code)}
        turn["proposals"].append(record)
    state["turns"].append(turn)
    return best


def winners(state):
    return [p for turn in state["turns"] for p in turn["proposals"] if p["name"] == turn["winner"]]


def run(work, verify=False):
    data, receipts = source(work)
    target = criteria(data)
    state, current = begin(data, target, receipts)
    saved = load(ROOT / "frozen.json") if verify else None
    if not verify and not (work / "state-0.json").exists():
        write(work / "state-0.json", state)
    for n in range(1, TURNS + 1):
        message = brief(data, target, state, current)
        if verify:
            turn = saved["turns"][n - 1]
            answer = {k: turn[k] for k in ("author", "usage", "request")}
            answer["proposals"] = [p.get("code", "") for p in turn["proposals"]]
        else:
            pending = work / f"packet-{n}.json"
            if not pending.exists():
                write(pending, message)
            require(load(pending) == message)
            print("request", n, digest(message), flush=True)
            until = time.monotonic() + 1200
            while not (work / f"answer-{n}.json").is_file():
                require(time.monotonic() < until, "research response pending")
                time.sleep(0.5)
            answer = load(work / f"answer-{n}.json")
        current = step(data, target, state, current, answer)
        result = state["turns"][-1]
        if verify:
            for original, replayed in zip(turn["proposals"], result["proposals"], strict=True):
                if "rejected" in original:
                    require("rejected" in replayed and len(original["rejected"]) == 64)
                    replayed["rejected"] = original["rejected"]
        elif not (work / f"state-{n}.json").exists():
            write(work / f"state-{n}.json", state)
        else:
            require(load(work / f"state-{n}.json") == state)
        print(n, result["winner"], result["merit"], flush=True)
    if verify:
        require(state == saved, "research history differs")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    run(args.work, args.verify)
