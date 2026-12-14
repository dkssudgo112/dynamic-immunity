"""Chronological, capacity-constrained research using only closed source windows."""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

from dynamic_immunity.control.flow_review import FIELDS, forest_score, program_score
from dynamic_immunity.control.model import require
from flow_prepare import DEV, TEST, ROOT, digest, write

CAL = (2, 4, 13)
TURNS = 6
ANCHOR_BP = 50
TOTAL_BP = 75


def load(path):
    return json.loads(path.read_bytes())


def inputs(work, indices):
    data, receipts = {}, {}
    for i in indices:
        record = load(work / f"counts-{i}.json")
        key = str(i)
        receipts[key] = dict(sha256=digest(record), **{k: v for k, v in record.items() if k != "rows"})
        data[key] = [(w, a, y, tuple(x)) for w, a, y, x in record["rows"]]
    return data, receipts


def marks(data, scores, cut):
    return {s: {j for j, v in enumerate(scores[s]) if v > cut} for s in data}


def union(left, right):
    return {s: left[s] | right[s] for s in left}


def cutoff(data, scores, incumbent, bp):
    """One shared strict cutoff, no *new* marked-normal alerts on any development capture."""
    limit = -1
    for s, rows in data.items():
        unknown, prior = [], 0
        require(len(rows) == len(scores[s]))
        for j, (_, _, y, _) in enumerate(rows):
            if y == 2:
                limit = max(limit, scores[s][j])
            elif y in (0, 3):
                if j in incumbent[s]:
                    prior += 1
                else:
                    unknown.append(scores[s][j])
        seats = (len(unknown) + prior) * bp // 10000 - prior
        require(seats >= 0)
        if seats < len(unknown):
            limit = max(limit, sorted(unknown, reverse=True)[seats])
    return limit


def measure(data, selected, original):
    stats = {}
    for s, rows in data.items():
        take, base = selected[s], original[s]
        hits = {j for j, r in enumerate(rows) if r[2] == 1}
        clean = {j for j, r in enumerate(rows) if r[2] == 2}
        people = {rows[j][1] for j in hits}
        ordered = sorted((rows[j][0], rows[j][1]) for j in take)
        stats[s] = dict(
            marked=len(hits),
            normal=len(clean),
            unknown=len(rows) - len(hits) - len(clean),
            tp=len(take & hits),
            fp=len(take & clean),
            unconfirmed=len(take - hits - clean),
            reviewed=len(take),
            gained=len((take - base) & hits),
            lost=len((base - take) & hits),
            new_normal=len((take - base) & clean),
            actors=len(people),
            actors_found=len({rows[j][1] for j in take & hits}),
            decisions=digest(ordered),
        )
    return stats


def brief(stats):
    result = []
    for a in stats.values():
        result.append([a[k] for k in ("marked", "tp", "normal", "fp", "unknown", "unconfirmed")])
    return result


def utility(stats):
    rates = [s["tp"] * 1_000_000 // s["marked"] for s in stats.values() if s["marked"]]
    return (sum(rates) // len(rates) + min(rates)) // 2 if rates else 0


def scores_by(data, method):
    return {s: [method(x) for _, _, _, x in rows] for s, rows in data.items()}


def controls(data, forest, saved=None):
    empty = {s: set() for s in data}
    ref = scores_by(data, lambda x: forest_score(forest, x))
    controls = {}
    for label, vals, bp in (
        ("anchor", ref, ANCHOR_BP),
        ("relaxed", ref, TOTAL_BP),
        ("volume", scores_by(data, lambda x: x[18]), TOTAL_BP),
        ("peers", scores_by(data, lambda x: x[19]), TOTAL_BP),
    ):
        cut = cutoff(data, vals, empty, bp) if saved is None else saved[label]["cut"]
        chosen = marks(data, vals, cut)
        if label == "anchor":
            anchor = chosen
        controls[label] = dict(cut=cut, stats=measure(data, chosen, anchor))
    return controls, anchor


def initial(work, forest):
    data, sources = inputs(work, DEV)
    require(all(sources[k]["sha256"] == h for k, h in forest["training"].items()))
    calibration = {str(s): data[str(s)] for s in CAL}
    baseline, anchor = controls(calibration, forest["trees"])
    return (
        dict(features=list(FIELDS), inputs=sources, forest=digest(forest), controls=baseline, turns=[]),
        calibration,
        anchor,
    )


def sample_stats(values):
    if not values:
        return None
    return [len(values), [sum(column) // len(values) for column in zip(*values)]]


def packet(data, current, state):
    by_group = {}
    for group, rows in data.items():
        selected = current[group]

        def cohort(tag, expected):
            return sample_stats(
                [x for j, (_, _, y, x) in enumerate(rows) if y == tag and (j in selected) == expected]
            )

        by_group[group] = dict(
            missed=cohort(1, False),
            covered=cohort(1, True),
            normal=cohort(2, False),
            flagged_unknown=cohort(0, True),
        )
    # Covariates only. No identifiers, filenames, absolute times or event strings are in this packet.
    history = [trial for t in state["turns"] for trial in t["trials"] if "code" in trial]
    accepted = {t["accepted"] for t in state["turns"]}
    best = [h for h in history if h["id"] in accepted]
    alt = [h for h in history if h["id"] not in accepted]
    recent = best[-1:] + sorted(alt, key=lambda h: h["utility"])[-1:] + history[-1:]
    return {
        "step": len(state["turns"]) + 1,
        "cohorts": list(by_group.values()),
        "progress": [r["utility"] for r in state["turns"]],
        "examples": list(
            {
                h["id"]: dict(
                    formula=h["code"], cut=h["cut"], accepted=h["id"] in accepted, counts=brief(h["stats"])
                )
                for h in recent
            }.values()
        ),
    }


def advance(data, anchor, current, state, response):
    n = len(state["turns"]) + 1
    require(n <= TURNS and digest(packet(data, current, state)) == response["request"])
    require(response["usage"]["calls"] == 1 and 1 <= len(response["proposals"]) <= 2)
    parent = next((r["accepted"] for r in reversed(state["turns"]) if r["accepted"]), "anchor")
    turn = {k: response[k] for k in ("request", "author", "usage")}
    turn.update(
        generation=n, parent=parent, accepted=None, trials=[], utility=utility(measure(data, current, anchor))
    )
    known = {r["key"] for g in state["turns"] for r in g["trials"] if "key" in r}
    winner = current
    for i, code in enumerate(response["proposals"], 1):
        name = f"g{n}_{i}"
        try:
            method = program_score(code)
            key = digest(ast.dump(ast.parse(code)))
            require(key not in known)
            observed = scores_by(data, method)
            cut = cutoff(data, observed, current, TOTAL_BP)
            proposed = union(current, marks(data, observed, cut))
            stats = measure(data, proposed, anchor)
            known.add(key)
            score = utility(stats)
            row = dict(id=name, key=key, code=code, cut=cut, stats=stats, utility=score)
            if score > turn["utility"]:
                winner = proposed
                turn.update(accepted=name, utility=score)
        except (ValueError, ArithmeticError, TypeError, KeyError, RecursionError, IndexError):
            row = dict(id=name, rejected=digest(code))
        turn["trials"].append(row)
    state["turns"].append(turn)
    return winner


def chosen(state):
    return [trial for turn in state["turns"] for trial in turn["trials"] if trial["id"] == turn["accepted"]]


def verify_study(work, forest, state):
    rebuilt, data, anchor = initial(work, forest)
    current = anchor
    require(len(state["turns"]) == TURNS)
    for turn in state["turns"]:
        # Rejected source is not published and never executed. Verify that it had no effect.
        response = {k: turn[k] for k in ("request", "author", "usage")}
        response["proposals"] = [p.get("code", "") for p in turn["trials"]]
        current = advance(data, anchor, current, rebuilt, response)
        for saved, again in zip(turn["trials"], rebuilt["turns"][-1]["trials"], strict=True):
            if "rejected" in saved:
                require(len(saved["rejected"]) == 64 and "rejected" in again)
                again["rejected"] = saved["rejected"]
    require(rebuilt == state, "different developer selection or metrics")


def audit(work, forest, state):
    verify_study(work, forest, state)
    test, source = inputs(work, TEST)
    refs, anchor = controls(test, forest["trees"], state["controls"])
    current = anchor
    generations = []
    for t in state["turns"]:
        if t["accepted"]:
            added = next(p for p in t["trials"] if p["id"] == t["accepted"])
            scores = scores_by(test, program_score(added["code"]))
            current = union(current, marks(test, scores, added["cut"]))
        generations.append(dict(accepted=t["accepted"], stats=measure(test, current, anchor)))
    return dict(frozen=digest(state), inputs=source, controls=refs, generations=generations)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("phase", choices=(*map(str, range(TURNS + 1)), "test", "verify"))
    args = p.parse_args()
    root = args.work
    if args.phase.isdigit():
        n = int(args.phase)
        state, data, anchor = initial(root, load(root / "trees.json"))
        current = anchor
        for i in range(1, n + 1):
            current = advance(data, anchor, current, state, load(root / f"reply-{i}.json"))
        write(root / f"selection-{n}.json", state)
        if n < TURNS:
            write(root / f"packet-{n + 1}.json", packet(data, current, state))
        print(n, brief(measure(data, current, anchor)), [t["accepted"] for t in state["turns"]])
    else:
        report = audit(root, load(ROOT / "trees.json"), load(ROOT / "frozen.json"))
        if args.phase == "test":
            write(root / "audit.json", report)
        else:
            require(report == load(ROOT / "audit.json"), "different holdout")
        print("anchor", brief(report["controls"]["anchor"]["stats"]))
        print("final", brief(report["generations"][-1]["stats"]))
