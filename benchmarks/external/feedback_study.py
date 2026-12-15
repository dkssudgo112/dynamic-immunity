"""Self-authored daily review and discovery programs, selected without future panels."""

from __future__ import annotations

import argparse
from pathlib import Path

from feedback_data import ROOT, TASKS
from feedback_replay import batches, f1, formula, inputs, profile, replay
from flow_independent import check, load
from flow_prepare import digest, write

from dynamic_immunity.control.review_cycle import (
    CONTROLS,
    improves_review,
    programs,
    review_change,
)

ROUNDS = 6
ROLES = ("review", "detect")
DIAGNOSTICS = ("kept", "lost", "gain", "extra_false", "extra_unknown", "lost_breadth")


def programs_in(state):
    return {
        f"g{i}_{k}": code
        for i, t in enumerate(state["turns"], 1)
        for k, code in enumerate(t["proposals"], 1)
    }


def compact(x):
    d = x["detection"]
    return [
        x["positive"],
        x["breadth"],
        x["false_positive"],
        d["threshold"],
        d["tp"],
        d["fp"],
        d["fn"],
        d["f1_ppm"],
    ]


def request(state):
    names = programs_in(state)
    packet = {"step": len(state["turns"]) + 1, "sets": {}}
    retained = set()
    for task in state["results"]:
        x = state["results"][task]
        summary = state["leaders"][task]
        latest = {r: summary[r][-1] for r in ROLES}
        retained.update(latest.values())
        first = x["blind"]
        packet["sets"][task] = {
            "sizes": [
                first[k]
                for k in (
                    "groups",
                    "positive_population",
                    "reviews",
                    "representative_bound",
                )
            ],
            "best": latest,
            "results": {
                n: compact(x[n])
                for n in [*CONTROLS, *list(names)[-4:], *latest.values()]
            },
            "diagnosis": x[latest["review"]]["means"],
        }
        if state.get("protect_review"):
            packet["sets"][task]["changes"] = {
                n: [delta[k] for delta in x[n]["review_changes"] for k in DIAGNOSTICS]
                for n in list(names)[-4:]
            }
    if names:
        retained.add(list(names)[-1])
    packet["retained"] = {k: names[k] for k in sorted(names.keys() & retained)}
    return packet


def compare(prior, proposed):
    # Compare whole histories, including the effects of different earlier votes.
    check(prior["traces"].keys() == proposed["traces"].keys())
    check(all(len(v) == len(proposed["traces"][k]) for k, v in prior["traces"].items()))
    return review_change(
        prior["scores"][0],
        proposed["scores"][0],
        prior["high"][0],
        proposed["high"][0],
    )


def eligible(record):
    return improves_review(*record["review_changes"])


def select(state, rows, options, alternate=False):
    codes = programs_in(state)
    for t in rows:
        pool = state["results"][t]
        history = state["leaders"][t]["review"]
        guarded = state.get("protect_review") and bool(history)
        if guarded:
            current = formula(history[-1], codes, alternate)
            baseline = replay(rows[t], t, current)
            slow = replay(rows[t], t, current, lag=7)
        for name in options:
            p = formula(name, codes, alternate)
            result = replay(rows[t], t, p, diagnose=True)
            pool[name] = profile(result)
            if guarded:
                pool[name]["review_changes"] = [
                    compare(baseline, result),
                    compare(slow, replay(rows[t], t, p, lag=7)),
                ]
            print(t, name, compact(pool[name]), flush=True)
        for role in ROLES:
            path = state["leaders"][t][role]

            def merit(n, pool=pool, role=role):
                return (
                    pool[n]["positive"]
                    if role == "review"
                    else f1(pool[n]["detection"])
                )

            prior = path[-1:] if path else []
            choices = options
            if role == "review" and guarded:
                choices = [n for n in options if eligible(pool[n])]
            path.append(max([*prior, *choices], key=merit))


def start(rows, alternate, *, historical=False):
    state = {
        "inputs": {t: inputs(rows[t]) for t in rows},
        "results": {t: {} for t in rows},
        "turns": [],
        "leaders": {t: {r: [] for r in ROLES} for t in rows},
    }
    if not historical:
        state["protect_review"] = True
    select(state, rows, CONTROLS, alternate)
    return state


def advance(state, rows, answer, alternate):
    n = len(state["turns"]) + 1
    check(n <= ROUNDS and answer["request"] == digest(request(state)))
    check(answer["author"] in ("claude-opus-5-5", "gpt-5.5"))
    check(answer["usage"]["calls"] == 1 and answer["usage"]["estimated_calls"] == 0)
    check(1 <= len(answer["proposals"]) <= 2)
    for code in answer["proposals"]:
        programs(code)
    state["turns"].append(answer)
    options = [f"g{n}_{k + 1}" for k in range(len(answer["proposals"]))]
    select(state, rows, options, alternate)
    print(
        "selected",
        n,
        {t: [state["leaders"][t][role][-1] for role in ROLES] for t in rows},
        flush=True,
    )


def verify_retention(guide):
    frozen = load(ROOT / "retention.json")
    rows = {"guide": guide}
    state = start(rows, True)
    for answer in frozen["turns"]:
        advance(state, rows, answer, True)
    check(len(state["turns"]) == 3 and digest(state) == frozen["development"])
    print("verified paired development decisions at both delays", flush=True)


def run(work, n, verify):
    rows = {t: batches(work, t, False) for t in TASKS}
    folder = work / "packets"
    if verify:
        frozen = load(ROOT / "trajectory.json")
        state = start(rows, True, historical=True)
        for answer in frozen["turns"]:
            advance(state, rows, answer, True)
        check(len(state["turns"]) == ROUNDS and state == frozen)
        print("verified all development choices and thresholds", flush=True)
        verify_retention(rows["guide"])
        return
    folder.mkdir(mode=0o700, exist_ok=True)
    if not n:
        state = start(rows, False)
    else:
        state = load(work / f"stage-{n - 1}.json")
        check(
            state.get("protect_review") is True
            and state["inputs"] == {t: inputs(rows[t]) for t in TASKS}
            and len(state["turns"]) == n - 1
        )
        advance(state, rows, load(folder / f"answer-{n}.json"), False)
    write(work / f"stage-{n}.json", state)
    if n < ROUNDS:
        write(folder / f"request-{n + 1}.json", request(state))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("work", type=Path)
    ap.add_argument("turn", type=int, nargs="?", choices=range(ROUNDS + 1), default=0)
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    run(args.work, args.turn, args.verify)
