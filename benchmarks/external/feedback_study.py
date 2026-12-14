"""Self-authored daily review and discovery programs, selected without future panels."""

from __future__ import annotations

import argparse
from pathlib import Path

from feedback_data import ROOT, TASKS
from feedback_replay import batches, f1, formula, inputs, profile
from flow_independent import check, load
from flow_prepare import digest, write

from dynamic_immunity.control.review_cycle import CONTROLS, programs

ROUNDS = 6
ROLES = ("review", "detect")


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
    for task in TASKS:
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
    if names:
        retained.add(list(names)[-1])
    packet["retained"] = {k: names[k] for k in sorted(names.keys() & retained)}
    return packet


def select(state, rows, options, alternate=False):
    for t in TASKS:
        pool = state["results"][t]
        for name in options:
            p = formula(name, programs_in(state), alternate)
            pool[name] = profile(rows[t], t, p)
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
            path.append(max([*prior, *options], key=merit))


def start(rows, alternate):
    state = {
        "inputs": {t: inputs(rows[t]) for t in TASKS},
        "results": {t: {} for t in TASKS},
        "turns": [],
        "leaders": {t: {r: [] for r in ROLES} for t in TASKS},
    }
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
        {t: [state["leaders"][t][role][-1] for role in ROLES] for t in TASKS},
        flush=True,
    )


def run(work, n, verify):
    rows = {t: batches(work, t, False) for t in TASKS}
    folder = work / "packets"
    if verify:
        frozen = load(ROOT / "trajectory.json")
        state = start(rows, True)
        for answer in frozen["turns"]:
            advance(state, rows, answer, True)
        check(len(state["turns"]) == ROUNDS and state == frozen)
        print("verified all development choices and thresholds", flush=True)
        return
    folder.mkdir(mode=0o700, exist_ok=True)
    if not n:
        state = start(rows, False)
    else:
        state = load(work / f"stage-{n - 1}.json")
        check(
            state["inputs"] == {t: inputs(rows[t]) for t in TASKS}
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
