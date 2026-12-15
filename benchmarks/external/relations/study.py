"""Freeze the available decisions before the later and transfer tasks."""

from __future__ import annotations

import argparse
from pathlib import Path

from data import ROOT, TASKS, store
from flow_independent import check, fingerprint, load
from replay import CONTROLS, devscore, recorded, run

TURNS = 6


def programs(state):
    return {
        f"g{i}_{j}": code
        for i, row in enumerate(state["turns"], 1)
        for j, code in enumerate(row["proposals"], 1)
    }


def totals(row):
    return [
        *[row[t]["correct"] for t in TASKS],
        *[row[t]["accounts"] for t in TASKS],
        row["merit"],
    ]


def packet(state):
    prog = programs(state)
    prior = list(prog)[-2:]
    lead = state["leaders"][-1]
    best = state["authored"][-1] if prog else None
    group = list(dict.fromkeys([lead, *([best] if best else []), *prior]))
    diagnostics = {}
    for t in TASKS:
        row = state["results"][lead][t]
        diagnostics[t] = {
            "eligible": [
                row[k]
                for k in ("marks", "account_marks", "windows", "groups", "subjects")
            ],
            "means": row["histogram"],
        }
    return {
        "turn": len(state["turns"]) + 1,
        "lead": lead,
        "measurements": diagnostics,
        "comparisons": {k: totals(v) for k, v in state["results"].items()},
        "past": {k: prog[k] for k in group if k in prog},
    }


def select(state, work, codes):
    options = {}
    for t in TASKS:
        frames = run(work / "dev", t, codes, "dev")
        for name, items in frames.items():
            check(set(items) == {"development"})
            frame = items["development"]
            stats = recorded(frame, True)
            stats["utility"] = devscore(frame)
            options.setdefault(name, {})[t] = stats
    for name, row in options.items():
        row["merit"] = sum(row[t]["utility"] for t in TASKS)
        state["results"][name] = row
        print(name, totals(row), flush=True)
    if not state["leaders"]:
        lead = max(options, key=lambda k: options[k]["merit"])
    else:
        prior = state["leaders"][-1]
        eligible = [
            k
            for k, row in options.items()
            if all(
                row[t]["correct"] >= state["results"][prior][t]["correct"]
                for t in TASKS
            )
        ]
        lead = max([prior, *eligible], key=lambda k: state["results"][k]["merit"])
        state["authored"].append(
            max(
                [*state["authored"][-1:], *codes],
                key=lambda k: state["results"][k]["merit"],
            )
        )
    state["leaders"].append(lead)
    print(
        "selected",
        len(state["turns"]),
        lead,
        totals(state["results"][lead]),
        flush=True,
    )


def add(state, work, answer):
    turn = len(state["turns"]) + 1
    check(turn <= TURNS and answer["request"] == fingerprint(packet(state)))
    check(answer["usage"]["calls"] == 1 and answer["usage"]["estimated_calls"] == 0)
    check(
        answer["author"] in ("claude-opus-5-5", "gpt-5.5")
        and 1 <= len(answer["proposals"]) <= 2
    )
    state["turns"].append(answer)
    select(
        state,
        work,
        {f"g{turn}_{i}": code for i, code in enumerate(answer["proposals"], 1)},
    )


def start(work):
    state = {
        "turns": [],
        "leaders": [],
        "authored": [],
        "input": load(work / "dev/input.json"),
        "results": {},
    }
    select(state, work, dict.fromkeys(CONTROLS))
    return state


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("turn", type=int, nargs="?", choices=range(TURNS + 1), default=0)
    p.add_argument("--verify", action="store_true")
    opt = p.parse_args()
    if opt.verify:
        state = start(opt.work)
        ref = load(ROOT / "trajectory.json")
        for attempt in ref["turns"]:
            add(state, opt.work, attempt)
        usage = load(ROOT / "usage.json")
        check(state == ref and 0 < len(state["turns"]) <= TURNS)
        check(len(state["turns"]) == TURNS or usage["attempts"] == 8)
        print("development selection verified")
    else:
        packets = opt.work / "packets"
        packets.mkdir(mode=0o700, exist_ok=True)
        if not opt.turn:
            state = start(opt.work)
        else:
            state = load(opt.work / f"state-{opt.turn - 1}.json")
            check(
                state["input"] == load(opt.work / "dev/input.json")
                and opt.turn == len(state["turns"]) + 1
            )
            add(state, opt.work, load(packets / f"answer-{opt.turn}.json"))
        store(opt.work / f"state-{opt.turn}.json", state)
        if opt.turn < TURNS:
            store(packets / f"request-{opt.turn + 1}.json", packet(state))
