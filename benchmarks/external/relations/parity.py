"""Rebuild features in Python. Check every score and tie on all IAM groups and large prefixes."""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
from array_score import Context, group_index, mix, pick
from data import ROOT, TASKS, matrices
from expand import displays
from flow_independent import check, fingerprint, load
from replay import Histogram
from study import programs

from dynamic_immunity.control.relation_review import (
    Frequencies,
    display,
    profile,
    select,
)
from dynamic_immunity.control.relations import History, Link


def verify(work, task):
    state = load(ROOT / "trajectory.json")
    name, trial = profile()
    check(name == state["authored"][-1])
    code = programs(state)[name]
    check(
        load(
            Path(__file__).resolve().parents[3]
            / "src/dynamic_immunity/control/relation_trial.json"
        )
        == {"name": name, "source": code, "study": fingerprint(state)}
    )
    vector = Context(code)
    control, base = Frequencies(), Histogram()
    history = History()
    folder = work / ("audit" if task in TASKS else task)
    windows = contacts = 0
    for t, data, signals in matrices(folder, task):
        if task in TASKS and windows >= 2 or task == "rba" and windows >= 5:
            break
        rows = [Link(*map(int, row[1:])) for row in data]
        values = history.vectors(t, rows)
        check(np.array_equal(np.array(values), signals))
        columns = list(np.ascontiguousarray(signals.T, dtype=np.int64))
        groups = [group_index(data[:, j]) for j in (1, 2, 3)]
        for points, batched in (
            (control.score(t, values), base.score(t, columns)),
            (
                [item[0] for item in trial.scores(t, rows, values)],
                vector.score(t, columns, groups),
            ),
        ):
            check(np.array_equal(batched, points))
            check(
                select(t, rows, points) == pick(batched, mix(len(rows), t), data[:, 1])
            )
            order = np.lexsort((mix(len(rows), t), -batched))
            expanded, _ = displays(data[:, 1], order)
            check(display(t, rows, points, 3) == expanded)
        contacts += len(rows)
        windows += 1
    check(contacts > 0)
    if task == "iam":
        check(contacts == load(folder / "input.json")["data"]["rows"])
    print("scalar and batch agree", task, windows, contacts, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=(*TASKS, "rba", "iam"))
    opt = p.parse_args()
    verify(opt.work, opt.task)
