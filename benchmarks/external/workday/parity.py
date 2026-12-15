"""Replay the pinned queue from the installed pure Python engine on every account-day."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from time import monotonic

from corpus import ROOT, data
from flow_independent import check, fingerprint, load
from grade import interval, release
from vector import Panel

from dynamic_immunity.control.workday import History, control, order
from dynamic_immunity.control.workday_review import queues, trial


def verify(work, phase):
    stats, raw = data(work, release(phase), False)
    start, stop = interval(phase, stats["days"])
    expected = load(ROOT / (phase + ".json"))
    model, functions = trial()
    frozen = load(ROOT / "frozen.json")
    check(fingerprint(frozen) == model["study"] == expected["frozen"])
    name = model["name"]
    idx, offset = map(int, name[1:].split("_"))
    code = frozen["turns"][idx - 1]["proposals"][offset - 1]
    check(model["code"] == code)
    names = {
        "control": model["control"],
        "standalone": name,
        "supplement": "plus_" + name,
    }
    vector = Panel(raw)
    counted = Counter()
    fixed = vector.controls()
    batched = vector.author(code)
    memory = History()
    observed = {key: [] for key in names}
    durations = []
    for day, sl in vector.spans:
        values = {int(row[1]): tuple(map(int, row[2:])) for row in raw[sl]}
        stamp = monotonic()
        actors, inputs, scores = memory.score(day, values, functions)
        which = queues(day, model, inputs, scores)
        durations.append(monotonic() - stamp)
        check(actors == vector.user[sl].tolist() and scores == batched[sl].tolist())
        for j, series in enumerate(vector.base):
            check([r[j] for r in inputs] == series[sl].tolist())
        for k, a in fixed.items():
            v = [control(k, x) for x in inputs]
            check(v == a[sl].tolist())
            check(len(order(day, v)) == min(10, len(v)))
        counted.update(dates=1, rows=len(inputs))
        if start <= day < stop:
            for key, indices in which.items():
                observed[key].extend((day, actors[i]) for i in indices)
    for key, name in names.items():
        check(fingerprint(observed[key]) == expected["programs"][name]["10"]["order"])
    check(counted["rows"] == len(raw))
    times = sorted(durations)
    print(
        "installed replay",
        phase,
        dict(counted),
        "median/p95 ms",
        [round(times[int((len(times) - 1) * q)] * 1000, 2) for q in (0.5, 0.95)],
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("phase", choices=("later", "transfer"))
    opts = parser.parse_args()
    verify(opts.work, opts.phase)
