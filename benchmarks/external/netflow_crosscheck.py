"""A separate source-history and arithmetic implementation using the shared 36-column observations.

No Dynamic Immunity modules, learning code, model gateway or network. The shared feature reduction
is checked separately against the original raw-window reducer. Never execute contributed programs.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys

from flow_independent import arithmetic, points, check, load
from netflow_fetch import NAMES

HERE = Path(__file__).parent
ROOT = HERE.parent / "results/network-transfer"
PROFILE = HERE.parents[1] / "src/dynamic_immunity/control/flow_trial.json"
COLUMNS = (0, 1, 2, 6, 7, 9, 13, 15, 22, 24, 30, 34)


def enrich(path):
    previous = deque()
    with path.open("rb") as f:
        for w, rows in groupby(map(json.loads, f), lambda item: item[0]):
            while previous and w - previous[0][0] > 6:
                previous.popleft()
            old = [sorted(row[k] for _, batch in previous for row in batch.values()) for k in COLUMNS]
            now = {}
            for _, a, n, total, values in rows:
                matches = [(t, b[a]) for t, b in previous if a in b]
                population = len(old[0]) - len(matches)
                since = w - matches[-1][0] if matches else 0
                own_avg = []
                tails = [[], []]
                for k, reference in zip(COLUMNS, old, strict=True):
                    x = values[k]
                    own = [v[k] for _, v in matches]
                    own_avg.append(sum(own) // (len(own) or 1))
                    large = len(reference) - bisect_left(reference, x) - sum(v >= x for v in own)
                    small = bisect_right(reference, x) - sum(v <= x for v in own)
                    for out, cut in zip(tails, (large, small)):
                        power = 0
                        while (cut + 1) << (power + 1) <= population + 1:
                            power += 1
                        out.append(power)
                now[a] = values
                yield (
                    w,
                    a,
                    n > 0,
                    tuple(values),
                    tuple(values + [population.bit_length(), since] + own_avg + tails[0] + tails[1]),
                )
            previous.append((w, now))


def flags(state, old):
    extras = [(arithmetic(p["code"]), p["cut"]) for p in old["extras"]]
    turns = [
        next(((arithmetic(p["code"]), p["cut"]) for p in t["proposals"] if p["name"] == t["winner"]), None)
        for t in state["turns"]
    ]

    def mark(x, history):
        main = points(old["trees"], x)
        original = main > old["anchor"]
        candidate = original or any(f(x) > limit for f, limit in extras)
        loud = x[18] > old["volume"]
        combined = candidate or loud
        result = {
            "anchor": original,
            "relaxed": main > old["relaxed"],
            "candidate": candidate,
            "volume": loud,
            "combined": combined,
            "control": combined or (1000 * x[19] + x[30]) > state["control"]["cut"],
        }
        active = combined
        for i, entry in enumerate(turns, 1):
            if not active and entry:
                active = entry[0](history) > entry[1]
            result[f"turn{i}"] = active
        return result

    return mark


def verify(work, name, reference=ROOT):
    state = load(ROOT / "frozen.json")
    decide = flags(state, load(PROFILE))
    first, last = {}, {}
    positive = 0
    counters = defaultdict(Counter)
    starts = defaultdict(dict)
    selected = defaultdict(sha256)
    n = 0
    for w, a, truth, x, history in enrich(work / f"{name}.jsonl"):
        outcome = decide(x, history)
        n += 1
        if truth:
            first.setdefault(a, w)
            opening = a not in last or w - last[a] > 6
            last[a] = w
            positive += 1
        for method, fired in outcome.items():
            if not fired:
                continue
            selected[method].update(f"{w}/{a}\n".encode())
            counter = counters[method]
            if truth:
                starts[method].setdefault(a, w)
                counter["tp"] += 1
                counter["episodes_at_start"] += opening
            else:
                counter["fp"] += 1
    saved = load(reference / f"{name}-review.json")
    check(n == saved["counts"]["source_windows"] and positive == saved["counts"]["positive"])
    for method, m in saved["methods"].items():
        detected = starts[method]
        delays = sorted(t - first[a] for a, t in detected.items())
        check(selected[method].hexdigest() == m["decisions"])
        check(all(counters[method][k] == m[k] for k in ("tp", "fp", "episodes_at_start")))
        check(m["marked_sources"] == len(first) and m["found_sources"] == len(delays))
        check(
            m["within_two_more_windows"] == sum(t < 3 for t in delays)
            and m["first_window_hits"] == delays.count(0)
        )
        check(
            m["median_delay_seconds_among_hits"]
            == (150 * (delays[len(delays) // 2] + delays[(len(delays) - 1) // 2]) if delays else None)
        )
    print(name, n, "windows", len(saved["methods"]), "decision sets checked", flush=True)


if __name__ == "__main__":
    for dataset in NAMES if len(sys.argv) == 2 else [sys.argv[2]]:
        check(dataset in NAMES)
        verify(Path(sys.argv[1]), dataset)
