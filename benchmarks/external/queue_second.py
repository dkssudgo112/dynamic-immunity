"""An additional pre-transfer diagnostic. Preserve the strongest original control's first ticket."""

from __future__ import annotations

import argparse
from pathlib import Path
from itertools import groupby

from flow_independent import check, load
from flow_prepare import write
from queue_study import (
    FIT,
    CTU,
    CONTROLS,
    PER_HOUR,
    ROOT,
    ROUNDS,
    apply,
    method,
    parse_pair,
    pooled,
    read,
    report,
)


def merge(first, second):
    def hours(seq):
        return {w: list(v) for w, v in groupby(seq, lambda k: k[0] // PER_HOUR)}

    a, b = hours(first), hours(second)
    check(a.keys() == b.keys())
    result = []
    for w, items in a.items():
        check(len(items) == len(b[w]))
        result.append(items[0])
        if len(items) == 2:
            result.append(next(item for item in b[w] if item[1] != items[0][1]))
    return result


def rank(panel):
    return tuple(sum(v[k] for v in panel.values()) for k in ("hits", "opening_hits"))


def improves(replacement, current):
    if rank(replacement) <= rank(current):
        return False
    for keys in (("office1",), CTU):
        a, b = pooled(replacement, keys), pooled(current, keys)
        if not (
            a["hits"] >= b["hits"]
            and a["opening_hits"] >= b["opening_hits"]
            and a["unconfirmed"] <= b["unconfirmed"]
            and a["normal"] + a["response"] <= b["normal"] + b["response"]
            and a["reviewed"] == b["reviewed"]
        ):
            return False
    return True


def select(data, picks, frozen):
    start = frozen["start"]
    incumbent = start
    panels = {}
    steps = []
    for members in (CONTROLS, *(tuple(sorted(t["results"])) for t in frozen["turns"])):
        # Test alternatives against the same incumbent for the whole round.
        winner = incumbent
        for m in members:
            panel = {}
            for name, (_, truth) in data.items():
                chosen = merge(picks[start][name], picks[m][name])
                panel[name] = report(truth, chosen)
            panels[m] = panel
        for m in members:
            if improves(panels[m], panels[incumbent]) and rank(panels[m]) > rank(
                panels[winner]
            ):
                winner = m
        incumbent = winner
        steps.append(incumbent)
    check(panels[start] == frozen["controls"][start])
    return dict(first=start, seconds=steps, development=panels)


def replay(work, frozen):
    data = {n: read(work, n) for n in FIT}
    board, picks = apply(data, {k: method(k, {}) for k in CONTROLS})
    check(board == frozen["controls"])
    for t in frozen["turns"]:
        for tag, trial in t["results"].items():
            pair = parse_pair(t["proposals"][int(tag.split("_")[1]) - 1])
            stats, raw = apply(data, {tag: method(tag, {tag: pair})})
            check(stats[tag] == trial["outcomes"])
            picks.update(raw)
            print("reproduced", tag, flush=True)
    return select(data, picks, frozen)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--round", type=int, choices=range(1, ROUNDS + 1))
    args = p.parse_args()
    if args.round:
        res = replay(args.work, load(args.work / f"round-{args.round}.json"))
        write(args.work / f"second-{args.round}.json", res)
    else:
        res = replay(args.work, load(ROOT / "frozen.json"))
        check(res == load(ROOT / "second.json"))
    print("secondary", res["seconds"], flush=True)
