"""The ranking path never takes a grade, a marker or a calendar date as input."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from hashlib import sha256

import numpy as np
from array_score import Context, group_index, mix, pick
from data import SHIFT, matrices
from flow_independent import check, fingerprint

CONTROLS = ("blind", "volume", "novelty", "familiar", "peer", "rarity")
DAYS = 30


class Histogram:
    def __init__(self):
        self.past = deque()
        self.counts = np.zeros((36, 65536), dtype=np.int64)

    def score(self, t, columns):
        while self.past and self.past[0][0] < t - 21:
            for table, (keys, n) in zip(
                self.counts, self.past.popleft()[1], strict=True
            ):
                table[keys] -= n
        points = np.zeros_like(columns[0])
        snapshot = []
        for x, table in zip(columns, self.counts, strict=True):
            keys = np.unique(x)
            n = np.bincount(x)[keys]
            weights = np.rint(10000 * np.log2(1 + table[: int(keys[-1]) + 1])).astype(
                np.int64
            )
            points -= weights[x]
            table[keys] += n
            snapshot.append((keys, n))
        self.past.append((t, snapshot))
        return points


def control(name, x):
    if name == "blind":
        return np.zeros_like(x[0])
    if name == "volume":
        return x[0] + x[1]
    if name == "novelty":
        return (x[23] == 0) * 8 + (x[24] == 0) * 4 + (x[21] == 0) * 2 + (x[25] == 0) * 1
    if name == "familiar":
        return (x[16] > 0) * (
            1 + (x[23] == 0) * 8 + (x[24] == 0) * 4 + (x[21] == 0) * 2
        ) + (x[25] == 0)
    if name == "peer":
        return ((x[16] > 0) * (x[23] == 0) * (1 + x[11]) * 10000 // (1 + x[19])) + x[12]
    raise ValueError("unknown control")


def truth(folder, task):
    marks = defaultdict(set)
    routes = defaultdict(set)
    dis = defaultdict(Counter)
    if task in ("legacy", "remote"):
        with (folder / "marks.tsv").open() as f:
            for line in f:
                stamp, actor, target, a, b, origin_ok, target_ok = map(
                    int, line.split()
                )
                t = (stamp - 1) // SHIFT
                dis[t].update(
                    raw=1,
                    source=origin_ok,
                    target=target_ok,
                    both=origin_ok * target_ok,
                )
                if task == "legacy":
                    check(actor > 0)
                    marks[t].add(actor)
                elif target_ok:
                    check(target > 0 and a > 0 and b > 0)
                    marks[t].add(target)
                    routes[t].add((target, a, b))
    elif task == "rba":
        with (folder / "rba-marks.tsv").open() as f:
            for line in f:
                t, actor, a, b, count = map(int, line.split())
                marks[t].add(actor)
                routes[t].add((actor, a, b))
                dis[t].update(raw=count)
    return marks, routes, dis


def overview(stream):
    actors = Counter()
    for _, cases in stream:
        actors.update(v[0] for v in cases)
    return {
        "reviewed_subjects": len(actors),
        "most_reviews": max(actors.values(), default=0),
        "singletons": sum(n == 1 for n in actors.values()),
    }


def new():
    return {
        "order": sha256(),
        "n": Counter(),
        "timeline": [],
        "success": set(),
        "evidence": set(),
        "by_day": defaultdict(Counter),
        "signals": defaultdict(Counter),
    }


def recorded(frame, d):
    for k in (
        "slots",
        "marks",
        "correct",
        "account_marks",
        "accounts",
        "groups",
        "events",
        "windows",
        "subjects",
        "matched_groups",
        "raw_markers",
    ):
        frame["n"][k] += 0
    return dict(
        frame["n"],
        **overview(frame["timeline"]),
        distinct_hits=len({q[1] for q in frame["success"]}),
        order=frame["order"].hexdigest(),
        hit_hash=fingerprint(sorted(frame["success"])),
        histogram={
            key: [v["n"], *[v[j] // max(1, v["n"]) for j in range(36)]]
            for key, v in frame["signals"].items()
        }
        if d
        else {},
    )


def collect(f, t, matrix, columns, scores, idx, mark, exact, summary, legacy, diagnose):
    chosen = [tuple(int(x) for x in matrix[i, 1:4]) for i in idx]
    hits = {r[0] for r in chosen} & mark
    links = set(chosen) & exact
    yes = {(t, a) for a in hits} if legacy else {(t, *r) for r in links}
    target = mark if legacy else exact
    check(len(idx) == len({r[0] for r in chosen}))
    f["order"].update(fingerprint([t, chosen]).encode())
    f["timeline"].append((t, chosen))
    f["success"].update(yes)
    f["evidence"].update((t, a) for a in hits)
    observed = len(np.unique(matrix[:, 1]))
    check(len(chosen) == min(10, observed))
    f["n"].update(
        slots=len(chosen),
        marks=len(target),
        correct=len(yes),
        account_marks=len(mark),
        accounts=len(hits),
        groups=len(matrix),
        events=int(np.sum(matrix[:, 6], dtype=np.int64)),
        windows=1,
        subjects=observed,
        matched_groups=len(links),
        raw_markers=summary["raw"],
        exact_source=summary["source"],
        exact_target=summary["target"],
        exact_both=summary["both"],
    )
    f["by_day"][t // 3].update(slots=len(idx), marks=len(target), correct=len(yes))
    if not diagnose:
        return

    def add(key, i):
        stats = f["signals"][key]
        stats["n"] += 1
        for j, col in enumerate(columns):
            stats[j] += min(255, int(col[i]))

    for j, r in zip(idx, chosen, strict=True):
        add(
            "chosen_hit"
            if (r[0] in hits if legacy else r in links)
            else "chosen_unmarked",
            j,
        )
    for r in target - (hits if legacy else links):
        options = np.flatnonzero(matrix[:, 1] == (r if legacy else r[0]))
        if not legacy:
            options = options[
                (matrix[options, 2] == r[1]) & (matrix[options, 3] == r[2])
            ]
        if len(options):
            add("missed", int(options[np.argmax(scores[options])]))


def devscore(frame):
    n = frame["n"]
    days = [v["correct"] / v["marks"] for v in frame["by_day"].values() if v["marks"]]
    check(days and n["marks"])
    return round(500000 * (n["correct"] / n["marks"] + sum(days) / len(days)))


def models(codes):
    return {
        n: Context(v) if v is not None else Histogram() if n == "rarity" else None
        for n, v in codes.items()
    }


def run(folder, task, codes, phase, *, start=0, stop=None):
    dev = phase == "dev"
    pool = models(codes)
    marks, links, d = truth(folder, task)
    results = {name: {} for name in pool}
    earlier = -1
    for t, matrix, features in matrices(folder, task):
        check(t > earlier)
        earlier = t
        if task in ("legacy", "remote"):
            if dev and t >= 30:
                break
            which = (
                "development"
                if 6 <= t < 30
                else "next"
                if 30 <= t < 48
                else "sparse"
                if 48 <= t < 69
                else "late"
                if 69 <= t < 90
                else "load"
                if t >= 90
                else None
            )
        else:
            which = (
                None
                if t < start
                else str(min(4, 1 + 4 * (t - start) // (stop - start)))
            )
        score_now = (dev and which == "development") or (
            not dev and which not in (None, "development")
        )
        x = list(np.ascontiguousarray(features.T, dtype=np.int64))
        groups = (
            [group_index(matrix[:, j]) for j in (1, 2, 3)]
            if any(isinstance(z, Context) for z in pool.values())
            else None
        )
        tie = mix(len(matrix), t)
        for name, method in pool.items():
            if isinstance(method, Context):
                score = method.score(t, x, groups)
            elif isinstance(method, Histogram):
                score = method.score(t, x)
            else:
                score = control(name, x)
            if not score_now:
                continue
            idx = pick(score, tie, matrix[:, 1])
            if which not in results[name]:
                results[name][which] = new()
            collect(
                results[name][which],
                t,
                matrix,
                x,
                score,
                idx,
                marks[t],
                links[t],
                d[t],
                task == "legacy",
                dev,
            )
    return results
