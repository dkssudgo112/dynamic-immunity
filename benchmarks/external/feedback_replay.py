"""Score each closed day before revealing the selected labels. No API, no fitting on hidden verdicts."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from hashlib import sha256
from heapq import heappop, heappush

from feedback_data import CAP, CUTS, panel
from flow_independent import arithmetic, check
from flow_prepare import digest

from dynamic_immunity.control.review_cycle import (
    FEATURES,
    Bin,
    Memory,
    choose,
    control,
    programs,
)


def batches(work, task, audit):
    path = work / (task + ("-audit" if audit else "-dev"))
    rows = []
    last = (-1, -1)
    with (
        path.with_suffix(".jsonl").open() as f,
        path.with_suffix(".grades").open() as g,
    ):
        for line, marks in zip(f, g, strict=True):
            org, d, data = json.loads(line)
            o, t, answers = json.loads(marks)
            check(last < (org, d) == (o, t) and data and len(data) == len(answers))
            last = (org, d)
            entries = [Bin(*r) for r in data]
            grades = {b.key: tuple(y) for b, y in zip(entries, answers, strict=True)}
            check(
                len(grades) == len(data)
                and all(
                    a in (-1, 0, 1, 2) and z >= d and 0 <= m <= known <= b.count
                    for b, (a, z, m, known) in zip(entries, answers)
                )
            )
            cohort = panel(task, org, d)
            check(audit or cohort <= 0)
            rows.append((org, d, cohort, entries, grades))
    check(rows)
    return rows


def inputs(rows):
    h = sha256()
    answers = sha256()
    counts = Counter()
    for org, d, k, bins, grades in rows:
        h.update(digest([org, d, k, bins]).encode())
        answers.update(digest(grades).encode())
        counts[k] += sum(b.count for b in bins)
    return {
        "inputs": h.hexdigest(),
        "labels": answers.hexdigest(),
        "population": {str(k): v for k, v in sorted(counts.items())},
    }


def formula(name, codes, alternate=False):
    if name not in codes:
        return control(name)
    return programs(codes[name], arithmetic) if alternate else programs(codes[name])


def replay(
    rows,
    task,
    policy,
    *,
    lag=2,
    shared=None,
    feedback=True,
    phase="dev",
    diagnose=False,
):
    prior = None
    traces = {}
    detection = defaultdict(list)
    metrics = defaultdict(Counter)
    notes = {s: [0] + [0] * len(FEATURES) for s in ("positive", "negative", "missed")}
    breadth = defaultdict(set)
    high = defaultdict(set)
    order = defaultdict(sha256)
    groups = defaultdict(dict)
    for org, d, k, bins, grades in rows:
        if org != prior:
            prior = org
            bank = Memory()
            pending = []
        while pending and pending[0][0] <= d:
            ready, _, b, y = heappop(pending)
            bank.confirm(ready, b, y)
        vectors = bank.vectors(d, bins)
        ranks = {v: policy[0](v) for _, v in vectors}
        decisions = choose(vectors, CAP[task], (ranks.__getitem__, policy[1]))
        picks = tuple(b.key for _, _, b, _, _ in decisions)
        traces[org, d] = picks
        # Labels remain outside the selectors. Only the delayed queue receives
        # outcomes of that policy's own choices, except in the shared-history audit.
        if feedback:
            returned = set(picks if shared is None else shared[org, d])
            for b in bins:
                if b.key in returned:
                    y, t, _, _ = grades[b.key]
                    if y != -1:
                        heappush(pending, (t + lag, b.key, b, y == 1))
        if phase == "dev" and k != 0 or phase == "audit" and k < 1:
            continue
        order[k].update(digest((org, d, picks)).encode())
        p = metrics[k]
        p["days"] += 1
        p["groups"] += sum(b.count for b in bins)
        p["positive_population"] += sum(g[2] for g in grades.values())
        eligible = {b.rule for b in bins if grades[b.key][2]}
        p["capacity_bound"] += min(len(eligible), CAP[task])
        p["reviews"] += len(picks)
        p["candidate_bins"] += len(bins)
        p["representative_bound"] += min(
            CAP[task], len({b.rule for b in bins if grades[b.key][0] == 1})
        )
        got = set()
        for _, key, b, _, role in decisions:
            y = grades[key][0]
            p[{-1: "unknown", 0: "other", 1: "positive", 2: "false_positive"}[y]] += 1
            p["explored"] += int(role == "explore")
            p["explore_hits"] += int(role == "explore" and y == 1)
            if y == 1:
                got.add(key)
                breadth[k].add((org, b.rule))
                high[k].add(key)
        cluster = org if task == "guide" else (d - CUTS[2]) // 7
        for b, v in vectors:
            _, _, yes, known = grades[b.key]
            detection[k].append((cluster, b.key, ranks[v], yes, known - yes))
        value = groups[k].setdefault(cluster, [0, 0])
        value[0] += len(picks)
        value[1] += len(got)
        if diagnose:
            for b, v in vectors:
                y = grades[b.key][0]
                label = (
                    "positive"
                    if b.key in got
                    else "missed"
                    if y == 1
                    else "negative"
                    if b.key in picks and y != -1
                    else None
                )
                if label:
                    a = notes[label]
                    a[0] += 1
                    for i, x in enumerate(v, 1):
                        a[i] += min(x, 10000)
    scores = {}
    for k, p in sorted(metrics.items()):
        for s in ("positive", "other", "unknown", "false_positive"):
            p[s] += 0
        check(
            p["positive"] + p["other"] + p["false_positive"] + p["unknown"]
            == p["reviews"]
        )
        check(
            p["positive"]
            <= p["representative_bound"]
            <= p["capacity_bound"]
            <= p["reviews"]
        )
        check(len(high[k]) == p["positive"])
        scores[k] = dict(p, breadth=len(breadth[k]), order=order[k].hexdigest())
    means = (
        {k: [x // max(a[0], 1) for x in a[1:]] for k, a in notes.items()}
        if diagnose
        else {}
    )
    return {
        "detection": detection,
        "scores": scores,
        "means": means,
        "traces": traces,
        "groups": groups,
        "high": high,
        "breadth": breadth,
    }


def profile(rows, task, policy):
    result = replay(rows, task, policy, diagnose=True)
    check(set(result["scores"]) == {0})
    report = calibrate(result["detection"][0])
    return dict(
        result["scores"][0],
        detection=report,
        means=result["means"],
        all_choices=digest(list(result["traces"].values())),
    )


def counts(tp, fp, tn, fn):
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def ratio(a, b):
    return 1_000_000 * a // max(1, b)


def f1(row):
    from fractions import Fraction

    return Fraction(2 * row["tp"], max(1, 2 * row["tp"] + row["fp"] + row["fn"]))


def calibrate(events):
    h = defaultdict(lambda: [0, 0])
    for _, _, score, y, n in events:
        h[score][0] += y
        h[score][1] += n
    yes = sum(z[0] for z in h.values())
    no = sum(z[1] for z in h.values())
    tp = fp = 0
    best = (-1, 0, 0)
    for threshold in sorted(h, reverse=True):
        tp += h[threshold][0]
        fp += h[threshold][1]
        r = counts(tp, fp, no - fp, yes - tp)
        key = (f1(r), -fp, threshold)
        if key > best:
            best = key
            result = dict(r, threshold=threshold, f1_ppm=int(key[0] * 1_000_000))
    return result


def classify(events, threshold):
    selected = {}
    groups = defaultdict(Counter)
    order = sha256()
    total = Counter(counts(0, 0, 0, 0))
    for cluster, key, score, y, n in events:
        flag = score >= threshold
        order.update(bytes.fromhex(key) + bytes([flag]))
        r = counts(y, n, 0, 0) if flag else counts(0, 0, n, y)
        groups[cluster].update(r)
        total.update(r)
        if flag and y:
            selected[key] = y
    return {
        "total": total,
        "by_block": groups,
        "hits": selected,
        "order": order.hexdigest(),
    }
