"""Fixed-budget, label-separated human review. Never run a generated Python program."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import time

from dynamic_immunity.control.flow_pairs import INPUT, PAIR, learner
from dynamic_immunity.control.flow_queue import (
    Item,
    BASES,
    PER_HOUR,
    SLOTS,
    method,
    prioritize,
)
from dynamic_immunity.control.flow_review import HISTORY
from flow_independent import arithmetic, check, load
from flow_prepare import digest, write
from queue_prepare import CTU, FIT, HERE

ROOT = HERE.parent / "results" / "review-queue"
ROUNDS = 6
NAMES = ("normal", "response", "unconfirmed", "found", "missed")
CONTROLS = (*BASES,)


def read(work, key):
    meta = load(work / (key + ".json"))
    h = hashlib.sha256()
    rows = []
    labels = {}
    with (work / (key + ".jsonl")).open("rb") as f:
        for line in f:
            h.update(line)
            w, src, label, x, edges, n, b, c, t = json.loads(line)
            check((w, src) not in labels and label in range(5))
            labels[w, src] = label
            rows.append(
                Item(
                    w, src, tuple(x), tuple((tuple(e), m) for e, m in edges), n, b, c, t
                )
            )
    check(
        h.hexdigest() == meta["sha256"]
        and len(rows) == sum(meta["source_windows"].values())
    )
    return rows, labels


def openings(labels):
    last = {}
    start = set()
    for (w, s), y in sorted(labels.items()):
        if y in (1, 3):
            if s not in last or w - last[s] > HISTORY:
                start.add((w, s))
            last[s] = w
    return start


def report(labels, selected):
    # Labels enter only after ranking. Credit requires the exact source AND five-minute window.
    positive = {(w, s) for (w, s), y in labels.items() if y in (1, 3)}
    first = openings(labels)
    opportunities = Counter(h for h, _ in {(w // PER_HOUR, s) for w, s in positive})
    origins = {s for _, s in positive}
    picked = set(selected)
    hits = positive & picked
    first_each_hour = {}
    for w, s in selected:
        first_each_hour.setdefault(w // PER_HOUR, (w, s))
    scores = Counter(labels[k] for k in selected)
    check(len(picked) == len(selected) == len({(w // PER_HOUR, s) for w, s in picked}))
    return dict(
        windows=len(labels),
        marked=len(positive),
        openings=len(first),
        marked_origins=len(origins),
        available=sum(min(n, SLOTS) for n in opportunities.values()),
        marked_hours=len(opportunities),
        origins_found=len({s for _, s in hits}),
        reviewed=len(selected),
        hits=len(hits),
        mixed=scores[3],
        first_slot=len(set(first_each_hour.values()) & positive),
        opening_hits=len(first & hits),
        normal=scores[2],
        response=scores[4],
        unconfirmed=scores[0],
        decisions=digest(selected),
    )


def apply(data, arms):
    out = {k: {} for k in arms}
    all_picks = {k: {} for k in arms}
    for key, (rows, labels) in data.items():
        by_arm = {k: [] for k in arms}
        for _, batch in prioritize(rows, arms):
            for k, v in batch.items():
                by_arm[k].extend(v)
        for k, picks in by_arm.items():
            out[k][key] = report(labels, picks)
            all_picks[k][key] = picks
    return out, all_picks


def pooled(panel, sites):
    return {
        k: sum(panel[n][k] for n in sites)
        for k in next(iter(panel.values()))
        if k != "decisions"
    }


def points(stats):
    return (
        500000 * stats["hits"] // max(1, stats["available"])
        + 300000 * stats["opening_hits"] // max(1, stats["openings"])
        + 200000 * stats["first_slot"] // max(1, stats["marked_hours"])
    )


def utility(panel):
    office = points(panel["office1"])
    traces = [points(panel[c]) for c in CTU if panel[c]["marked"]]
    return (office + sum(traces) // len(traces)) // 2


def describe(panel):
    return [
        [
            p[k]
            for k in (
                "hits",
                "available",
                "opening_hits",
                "openings",
                "first_slot",
                "marked_hours",
                "normal",
                "response",
                "unconfirmed",
            )
        ]
        for p in (panel["office1"], pooled(panel, CTU))
    ]


def brief(n, data, board, chosen, programs, history):
    samples = {}
    for campus, sites in (("office", ("office1",)), ("traces", CTU)):
        sums = {g: [0] * (len(INPUT) - 5 + len(PAIR)) for g in NAMES}
        sizes = Counter()
        for key in sites:
            rows, labels = data[key]
            selected = set(chosen[key])
            for row in rows:
                k = row.window, row.source
                positive = labels[k] in (1, 3)
                if not positive and k not in selected:
                    continue
                group = (
                    ("found" if k in selected else "missed")
                    if positive
                    else {2: "normal", 4: "response", 0: "unconfirmed"}[labels[k]]
                )
                sizes[group] += 1
                # One high-volume counterpart per observation for feedback, not for scoring.
                edge = max(
                    row.edges, key=lambda pair: (pair[0][1], pair[0][0], pair[0])
                )[0]
                for j, v in enumerate(row.x + edge):
                    sums[group][j] += v
        samples[campus] = {
            g: [num, [v // num for v in sums[g]]] for g, num in sizes.items()
        }
    leaders = sorted(board, key=lambda k: -utility(board[k]))[:2]
    return dict(
        round=n,
        history=history,
        summaries=samples,
        examples=[
            dict(
                name=k,
                code=programs.get(k),
                counts=describe(board[k]),
                utility=utility(board[k]),
            )
            for k in leaders
        ],
    )


def parse_pair(text):
    check(type(text) is str and text.isascii() and len(text) <= 1800)
    lines = text.strip().split("\ndef rank(")
    check(len(lines) == 2 and lines[0].startswith("def observe(counts):"))
    pair = dict(observe=lines[0].rstrip(), rank="def rank(" + lines[1])
    learner(pair)
    return pair


def independent(pair):
    observe = arithmetic(pair["observe"].replace("def observe(", "def rank(", 1))
    rank = arithmetic(pair["rank"])

    def score(row):
        tally = Counter()
        for x, n in row.edges:
            v = observe(x)
            check(0 <= v <= 255)
            tally[v] += n
        amount = sum(tally.values())
        total = sum(a * b for a, b in tally.items())
        high = max(tally)
        return rank(
            (
                *row.x,
                high,
                total // amount,
                100 * (amount - tally[0]) // amount,
                total.bit_length(),
                min(255, tally[high]),
            )
        )

    return score


def replay(work, verify):
    data = {key: read(work, key) for key in FIT}
    frozen = load(ROOT / "frozen.json") if verify else None
    board, picks = apply(data, {k: method(k, {}) for k in CONTROLS})
    incumbent = max(board, key=lambda k: utility(board[k]))
    records = dict(
        inputs={key: load(work / (key + ".json")) for key in FIT},
        controls=board.copy(),
        start=incumbent,
        turns=[],
    )
    print("controls", [(k, utility(p)) for k, p in board.items()], flush=True)
    programs = {}
    history = [utility(board[incumbent])]
    for n in range(1, ROUNDS + 1):
        packet = brief(n, data, board, picks[incumbent], programs, history.copy())
        request = work / "packets" / f"request-{n}.json"
        reply = work / "packets" / f"answer-{n}.json"
        if verify:
            item = frozen["turns"][n - 1]
            answer = {k: item[k] for k in ("author", "request", "usage", "proposals")}
        else:
            if not request.exists():
                write(request, packet)
            check(load(request) == packet)
            until = time.monotonic() + 1800
            print("ready", n, incumbent, describe(board[incumbent]), flush=True)
            while not reply.exists():
                if time.monotonic() > until:
                    raise TimeoutError("no new proposal")
                time.sleep(1)
            answer = load(reply)
        check(
            answer["request"] == digest(packet) and 1 <= len(answer["proposals"]) <= 2
        )
        accepted = {}
        for index, code in enumerate(answer["proposals"], 1):
            tag = f"g{n}_{index}"
            pair = parse_pair(code)
            # Independent arithmetic must agree for *every* development score.
            main = method(tag, {tag: pair})
            secondary = independent(pair)

            def dual(row):
                left = main(row)
                check(left == secondary(row))
                return left

            grades, raw = apply(data, {tag: dual})
            programs[tag] = pair
            board.update(grades)
            picks.update(raw)
            accepted[tag] = dict(score=utility(board[tag]), outcomes=board[tag])
            print(
                "candidate", tag, utility(board[tag]), describe(board[tag]), flush=True
            )
            if utility(board[tag]) > utility(board[incumbent]):
                incumbent = tag
        history.append(utility(board[incumbent]))
        record = dict(
            **answer, results=accepted, retained=incumbent, utility=history[-1]
        )
        records["turns"].append(record)
        if verify:
            check(record == item)
        else:
            result = work / f"round-{n}.json"
            if not result.exists():
                write(result, records)
            check(load(result) == records)
        print("retained", n, incumbent, history[-1], flush=True)
    if verify:
        check(records == frozen)
        from queue_second import select

        check(select(data, picks, records) == load(ROOT / "second.json"))
        print("reproduced both trajectories", flush=True)
    return records


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    a = p.parse_args()
    replay(a.work, a.verify)
