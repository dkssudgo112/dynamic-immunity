"""Rebuild delayed history, review order and all binary flags from the bins.

Uses a second arithmetic interpreter. Neither DuckDB nor the installed
engine is imported. Break down the two frozen detection profiles by
prior exposure to the detector without fitting anything on those strata.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from hashlib import sha256
from heapq import heappop, heappush
from pathlib import Path

from feedback_source import ROOT, day
from flow_independent import arithmetic, check, fingerprint, load


def prior(values):
    p = (values[23] + values[24] + 2 * values[25]) // 4
    r = (3 * p + 1000 * values[1]) // (3 + values[0])
    return (1000 * values[7] + 4 * r) // (4 + values[6])


def scoring(name, proof):
    if name.startswith("g") and "_" in name:
        i, j = map(int, name[1:].split("_"))
        expr = proof["turns"][i - 1]["proposals"][j - 1]
        parts = expr.split("\ndef explore(")
        return arithmetic(parts[0]), arithmetic("def rank(" + parts[1]) if len(
            parts
        ) > 1 else None
    scores = {
        "blind": lambda x: 0,
        "volume": lambda x: x[17] + 1000001 * x[19],
        "laplace": lambda x: x[21],
        "recent": lambda x: 1000 * (x[3] + 1) // (2 + x[2]),
        "history": lambda x: 500 if x[0] < 12 else x[21],
        "outlier": lambda x: x[20],
        "context": prior,
        "active": prior,
    }
    pick = None
    if name == "active":

        def pick(x):
            return 1000 * x[20] + min(x[21], 1000 - x[21])

    return scores[name], pick


def tags(row):
    a, b, c, d = row[:4]
    return [(1, a), (2, b), (3, a, b), (4, c, d), (5,)]


class Ledger:
    def __init__(self):
        self.pending = []
        self.days = Counter()
        self.previous = {}
        self.groups = Counter()
        self.n = Counter()
        self.y = Counter()
        self.votes = defaultdict(list)

    def features(self, t, batch):
        while self.pending and self.pending[0][0] <= t:
            valid, _, r, y = heappop(self.pending)
            self.n.update(tags(r))
            if y:
                self.y.update(tags(r))
            self.votes[r[0]].append((valid, y))
        counts = Counter()
        for x in batch:
            counts[x[0]] += x[4]
        output = []
        for row in batch:
            rule, _, size, bit, count, key = row
            z = tags(row)
            recent = self.votes[rule]
            fresh = [grade for d, grade in recent if t - d < 14]
            stamps = [(self.n[g], self.y[g]) for g in z]
            rates = [(y + 1) * 1000 // (n + 2) for n, y in stamps]
            aged = 3650 if not recent else min(t - recent[-1][0], 3650)
            gap = min(3650, t - self.previous.get(rule, t - 3650))
            x = [
                *stamps[0],
                len(fresh),
                sum(fresh),
                *stamps[1],
                *stamps[2],
                *stamps[3],
                *stamps[4],
                1 + recent[-1][1] if recent else 0,
                aged,
                self.days[rule],
                gap,
                self.groups[rule],
                counts[rule],
                count,
                size,
                bit,
                rates[0],
                rates[2],
                rates[1],
                rates[3],
                rates[4],
            ]
            output.append((key, rule, tuple(min(1000000, a) for a in x)))
        for rule in counts:
            self.days[rule] += 1
            self.previous[rule] = t
        self.groups.update(counts)
        return output


def measure(rows, name, task, proof, expected):
    f, explore = scoring(name, proof)
    cut = proof["results"][task][name]["detection"]["threshold"]
    check(cut == expected["threshold"])
    order = defaultdict(sha256)
    flags = defaultdict(sha256)
    stats = defaultdict(Counter)
    org0 = None
    for org, t, k, data, marks in rows:
        if org != org0:
            book = Ledger()
            org0 = org
        entries = book.features(t, data)
        limit = min(len({r[1] for r in entries}), 33 if task == "nad" else 3)
        extra = max(1, limit // 5) if explore and limit >= 2 else 0
        ranked = [(f(x), key, r, x) for key, r, x in entries]
        choices = {}
        for depth in (limit - extra, limit):
            if len(choices) == depth:
                continue
            candidates = (
                ranked
                if not choices
                else [
                    (explore(x), key, r, x)
                    for _, key, r, x in ranked
                    if r not in choices
                ]
            )
            for _, key, r, _ in sorted(candidates, reverse=True):
                choices.setdefault(r, key)
                if len(choices) == depth:
                    break
        check(len(choices) == limit)
        selected = set(choices.values())
        if k > 0:
            order[k].update(fingerprint([org, t, list(choices.values())]).encode())
        for row, (y, last, pos, n), (score, key, r, x) in zip(
            data, marks, ranked, strict=True
        ):
            if key in selected and y >= 0:
                heappush(book.pending, (last + 2, key, row, int(y == 1)))
            if k <= 0:
                continue
            hit = score >= cut
            flags[k].update(bytes.fromhex(key) + bytes([hit]))
            bucket = "voted" if x[0] else "seen_without_votes" if x[14] else "new_rule"
            s = stats[bucket]
            s["tp" if hit else "fn"] += pos
            s["fp" if hit else "tn"] += n - pos
            s["unknown"] += row[4] - n
    for k in range(1, 5):
        panel = expected["panels"][str(k)]
        check(
            order[k].hexdigest() == panel["review"]["order"]
            and flags[k].hexdigest() == panel["detect"]["order"]
        )
    for v in ("tp", "fp", "tn", "fn", "unknown"):
        check(sum(a[v] for a in stats.values()) == expected["total"]["detect"][v])
        for a in stats.values():
            a[v] += 0
    return {k: dict(v) for k, v in stats.items()}


def test(work, task):
    proof = load(ROOT / "trajectory.json")
    audit = load(ROOT / (task + ".json"))
    rows = []
    with (
        (work / (task + "-audit.jsonl")).open() as source,
        (work / (task + "-audit.grades")).open() as grades,
    ):
        for line, x in zip(source, grades, strict=True):
            org, t, data = json.loads(line)
            a, b, marks = json.loads(x)
            check((org, t) == (a, b))
            if task == "nad":
                k = sum(
                    t >= day(s)
                    for s in ("2023-04-01", "2023-07-01", "2023-10-01", "2024-01-01")
                )
            else:
                k = (
                    0
                    if t < day("2024-06-06")
                    else int(sha256(f"di-feedback-1/{org}".encode()).hexdigest(), 16)
                    % 5
                )
            rows.append((org, t, k, data, marks))
    detection = audit["comparisons"]["detect"]
    keep = (detection["leaders"][0], detection["authored"][-1])
    report = {}
    for name, result in audit["policies"].items():
        stats = measure(rows, name, task, proof, result)
        if name in keep:
            report[name] = stats
        print(task, name, "independent choices and flags verified", flush=True)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=("guide", "nad"))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    result = test(args.work, args.task)
    filename = args.task + "-history.json"
    if args.verify:
        check(result == load(ROOT / filename))
    else:
        with (args.work / filename).open("x") as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write("\n")
