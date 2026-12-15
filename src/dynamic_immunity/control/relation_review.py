"""Local comparison of a pinned exploratory observer against prior contact frequencies."""

from __future__ import annotations

from collections import Counter, deque
from contextlib import closing
from hashlib import sha256
from itertools import groupby
from math import log2
from pathlib import Path

from .model import HEX, exact, parse, require
from .relations import HORIZON, INPUTS, WINDOW, History, Link, Observer, compile_pair

PROFILE_DIGEST = "6390efe2cd49faf16da7419b2c7590678614ac13e7b6a88167dd76ae5a66cd8d"
MAX_WINDOWS = 3 * 366 * 5
MAX_ROWS = 10000000
MAX_BATCH = 100000
IDS = ("actor", "origin", "destination")
CLOCK = ("first", "last")
MASK = (1 << 64) - 1


def profile():
    raw = (
        Path(__file__)
        .with_name("relation_trial.json")
        .read_bytes()
        .replace(b"\r\n", b"\n")
    )
    require(sha256(raw).hexdigest() == PROFILE_DIGEST)
    item = parse(raw, 4096)
    exact(item, ("name", "source", "study"))
    return item["name"], Observer(compile_pair(item["source"]))


def mix(index, window):
    v = ((window + 1) << 32) + index
    v = ((v ^ (v >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    v = ((v ^ (v >> 27)) * 0x94D049BB133111EB) & MASK
    return v ^ (v >> 31)


def display(t, rows, scores, depth):
    require(len(rows) == len(scores))
    require(type(depth) is int and depth in (1, 3))
    review = {}
    for i in sorted(range(len(rows)), key=lambda j: (-scores[j], mix(j, t))):
        a = rows[i].actor
        if len(review) == 10 and a not in review:
            continue
        group = review.setdefault(a, [])
        if len(group) < depth:
            group.append(i)
        if depth == 1 and len(review) == 10:
            break
    return list(review.values())


def select(t, rows, scores):
    return [group[0] for group in display(t, rows, scores, 1)]


class Frequencies:
    """Independent scalar calculation of historical integer bin frequencies."""

    def __init__(self):
        self.history = deque()
        self.counts = [Counter() for _ in INPUTS]
        self.last = -1

    def score(self, t, values):
        require(t > self.last and values)
        while self.history and self.history[0][0] < t - HORIZON:
            _, snapshot = self.history.popleft()
            for counts, part in zip(self.counts, snapshot, strict=True):
                for k, n in part.items():
                    counts[k] -= n
                    if not counts[k]:
                        del counts[k]
        scores = [0] * len(values)
        snapshot = []
        for j, counts in enumerate(self.counts):
            part = Counter(row[j] for row in values)
            table = {key: round(10000 * log2(1 + counts[key])) for key in part}
            for i, row in enumerate(values):
                scores[i] -= table[row[j]]
            counts.update(part)
            snapshot.append(part)
        self.history.append((t, snapshot))
        self.last = t
        return scores


def read(path, now):
    with Path(path).open("rb") as f:
        n = 0
        while line := f.readline(2049):
            n += 1
            require(n <= MAX_ROWS)
            item = parse(line, 2048)
            exact(item, ("window", *IDS, *CLOCK, "successes", "failures"))
            t = item["window"]
            require(type(t) is int and 0 <= t < min(2**32 - 1, int(now // WINDOW)))
            keys = [item[k] for k in IDS]
            require(
                all(type(k) is str and HEX.fullmatch(k) for k in keys)
                and keys[1] != keys[2]
            )
            good, bad = item["successes"], item["failures"]
            require(all(type(x) is int and 0 <= x < 2**31 for x in (good, bad)))
            yield t, Link(*keys, item["first"], item["last"], good + bad, bad)


def compare(path, now, *, references=False, depth=1):
    # groupby can still hold the open reader when a batch fails validation.
    with closing(read(path, now)) as stream:
        return _compare(stream, references, depth)


def _compare(stream, references, depth):
    name, method = profile()
    history, control = History(), Frequencies()
    result = []
    first = None
    for t, batch in groupby(stream, key=lambda x: x[0]):
        if first is None:
            first = t
        require(t - first < MAX_WINDOWS)
        rows = []
        for _, r in batch:
            require(len(rows) < MAX_BATCH)
            rows.append(r)
        rows.sort(key=lambda row: row[:3])
        vectors = history.vectors(t, rows)
        stats = method.scores(t, rows, vectors)
        groups = {
            "rarity": display(t, rows, control.score(t, vectors), depth),
            "trial": display(t, rows, [s[0] for s in stats], depth),
        }
        a, b = ([g[0] for g in result_groups] for result_groups in groups.values())

        record = {
            "window": t,
            "contacts": len(rows),
            "accounts": len({r.actor for r in rows}),
            "per_method": len(a),
            "rows_shown": {k: sum(map(len, v)) for k, v in groups.items()},
            "shared_accounts": len(
                {rows[i].actor for i in a} & {rows[i].actor for i in b}
            ),
            "shared_contacts": len(set(a) & set(b)),
            "has_prior_actor": any(v[16] for v in vectors),
        }
        if references:
            for key, entries in groups.items():
                record[key] = [
                    {
                        **dict(zip(IDS, rows[i][:3], strict=True)),
                        "position": position,
                        "prior_contacts": vectors[i][25],
                        "prior_actor_windows": vectors[i][16],
                        "earlier_actor_routes": vectors[i][30],
                        "earlier_incoming": vectors[i][33],
                        "trial_observation": stats[i][1][0],
                    }
                    for group in entries
                    for position, i in enumerate(group, 1)
                ]
        result.append(record)
    require(result)
    return {
        "mode": "offline_comparison",
        "contacts_per_account": depth,
        "trial": name,
        "deployment_approved": False,
        "policy_changed": False,
        "windows": result,
    }
