"""Exploratory login history comparison. No training, model calls or access changes."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path

import numpy as np
from array_score import mix, pick
from data import ROOT, cpp, hashfile, matrices, store
from flow_independent import check, fingerprint, load
from replay import truth


def validate(history, prior, m, i):
    # Independent checks at initialization, expiration and later in the stream.
    a, b, c = m[i, 1:4]
    user = prior[:, 1] == a
    net = prior[:, 2] == b
    client = prior[:, 3] == c
    ok = prior[:, 6] - prior[:, 7]
    fail = prior[:, 7]
    others = (m[:, 2] == b) & (m[:, 1] != a)
    counts = [ok[z].sum() for z in (user, user & net, user & client, net, client)]
    counts.extend((fail[net].sum(), fail[client].sum(), m[others, 7].sum()))
    check(np.array_equal(counts, history[i]))


def methods(h):
    u, n, c, good_net, good_client, failed_net, failed_client, current = (
        1 + np.ascontiguousarray(h.T, dtype=np.float64)
    )
    scale = u / (n * c)
    return {
        "frequency": scale * good_net * good_client,
        "failure": scale * failed_net * failed_client,
        "personal": scale * u,
        "shared": scale * u * failed_net / good_net * current,
    }


def evaluate(folder, days, source, info):
    target = folder / f"history-{days}"
    if not target.exists():
        print(cpp(folder, "frequencies", source, target, 3 * days), flush=True)
    check(source.stat().st_size == target.stat().st_size)
    raw = np.memmap(source, dtype="<u4", mode="r").reshape(-1, 8)
    history = np.memmap(target, dtype="<u4", mode="r").reshape(-1, 8)
    start, stop = info["summary"]["start"], info["summary"]["stop"]
    labels = truth(folder, "rba")[1]
    arms = {}
    offset = 0
    borders = {}
    totals = Counter()
    population, marked = Counter(), Counter()
    for t, m, _ in matrices(folder, "rba"):
        end = offset + len(m)
        h = history[offset:end]
        borders[t] = offset
        if t in {0, 1, 21, 24, 3 * days, 3 * days + 1, stop - 1}:
            begin = next(v for k, v in borders.items() if k >= t - 3 * days)
            validate(h, raw[begin:offset], m, (t * 197 + 29) % len(m))
        offset = end
        if t < start:
            continue
        period = min(3, 4 * (t - start) // (stop - start))
        totals[period] += len(labels[t])
        ties = mix(len(m), t)
        successful = m[:, 6] > m[:, 7]
        for name, points in methods(h).items():
            check(np.isfinite(points).all() and np.all(points > 0))
            for prefers_success in (False, True):
                k = name + ("_success" if prefers_success else "")
                if k not in arms:
                    arms[k] = {
                        "counts": [0] * 4,
                        "actors": set(),
                        "hits": set(),
                        "slots": 0,
                        "order": sha256(),
                    }
                v = arms[k]
                # Split into disjoint numeric ranges without adding a large offset to near-tied scores.
                rank = (
                    np.where(successful, points, -1 / points)
                    if prefers_success
                    else points
                )
                selected = pick(rank, ties, m[:, 1])
                check(len(selected) == 10)
                chosen = list(map(tuple, m[selected, 1:4].tolist()))
                check(len({q[0] for q in chosen}) == len(chosen))
                hits = set(chosen) & labels[t]
                v["slots"] += len(selected)
                v["counts"][period] += len(hits)
                v["hits"].update((t, *q) for q in hits)
                v["actors"].update(q[0] for q in hits)
                v["order"].update(fingerprint([t, chosen]).encode())
        # Describe which records had a usable baseline only after all decisions have been made.
        prior = h[:, 0] > 0
        population.update(
            rows=len(h), prior=int(prior.sum()), success=int(successful.sum())
        )
        for key in labels[t]:
            idx = np.flatnonzero(np.all(m[:, 1:4] == key, axis=1))
            check(len(idx) == 1)
            i = idx[0]
            marked.update(rows=1, prior=int(prior[i]), success=int(successful[i]))
    check(offset == len(raw))
    results = {
        k: {
            "periods": v["counts"],
            "correct": len(v["hits"]),
            "distinct": len(v["actors"]),
            "slots": v["slots"],
            "order": v["order"].hexdigest(),
            "hits": fingerprint(sorted(v["hits"])),
        }
        for k, v in arms.items()
    }
    print(
        days,
        [totals[i] for i in range(4)],
        {k: v["correct"] for k, v in results.items()},
        flush=True,
    )
    return {
        "marks": [totals[i] for i in range(4)],
        "profiles": results,
        "available": {"population": population, "marked": marked},
        "counts": hashfile(target),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    folder = args.work / "rba"
    info = load(folder / "input.json")
    check(info == load(ROOT / "rba.json")["data"])
    source = folder / "rba.bin"
    check(
        hashfile(source) == info["data"]["observations"]
        and hashfile(folder / "rba-marks.tsv") == info["marks"]
    )
    report = {
        "task": "rba",
        "exploratory": True,
        "source": info["data"]["observations"],
        "horizons": {str(day): evaluate(folder, day, source, info) for day in (7, 90)},
    }
    if args.verify:
        check(report == load(ROOT / "habits.json"))
    else:
        store(args.work / "habits.json", report)
