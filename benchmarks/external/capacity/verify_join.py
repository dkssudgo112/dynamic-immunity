"""Cross-check the first 8-hour aggregate from four original CSV streams."""

import gzip
import sys
from collections import Counter, defaultdict
from csv import reader
from itertools import takewhile
from pathlib import Path

from flow_independent import check


def first(folder, stream):
    with gzip.open(folder / (stream + ".txt.gz"), "rt", encoding="ascii") as f:
        for row in reader(f):
            second = int(row[0])
            if second > 4 * 28800:
                break
            if second <= 28800:
                yield row


def verify(work):
    base = work / "source"
    dns = {(r[1], r[2]) for r in first(base, "dns") if "?" not in r[1:3]}
    net = {
        (r[2], r[4])
        for r in first(base, "flows")
        if int(r[0]) + int(r[1]) <= 28800 and "?" not in (r[2], r[4])
    }
    procs = {
        (r[1], r[2])
        for r in first(base, "proc")
        if r[1].startswith("U") and r[2] != "?"
    }
    users = {
        a: int(k)
        for a, k in (
            s.split() for s in (work / "replay/accounts.tsv").read_text().splitlines()
        )
    }
    links = defaultdict(set)
    for event in first(base, "auth"):
        who, src, dst = event[1], event[3], event[4]
        if (
            who in users
            and src != dst
            and "?" not in (src, dst)
            and event[8] in ("Success", "Fail")
        ):
            links[who].add((src, dst))
    out = {}
    for actor, edges in links.items():
        observations = Counter()
        for pair in edges:
            key = int(pair in dns)
            if pair in net:
                key += 2
            if (actor, pair[1]) in procs:
                key += 4
            observations[key] += 1
        out[users[actor]] = [observations[k] for k in range(8)]
    with (work / "joined.tsv").open() as f:
        nums = (list(map(int, line.split())) for line in f)
        other = {r[1]: r[2:] for r in takewhile(lambda r: r[0] == 0, nums)}
    check(out == other)
    print("verified first window", len(out), sum(map(sum, out.values())))


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
