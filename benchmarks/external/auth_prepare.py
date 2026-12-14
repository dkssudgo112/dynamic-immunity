"""Materialize only pseudonymous actor/shift summaries, keeping adjudications separate."""
from __future__ import annotations

import argparse
import gzip
from itertools import groupby
import json
from pathlib import Path
import subprocess

from dynamic_immunity.control import access_review as review
from prospective import digest, load, require, save, source_hash

SOURCES = {
    "auth": "9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672",
    "redteam": "606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669",
}
DEVELOPMENT = 30  # ten days, three shifts per day
END = 58 * 3


def account_hash(path):
    # C++ unordered_map iteration differs between standard libraries.
    return digest(sorted(path.read_text(encoding="ascii").splitlines()))


def materialize(root):
    source = root / "source"
    for name, expected in SOURCES.items():
        require(source_hash(source / f"{name}.txt.gz") == expected, "unexpected source hash")
    folder = root / "replay"
    folder.mkdir(mode=0o700)
    reader = folder / "reader"
    subprocess.run(["c++", "-std=c++17", "-O3", str(Path(__file__).with_name("auth_archive.cpp")),
                    "-lz", "-o", str(reader)], check=True)
    archive = folder / "contacts.tsv"
    index = folder / "accounts.tsv"
    receipt = subprocess.check_output([str(reader.resolve()), str(source / "auth.txt.gz"),
                                       str(archive), str(index)], text=True)
    total, selected, last = map(int, receipt.split())
    require(total > selected > 0 and END - 3 <= last < END)
    save(folder / "receipt.json", dict(rows=total, used=selected, last=last,
                                      contacts=source_hash(archive), accounts=account_hash(index)))
    print("Verified archives and summarized", total, "events into", last + 1, "shifts", flush=True)


def counts(path):
    with path.open(encoding="ascii") as f:
        for line in f:
            ts, actor, src, dst, ok, fail = map(int, line.split())
            yield ts, (actor, src, dst, ok, fail)


def truth(root, first, stop):
    # Account identity is used solely to join external labels and for distinct counts.
    folder = root / "replay"
    lookup = folder / "accounts.tsv"
    require(account_hash(lookup) == load(folder / "receipt.json")["accounts"])
    with lookup.open(encoding="ascii") as f:
        accounts = {k: int(v) for k, v in (line.rstrip().split("\t") for line in f)}
    filename = root / "source/redteam.txt.gz"
    require(source_hash(filename) == SOURCES["redteam"])
    labels = {i: set() for i in range(first, stop)}
    markers = 0
    with gzip.open(filename, "rt", encoding="ascii") as f:
        for line in f:
            timestamp, account, _, _ = line.rstrip().split(",")
            window = (int(timestamp) - 1) // 28800
            if first <= window < stop:
                # Missing accounts remain in the denominator.
                actor = accounts.setdefault(account, -len(accounts)-1)
                labels[window].add(actor)
                markers += 1
    return labels, markers


def vectors(root, phase):
    folder = root / "replay"
    receipt = load(folder / "receipt.json")
    contacts = folder / "contacts.tsv"
    require(source_hash(contacts) == receipt["contacts"])
    first, stop = (0, DEVELOPMENT) if phase == "dev" else (DEVELOPMENT, receipt["last"] + 1)
    history = review.AccessHistory()
    hist = review.Rarity()
    dest = folder / phase
    dest.mkdir(mode=0o700)
    items = 0
    fingerprints = {}
    for window, entries in groupby(counts(contacts), lambda e: e[0]):
        if window >= stop:
            break
        # Start from shift zero even for audit. Never reset the rolling baseline at the boundary.
        values = history.observe(window, (row for _, row in entries))
        rarity = hist.score(window, values)
        if window < first:
            continue
        filepath = dest / f"{window}.json"
        with filepath.open("x", encoding="ascii") as f:
            json.dump([[a, rarity[a], x] for a, x in values.items()], f, separators=(",", ":"))
        fingerprints[str(window)] = source_hash(filepath)
        items += len(values)
        if window % 12 == 0:
            print("Completed shift", window, "accounts", len(values), "history links", history.links, flush=True)
    require(len(fingerprints) == stop-first)
    save(dest / "inputs.json", {"hashes": fingerprints, "accounts": items, "sources": SOURCES})
    print(phase, items, "account-shifts", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("phase", choices=("prepare", "dev", "audit"))
    options = p.parse_args()
    if options.phase == "prepare":
        materialize(options.root)
    else:
        vectors(options.root, options.phase)
