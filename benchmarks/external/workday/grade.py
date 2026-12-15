"""Join official detailed observables only for the scoring evaluator. Never import into the engine."""

from __future__ import annotations

import argparse
import tarfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from corpus import CHANNELS, DEV_STOP, WARM, save, sha, source
from flow_independent import check, load


def token(text):
    value = 14695981039346656037
    for c in text:
        value = ((value ^ c) * 1099511628211) & ((1 << 64) - 1)
    return value


def release(phase):
    return "r5.2" if phase == "transfer" else "r4.2"


def interval(phase, days):
    return {
        "development": (WARM, DEV_STOP),
        "later": (DEV_STOP, days),
        "transfer": (WARM, days),
    }[phase]


def extract(work, phase):
    name = release(phase)
    folder = work / name
    key = source(work, "answers")
    info = load(folder / "input.json")
    start, stop = interval(phase, info["days"])
    if phase != "development":
        # Do not score another population before freezing the complete transcript.
        from corpus import ROOT

        check((ROOT / "frozen.json").is_file())
    check(sha(folder / "tags.bin") == info["tags"])
    events = defaultdict(set)
    earlier = set()
    channels = Counter()
    with tarfile.open(key) as tar:
        files = sorted(
            [
                m
                for m in tar.getmembers()
                if m.isfile()
                and m.name.startswith("answers/" + name + "-")
                and len(m.name.split("/")) == 3
                and m.name.endswith(".csv")
            ],
            key=lambda m: m.name,
        )
        check(files)
        for number, m in enumerate(files):
            check(m.size <= 32000000)
            with tar.extractfile(m) as f:
                for line in f:
                    cells = line.rstrip(b"\r\n").split(b",", 5)
                    check(len(cells) >= 5 and cells[0].decode("ascii") in CHANNELS)
                    dt = datetime.strptime(
                        cells[2].decode("ascii"), "%m/%d/%Y %H:%M:%S"
                    ).replace(tzinfo=timezone.utc)
                    day = int(dt.timestamp() // 86400) - info["origin"]
                    if day < start:
                        earlier.add(number)
                    if not start <= day < stop:
                        continue
                    tag = token(cells[0] + b"|" + b",".join(cells[1:5]))
                    events[tag].add((day, token(cells[3]), number))
                    channels[cells[0].decode("ascii")] += 1
    check(events)
    # Match against tags only after the raw, label-free groups have been written.
    tags = np.memmap(folder / "tags.bin", dtype="<u8", mode="r")
    wanted = np.array(sorted(events), dtype=np.uint64)
    present = set()
    for offset in range(0, len(tags), 1 << 20):
        v = tags[offset : offset + (1 << 20)]
        hits = np.isin(v, wanted, kind="sort")
        present.update(int(x) for x in v[hits])
    data = sorted(
        {(t, u, i, tag in present) for tag, refs in events.items() for t, u, i in refs}
    )
    check(data)
    meta = {
        "details": sum(channels.values()),
        "by_channel": channels,
        "distinct_events": len(events),
        "unmatched": len(events) - len(present),
        "cases": len({v[2] for v in data}),
    }
    grades = {
        "covered": data,
        "seen_before": sorted(earlier & {v[2] for v in data}),
        "meta": meta,
    }
    save(work / (phase + "-labels.json"), grades)
    print(phase, meta, flush=True)


class Labels:
    def __init__(self, work, phase):
        data = load(work / (phase + "-labels.json"))
        self.meta = data["meta"]
        self.previous = set(data["seen_before"])
        self.cases = defaultdict(set)
        self.first = {}
        self.targets = set()
        for t, u, i, match in data["covered"]:
            self.targets.add((t, u))
            self.first[i] = min(t, self.first.get(i, t))
            if match:
                self.cases[t, u].add(i)
        check(len(self.first) == self.meta["cases"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("phase", choices=("development", "later", "transfer"))
    a = p.parse_args()
    extract(a.work, a.phase)
