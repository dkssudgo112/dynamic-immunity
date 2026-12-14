"""Process forecasting on BPI Challenge 2012. No applicant attributes, amounts or resource IDs."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

DIGEST = "5cd9cc16b9bcb20bd4aae45666a5d87479ddbf47e6371618b6ad217174cecdf3"


def activity(raw):
    return re.sub("[^a-z0-9]+", "_", raw.lower()).strip("_")


def records(file):
    if hashlib.sha256(file.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("wrong BPI input")
    with gzip.open(file) as reader:
        for _, trace in ET.iterparse(reader):
            if not trace.tag.endswith("trace"):
                continue
            seq = []
            for row in trace:
                if not row.tag.endswith("event"):
                    continue
                data = {item.get("key"): item.get("value") for item in row}
                if data["lifecycle:transition"].lower() == "complete":
                    seq.append(
                        (
                            int(datetime.fromisoformat(data["time:timestamp"]).timestamp()),
                            activity(data["concept:name"]),
                        )
                    )
            if seq:
                yield seq
            trace.clear()


def prefixes(file):
    # One cutoff per case, chosen independently of its duration and outcome.
    # Split on completion time and remove traces crossing a split boundary.
    traces = list(records(file))
    if len(traces) != 13087 or sum(map(len, traces)) != 164506:
        raise ValueError("incomplete process log")
    clocks = sorted(t[0][0] for t in traces)
    cut1, cut2 = (clocks[len(traces) * p // 10] for p in (6, 8))
    for index, trace in enumerate(traces):
        cut = 3 + int.from_bytes(hashlib.sha256(str(index).encode()).digest()[:4], "big") % 14
        start = trace[0][0]
        target = next(((at, name) for at, name in trace[cut:] if name.startswith("w_")), None)
        if not target or start < cut1 <= target[0] or start < cut2 <= target[0]:
            continue
        inputs = trace[:cut]
        yield (
            ("fit" if start < cut1 else "dev" if start < cut2 else "test"),
            {
                "steps": [name for _, name in inputs],
                "seconds": [max(0, t - start) for t, _ in inputs],
                "goal": target[1],
            },
        )


def prepare(path, directory):
    corpus = {k: [] for k in ("fit", "dev", "test")}
    for part, item in prefixes(path):
        corpus[part].append(item)
    directory.mkdir(mode=0o700, exist_ok=True)
    for part, rows in corpus.items():
        with (directory / (part + ".jsonl")).open("w", encoding="utf-8") as out:
            for row in rows:
                out.write(json.dumps(row, sort_keys=True) + "\n")
    return {k: len(v) for k, v in corpus.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    print(prepare(args.data / "bpi.xes.gz", args.out))
