"""Compare complete and sparse cache keys on the same labelled input without using its labels."""

from __future__ import annotations

import argparse
import hashlib
from statistics import median
import time
from unittest.mock import patch
from pathlib import Path

from dynamic_immunity.control import flow_pairs
from flow_independent import check, load
from queue_study import ROOT, read, parse_pair


def test(work, model):
    data, _ = read(work, "trace1")
    pair = parse_pair(model["turns"][0]["proposals"][0])
    durations = {"complete": [], "projected": []}
    allowed = flow_pairs._dependencies
    outputs = set()
    for name in (
        "complete",
        "projected",
        "projected",
        "complete",
        "complete",
        "projected",
    ):
        select = allowed if name == "projected" else lambda *_: None
        with patch.object(flow_pairs, "_dependencies", select):
            fn = flow_pairs.learner(pair)
            start = time.process_time_ns()
            result = [fn(r.x, r.edges) for r in data]
            durations[name].append(round((time.process_time_ns() - start) / 1e6, 3))
            outputs.add(hashlib.sha256(str(result).encode()).hexdigest())
    check(len(outputs) == 1)
    return dict(
        sample="trace1",
        proposal="g1_1",
        source_windows=len(data),
        output_sha256=outputs.pop(),
        cpu_ms=durations,
        median_ms={k: median(v) for k, v in durations.items()},
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    args = p.parse_args()
    result = test(args.work, load(ROOT / "frozen.json"))
    print(result)
