"""Replay the busiest hour with prehistory through a clean, installed CLI, with and without labels."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from dynamic_immunity.control.flow_review import KEYS
from flow_independent import check, load
from queue_prepare import PANELS, tagged
from queue_study import ROOT, ROUNDS, independent, parse_pair, read


def outcomes(py, table, truth, peak):
    cmd = [
        str(py),
        "-I",
        "-m",
        "dynamic_immunity",
        "flow-review",
        str(table),
        "--queue",
        "--queue-from",
        str(peak),
        "--show-references",
    ]
    if truth is not None:
        cmd.extend(["--labels", str(truth)])
    child = subprocess.run(cmd, capture_output=True, timeout=1500)
    check(child.returncode == 0)
    data = json.loads(child.stdout)
    check(not data["policy_changed"] and not data["references_truncated"])
    check(data["totals"]["first_hour"] == data["totals"]["last_hour"] == peak)
    return data


def exercise(work, key, py, model):
    n = model["turns"][ROUNDS - 1]["retained"]
    turn, proposal = map(int, n[1:].split("_"))
    score = independent(parse_pair(model["turns"][turn - 1]["proposals"][proposal - 1]))
    rows, labels = read(work, key)
    per_hour = Counter()
    for row in rows:
        per_hour[row.window // 12] += row.volume
    peak = max(sorted(per_hour), key=per_hour.get)
    target = defaultdict(list)
    for row in rows:
        if row.window // 12 == peak:
            tie = hashlib.sha256(f"{row.window}/{row.source}".encode()).hexdigest()
            target[row.source].append(
                (score(row), row.volume, tie, row.window, row.source)
            )
    wanted = [
        r[-2:] for r in sorted((max(q) for q in target.values()), reverse=True)[:2]
    ]
    del rows
    with TemporaryDirectory(dir=work) as d:
        table = Path(d) / "flows.jsonl"
        truth = Path(d) / "outcomes.jsonl"
        peak_flows = total = record_count = 0
        with table.open("w") as dest:
            for w, items in tagged(work, key, defaultdict(int), Counter()):
                if w // 12 > peak:
                    break
                if w // 12 < peak - 1:
                    continue
                counts = Counter(items)
                for r, num in counts.items():
                    total += num
                    peak_flows += num * (w // 12 == peak)
                    record_count += 1
                    check(r[-2] == 1)
                    event = dict(
                        zip(KEYS, r[:-2], strict=True), origin_service=r[-1], copies=num
                    )
                    dest.write(json.dumps(event, separators=(",", ":")) + "\n")
        check(peak_flows == per_hour[peak])
        unlabelled = outcomes(py, table, None, peak)
        got = [
            (row["window"], row["source"])
            for row in unlabelled["references"]
            if row["hour"] == peak
        ]
        check(got == wanted)
        check(
            unlabelled["results"]["challenger"]["reviewed"]
            == unlabelled["results"]["challenger"]["unknown"]
        )
        with truth.open("w") as f:
            for (w, s), y in labels.items():
                if w // 12 == peak and y in (1, 2, 3):
                    verdict = "normal" if y == 2 else "incident"
                    f.write(
                        json.dumps(dict(source=s, window=w, verdict=verdict)) + "\n"
                    )
        if truth.stat().st_size:
            checked = outcomes(py, table, truth, peak)
            check(unlabelled["references"] == checked["references"])
            tally = checked["results"]["challenger"]
            check(tally["incident"] == sum(labels[k] in (1, 3) for k in got))
            check(tally["normal"] == sum(labels[k] == 2 for k in got))
        print(
            key,
            total,
            peak_flows,
            record_count,
            len(wanted),
            "installed review parity",
            flush=True,
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("panels", nargs="+", choices=PANELS)
    p.add_argument("--python", type=Path, default=Path(sys.executable))
    args = p.parse_args()
    for key in args.panels:
        exercise(args.work, key, args.python, load(ROOT / "frozen.json"))
