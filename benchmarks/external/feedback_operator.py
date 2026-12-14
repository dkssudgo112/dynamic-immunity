"""Installed-wheel replay of original groups, process restarts and delayed choices."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import Counter
from datetime import date, timedelta
from functools import lru_cache
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory

from feedback_data import ROOT
from feedback_replay import batches, replay
from feedback_source import guide, hashkey, nad
from flow_independent import check, fingerprint, load

from dynamic_immunity.control.daily_review import DAY, study


@lru_cache(maxsize=8192)
def alias(kind, feature):
    # Public corpus, never a pseudonymization method for customer records.
    return hashkey(f"di-operator/{kind}/{feature}")


def expected(rows, task, name):
    profile, f = study(name)
    result = replay(rows, task, f, phase="audit")
    public = load(ROOT / (task + ".json"))["policies"][profile["name"]]
    if task == "nad":
        for k, x in result["scores"].items():
            check(public["panels"][str(k)]["review"]["order"] == x["order"])
    flags = {
        key
        for panel in result["detection"].values()
        for _, key, score, _, _ in panel
        if score >= profile["threshold"]
    }
    days = {d for _, d, k, _, _ in rows if k > 0}
    return result["traces"], flags, days


def one_batch(folder, chunk, task, plans, reference):
    path = folder / "observations.jsonl"
    n = 0
    days = []
    with path.open("w", encoding="ascii") as stream:
        for org, d, rule, ctx, size, bit, key, _, _ in chunk:
            if not days or days[-1] != d:
                check(not days or days[-1] < d)
                days.append(d)
            item = {
                "scope": alias("scope", org),
                "case": key,
                "at": d * DAY,
                "detector": alias("rule", rule),
                "context": alias("ctx", ctx),
                "size": size,
                "outlier": bool(bit),
            }
            stream.write(json.dumps(item, separators=(",", ":")) + "\n")
            n += 1
    check(n == sum(sum(b.count for b in reference[t][0]) for t in days))
    elapsed = []
    for name, (schedule, flagged, evaluated) in plans.items():
        grades = folder / "verdicts.jsonl"
        with grades.open("w") as dest:
            for t in days:
                for key in schedule[org, t]:
                    v, latest, _, _ = reference[t][1][key]
                    if v >= 0 and latest + 2 <= max(reference):
                        print(
                            json.dumps(
                                {
                                    "case": key,
                                    "scope": alias("scope", org),
                                    "at": (latest + 1) * DAY,
                                    "verdict": "positive" if v == 1 else "negative",
                                }
                            ),
                            file=dest,
                        )
        cmd = [
            sys.executable,
            "-I",
            "-m",
            "dynamic_immunity",
            "review-cycle",
            str(path),
            "--profile",
            name,
            "--journal",
            str(folder / name),
            "--show-references",
        ]
        if grades.stat().st_size:
            cmd.extend(["--feedback", str(grades)])
        start = time.monotonic()
        p = subprocess.run(cmd, capture_output=True, timeout=1200, check=True)
        elapsed.append(round(time.monotonic() - start, 3))
        report = json.loads(p.stdout)
        check(
            report["comparison_only"]
            and not report["policy_changed"]
            and report["new_days"] == len(days)
        )
        check([r["day"] for r in report["recent_days"]] == days)
        for row in report["recent_days"]:
            t = row["day"]
            seq = schedule[org, t]
            check(row["order"] == fingerprint(seq))
            check(seq == tuple(r["case"] for r in report["choices"] if r["day"] == t))
            check(row["groups"] == sum(b.count for b in reference[t][0]))
            if t in evaluated:
                check(
                    row["flags"]
                    == sum(b.count for b in reference[t][0] if b.key in flagged)
                )
                check(
                    all(
                        r["flagged"] == (r["case"] in flagged)
                        for r in report["choices"]
                        if r["day"] == t
                    )
                )
        print(
            task,
            name,
            len(days),
            n,
            elapsed[-1],
            "installed process verified",
            flush=True,
        )
    return days, n, elapsed


def operate(work, task):
    rows = batches(work, task, True)
    sizes = Counter()
    for org, _, _, bins, _ in rows:
        sizes[org] += sum(b.count for b in bins)
    target = max(sizes, key=sizes.get)
    rows = [r for r in rows if r[0] == target]
    expected_days = {d: (b, g) for _, d, _, b, g in rows}
    plans = {
        task + "-" + label: expected(rows, task, task + "-" + label)
        for label in ("control", "authored")
    }
    if task == "guide":
        events = sorted(guide(work / "source", target), key=lambda x: (x[1], x[6]))
    else:
        events = nad(work / "source")

    def portion(row):
        if task == "guide":
            return row[1]
        stamp = date(1970, 1, 1) + timedelta(days=row[1])
        return stamp.year, stamp.month

    timeline = []
    count = calls = 0
    times = []
    with TemporaryDirectory(dir=work) as tmp:
        for _, items in groupby(events, key=portion):
            days, total, elapsed = one_batch(
                Path(tmp), items, task, plans, expected_days
            )
            timeline.extend(days)
            count += total
            calls += len(plans)
            times.extend(elapsed)
    check(timeline == sorted(expected_days) and count == sizes[target])
    print(
        task,
        count,
        len(timeline),
        calls,
        round(sum(times), 3),
        "installed chronology verified",
        flush=True,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("task", choices=("guide", "nad"))
    args = p.parse_args()
    operate(args.work, args.task)
