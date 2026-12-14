"""Use the installed wheel on real case queues, in disposable private directories."""

from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from dynamic_immunity.control.incident_memory import Confirmations
from dynamic_immunity.control.incident_priority import PERIOD, scores, snapshots, tie
from dynamic_immunity.control.incident_review import compiled
from flow_independent import check, load
from priority_audit import lineage
from priority_data import ROOT, AUDIT, DEV, records, labels
from priority_memory import compare, provision, streams, START
from priority_study import VIEWS, dataset, choose, program

SCOPE = sha256(b"private-guide-reproduction").hexdigest()


def emit(path, rows):
    count = 0
    with path.open("w") as f:
        for count, (t, _, key, det, tags) in enumerate(rows, 1):
            event = dict(
                scope=SCOPE,
                case=key,
                alert=sha256(f"{t}/{count}".encode()).hexdigest(),
                at=t,
                detector=det[1],
                techniques=[v for _, v in tags],
            )
            f.write(json.dumps(event, separators=(",", ":")) + "\n")
    return count


def call(py, src, *extra):
    result = subprocess.run(
        [
            str(py),
            "-I",
            "-m",
            "dynamic_immunity",
            "incident-review",
            str(src),
            "--show-references",
            *map(str, extra),
        ],
        capture_output=True,
        timeout=1500,
    )
    check(result.returncode == 0)
    response = json.loads(result.stdout)
    check(response["policy_changed"] is False)
    return response


def queues(work, py, folder):
    source = work / "source"
    proof = load(ROOT / "trajectory.json")
    paths, specs = lineage(proof)
    programs = {k: {"rank": code} for k, code in specs.items()}
    reference = folder / "prior"
    population, _, _ = labels(source, DEV)
    nref = emit(reference, records(source, population, True, work))
    for panel in AUDIT:
        data, ranks = dataset(work, panel)
        key = max(sorted(data["full"]), key=lambda k: len(data["full"][k]))
        _, ids, _ = labels(source, panel)
        tenant = next(o for o, i in ids.items() if i == key)
        src, judged = folder / "active", folder / "answers"
        count = emit(src, records(source, {tenant: 0}, False, work))
        judged.write_text(
            "".join(
                json.dumps(dict(case=k, rank=v)) + "\n" for k, v in ranks[key].items()
            )
        )
        result = call(py, src, "--reference", reference, "--labels", judged)
        check(result["events"] == nref + count and result["reference_events"] == nref)
        for view in VIEWS:
            for role, pos in (("control", 0), ("candidate", -1)):
                tag = paths[view][pos]
                order, live = choose({key: data[view][key]}, program(tag, programs))[
                    key
                ]
                expected = order[:10]
                picked = (
                    result[view]["control_priorities"]
                    if role == "control"
                    else [e["case"] for e in result[view]["priorities"]]
                )
                check(picked == expected)
                extra = result[view]["extra_review"]
                if role == "control":
                    check(extra["control"] == order[10])
                else:
                    fixed = set(result[view]["control_priorities"])
                    check(
                        extra["candidate"]["case"]
                        == next(k for k in order if k not in fixed)
                    )
                check(
                    result[view][role]
                    == sum(ranks[key].get(k, 21) <= 10 for k in expected)
                )
                if view == "opening":
                    check(result["slots"] == len(live))
                    check(
                        result["labelled_choices_in_slots"][role]
                        == sum(ranks[key].get(k, 21) <= 10 for k in live.values())
                    )
                    rows = result["recent"]
                    check(
                        [row["control" if pos == 0 else "case"] for row in rows]
                        == list(live.values())[-100:]
                    )
        print(
            panel,
            nref,
            count,
            len(data["full"][key]),
            result["slots"],
            "installed priority verified",
            flush=True,
        )


def replay(py, folder, group, org, prior, current, truth):
    ref, src, votes = folder / "previous", folder / "new", folder / "feedback"
    check(emit(ref, prior) > 0)
    detectors = defaultdict(set)
    for _, _, key, d, _ in prior:
        detectors[key].add(d)
    model = Confirmations()
    with votes.open("w") as f:
        for key, seen in detectors.items():
            grade = truth[org, key]
            if grade == "unclear":
                continue
            confirmed = grade == "TruePositive"
            model.record(seen, confirmed)
            f.write(
                json.dumps(
                    dict(
                        scope=SCOPE,
                        case=key,
                        at=START - 1,
                        verdict="incident" if confirmed else "benign",
                    )
                )
                + "\n"
            )
    expected = {}
    arms = compiled()["opening"]
    openings = (x for x in snapshots(iter(prior), iter(current)) if x[0] == "opening")
    for w, rows in groupby(openings, lambda x: x[3]):
        scores_by_case = {}
        for _, _, key, _, terms in rows:
            support = model.estimate({d for d, _ in terms if d[0] == 0})
            scores_by_case[key] = (*[scores(terms, f) for f in arms], tie(key), support)
        expected[w] = compare(scores_by_case)
    seen = set()
    starts = sorted({row[0] // PERIOD for row in current})
    size = min(80, max(1, len(starts) // 2))
    chunks = 0
    for i in range(0, len(starts), size):
        selected = set(starts[i : i + size])
        check(emit(src, (row for row in current if row[0] // PERIOD in selected)) > 0)
        extra = ["--journal", folder / group]
        if not i:
            extra.extend(["--reference", ref, "--feedback", votes])
        out = call(py, src, *extra)
        chunks += 1
        for row in out["recent"]:
            if not row["new"]:
                continue
            step = row["first_slice"]
            check(step not in seen and step in expected)
            seen.add(step)
            wanted = expected[step]
            check(row["case"] == wanted["ai"] and row["control"] == wanted["local"])
            check(
                row["history_ai"] == wanted["history_ai"]
                and row["guarded"] == wanted["guarded"]
            )
        check(out["slots"] == len(seen))
    check(seen == expected.keys() and chunks >= 2)
    print(
        group,
        len(prior),
        len(current),
        chunks,
        len(seen),
        "restarted choices verified",
        flush=True,
    )


def memory(work, py, folder):
    import duckdb

    known, dev, _ = labels(work / "source", DEV)
    biggest = {}
    with closing(
        duckdb.connect(
            config={
                "threads": 3,
                "memory_limit": "2700MB",
                "temp_directory": str(work / "operator-scratch"),
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            }
        )
    ) as db:
        truth = provision(db, work / "source")["prior"]
        for org, prior, current in streams(db):
            if org in dev or not prior:
                continue
            key = "expert" if org in known else "other"
            n = len({event[2] for event in current})
            if key not in biggest or n > biggest[key][0]:
                biggest[key] = (n, org, prior, current)
    check(len(biggest) == 2)
    for key, (_, org, prior, current) in biggest.items():
        replay(py, folder, key, org, prior, current, truth)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("part", choices=("queues", "memory"))
    args = p.parse_args()
    with TemporaryDirectory(dir=args.work) as tmp:
        (queues if args.part == "queues" else memory)(
            args.work, Path(sys.executable), Path(tmp)
        )
