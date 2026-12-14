"""Feed a separately installed wheel the labelled benchmark, with fresh opaque aliases per capture."""

from __future__ import annotations

import argparse
from functools import lru_cache
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from flow_independent import HERE, RESULTS, check, load, records


def export(groups, home):
    key = secrets.token_bytes(32)

    @lru_cache(maxsize=131072)
    def opaque(domain, value):
        return hmac.digest(key, (domain + str(value)).encode(), "sha256").hex()

    with (home / "input").open("x") as events, (home / "labels").open("x") as truth:
        for w in sorted(groups):
            by_source = groups.pop(w)
            for source, items in by_source.items():
                alias = opaque("device", source)
                label = 0
                for t, dst, svc, n, size, sent, ms, kind in items:
                    label |= kind
                    transport = svc[0] if svc[0] in ("tcp", "udp") else "other"
                    event = dict(
                        closed=t,
                        source=alias,
                        destination=opaque("device", dst),
                        service=opaque("service", svc),
                        packets=n,
                        bytes=size,
                        sent=sent,
                        duration_ms=ms,
                        transport=transport,
                    )
                    events.write(json.dumps(event, separators=(",", ":")) + "\n")
                if label in (1, 2):
                    item = dict(window=w, source=alias, verdict="normal" if label == 2 else "incident")
                    truth.write(json.dumps(item, separators=(",", ":")) + "\n")


def run(work, s):
    data = load(RESULTS / "followup.json")
    meta = load(HERE / "flow_inputs.json")[s]
    total, groups = records(work / "raw" / f"{s}.csv", meta)
    capture = load(RESULTS / "audit.json")["inputs"][s]
    check(total == capture["total"])
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        home = Path(tmp)
        export(groups, home)
        start = time.monotonic()
        raw = subprocess.check_output(
            [
                sys.executable,
                "-I",
                "-B",
                "-m",
                "dynamic_immunity",
                "--home",
                str(home / "absent"),
                "flow-review",
                "input",
                "--labels",
                "labels",
            ],
            cwd=home,
            timeout=900,
        )
        elapsed = time.monotonic() - start
        row = json.loads(raw)
        check(not row["policy_changed"] and not (home / "absent").exists() and "references" not in row)
        check(set(data["arms"]) == set(row["results"]))
        for name, method in row["results"].items():
            source = data["arms"][name][s]
            check(
                all(
                    method[k] == source[k]
                    for k in ("tp", "fp", "unconfirmed", "reviewed", "cards", "marked_at_open")
                )
            )
            check(
                method["fn"] + method["tp"] == source["marked"] and method["tn"] + method["fp"] == source["normal"]
            )
            check(source["unknown"] == row["unlabelled"])
            check(row["adjudicated"] == source["marked"] + source["normal"])
            check(row["source_windows"] == sum(capture["windows"].values()))
    print(
        s, "flows", capture["included"], "windows", row["source_windows"], "seconds", round(elapsed, 3), flush=True
    )
    return {
        "flows": capture["included"],
        "windows": row["source_windows"],
        "profile": row["profile"],
        "arms": row["results"],
        "seconds": round(elapsed, 3),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    os.umask(0o077)
    cases = {str(i): run(args.work, str(i)) for i in (6, 7, 8, 9, 10, 11, 12)}
    with args.output.open("x") as f:
        json.dump(cases, f, indent=2, sort_keys=True)
        f.write("\n")
