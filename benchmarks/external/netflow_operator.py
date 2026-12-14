"""End-to-end offline replay of the busiest window and its warm-up on a clean installation.

Only temporary keyed aliases are sent to the CLI. The verifier compares *all* source decisions
in the peak window, including those that would not create review cards.
"""

from __future__ import annotations
import argparse
from contextlib import closing
from functools import lru_cache
import hmac
from itertools import groupby
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import duckdb
from dynamic_immunity.control.flow_timeline import PeerHistory
from netflow_fetch import verified, check, NAMES, MANIFEST
from netflow_eval import load, scorers, ROOT, records
from netflow_windows import PROJECT, stream


def installed(python, home, *args):
    output = subprocess.check_output(
        [
            str(python),
            "-I",
            "-B",
            "-m",
            "dynamic_immunity",
            "--home",
            "unused",
            "flow-review",
            "--journal",
            "journal",
            *args,
        ],
        cwd=home,
        timeout=750,
    )
    report = json.loads(output)
    check(not report["policy_changed"] and not (home / "unused").exists() and "references" not in report)
    return report


def reference(work, name, window, alias):
    state = PeerHistory()
    score = scorers(load(ROOT / "frozen.json"))
    expected = {}
    for w, items in groupby(records(work / (name + ".jsonl"), load(work / (name + ".json"))), lambda r: r[0]):
        if w < window - 6:
            continue
        if w > window:
            break
        context = state.extend(w, {a: x for _, a, _, _, x in items})
        if w == window:
            for a, x in context.items():
                decisions = score(x)
                expected[alias("host", a)] = sum(
                    1 << i for i, flag in enumerate((*decisions[:6], decisions[-1])) if flag
                )
    return expected


def run(work, name, python):
    path = work / "blind" / (name + ".parquet")
    verified(path, MANIFEST["files"][name])
    secret = secrets.token_bytes(32)

    @lru_cache(maxsize=65536)
    def alias(domain, value):
        return hmac.digest(secret, (domain + str(value)).encode("ascii"), "sha256").hex()

    with (
        TemporaryDirectory(dir=work) as tmp,
        duckdb.connect(
            config={
                "threads": 2,
                "memory_limit": "1800MB",
                "temp_directory": tmp,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            }
        ) as db,
    ):
        db.execute("LOAD parquet")
        home = Path(tmp)
        peak, n = db.execute(
            """SELECT FLOW_END_MILLISECONDS//300000 AS w,count(*) AS n FROM read_parquet(?)
                             GROUP BY 1 ORDER BY n DESC,w LIMIT 1""",
            [str(path)],
        ).fetchone()
        meta = load(work / (name + ".json"))
        check(meta["max_rows_per_window"] == n)
        expected = reference(work, name, peak, alias)
        db.execute(
            "CREATE TEMP TABLE incoming AS SELECT * FROM (" + PROJECT + ") WHERE ending//300000 BETWEEN ? AND ?",
            [str(path), peak - 12, peak],
        )
        windows, connections, compressed = 0, 0, 0
        seconds = 0.0
        truth = {}
        for w, items in groupby(stream(db), lambda row: row[0]):
            windows += 1
            with (home / "flows").open("w") as dest:
                local = 0
                for _, src, ts, dst, proto, service, packets, size, sent, ms, copies, positive in items:
                    who = alias("host", src)
                    transport = "tcp" if proto == 6 else "udp" if proto == 17 else "other"
                    event = dict(
                        closed=ts,
                        source=who,
                        destination=alias("host", dst),
                        service=alias("service", (proto, service)),
                        transport=transport,
                        packets=packets,
                        bytes=size,
                        sent=sent,
                        duration_ms=ms,
                        copies=copies,
                    )
                    dest.write(json.dumps(event, separators=(",", ":")) + "\n")
                    local += copies
                    compressed += 1
                    if w == peak:
                        truth[who] = truth.get(who, False) or bool(positive)
            start = time.monotonic()
            current = installed(python, home, "flows")
            elapsed = time.monotonic() - start
            seconds += elapsed
            connections += local
            check(current["last_window"] == w and current["normal"] == current["positive"] == 0)
            if w == peak:
                check(local == n)
                peak_seconds = elapsed
        sample = installed(python, home, "--review-sample", "5")
        check(len(sample["sample"]) == min(5, sample["source_windows"]))
        # Another process adjudicates the last window only after the journal has recorded decisions.
        with (home / "labels").open("w") as f:
            for a, v in truth.items():
                f.write(json.dumps(dict(window=peak, source=a, verdict="incident" if v else "normal")) + "\n")
        judged = installed(python, home, "--labels", "labels")
        check(judged["added"] == 0 and judged["new_verdicts"] == len(truth) == len(expected) > 0)
        check(judged["positive"] == sum(truth.values()))
        with closing(
            sqlite3.connect((home / "journal/flow-reviews.sqlite3").as_uri() + "?mode=ro", uri=True)
        ) as conn:
            stored = dict(conn.execute("SELECT src,flags FROM facts WHERE w=?", (peak,)))
        check(stored == expected)
        for key, label in enumerate(
            ("anchor", "relaxed", "candidate", "volume", "combined", "peer_control", "timeline")
        ):
            hits = {a for a, flags in expected.items() if flags & (1 << key)}
            got = judged["arms"][label]
            check(got["tp"] == sum(truth[a] for a in hits) and got["fp"] == sum(not truth[a] for a in hits))
        return dict(
            peak_flows=n,
            peak_sources=len(expected),
            checked_methods=7,
            input_windows=windows,
            all_flows=connections,
            weighted_records=compressed,
            labelled_after_reload=judged["new_verdicts"],
            peak_command_seconds=round(peak_seconds, 3),
            command_seconds=round(seconds, 3),
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("dataset", choices=(*NAMES, "all"))
    args = p.parse_args()
    os.umask(0o077)
    for corpus in NAMES if args.dataset == "all" else [args.dataset]:
        outcome = run(args.work, corpus, sys.executable)
        print(corpus, outcome["peak_flows"], outcome["peak_sources"], "installed journal parity", flush=True)
        with (args.work / (corpus + "-operator.json")).open("x") as f:
            json.dump(outcome, f, indent=2, sort_keys=True)
