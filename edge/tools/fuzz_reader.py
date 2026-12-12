#!/usr/bin/env python3
"""Put requests to the Python reader and to the Rust one and compare the two answers as text.

    cd edge && cargo build --release
    python3.14 edge/tools/fuzz_reader.py --requests 2000000

Each batch is one run of ``immunity-edge view`` and one pass of ``http_event`` in this interpreter; the
lines must be the same, byte for byte. A difference, a request the Python reader could not read
(``unreadable`` in its view), anything on the Rust program's standard error (a panic) or a failed run
all count, and the first ones are printed. Exit status 0 means none.

The reference interpreter is Python 3.14. Under an older one the requests it reads differently for a
known reason are left out (``reader_corpus.portable``) and counted as skipped; ``--all`` keeps them, to
see what those differences are.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "edge" / "tools"))
sys.path.insert(0, str(ROOT / "src"))
BINARY = ROOT / "edge" / "target" / "release" / ("immunity-edge.exe" if os.name == "nt" else "immunity-edge")


def compare(job):
    """One batch: (requests, differences, unreadable, skipped, examples)."""
    seed, count, binary, keep_all = job
    import reader_corpus
    from dynamic_immunity import events

    requests = reader_corpus.requests(seed, count)
    expected, kept, skipped, unreadable, examples = [], [], 0, 0, []
    for request in requests:
        line = reader_corpus.python_line(request, events.http_event)
        if not keep_all and not reader_corpus.portable(request, line):
            skipped += 1
            continue
        if '"unreadable": ' in line and '"fp:unreadable"' in line:
            unreadable += 1
            if len(examples) < 3:
                examples.append("Python could not read %r\n  %s" % (request, line[:300]))
        expected.append(line)
        kept.append(request)
    order = ",".join(events.SECRET_HEADERS)          # the order this process's set happens to have
    sent = "".join(reader_corpus.rust_input(request) + "\n" for request in kept).encode("ascii")
    run = subprocess.run([binary, "view", "--secret-order", order], input=sent, capture_output=True)
    answers = run.stdout.decode("utf-8", "replace").split("\n")
    if run.returncode != 0 or run.stderr or len(answers) != len(kept) + 1 or answers[-1] != "":
        return (len(kept), len(kept), unreadable, skipped,
                ["immunity-edge view failed on the batch with seed %d: status %d, %d lines for %d requests, stderr: %s"
                 % (seed, run.returncode, len(answers) - 1, len(kept), run.stderr.decode("utf-8", "replace")[:2000])])
    differences = 0
    for request, ours, theirs in zip(kept, answers, expected):
        if ours != theirs:
            differences += 1
            if len(examples) < 6:
                at = next((i for i, (a, b) in enumerate(zip(ours, theirs)) if a != b), min(len(ours), len(theirs)))
                examples.append("seed %d\n  request: %r\n  differs at %d\n  Rust:   %s\n  Python: %s"
                                % (seed, {**request, "body": request["body"][:400]}, at, ascii(ours[max(0, at - 80):at + 160]),
                                   ascii(theirs[max(0, at - 80):at + 160])))
    return (len(kept), differences, unreadable, skipped, examples)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--requests", type=int, default=200000)
    parser.add_argument("--batch", type=int, default=10000)
    parser.add_argument("--seed", type=int, default=20261212)
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    parser.add_argument("--binary", default=str(BINARY))
    parser.add_argument("--all", action="store_true", help="keep the requests an older Python is known to read differently")
    options = parser.parse_args(argv)
    if not Path(options.binary).exists():
        parser.error("%s is not built: cd edge && cargo build --release" % options.binary)
    print("Python %s (Unicode %s), %s" % (sys.version.split()[0], unicodedata.unidata_version, options.binary), flush=True)

    batches = -(-options.requests // options.batch)
    jobs = [(options.seed + number, options.batch, options.binary, options.all) for number in range(batches)]
    started = time.time()
    requests = differences = unreadable = skipped = 0
    shown = 0
    with multiprocessing.get_context("spawn").Pool(options.jobs) as pool:
        for done, (count, different, unread, left_out, examples) in enumerate(pool.imap_unordered(compare, jobs), 1):
            requests += count
            differences += different
            unreadable += unread
            skipped += left_out
            for example in examples:
                if shown < 12:
                    shown += 1
                    print(example, flush=True)
            if done % max(1, batches // 20) == 0 or done == batches:
                print("%9d requests compared, %d differ, %d unreadable in Python, %d skipped, %.0f s"
                      % (requests, differences, unreadable, skipped, time.time() - started), flush=True)
    print("seeds %d..%d: %d requests compared, %d differences, %d the Python reader could not read, %d skipped as version-dependent"
          % (options.seed, options.seed + batches - 1, requests, differences, unreadable, skipped))
    return 1 if differences or unreadable else 0


if __name__ == "__main__":
    sys.exit(main())
