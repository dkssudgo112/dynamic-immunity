"""Supplemental framing control. Compare both guards after completing missing HTTP metadata."""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import subprocess

from common import guard, require_revision
from dynamic_immunity.events import http_event
from http_panels import samples
from transfer import portfolio
import waf


def run(root, checkout, binary, workers):
    crs = require_revision(checkout, waf.REV, "rules", "crs-setup.conf.example")
    module = "github.com/corazawaf/coraza/v3"
    conf = Path(waf.go("list", "-m", "-f", "{{.Dir}}", module)) / "coraza.conf-recommended"
    result = {}
    pool = queue.Queue()

    def compare(sample):
        proc = pool.get()
        try:
            proc.stdin.write(json.dumps(sample, separators=(",", ":")).encode() + b"\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())["Denied"]
        finally:
            pool.put(proc)

    with ExitStack() as stack:
        for _ in range(workers):
            process = subprocess.Popen([binary.resolve(), conf, crs], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            pool.put(stack.enter_context(process))
        executor = stack.enter_context(ThreadPoolExecutor(max_workers=workers))
        with portfolio("web", []):
            previous = stack.enter_context(guard())
        current = stack.enter_context(guard())
        for name, cases, _ in samples(root):
            cells = {"positive": Counter(), "negative": Counter()}
            pending = []
            buffered = 0

            def collect():
                for cell, before, after, future in pending:
                    crs_block = future.result()
                    cell["crs"] += crs_block
                    cell["previous"] += before
                    cell["current"] += after
                    cell["both"] += after and crs_block
                    cell["lost"] += before and not after
                pending.clear()

            for positive, method, target, headers, body in cases:
                cell = cells["positive" if positive else "negative"]
                cell["n"] += 1
                cell["missing_host"] += int("host" not in headers)
                cell["missing_accept"] += int("accept" not in headers)
                cell["length_disagrees"] += int(bool(headers.get("content-length"))
                                                 and headers["content-length"] != str(len(body)))
                headers.setdefault("host", "example.org")
                headers.setdefault("accept", "*/*")
                if "transfer-encoding" not in headers and (body or "content-length" in headers):
                    headers["content-length"] = str(len(body))
                sample = {"Method": method, "Target": target, "Headers": sorted(headers.items()),
                          "Version": "HTTP/1.1", "Body": base64.b64encode(body).decode("ascii")}
                future = executor.submit(compare, sample)

                def blocked(engine):
                    event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
                    return engine.evaluate(event).blocked

                pending.append((cell, blocked(previous), blocked(current), future))
                buffered += len(body) + len(target)
                if len(pending) >= workers * 32 or buffered >= 16 << 20:
                    collect()
                    buffered = 0
            collect()
            result[name] = cells
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=2)
    args = parser.parse_args()
    print(json.dumps(run(args.root, args.checkout, args.binary, args.workers), indent=2))
