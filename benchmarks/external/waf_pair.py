"""Replay the same recorded, framed requests through Coraza and independent DI profiles."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
from time import perf_counter_ns

from common import guard, require_revision, timing
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import web_install
from dynamic_immunity.innate import web_profile as web
from dynamic_immunity.waf import Comparisons, message
from prospective import WEB_AUDIT, candidate, load, require, save
import waf
from web_cases import SALT, cases
from web_study import connect


def prepared(root, site):
    db = connect(root / "http", site)
    try:
        samples = [(ref, json.loads(row)) for ref, row in db.execute(
            "SELECT ref,sample FROM cases WHERE phase IN ('fit','cal') ORDER BY rowid")]
        programs, profile, peaks = web_install.guarded_profile(candidate(), samples)
        solo = web.Program(dict(candidate(), score=web_install.GUARDED["extension"]))
        return profile, {"extension": (solo, web_install.guarded_cut(peaks[1])), "guarded": (programs, 1)}
    finally:
        db.close()


def run(root, site, workers, timed=False):
    crs = require_revision(root / "crs", waf.REV, "rules", "crs-setup.conf.example")
    package = "github.com/corazawaf/coraza/v3"
    require(waf.go("list", "-m", "-f", "{{.Version}}", package) == waf.CORAZA)
    conf = Path(waf.go("list", "-m", "-f", "{{.Dir}}", package)) / "coraza.conf-recommended"
    profile, arms = prepared(root, site)
    counts = {name: Comparisons() for name in ("base", *arms)}
    pool, pending = queue.Queue(), []
    durations = {name: [] for name in (*counts, "coraza")}
    total = 0
    framing = Counter()
    fingerprint = hashlib.sha256()

    def compare(raw):
        proc = pool.get()
        try:
            proc.stdin.write(raw)
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline(65536))
            return reply["Denied"], reply["Nanos"]
        finally:
            pool.put(proc)

    def collect():
        for label, decisions, future in pending:
            other, ns = future.result()
            if timed:
                durations["coraza"].append(ns)
            for name, blocked in decisions.items():
                counts[name].add(blocked, other, label)
            fingerprint.update(bytes([label == "restricted", other, *decisions.values()]))
        pending.clear()

    with ExitStack() as stack:
        for _ in range(workers):
            child = subprocess.Popen([root.resolve() / "coraza", conf, crs], env={"GOMAXPROCS": "1"},
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            pool.put(stack.enter_context(child))
        executor = stack.enter_context(ThreadPoolExecutor(max_workers=workers))
        current = stack.enter_context(guard())
        buffered = 0
        for phase, _, positive, method, target, headers, body in cases(root / "data", site):
            if phase == "group":
                ref = hashlib.sha256(b"\0".join([method.encode(), target.encode("utf-8","replace"), body])).digest()
                phase = "test" if ref[0] >= 64 else "dev"
            if phase != "test":
                continue
            total += 1
            headers = dict(headers)
            framing["host_added"] += "host" not in headers
            framing["accept_added"] += "accept" not in headers
            headers.setdefault("host", "example.org")
            headers.setdefault("accept", "*/*")
            if "transfer-encoding" not in headers and (body or "content-length" in headers):
                framing["length_changed"] += headers.get("content-length") != str(len(body))
                headers["content-length"] = str(len(body))
            raw = json.dumps(message(method, target, "HTTP/1.1", headers, body), separators=(",", ":")).encode()+b"\n"
            future = executor.submit(compare, raw)
            start = perf_counter_ns()
            event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.)
            decision = current.evaluate(event)
            base_time = perf_counter_ns() - start
            require(not decision.shed)
            decisions = {"base": decision.blocked}
            if timed:
                durations["base"].append(base_time)
            for name, (program, cut) in arms.items():
                start = perf_counter_ns()
                decisions[name] = decision.blocked or web.risk(
                    program, web.measure(program, profile, web.sample(event.view, SALT))[0]) >= cut
                if timed:
                    durations[name].append(base_time + perf_counter_ns()-start)
            pending.append(("restricted" if positive else "normal", decisions, future))
            buffered += len(raw)
            if len(pending) >= 32 * workers or buffered >= 16 << 20:
                collect()
                buffered = 0
        collect()
    return {"cases": total, "ordered_decisions": fingerprint.hexdigest(), "framing": dict(framing),
            "counts": {k: c.report() for k, c in counts.items()},
            **({"timing": {k: timing(samples) for k, samples in durations.items()}} if timed else {})}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("site", choices=WEB_AUDIT)
    p.add_argument("output", type=Path)
    p.add_argument("--workers", type=int, choices=range(1, 9), default=3)
    p.add_argument("--timed", action="store_true")
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    data = run(args.root, args.site, args.workers, args.timed)
    if args.verify:
        reference = load(args.output)
        reference.pop("timing", None)
        require(not args.timed and reference == data)
    else:
        save(args.output, data)
    print(args.site, data["cases"], data["ordered_decisions"])
