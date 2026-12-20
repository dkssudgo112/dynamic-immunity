"""Verify frozen observations against AIT-LDS v1.0. No network or author access.

Use the published ZIP locally. Read only the pinned Apache/label pairs. Never
replay requests over a socket or extract archive paths. Optionally compare with
an explicitly supplied local Coraza worker, configuration and CRS checkout.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from zipfile import ZipFile

from common import guard, require_revision
from context_bands import RESULT as PROGRAMS
from dynamic_immunity.events import http_event
from dynamic_immunity.innate.web_profile import require, sample
from dynamic_immunity.waf import message
from mixed_trace import SALT, compile_rule, shape, timeline

RESULT = PROGRAMS.with_name("ait-review.json")
CRS = "af4996c059bb1bdfc269f685b5c816d33027f242"
SITES = ("cup", "insect", "onion", "spiral")


@lru_cache(maxsize=4096)
def timestamp(field):
    # The pinned AIT-LDS access logs use January through March in UTC.
    day, month, stamp = field.split(b"/")
    year, h, m, s = stamp.removesuffix(b" +0000").split(b":")
    require(field.endswith(b" +0000"))
    dt = datetime(int(year), {b"Jan": 1, b"Feb": 2, b"Mar": 3}[month], int(day), int(h), int(m), int(s), tzinfo=timezone.utc)
    return int(dt.timestamp())


def verdict(labels):
    first, second = labels.strip().split(b",")
    require(first and second)
    return int(first != b"0") if first == second else None


def entries(archive, site, digests):
    require(site in SITES)
    suffix = f"mail.{site}.com/apache2/mail.{site}.com-access.log"
    with ZipFile(archive) as source:
        rows = []
        for kind in ("data", "labels"):
            name = f"{kind}/{suffix}"
            entry = source.getinfo(name)
            require(entry.file_size <= 50_000_000)
            body = source.read(entry)
            require(hashlib.sha256(body).hexdigest() == digests[name])
            rows.append(body.splitlines())
    for index, (line, labels) in enumerate(zip(*rows, strict=True)):
        prefix, sep, request = line.partition(b'] "')
        require(sep)
        when = timestamp(prefix.rsplit(b"[", 1)[-1])
        raw = request.partition(b'"')[0].split(b" ")
        valid = (len(raw) == 3 and re.fullmatch(rb"[A-Z]+", raw[0]) and raw[1]
                 and re.fullmatch(rb"HTTP/\d+\.\d+", raw[2]))
        yield when, index, verdict(labels), (raw[0].decode(), raw[1].decode("latin1")) if valid else None


def compare(worker, method, target, headers):
    data = message(method, target, "HTTP/1.1", headers, b"")
    worker.stdin.write(json.dumps(data, separators=(",", ":")).encode() + b"\n")
    worker.stdin.flush()
    denied = json.loads(worker.stdout.readline(65536))["Denied"]
    require(type(denied) is bool)
    return int(denied)


def describe(added):
    """Count earlier confirmations and missed review slots, without exposing any keys."""
    result = {}
    for key, alerts in added.items():
        shapes = Counter((category, x[:25]) for _, category, x, _, _ in alerts)
        result[key] = {
            "n": len(alerts),
            "categories": len({category for _, category, *_ in alerts}),
            "shapes": len(shapes),
            "max_shape": max(shapes.values()),
            "minutes": len({t // 60 for t, *_ in alerts}),
            "review": sum(picked for _, _, _, picked, _ in alerts),
            "known_normal": sum(x[27] > 0 and not x[28] for _, _, x, _, _ in alerts),
            "confirmed": sum(x[27] >= 2 and not x[28] and proof for _, _, x, _, proof in alerts),
        }
    return result


def collect(archive, site, expected, hashes, tools, *, reader=entries):
    records = []
    missing = Counter()
    with ExitStack() as stack:
        engine = stack.enter_context(guard())
        if tools:
            program, conf, crs = tools
            require_revision(crs, CRS, "rules", "crs-setup.conf.example")
            worker = stack.enter_context(subprocess.Popen(
                [program, conf, crs], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={**{k: os.environ[k] for k in ("SystemRoot", "TEMP", "TMP") if k in os.environ}, "GOMAXPROCS": "1"},
            ))
        for t, index, label, parsed in reader(archive, site, hashes):
            if not parsed:
                missing[label] += 1
                continue
            method, target = parsed
            headers = {"host": "example.org", "accept": "*/*"}
            event = http_event(method, target, headers, b"", "192.0.2.1", dry_run=True, ts=1700000000.)
            answer = engine.evaluate(event)
            require(not answer.shed)
            waf = compare(worker, method, target, headers) if tools else None
            cat, features = shape(sample(event.view, SALT))
            records.append((t, index, cat, features, label, int(answer.blocked), waf))
    if tools:
        require(worker.returncode == 0)
    require([missing[y] for y in (1, 0, None)] == expected["missing"])
    records.sort(key=lambda r: r[:2])
    return records


def verify(job):
    archive, site, tools = job
    results = json.loads(RESULT.read_text(encoding="utf-8"))
    fixture = json.loads(PROGRAMS.read_text(encoding="utf-8"))
    require(fixture["studies"]["83"]["seal"] == results["seal"])
    expected = results["servers"][site]
    records = collect(archive, site, expected, results["hashes"], tools)
    paths = {name: fixture["paths"][name] for name in expected["paths"]}
    rules = {key: compile_rule(fixture["rules"][key]) for key in sorted({k for v in paths.values() for k in v})}
    columns = {k: bytearray() for k in ("truth", "di", "review", *rules)}
    if tools:
        columns["waf"] = bytearray()
    clock, observations = hashlib.sha256(), hashlib.sha256()
    added = defaultdict(list)
    rows = ((t, cat, x, label, blocked) for t, _, cat, x, label, blocked, _ in records)
    for record, evidence in zip(records, timeline(rows), strict=True):
        t, category, x, ages, blocked, label, picked, _, proof = evidence
        clock.update(t.to_bytes(8, "big") + record[1].to_bytes(8, "big"))
        observations.update(x + bytes([proof]) + ages)
        columns["truth"].append(2 if label is None else label)
        columns["di"].append(blocked)
        columns["review"].append(picked)
        if tools:
            columns["waf"].append(record[-1])
        for key, apply in rules.items():
            columns[key].append(apply(x, ages))
        if not blocked:
            for i, rule in enumerate(paths["revised"]):
                if columns[rule][-1]:
                    kind = {None: "unknown", 0: "normal", 1: "incident"}[label]
                    added[f"{i}-{kind}"].append((t, category, x, picked, proof))
                    break
    require(describe(added) == results["attribution"][site])
    require(clock.hexdigest() == expected["clock"] and observations.hexdigest() == expected["observations"])
    for key, values in columns.items():
        require(hashlib.sha256(values).hexdigest() == expected["hashes"][key])

    def counts(flags):
        totals = Counter(label for label, flag in zip(columns["truth"], flags, strict=True) if flag)
        return [totals[i] for i in (1, 0, 2)]

    require(counts([1] * len(records)) == expected["rows"])
    for key in ("di", "review", "waf"):
        if key in columns:
            require(counts(columns[key]) == expected[key])
    if tools:
        require(counts(a | b for a, b in zip(columns["di"], columns["waf"], strict=True)) == expected["combined"])
    for name, keys in paths.items():
        previous = columns["di"]
        result = expected["paths"][name]
        for key, step in zip(keys, result["steps"], strict=True):
            now = bytes(a | b for a, b in zip(previous, columns[key], strict=True))
            require(hashlib.sha256(now).hexdigest() == step["digest"])
            require(counts(a - b for a, b in zip(now, previous, strict=True)) == step["add"])
            previous = now
        extra = bytes(a - b for a, b in zip(previous, columns["di"], strict=True))
        require(counts(extra) == result["add"])
        if tools:
            require(counts(a and not b for a, b in zip(extra, columns["waf"], strict=True)) == result["off_waf"])
    return site, len(records), len(paths), "including Coraza" if tools else "without Coraza"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="AIT-LDS-v1_0.zip")
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--coraza", nargs=3, type=Path, metavar=("BINARY", "CONFIG", "CRS"))
    args = parser.parse_args()
    paths = [p.resolve() for p in args.coraza] if args.coraza else None
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for result in pool.map(verify, [(args.archive, site, paths) for site in SITES]):
            print(*result, flush=True)
