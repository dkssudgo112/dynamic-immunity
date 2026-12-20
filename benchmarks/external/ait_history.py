"""Replay frozen history confirmations on eight AIT-LDS v2.1 intranet logs.

Only the labelled log rotation in each ZIP is used. No archive extraction,
raw output, network or model calls. The optional Coraza process uses stdio.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from zipfile import ZipFile

from ait_review import collect, timestamp
from dynamic_immunity.innate.web_profile import require
from mixed_trace import timeline
from review_gate import RESULT as TRAINED, check_rows

RESULT = TRAINED.with_name("ait-history.json")
SITES = ("fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson")


def labels(lines, length):
    """The reference is a 1-based source line, before chronological sorting."""
    flags = bytearray(length)
    for raw in lines:
        row = json.loads(raw)
        line = row["line"]
        require(type(line) is int and 1 <= line <= length and type(row["labels"]) is list and row["labels"])
        flags[line - 1] = 1
    require(any(flags))
    return flags


def entries(archive, site, hashes):
    require(site in SITES)
    members = hashes[site]
    log, = [name for name in members if name.startswith("gather/intranet_server/logs/apache2/")]
    annotations = "labels/" + log.removeprefix("gather/")
    require(set(members) == {log, annotations})

    def read(name):
        entry = source.getinfo(name)
        require(entry.file_size <= 128 * 1024 * 1024)
        body = source.read(entry)
        require(hashlib.sha256(body).hexdigest() == members[name])
        return body.splitlines()

    with ZipFile(archive) as source:
        records = read(log)
        truth = labels(read(annotations), len(records))
    for index, (line, target) in enumerate(zip(records, truth, strict=True)):
        prefix, _, rest = line.partition(b"] ")
        ts = timestamp(prefix.rsplit(b"[", 1)[-1])
        parts = rest[1:].partition(b'"')[0].split(b" ")
        valid = (rest.startswith(b'"') and len(parts) == 3 and re.fullmatch(rb"[A-Z]+", parts[0]) and parts[1]
                 and re.fullmatch(rb"HTTP/\d+\.\d+", parts[2]))
        parsed = (parts[0].decode("ascii"), parts[1].decode("latin1")) if valid else None
        yield ts, index, target, parsed


def verify(job):
    directory, site, tools = job
    fixture = json.loads(RESULT.read_text(encoding="utf-8"))
    study = json.loads(TRAINED.read_text(encoding="utf-8"))
    require(study["seal"] == fixture["seal"])
    expected = fixture["servers"][site]
    archive = directory / (site + "_no-pcaps.zip")
    rows = collect(archive, site, expected, fixture["hashes"], tools, reader=entries)
    stream = ((t, c, x, y, b) for t, _, c, x, y, b, _ in rows)
    changes = check_rows(timeline(stream), study, expected, records=rows, with_waf=bool(tools))
    return site, len(rows), changes, "including Coraza" if tools else "without Coraza"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory of the eight *_no-pcaps.zip files")
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--coraza", nargs=3, type=Path, metavar=("BINARY", "CONFIG", "CRS"))
    args = parser.parse_args()
    paths = [p.resolve() for p in args.coraza] if args.coraza else None
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for result in pool.map(verify, [(args.directory, site, paths) for site in SITES]):
            print(*result, flush=True)
