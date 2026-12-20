"""Verified summary-only readers for recordings reserved for incremental learning."""
from __future__ import annotations

from collections import Counter
from decimal import Decimal
from itertools import chain, groupby
import json
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.control.flow_review import MAX_ROWS, SPAN
from dynamic_immunity.innate.web_profile import require
from event_transfer import connections, load, ordered, verified

INPUTS = Path(__file__).with_name("incremental_inputs.json")
OUTCOMES = {"malicious_c2": 1, "malicious_recon": 1, "malicious_lateral": 1,
            "benign": 0, "benign_external": 0, "unknown": 2}


def labelled(log, annotations):
    """Join by local UID. Keep the original connection order, including ties."""
    positions = {}
    records = []
    for line in log:
        row = json.loads(line, parse_float=Decimal)
        uid = row["uid"]
        require(uid and uid not in positions)
        positions[uid] = len(records)
        sent, received = row["orig_ip_bytes"], row["resp_ip_bytes"]
        packets = row["orig_pkts"] + row["resp_pkts"]
        proto = row["proto"]
        elapsed = Decimal(row.get("duration", 0))
        end = int(Decimal(row["ts"]) + elapsed)
        require(0 <= elapsed and min(end, packets, sent, received) >= 0)
        require(bool(received) == bool(row["resp_pkts"]))
        records.append((end, row["id.orig_h"], row["id.resp_h"], row["id.resp_p"],
                        proto if proto in ("tcp", "udp") else "other", packets,
                        sent + received, sent, int(elapsed * 1000)))
    for line in annotations:
        row = json.loads(line)
        require(row["uid"] in positions and row["label"] in OUTCOMES)
        i = positions.pop(row["uid"])
        records[i] = (*records[i], OUTCOMES[row["label"]])
    require(records and not positions)
    yield from records


def profiles(directory, files):
    for name, info in sorted(files.items()):
        require(Path(name).name == name)
        path = directory / name
        verified(path, info)
        with ZipFile(path) as archive:
            for index, pair in enumerate(zip(info["logs"], info["labels"], strict=True)):
                log, labels = pair
                require(log.rsplit("/", 1)[0] == labels.rsplit("/", 1)[0])
                require(max(archive.getinfo(p).file_size for p in pair) <= 128 * 1024 * 1024)
                key = "lab" + log.split("/")[0] + str(index % 12 + 1)
                with archive.open(log) as raw, archive.open(labels) as grades:
                    yield key, labelled(raw, grades)


def partition(frequencies, limit=MAX_ROWS):
    """Pre-count closed windows to avoid splitting a window between recording files."""
    parts = {}
    previous_day = None
    number = used = 0
    for w, count in sorted(frequencies.items()):
        require(0 < count <= limit)
        day = w * SPAN // 86400
        if day != previous_day or used + count > limit:
            previous_day, used = day, 0
            number += 1
        parts[w] = number
        used += count
    return parts


def sessions(rows, scratch):
    size = Counter()

    def counted():
        for item in rows:
            size[item[0] // SPAN] += 1
            yield item

    # The external sort consumes all rows before emitting its first record.
    stream = ordered(counted(), scratch)
    first = next(stream, None)
    require(first is not None)
    parts = partition(size)
    yield from groupby(chain((first,), stream), key=lambda r: parts[r[0] // SPAN])


def evaluation(directory, scratch):
    files = load(INPUTS)
    for key, data in profiles(directory, files["tqh"]):
        yield key, ordered(data, scratch)
    for name, info in files["iot"].items():
        require(Path(name).name == name)
        path = directory / (name + ".log")
        verified(path, info)
        with path.open("rb") as stream:
            for number, rows in sessions(connections(stream), scratch):
                yield "ext" + name.split("-")[-2] + "_" + str(number), rows
