"""Read only labelled connection summaries for the support comparison."""
from __future__ import annotations

import csv
from decimal import Decimal
import io
from itertools import groupby
from pathlib import Path
from zipfile import ZipFile

from dynamic_immunity.innate.web_profile import require
from event_transfer import connections, load, ordered, verified

INPUTS = Path(__file__).with_name("support_inputs.json")
COLUMNS = ("ts", "orig_h", "resp_h", "resp_p", "proto", "duration", "orig_pkts", "resp_pkts",
           "orig_ip_bytes", "resp_ip_bytes", "attack", "log_type")


def sfc_rows(stream):
    """Project the connection rows only. Count IP bytes including headers as for IoT-23."""
    table = csv.reader(io.TextIOWrapper(stream, encoding="latin-1", newline=""))
    fields = next(table)
    require(len(set(fields)) == len(fields))
    indices = [fields.index(name) for name in COLUMNS]

    def quantity(text):
        if text in ("", "-"):
            return 0
        n = Decimal(text)
        require(0 <= n < 2**53 and n == int(n))
        return int(n)

    for row in table:
        if not row:
            continue
        require(len(row) == len(fields))
        if row[indices[-1]].lower() not in ("conn", "conn.log"):
            continue
        start, a, b, port, proto, elapsed, f, r, sent, received, label, _ = (row[j] for j in indices)
        duration = Decimal(0 if elapsed in ("", "-") else elapsed)
        require(start and a and b and port not in ("", "-") and duration >= 0)
        end = int(Decimal(start) + duration)
        target = 2 if label in ("", "-") else quantity(label)
        require(end > 0 and target in (0, 1, 2))
        outgoing = quantity(sent)
        yield (end, a, b, quantity(port), proto if proto in ("tcp", "udp") else "other",
               quantity(f) + quantity(r), outgoing + quantity(received), outgoing, int(duration * 1000), target)


def sfc(directory, source):
    archive = directory / "iot_dataset_complete.zip"
    verified(archive, source)
    with ZipFile(archive) as z:
        name = source["member"]
        require(z.getinfo(name).file_size == source["length"] < 17_000_000_000)
        with z.open(name) as stream:
            yield from sfc_rows(stream)


def daily(rows):
    """An independent replay starts at each UTC midnight."""
    start = None
    for day, records in groupby(rows, key=lambda row: row[0] // 86400):
        if start is None:
            start = day
        yield "sfc" + str(day - start + 1), records


def evaluation(directory, scratch):
    files = load(INPUTS)
    for name, info in files["iot"].items():
        require(Path(name).name == name)
        path = directory / (name + ".log")
        verified(path, info)
        with path.open("rb") as stream:
            yield "iot" + name.split("-")[-2], ordered(connections(stream), scratch)
    yield from daily(ordered(sfc(directory, files["sfc"]), scratch))
