"""Two independent time-ordered transfers. Identifiers are used only for local equality."""
from __future__ import annotations

import csv
from datetime import date
from decimal import Decimal
from functools import lru_cache
from io import TextIOWrapper
from operator import itemgetter
from pathlib import Path
from tarfile import open as archive
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.normal_history import NormalWitness
from corroboration_replay import load
from corroboration_sources import collect
from event_transfer import verified

INPUTS = Path(__file__).with_name("normal_inputs.json")


@lru_cache(maxsize=4096)
def day(year, month, number):
    # No timezone inference. Only elapsed time and civil clock comparisons matter.
    return (date(year, month, number) - date(1970, 1, 1)).days * 86400


@lru_cache(maxsize=90000)
def seconds(clock):
    values = [int(x) for x in clock.split(":")]
    require(len(values) in (2, 3))
    h, m, s = values if len(values) == 3 else (*values, 0)
    require(0 <= h < 24 and 0 <= m < 60 and 0 <= s < 60)
    return h * 3600 + m * 60 + s


def transactions(stream, info):
    rows = csv.reader(stream)
    header = next(rows)
    require(header[:6] == ["User", "Card", "Year", "Month", "Day", "Time"])
    require(header[7:9] == ["Use Chip", "Merchant Name"] and header[-1] == "Is Fraud?")
    channels = {}
    for row in rows:
        require(len(row) == len(header))
        year = int(row[2])
        if not info["first_year"] <= year <= info["last_year"]:
            continue
        require(row[-1] in ("Yes", "No") and len(row[5].split(":")) == 2)
        stamp = day(year, int(row[3]), int(row[4])) + seconds(row[5])
        verb = channels.setdefault(row[7], len(channels)) if row[7] else None
        yield stamp, int(row[0]), int(row[8]), verb, int(row[-1] == "Yes")


def cards(source, info):
    with archive(source, "r:gz") as bundle:
        member = bundle.next()
        require(member.isfile() and member.name == "card_transaction.v1.csv" and member.size == 2354626737)
        with TextIOWrapper(bundle.extractfile(member), encoding="utf-8-sig", newline="") as data:
            yield from transactions(data, info)


def connections(stream, midnight, actors, peers, verbs):
    for line in stream:
        row = line.rstrip(b"\r\n").split(b"\t")
        require(len(row) == 24 and row[18] and row[20])
        require(row[17] in (b"1", b"-1", b"-2") and row[22].count(b":") == 2)
        duration = Decimal(row[0].decode("ascii"))
        require(duration.is_finite() and 0 <= duration < 10**8)
        end = midnight + seconds(row[22].decode("ascii")) + int(duration)
        actor = actors.setdefault(row[18], len(actors))
        peer = peers.setdefault(row[20], len(peers))
        action = None if row[1] in (b"", b"-", b"other") else verbs.setdefault(row[1], len(verbs))
        yield end, actor, peer, action, int(row[17] != b"1")


def kyoto(source):
    actors, peers, verbs = {}, {}, {}
    with ZipFile(source) as z:
        prefix = "Kyoto2016/2015/12/"
        expected = [prefix + f"201512{i:02d}.txt" for i in range(1, 32)]
        require(sorted(z.namelist()) == [prefix, *expected])
        require(sum(x.file_size for x in z.infolist()) == 1348566940)
        for number, name in enumerate(expected, 1):
            with z.open(name) as stream:
                yield from connections(stream, day(2015, 12, number), actors, peers, verbs)


def holdout(directory, name):
    require(name in ("cards", "kyoto"))
    path = directory / ("transactions.tgz" if name == "cards" else "201512.zip")
    info = load(INPUTS)[path.name]
    verified(path, info)
    rows = cards(path, info) if name == "cards" else kyoto(path)
    events = sorted(rows, key=itemgetter(0))
    return collect(name, events, witness=NormalWitness)
