"""Frozen monthly streams. Never deserialize a downloaded dataframe."""
from __future__ import annotations

from calendar import monthrange
from collections import defaultdict
from datetime import date, timedelta
from hashlib import sha256
import json
from operator import itemgetter
from pathlib import Path
import pickletools
from struct import iter_unpack
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.episode_order import OrderWitness
from corroboration_sources import collect
from event_transfer import verified
from normal_sources import connections, day

INPUTS = Path(__file__).with_name("rehearsal_inputs.json")
START = date(2018, 4, 1)
PREFIX = "simulated-data-raw-6e67dbd0a3bfe0d7ec33abc4bce5f37cd4ff0d6a/data/"
PERIODS = ("fit", "check", "test")


class Subjects(dict):
    def setdefault(self, key, default):
        if key not in self:
            self[key] = sha256(key).digest()[0] % 16, default
        return self[key]


def network(archive, month):
    peers, verbs, subjects = {}, {}, Subjects()
    prefix = f"Kyoto2016/2015/{month:02}/"
    days = monthrange(2015, month)[1]
    end = day(2015, month + 1, 1)
    names = [prefix + f"2015{month:02}{i:02}.txt" for i in range(1, days + 1)]
    require(sorted(archive.namelist()) == [prefix, *names])
    for i, name in enumerate(names, 1):
        with archive.open(name) as stream:
            for t, (bucket, actor), peer, verb, y in connections(stream, day(2015, month, i), subjects, peers, verbs):
                if t < end:
                    yield bucket, (t, actor, peer, verb, y)


def numbers(data):
    return tuple(x for x, in iter_unpack("<q", data))


def columns(blob, index):
    """Read inert column bytes and integer literals only in the pinned archive."""
    require(len(blob) < 2_000_000)
    blobs, ints, names = [], [], []
    ops = pickletools.genops(blob)
    for op, value, _ in ops:
        if op.name == "BINBYTES":
            blobs.append(value)
        elif op.name == "SHORT_BINUNICODE":
            names.append(value)
        elif op.name == "EMPTY_LIST" and len(blobs) == 4 and not ints:
            for kind, literal, _ in ops:
                if kind.name == "TUPLE":
                    break
                if kind.name in ("BININT", "BININT1", "BININT2"):
                    ints.append(literal)
                else:
                    require(kind.name in ("FRAME", "APPENDS", "MARK", "MEMOIZE"))
        elif op.name == "SHORT_BINBYTES" and len(value) > 2:
            blobs.append(value)
    start = names.index("TRANSACTION_ID")
    require(names[start:start + 9] == ["TRANSACTION_ID", "TX_DATETIME", "CUSTOMER_ID", "TERMINAL_ID",
                                       "TX_AMOUNT", "TX_TIME_SECONDS", "TX_TIME_DAYS", "TX_FRAUD", "TX_FRAUD_SCENARIO"])
    ids, dates, amounts, labels, locs, fields = blobs
    require(numbers(locs) == (0, 7, 8) and numbers(fields) == (2, 3, 5, 6))
    n = len(ids) // 8
    require(0 < n and len(dates) == len(amounts) == n * 8 and len(ints) == 4 * n)
    require(len(labels) == 3 * len(ids) and labels[:len(ids)] == ids)
    require(ints[3*n:] == [index] * n)
    stamps = numbers(dates)
    for i, time in enumerate(ints[2*n:3*n]):
        require(time // 86400 == index and stamps[i] == (1522540800 + time) * 10**9)
    return ints[:n], ints[n:2*n], ints[2*n:3*n], labels[8*n:16*n]


def transactions(archive, period):
    left, right = ((0, 91), (91, 122), (122, 183))[period]
    for index in range(left, right):
        member = PREFIX + str(START + timedelta(days=index)) + ".pkl"
        require(archive.getinfo(member).file_size < 2_000_000)
        people, terminals, times, grades = columns(archive.read(member), index)
        for user, terminal, t, y in zip(people, terminals, times, numbers(grades), strict=True):
            require(y in (0, 1))
            yield terminal % 16, (t + 1522540800, terminal, user, None, y)


def panels(directory, name, phase):
    require(name in ("kyoto", "payment"))
    period = PERIODS.index(phase)
    train = phase != "test"
    path = directory / (f"2015{period + 8:02}.zip" if name == "kyoto" else "handbook.zip")
    verified(path, json.loads(INPUTS.read_text())[path.name])
    groups = defaultdict(list)
    with ZipFile(path) as archive:
        stream = network(archive, 8 + period) if name == "kyoto" else transactions(archive, period)
        for bucket, row in stream:
            if not train or bucket < 12:
                groups[bucket].append(row)
    result = []
    for i in range(12 if train else 16):
        rows = groups.pop(i)
        rows.sort(key=itemgetter(0))
        result.append(collect(f"{name}{i}", rows, train=train, witness=OrderWitness))
    return result
