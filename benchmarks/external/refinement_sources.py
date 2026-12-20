"""Disjoint windows for repair selection. The held-out month is read separately."""
from __future__ import annotations

from array import array
from calendar import monthrange
from collections import Counter
from mmap import ACCESS_READ, mmap
from operator import itemgetter
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from zipfile import ZipFile

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.episode_order import OrderWitness
from corroboration_replay import load
from corroboration_sources import collect, trace
from webids_hourly import Series
from correction_sources import external
from event_transfer import verified
from normal_sources import connections, day
from rehearsal_sources import Subjects

INPUTS = Path(__file__).with_name("refinement_inputs.json")
PAST = ("201505", "201506", "201507", "201508", "201509", "201510")
FRESH = ("201411", "201412", "201501", "201502a", "201502b", "201503")
ROW = Struct("<QIIII")


def connections_by_time(archive, key, absent=()):
    year, month = int(key[:4]), int(key[4:6])
    prefix = f"Kyoto2016/{year}/{month:02}/"
    days = monthrange(year, month)[1]
    first = 15 if key.endswith("b") else 1
    last = 14 if key.endswith("a") else days
    end = day(year, month, last) + 86400
    names = [prefix + key[:6] + f"{i:02}.txt" for i in range(1, days + 1)]
    require(sorted(archive.namelist()) == [prefix] + [n for i, n in enumerate(names, 1) if i not in absent])
    actors, peers, actions = Subjects(), {}, {}
    for i in range(first, last + 1):
        if i in absent:
            continue
        with archive.open(names[i - 1]) as raw:
            for t, (q, a), b, c, y in connections(raw, day(year, month, i), actors, peers, actions):
                if t < end:
                    yield q, (t, a, b, c, y)


def batched(key, rows, counts):
    """Reuse the original large-recording clock. Only rotate between distinct seconds."""
    actors, peers, actions = {}, array("I", [0]), array("I", [0])

    def events():
        for t, a, b, c, y in rows:
            action = 0 if c is None else c + 1
            peers.append(b)
            actions.append(action)
            yield t, actors.setdefault(a, len(actors)), b, action, y

    series = Series(events(), counts, target=100_000)
    series.key = key
    return trace(key, series, peers, actions, False, witness=OrderWitness)


def read_queue(file, i, *, test, large):
    name = f"kyoto{i}"
    if not large:
        rows = [(t, a, b, v - 1 if v else None, y)
                for t, a, b, v, y in ROW.iter_unpack(file.read_bytes())]
        rows.sort(key=itemgetter(0))
        return collect(name, rows, not test, witness=OrderWitness)
    # Stable counting sort on seconds. One physical queue exceeds the product
    # row and frame limits, so keep the benchmark index compact and continuous.
    with file.open("rb") as stream, mmap(stream.fileno(), 0, access=ACCESS_READ) as raw:
        counts = Counter(row[0] for row in ROW.iter_unpack(raw))
        places = {}
        total = 0
        for t in sorted(counts):
            places[t] = total
            total += counts[t]
        order = array("I", [0]) * total
        for j, row in enumerate(ROW.iter_unpack(raw)):
            t = row[0]
            order[places[t]] = j
            places[t] += 1
        del places

        def sorted_rows():
            for line in order:
                t, a, b, v, y = ROW.unpack_from(raw, line * ROW.size)
                yield t, a, b, v - 1 if v else None, y

        return batched(name, sorted_rows(), counts)


def kyoto(directory, key, scratch):
    require(key in PAST + FRESH)
    test = key in (PAST[-1], FRESH[-1])
    return read_month(directory, key, scratch, INPUTS, test=test, large=key == FRESH[-1])


def read_month(directory, key, scratch, inputs, *, test, large=False, absent=()):
    require(not large or test)
    src = directory / (key[:6] + ".zip")
    verified(src, load(inputs)[src.name])
    results = []
    # Keep the large March archive bounded to one queue in memory.
    with TemporaryDirectory(dir=scratch) as tmp:
        files = [Path(tmp) / str(i) for i in range(16 if test else 12)]
        with ExitStack() as scope:
            outputs = [scope.enter_context(f.open("wb")) for f in files]
            archive = scope.enter_context(ZipFile(src))
            for q, (t, a, b, c, y) in connections_by_time(archive, key, absent):
                if q < len(files):
                    outputs[q].write(ROW.pack(t, a, b, 0 if c is None else c + 1, y))
        for i, file in enumerate(files):
            results.append(read_queue(file, i, test=test, large=large))
    return results


def bgl(directory, test):
    path = directory / "BGL.zip"
    verified(path, load(INPUTS)[path.name])
    with ZipFile(path) as src, src.open("BGL.log") as fp:
        first, end = 2**63, 0
        for row in fp:
            t = int(row.split(None, 2)[1])
            first, end = min(t, first), max(t, end)
    blocks = {i: [[] for _ in range(8 if test else 6)] for i in ([5] if test else range(5))}
    for q, event in external(directory, "bgl"):
        p = (event[0] - first) * 6 // (end + 1 - first)
        if p in blocks and q < len(blocks[p]):
            blocks[p][q].append(event)
    results = []
    for p in sorted(blocks):
        group = []
        for i, rows in enumerate(blocks.pop(p)):
            if rows:
                rows.sort(key=itemgetter(0))
                group.append(collect(f"bgl{i}", rows, not test, witness=OrderWitness))
        results.append(group)
    return results
