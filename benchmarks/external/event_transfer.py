"""Supply only verified, closed flow summaries to the event-level comparison."""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from contextlib import ExitStack
import csv
from fractions import Fraction
import hashlib
import heapq
import io
from itertools import groupby, islice
import json
from operator import itemgetter
from pathlib import Path
from tempfile import TemporaryFile
from zipfile import ZipFile

from dynamic_immunity.control.flow_review import HISTORY, SPAN, describe, study
from dynamic_immunity.innate.web_profile import require
from review_flow import archive_files, interval, load, parse, snapshot, TRANSFER

SOURCES = Path(__file__).with_name("event_inputs.json")


def verified(path, expected):
    require(path.stat().st_size == expected["bytes"])
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    require(digest.hexdigest() == expected["sha256"])


def connections(lines):
    for raw in lines:
        if not raw.strip() or raw.startswith(b"#"):
            continue
        t, source, row, response, outcome = parse(raw)
        _, peer, service, proto, packets, size, sent, elapsed = row
        require(bool(size > sent) == response)
        yield (t, source.decode("ascii"), peer.decode("ascii"), service, {6: "tcp", 17: "udp", 0: "other"}[proto],
               packets, size, sent, elapsed, outcome)


def scenarios(stream):
    table = csv.DictReader(io.TextIOWrapper(stream, encoding="latin1", newline=""))
    for row in table:
        hour, minute, second = row["LastTime"].split(":")
        t = 3600 * int(hour) + 60 * int(minute) + int(second)
        p = row["Dport"].strip()
        service = -1 if not p else int(p, 16) if p.lower().startswith("0x") else int(p.split(".")[0])
        proto = row["Proto"]
        # Short durations may use exponent notation. Floor exactly once.
        elapsed = int(Fraction(row["Dur"]) * 1000)
        total = int(row["TotBytes"])
        sent = int(row["SrcBytes"])
        require(0 <= t < 86400 and 0 <= sent <= total and row["BinaryLabel"] in ("0", "1"))
        require(bool(total > sent) == (int(row["DstPkts"]) > 0))
        yield (t, row["SrcAddr"], row["DstAddr"], service, proto if proto in ("tcp", "udp") else "other",
               int(row["TotPkts"]), total, sent, elapsed, int(row["BinaryLabel"]))


def ordered(rows, scratch, size=160000):
    """Stable external merge by completion second. Never discard ties."""
    with ExitStack() as stack:
        runs = []
        while batch := list(islice(rows, size)):
            batch.sort(key=itemgetter(0))
            if not runs and len(batch) < size:
                yield from batch
                return
            f = stack.enter_context(TemporaryFile(mode="w+t", encoding="ascii", dir=scratch))
            for record in batch:
                f.write(json.dumps(record, separators=(",", ":")) + "\n")
            f.seek(0)
            runs.append(map(json.loads, f))
        yield from heapq.merge(*runs, key=itemgetter(0))


def past(directory):
    for name, body in archive_files(directory, load(TRANSFER)["extra"]):
        yield name, connections(body.splitlines())


def transfers(directory):
    sources = load(SOURCES)
    ge = sources["genis"]
    archive = directory / "3-scenarios.zip"
    verified(archive, ge)
    with ZipFile(archive) as z:
        require(len(ge["members"]) == 8)
        for i, name in enumerate(ge["members"], 1):
            require(z.getinfo(name).file_size <= 512 * 1024 * 1024)
            with z.open(name) as stream:
                yield "ge" + str(i), scenarios(stream)
    for key, expected in sources["iot"].items():
        require(Path(key).name == key)
        path = directory / (key + ".log")
        verified(path, expected)
        with path.open("rb") as stream:
            yield "iot" + key.split("-")[-2], connections(stream)


def replay(rows):
    """Construct fixed windows, two separate clocks and the nominated connection independently."""
    previous = defaultdict(lambda: deque(maxlen=HISTORY))
    recent = defaultdict(lambda: deque(maxlen=12))
    reviewed = [defaultdict(list), defaultdict(list)]
    baseline = study()
    actors = {}
    index = 0
    for window, part in groupby(rows, key=lambda x: x[0] // SPAN):
        classes = defaultdict(set)
        inputs, events = defaultdict(list), {}
        for t, batch in groupby(part, key=itemgetter(0)):
            pending = []
            for _, src, dst, service, proto, packets, size, sent, duration, y in batch:
                index += 1
                classes[src].add(y)
                inputs[src].append((t, dst, service, proto, packets, size, sent, duration))
                category = src, proto
                response = int(size > sent)
                shape = service, packets.bit_length(), response
                pending.append((src, (category, shape), (t, dst, service, response, int(packets == 1))))
                last = recent[src]
                if src in events or len(last) < 12 or t - last[-1][0] > 120:
                    continue
                v, old = (snapshot(bank[category], t, shape) for bank in reviewed)
                peers = len({x[1] for x in last})
                services = len({x[2] for x in last})
                extra = [packets.bit_length(), size.bit_length(), duration.bit_length(), response,
                         peers, services, sum(x[3] for x in last), sum(x[4] for x in last)]
                age = interval([x[0] for x in last], t) + interval(recent[category, shape], t)
                events[src] = (t, category, shape, index, y, v + bytes(age + extra), old)
            for src, sig, record in pending:
                recent[src].appendleft(record)
                recent[sig].appendleft(t)
        winner = next(iter(events), None)
        peers = {s: {r[1] for r in seq} for s, seq in inputs.items()}
        degree = Counter(p for dests in peers.values() for p in dests)
        for s in sorted(inputs):
            verdict = 1 if 1 in classes[s] else 2 if 2 in classes[s] else 0
            history = [r for r in previous[s] if window - r[0] <= HISTORY]
            summary = describe(window, inputs[s], history, degree)
            previous[s].append((window, (len(inputs[s]), peers[s])))
            event = events.get(s)
            if s == winner:
                at, category, shape, _, y, _, _ = event
                for bank, status in zip(reviewed, [y, verdict], strict=True):
                    if status != 2:
                        bank[category].append(((window + 1) * SPAN + 3600, at, shape, status))
            yield window, actors.setdefault(s, len(actors)), verdict, s == winner, baseline(summary), event, index, t
