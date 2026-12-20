"""UWF security telemetry. Ignore message contents, attack families and file order."""
from __future__ import annotations

from collections import defaultdict
import csv
from hashlib import sha256
from itertools import groupby
from math import isfinite
from operator import itemgetter
from pathlib import Path

from dynamic_immunity.control.model import require
from dynamic_immunity.immune.normal_history import NormalWitness
from corroboration_sources import collect
from corroboration_replay import load
from event_transfer import verified

INPUTS = Path(__file__).with_name("selection_inputs.json")


def raw(path, name):
    if name == "host":
        fields = ("syslog-ts", "syslog-src_ip_zeek", "syslog-dest_ip_zeek", "syslog-facility",
                  "syslog-uid", "label_binary")
        with path.open(encoding="utf-8-sig", newline="") as fp:
            rows = csv.reader(fp)
            header = next(rows)
            indices = [header.index(f) for f in fields]
            for row in rows:
                require(len(row) == len(header))
                ts, source, dest, action, uid, grade = (row[i] for i in indices)
                yield ts, 0, source, dest, action, uid, grade
    else:
        import pyarrow.parquet as pq

        columns = ["ts", "duration", "src_ip_zeek", "dest_ip_zeek", "dest_port_zeek", "uid", "label_binary"]
        for batch in pq.ParquetFile(path).iter_batches(columns=columns, batch_size=16384):
            yield from zip(*(batch.column(k).to_pylist() for k in columns), strict=True)


def compact(row):
    stamp, duration, actor, peer, verb, uid, grade = row
    mark = str(grade).strip().lower()
    if mark == "duplicate":
        return None
    require(actor and peer and uid)
    start, elapsed = float(stamp), float(duration or 0)
    require(isfinite(start) and isfinite(elapsed) and 0 <= elapsed <= 10**8 and start > 0)
    action = str(verb) if verb not in ("", "-", None) else ""
    # Stable time order even when the sender copied a flow into multiple label files.
    material = "\0".join((actor, peer, action, str(uid), start.hex(), elapsed.hex()))
    tie = sha256(material.encode()).digest()
    return int(start + elapsed), tie, actor, peer, action or None, {"false": 0, "true": 1}.get(mark, 2)


def transfer(folder, name):
    require(name in ("host", "network"))
    metadata = load(INPUTS)[name]
    streams = defaultdict(list)
    actors, peers, actions = {}, {}, {None: None}
    total = duplicates = conflicts = 0
    missing = [0, 0, 0]
    for info in metadata:
        path = folder / info["name"]
        verified(path, info)
        for row in raw(path, name):
            total += 1
            # Some joined rows contain a connection but no host observation at all.
            # Account for them separately, without fabricating a syslog time.
            if name == "host" and not any((row[0], *row[2:6])):
                missing[{"false": 0, "true": 1}.get(str(row[-1]).strip().lower(), 2)] += 1
                continue
            item = compact(row)
            if item is None:
                duplicates += 1
                continue
            t, tie, actor, peer, action, verdict = item
            if actor not in actors:
                actors[actor] = sha256(actor.encode()).digest()[0] % 8, len(actors)
            queue, index = actors[actor]
            streams[queue].append((t, tie, index, peers.setdefault(peer, len(peers)),
                                   actions.setdefault(action, len(actions)), verdict))

    def ordered(records):
        nonlocal conflicts
        records.sort(key=itemgetter(0, 1))
        for _, rows in groupby(records, itemgetter(0, 1)):
            batch = list(rows)
            ambiguous = len({x[-1] for x in batch}) > 1
            if ambiguous:
                conflicts += len(batch)
            for t, _, a, b, c, y in batch:
                yield t, a, b, c, 2 if ambiguous else y

    groups = [collect(name + str(k), ordered(streams.pop(k)), witness=NormalWitness) for k in sorted(streams)]
    require(sum(t.events for t in groups) + duplicates + sum(missing) == total)
    return groups, dict(rows=total, duplicates=duplicates, conflicts=conflicts, missing_host=missing,
                        grades=[sum(t.labels[i] for t in groups) for i in range(3)])
