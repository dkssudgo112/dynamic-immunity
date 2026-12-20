"""Verified WEB-IDS23 summaries. Join by completion time, never by class file order."""
from __future__ import annotations

from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from decimal import Decimal
from functools import lru_cache
from hashlib import sha256
from heapq import merge
import json
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory

from dynamic_immunity.control.model import require
from event_transfer import verified

INPUTS = Path(__file__).with_name("webids_inputs.json")
NS = 1_000_000_000
# Integer aliases belong to one session only. No raw identifiers in temporary runs.
ENTRY = Struct(">Q32sIIHB")
ROW = Struct(">IIIHB")
OUTCOME = {"benign": 0, "attack": 1}


@lru_cache(maxsize=8192)
def seconds(value):
    require(len(value) == 19 and value[10] == " ")
    return int(datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp())


def completion(start, duration):
    stamp, dot, fraction = start.partition(".")
    require(not dot or (fraction.isdigit() and len(fraction) <= 9))
    time = seconds(stamp) * NS + int(fraction.ljust(9, "0"))
    elapsed = Decimal(duration)
    require(elapsed.is_finite() and 0 <= elapsed < 1_000_000_000)
    return time + int(elapsed * NS)


def extract(stream, actors, peers, services):
    reader = csv.reader(stream, strict=True)
    fields = next(reader)
    require(fields[:6] == ["uid", "ts", "id.orig_h", "id.resp_h", "service", "flow_duration"])
    require(fields[-2:] == ["attack", "attack_type"])
    for row in reader:
        require(len(row) == len(fields) and row[-2] in OUTCOME)
        uid, start, actor, peer, service, duration = row[:6]
        require(uid and actor and peer and all("\x1f" not in x for x in row[:6]))
        tick = completion(start, duration)
        tag = sha256("\x1f".join(row[:6]).encode()).digest()
        a = actors.setdefault(actor, len(actors))
        b = peers.setdefault(peer, len(peers))
        c = services.setdefault(service, len(services))
        yield ENTRY.pack(tick, tag, a, b, c, OUTCOME[row[-2]])


def entries(path, layout):
    with path.open("rb") as file:
        while data := file.read(layout.size * 8192):
            require(len(data) % layout.size == 0)
            yield from layout.iter_unpack(data)


def runs(source, folder, manifest, batch):
    actors, peers, services = {}, {}, {}
    paths, counts, buffer = [], {}, []

    def spill():
        buffer.sort()
        path = folder / str(len(paths))
        with path.open("xb") as f:
            f.writelines(buffer)
        paths.append(path)
        buffer.clear()

    for name, expected in sorted(manifest.items()):
        require(Path(name).name == name and name.startswith("web-ids23_") and name.endswith(".csv"))
        path = source / name
        verified(path, expected)
        count = 0
        with path.open(encoding="utf-8-sig", newline="") as stream:
            for item in extract(stream, actors, peers, services):
                count += 1
                buffer.append(item)
                if len(buffer) == batch:
                    spill()
        require(count > 0)
        counts[name] = count
    if buffer:
        spill()
    return paths, counts, len(actors), len(peers), len(services), services.get("")


def prepare(source, target, scratch, manifest=None, batch=200_000):
    if manifest is None:
        manifest = json.loads(INPUTS.read_text(encoding="utf-8"))
        require(len(manifest) == 22)
    require(batch > 0)
    with TemporaryDirectory(dir=scratch) as folder:
        paths, counts, actors, peers, services, missing = runs(source, Path(folder), manifest, batch)
        last, old_label = None, None
        per_window, per_hour = Counter(), Counter()
        by_class = [0, 0]
        duplicates = tied = empty = empty_positive = 0
        window_labels = defaultdict(set)
        first = None
        streams = (entries(p, ENTRY) for p in paths)
        with target.open("xb") as out:
            for tick, tag, a, b, c, y in merge(*streams, key=lambda r: r[:2]):
                if first is None:
                    first = tick
                if last is not None:
                    tied += int(tick == last[0])
                    if last == (tick, tag):
                        require(y == old_label, "duplicate flow has conflicting labels")
                        duplicates += 1
                last, old_label = (tick, tag), y
                t = tick // NS
                by_class[y] += 1
                empty += int(c == missing)
                empty_positive += int(c == missing and y == 1)
                per_window[t // 300] += 1
                per_hour[t // 3600] += 1
                window_labels[t // 3600].add(y)
                out.write(ROW.pack(t, a, b, c, y))
        require(sum(counts.values()) == sum(by_class))
        return dict(rows=sum(by_class), files=counts, actors=actors, peers=peers, services=services,
                    missing_code=missing, missing=empty, missing_positive=empty_positive,
                    grades=by_class, hours=len(per_hour), windows=len(per_window),
                    mixed_hours=sum(len(x) == 2 for x in window_labels.values()),
                    peak_window=max(per_window.values()), peak_hour=max(per_hour.values()),
                    identical=duplicates, tied_times=tied, duration_seconds=last[0] // NS - first // NS)
