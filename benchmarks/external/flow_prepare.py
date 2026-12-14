"""CTU-13 bidirectional metadata only. Do not fetch packet captures or publish identifiers."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

from dynamic_immunity.control.flow_review import SPAN, observations
from dynamic_immunity.control.model import require

DEV = (1, 2, 3, 4, 5, 13)
TEST = (6, 7, 8, 9, 10, 11, 12)
HERE = Path(__file__).parent
ROOT = HERE.parent / "results" / "network-review"
HEADER = b"StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label"


def read(path):
    return path.read_bytes()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write(path, obj):
    with path.open("x") as out:
        json.dump(obj, out, sort_keys=True, indent=2)
        out.write("\n")


def micros(raw):
    seconds, _, frac = raw.partition(b".")
    require(seconds.isdigit() and (not frac or frac.isdigit()) and len(frac) <= 6)
    return int(seconds) * 1_000_000 + int(frac.ljust(6, b"0"))


def summarize(path, expected, development):
    require(0 < path.stat().st_size < 1_800_000_000)
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            h.update(chunk)
    require(h.hexdigest() == expected, "capture hash changed")
    # Local range fixed from the dominant source /16 in a prefix of the first development file.
    # All originating flows from this range reach the observer, including unlabelled rows.
    buckets, marks = defaultdict(list), defaultdict(dict)
    hosts, services = {}, {}
    count = included = excluded = crossing = 0
    with path.open("rb") as f:
        require(next(f).rstrip() == HEADER)
        for line in f:
            count += 1
            row = line.rstrip().split(b",")
            require(len(row) == 15)
            start, duration, proto, src, _, _, dst, service, _, _, _, p, size, sent, label = row
            tag = 1 if label.startswith(b"flow=From-Botnet") else 2 if label.startswith(b"flow=From-Normal") else 0
            if not src.startswith(b"147.32."):
                excluded += bool(tag)
                continue
            require(start.startswith(b"2011/08/") and len(start) == 26)
            day = int(start[8:10])
            require((10 <= day <= 16) if development else (16 <= day <= 22))
            elapsed = micros(duration)
            t = (day * 24 + int(start[11:13])) * 3600 + int(start[14:16]) * 60
            t += (micros(start[17:]) + elapsed) // 1_000_000
            # Capture 13 begins on Aug 15 and runs into the following morning.
            boundary = (16 * 24 + 10) * 3600
            if development and t >= boundary:
                crossing += 1
                continue
            require(development or t >= boundary, "cross-split flow")
            origin = hosts.setdefault(src, len(hosts))
            dest = hosts.setdefault(dst, len(hosts))
            port = services.setdefault((proto, service), len(services))
            transport = "tcp" if proto == b"tcp" else "udp" if proto == b"udp" else "other"
            n, b, up = int(p), int(size), int(sent)
            require(0 <= up <= b and n >= 0)
            w = t // SPAN
            buckets[w].append((t, origin, dest, port, transport, n, b, up, elapsed // 1000))
            if tag:
                marks[w][origin] = marks[w].get(origin, 0) | tag
            included += 1

    rows = []
    # No marks or capture data available to observations().
    for t, batch in observations((w, buckets.pop(w)) for w in sorted(buckets)):
        for src, values in batch.items():
            y = marks[t].get(src, 0)
            rows.append([t, src, y, list(values)])
    return {
        "rows": rows,
        "total": count,
        "included": included,
        "out_of_scope_marked_flows": excluded,
        "crossing": crossing,
        "windows": dict(Counter(str(r[2]) for r in rows)),
    }


def prepare(work, i, expected):
    result = summarize(work / "raw" / f"{i}.csv", expected, i in DEV)
    with (work / f"counts-{i}.json").open("x") as f:
        json.dump(result, f, separators=(",", ":"))
    print(i, result["total"], result["included"], result["windows"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("stage", choices=("dev", "test"))
    args = p.parse_args()
    files = json.loads(read(HERE / "flow_inputs.json"))
    for index in DEV if args.stage == "dev" else TEST:
        prepare(args.work, index, files[str(index)]["sha256"])
