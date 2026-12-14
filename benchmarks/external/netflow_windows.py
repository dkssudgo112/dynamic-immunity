"""Read only hash-checked V3 flow summaries. Keep derived per-source caches outside the repository."""

from __future__ import annotations

import argparse
from collections import Counter, deque
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json

from dynamic_immunity.control.flow_review import HISTORY, describe, FIELDS
from netflow_fetch import NAMES, MANIFEST, check, verified

# The string identifiers and ports remain in the disposable conversion process. Input to the
# scorer contains only the aggregate vector. Drop no rows based on labels, targets or rarity.
PROJECT = """
SELECT
 FLOW_END_MILLISECONDS::BIGINT AS ending,
 FLOW_START_MILLISECONDS::BIGINT AS started,
 hash(IPV4_SRC_ADDR) AS origin, hash(IPV4_DST_ADDR) AS dest,
 PROTOCOL::BIGINT AS proto, L4_DST_PORT::BIGINT AS service,
 L4_SRC_PORT::BIGINT AS sport,
 IN_PKTS::BIGINT AS n1, OUT_PKTS::BIGINT AS n2,
 IN_BYTES::BIGINT AS b1, OUT_BYTES::BIGINT AS b2,
 FLOW_DURATION_MILLISECONDS::BIGINT AS published, Label::BIGINT AS truth,
 IPV4_SRC_ADDR IS NULL OR IPV4_DST_ADDR IS NULL AS missing_host
FROM read_parquet(?)
"""


def projection(db, path):
    db.execute("CREATE TEMP TABLE incoming AS " + PROJECT, [str(path)])
    n, bad, discrepancies, first, last = db.execute("""
        SELECT count(*),count(*) FILTER (WHERE missing_host OR
          least(ending,started,n1,n2,b1,b2,proto,service,sport)<0 OR started>ending OR
          ending IS NULL OR started IS NULL OR n1 IS NULL OR n2 IS NULL OR b1 IS NULL OR b2 IS NULL OR
          proto IS NULL OR service IS NULL OR sport IS NULL OR truth IS NULL OR truth NOT IN (0,1)),
          count(*) FILTER (WHERE ending-started IS DISTINCT FROM published),min(ending),max(ending)
          FROM incoming""").fetchone()
    check(n > 0 and bad == 0)
    # Count repeats in the observation projection with and without the original port/precision.
    # Never collapse repeated activity in the main run. Neither fingerprint includes a label.
    duplicates = {}
    for name, columns in (
        ("projected", "ending,started,origin,dest,proto,service,sport,n1,n2,b1,b2"),
        ("coarse", "ending//1000,started//1000,origin,dest,proto,service,n1+n2,b1,b2"),
    ):
        extra, conflicts = db.execute(f"""
            SELECT sum(copies-1), count(*) FILTER (WHERE lo<>hi)
            FROM (SELECT hash({columns}), count(*) copies,min(truth) lo,max(truth) hi
                    FROM incoming GROUP BY 1)""").fetchone()
        duplicates[name] = {"repeated_rows": extra, "conflicting_groups": conflicts}
    summary = dict(
        rows=n,
        discrepant_durations=discrepancies,
        duplicates=duplicates,
        first_day=first // 86400000,
        last_day=last // 86400000,
    )
    return summary


def stream(db):
    # Group identical observation records to bound Python object count during heavy bursts.
    # The multiplicities are restored for every statistic, including packet and byte totals.
    db.execute("""
        SELECT ending//300000 AS w,origin,ending//1000 AS t,dest,proto,service,
               n1+n2 AS packets,b1+b2 AS bytes,b1,ending-started AS ms,count(*) AS copies,sum(truth) AS hits
        FROM incoming GROUP BY ALL ORDER BY w,origin
    """)
    while batch := db.fetchmany(16384):
        yield from batch


class Summary:
    def __init__(self, verify):
        self.times = Counter()
        self.peers = Counter()
        self.services = Counter()
        self.sizes = Counter()
        self.pairs = Counter()
        self.verify = [] if verify else None
        self.n = self.tcp = self.udp = self.oneway = self.single = self.short = self.small = 0
        self.bytes = self.sent = self.ms = self.packets = 0

    def add(self, t, dst, proto, service, packets, size, sent, ms, n):
        key = (proto, service)
        self.times[t] += n
        self.peers[dst] += n
        self.services[key] += n
        self.sizes[size] += n
        self.pairs[dst, key] += n
        self.n += n
        self.tcp += n * (proto == 6)
        self.udp += n * (proto == 17)
        self.single += n * (packets == 1)
        self.oneway += n * (size == sent and size > 0)
        self.short += n * (ms <= 1000)
        self.small += n * (size <= 256)
        self.packets += n * packets
        self.bytes += n * size
        self.sent += n * sent
        self.ms += n * ms
        if self.verify is not None:
            if self.n <= 4000:
                transport = "tcp" if proto == 6 else "udp" if proto == 17 else "other"
                self.verify.extend([(t, dst, key, transport, packets, size, sent, ms)] * n)
            else:
                self.verify = None

    def values(self, window, history, degree):
        n, k = self.n, len(self.peers)
        old = set().union(*(p for _, (_, p) in history))

        def pct(count):
            return 100 * count // n

        def peak(counts):
            return pct(max(counts.values()))

        x = (
            n,
            k,
            len(self.services),
            len(self.pairs),
            pct(self.tcp),
            pct(self.udp),
            pct(self.oneway),
            pct(self.single),
            pct(self.short),
            pct(self.small),
            self.sent * 100 // max(1, self.bytes),
            peak(self.peers),
            peak(self.services),
            peak(self.sizes),
            pct(sum(c == 1 for c in self.peers.values())),
            len(self.times),
            peak(self.times),
            max(self.times) - min(self.times),
            n.bit_length(),
            k.bit_length(),
            self.packets.bit_length(),
            self.bytes.bit_length(),
            (self.bytes // n).bit_length(),
            (self.packets // n).bit_length(),
            (self.ms // n).bit_length(),
            (self.sent // n).bit_length(),
            ((self.bytes - self.sent) // n).bit_length(),
            len(history),
            history[-1][1][0] if history and history[-1][0] == window - 1 else 0,
            max((len(peers) for _, (_, peers) in history), default=0),
            100 * sum(d not in old for d in self.peers) // k,
            sum(c for _, (c, _) in history) // max(1, len(history)),
            sum(degree[d] for d in self.peers) // k,
            100 * sum(degree[d] == 1 for d in self.peers) // k,
            pct(len(self.sizes)),
            peak(self.pairs),
        )
        check(len(x) == len(FIELDS) and min(x) >= 0)
        result = tuple(min(255, v) for v in x)
        if self.verify is not None:
            check(result == describe(window, self.verify, history, degree))
        return result


def aggregate(db, summary, out):
    past = deque()
    counts = Counter()
    for w, group in groupby(stream(db), lambda r: r[0]):
        while past and past[0][0] < w - HISTORY:
            past.popleft()
        current, marks, degree = {}, {}, Counter()
        for src, items in groupby(group, lambda r: r[1]):
            stat = Summary((src + w) % 37 == 0 or not current)
            positive = 0
            for row in items:
                stat.add(*row[2:-1])
                positive += row[-1]
                counts["unique_observations"] += 1
            current[src] = stat
            marks[src] = positive
            degree.update(stat.peers.keys())
        counts["windows"] += 1
        counts["max_rows_per_window"] = max(counts["max_rows_per_window"], sum(s.n for s in current.values()))
        snapshot = {}
        for a, stat in current.items():
            previous = [(ts, b[a]) for ts, b in past if a in b]
            x = stat.values(w, previous, degree)
            snapshot[a] = (stat.n, set(stat.peers))
            counts["observations_checked"] += int(stat.verify is not None)
            counts["source_windows"] += 1
            counts["rows"] += stat.n
            counts["marked_flows"] += marks[a]
            counts["mixed"] += int(0 < marks[a] < stat.n)
            counts["positive"] += int(marks[a] > 0)
            out.write(json.dumps([w, a, marks[a], stat.n, x], separators=(",", ":")) + "\n")
        past.append((w, snapshot))
    check(counts["rows"] == summary["rows"] and counts["observations_checked"] > 0)
    return dict(summary, **counts)


def read_archive(work, name):
    import duckdb

    check(name in NAMES and duckdb.__version__ == "1.4.4")
    path = work / "blind" / (name + ".parquet")
    verified(path, MANIFEST["files"][name])
    output = work / (name + ".jsonl")
    with (
        TemporaryDirectory(dir=work) as tmp,
        duckdb.connect(
            config={
                "threads": 3,
                "memory_limit": "2600MB",
                "temp_directory": str(tmp),
                "preserve_insertion_order": False,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            }
        ) as db,
    ):
        db.execute("LOAD parquet")
        info = projection(db, path)
        print(name, "rows", info["rows"], "duration differences", info["discrepant_durations"], flush=True)
        with output.open("x") as f:
            meta = aggregate(db, info, f)
    with output.open("rb") as f:
        meta["sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
    with (work / (name + ".json")).open("x") as f:
        json.dump(meta, f, sort_keys=True, indent=2)
    print(name, "source windows", meta["source_windows"], "parity", meta["observations_checked"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("dataset", choices=(*NAMES, "all"))
    args = p.parse_args()
    for name in NAMES if args.dataset == "all" else (args.dataset,):
        read_archive(args.work, name)
