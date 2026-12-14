"""Re-read labels and times after ranking. No model, policy or observation imports."""

from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime
from functools import lru_cache
from hashlib import sha256
from zipfile import ZipFile

from queue_fetch import PIN, check, member, verified


def cidds(work, panel):
    site = 1 if panel.startswith("office") else 2
    week = int(panel[-1])
    path = work / "blind" / f"CIDDS-00{site}.zip"
    verified(path, PIN["cidds"][str(site)])

    @lru_cache(maxsize=20)
    def start(day):
        return (
            datetime.fromisoformat(day.decode()) - datetime(1970, 1, 1)
        ).days * 86400

    with ZipFile(path) as z, z.open(member(site, week)) as f:
        first = next(f).lower()
        check(b"attackid" in first and b"duration" in first)
        for line in f:
            fields = line.split(b",", 15)
            t = fields[0].strip()
            check(len(fields) == 16 and len(t) == 23 and t[19] == 46)
            sec = (
                start(t[:10])
                + int(t[11:13]) * 3600
                + int(t[14:16]) * 60
                + int(t[17:19])
            )
            seconds, _, fraction = fields[1].strip().partition(b".")
            check(len(fraction) <= 3)
            sec += int(seconds) + (int(t[20:]) + int(fraction.ljust(3, b"0"))) // 1000
            if panel == "office1" and sec >= start(b"2017-03-22"):
                continue
            tag = {b"attacker": 1, b"normal": 2, b"victim": 4}.get(
                fields[12].strip(), 0
            )
            yield sec // 300, fields[3].strip(), tag, fields[14].strip()


def cic(work, diagnostics):
    import duckdb

    # Same Parquet reader, independent integer timestamp conversion and label reduction.
    with closing(
        duckdb.connect(
            config={
                "threads": 2,
                "memory_limit": "1GB",
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            }
        )
    ) as db:
        for i in range(8):
            path = work / "blind" / f"cic-{i}.parquet"
            verified(path, PIN["files"][str(i)])
            db.execute(
                'SELECT "Timestamp","Flow Duration","Source IP","Label" FROM read_parquet(?)',
                [str(path)],
            )
            while batch := db.fetchmany(16384):
                for t, duration, s, label in batch:
                    if t is None:
                        check(
                            i == 5 and duration is None and s is None and label is None
                        )
                        diagnostics["empty_rows"] += 1
                        continue
                    delta = t - datetime(1970, 1, 1)
                    elapsed = (
                        delta.days * 86400 + delta.seconds
                    ) * 1000000 + delta.microseconds
                    diagnostics["negative_duration"] += int(duration < 0)
                    y = (
                        2
                        if label.strip().casefold() == "benign"
                        else 1
                        if label.strip()
                        else 0
                    )
                    yield (elapsed + max(0, duration)) // 300000000, s.encode(), y, None


def audit(work, panel, labels, picks, meta):
    @lru_cache(maxsize=64000)
    def alias(key):
        return sha256(panel.encode() + b"\0" + key).hexdigest()

    marked = defaultdict(set)
    facts = defaultdict(int)
    counts = Counter()
    misc = Counter()
    rows = cic(work, misc) if panel == "campus" else cidds(work, panel)
    for w, who, y, case in rows:
        key = w, alias(who)
        facts[key] |= y
        counts[str(y)] += 1
        if y == 1 and case is not None:
            check(case not in (b"", b"---"))
            marked[key].add(case)
    check(counts == meta["flow_labels"] and facts.keys() == labels.keys())
    if panel == "campus":
        check(misc["empty_rows"] == 288602)
    for key, bits in facts.items():
        expected = (3 if bits & 2 else 1) if bits & 1 else 4 if bits & 4 else bits
        check(labels[key] == expected)
    results = dict(
        reduced_rows=sum(counts.values()),
        checked_windows=len(facts),
        diagnostics=dict(misc),
    )
    if panel != "campus":
        opening = {}
        for key, ids in marked.items():
            for i in ids:
                opening[i] = min(opening.get(i, key[0]), key[0])

        def coverage(chosen):
            covered = set()
            alone = set()
            first = set()
            for k in chosen:
                ids = marked.get(k, ())
                if len(ids) == 1:
                    alone.update(ids)
                covered.update(ids)
                first.update(i for i in ids if opening[i] == k[0])
            return dict(
                overlap=len(covered), single_id=len(alone), first_window=len(first)
            )

        results.update(
            exercises=len(opening),
            multi_id_windows=sum(len(ids) > 1 for ids in marked.values()),
            exercises_by_method={k: coverage(v) for k, v in picks.items()},
        )
    return results
