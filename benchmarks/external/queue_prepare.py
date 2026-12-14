"""Reduce only verified flow metadata. No packet files or free text are model inputs."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from functools import lru_cache
import hashlib
from itertools import groupby
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity.control.flow_pairs import windows
from dynamic_immunity.control.flow_timeline import PeerHistory
from dynamic_immunity.control.flow_journal import classifier
from flow_fetch import check_csv
from flow_independent import check, load
from flow_prepare import DEV, HERE
from queue_fetch import PIN, member, copy_table, verified

CTU = tuple(f"trace{i}" for i in range(1, 14))
FIT = ("office1", *CTU)
TEST = ("office2", "office3", "office4", "second1", "second2", "campus")
PANELS = FIT + TEST


def csv_sql(n):
    cols = ",".join(f"'c{i}':'VARCHAR'" for i in range(n))
    return "read_csv(?,auto_detect=false,header=true,delim=',',columns={" + cols + "})"


def source(work, name, tmp):
    if name in CTU:
        i = int(name[5:])
        path = work / "dev" / "raw" / f"{i}.csv"
        check_csv(path, load(HERE / "flow_inputs.json")[str(i)])
        guard = "<" if i in DEV else ">="
        # Same August clock and visibility as flow_prepare.py, with source-service aliases retained.
        return (
            f"""
          SELECT closed,c3,c6,lower(c2),c4,c7,c11::BIGINT,c12::BIGINT,c13::BIGINT,us//1000,
                 CASE WHEN starts_with(c14,'flow=From-Botnet') THEN 1
                      WHEN starts_with(c14,'flow=From-Normal') THEN 2 ELSE 0 END
          FROM (
            SELECT *, (epoch_us(strptime(c0,'%Y/%m/%d %H:%M:%S.%f'))+us)//1000000
                         -epoch(timestamp '2011-07-31')::BIGINT AS closed
            FROM (SELECT *,(c1::DECIMAL(20,6)*1000000)::BIGINT AS us FROM {csv_sql(15)})
          ) WHERE starts_with(c3,'147.32.') AND closed {guard} 1418400
          """,
            str(path),
        )
    if name == "campus":
        files = []
        for i in range(8):
            f = work / "blind" / f"cic-{i}.parquet"
            verified(f, PIN["files"][str(i)])
            files.append(str(f))
        return (
            """
          SELECT (epoch_us("Timestamp")+greatest(0,"Flow Duration"))//1000000,
                 "Source IP","Destination IP",
                 CASE "Protocol" WHEN 6 THEN 'tcp' WHEN 17 THEN 'udp' ELSE 'other' END,
                 "Source Port","Destination Port",
                 "Total Fwd Packets"+"Total Backward Packets",
                 ("Total Length of Fwd Packets"+"Total Length of Bwd Packets")::BIGINT,
                 "Total Length of Fwd Packets"::BIGINT,greatest(0,"Flow Duration")//1000,
                 CASE WHEN lower(trim("Label"))='benign' THEN 2
                      WHEN "Label" IS NULL OR trim("Label")='' THEN 0 ELSE 1 END
          FROM read_parquet(?) WHERE "Timestamp" IS NOT NULL
        """,
            files,
        )
    check(name in ("office1", *TEST))
    site = 1 if name.startswith("office") else 2
    archive = work / "blind" / f"CIDDS-00{site}.zip"
    verified(archive, PIN["cidds"][str(site)])
    path = tmp / "input.csv"
    copy_table(archive, member(site, int(name[-1])), path)
    # No development event may close inside the following week.
    split = " WHERE closed < 1490140800" if name == "office1" else ""
    return (
        f"""
      SELECT closed,trim(c3),trim(c5),lower(trim(c2)),trim(c4),trim(c6),
             trim(c7)::BIGINT,
             CASE WHEN ends_with(trim(c8),' M') THEN (replace(trim(c8),' M','')::DECIMAL(16,3)*1000000)::BIGINT
                  WHEN ends_with(trim(c8),' G') THEN (replace(trim(c8),' G','')::DECIMAL(16,3)*1000000000)::BIGINT
                  ELSE trim(c8)::BIGINT END AS size,
             size,ms,
             CASE trim(c12) WHEN 'attacker' THEN 1 WHEN 'normal' THEN 2 WHEN 'victim' THEN 4 ELSE 0 END
      FROM (
        SELECT *, (epoch_ms(c0::timestamp)+ms)//1000 AS closed
        FROM (SELECT *, (trim(c1)::DECIMAL(20,3)*1000)::BIGINT AS ms FROM {csv_sql(16)})
      ) {split}
    """,
        str(path),
    )


def check_padding(db, files):
    # The pinned conversion has whole null rows. Reject partial records with no timestamp.
    count, *columns = db.execute(
        'SELECT count(*), count(columns(*)) FROM read_parquet(?) WHERE "Timestamp" IS NULL',
        [files],
    ).fetchone()
    check(len(columns) == 85 and count == 288602 and not any(columns))


def raw_windows(work, name):
    import duckdb

    with (
        TemporaryDirectory(dir=work) as d,
        closing(
            duckdb.connect(
                config={
                    "threads": 3,
                    "memory_limit": "2200MB",
                    "temp_directory": d,
                    "autoinstall_known_extensions": False,
                    "autoload_known_extensions": False,
                    "preserve_insertion_order": False,
                }
            )
        ) as db,
    ):
        query, files = source(work, name, Path(d))
        if name == "campus":
            check_padding(db, files)
        # One bounded private working table. Ordering inside a five-minute batch is immaterial.
        db.execute(
            "SELECT * FROM (" + query + ") AS f(t,s,d,p,o,k,n,b,u,m,y) ORDER BY t//300",
            [files],
        )

        def stream():
            while part := db.fetchmany(8192):
                yield from part

        for w, items in groupby(stream(), lambda r: r[0] // 300):
            yield w, items


def tagged(work, name, labels, totals, *, reader=raw_windows):
    @lru_cache(maxsize=65000)
    def alias(value):
        return hashlib.sha256((name + "\0" + value).encode()).hexdigest()

    def rows(items):
        for t, s, d, p, o, k, n, b, u, m, y in items:
            check(
                bool(s and d) and min(t, n, u, m) >= 0 and b >= u and y in (0, 1, 2, 4)
            )
            proto = p if p in ("tcp", "udp") else "other"
            a = alias(s)
            labels[a] |= y
            totals[str(y)] += 1
            yield (
                t,
                a,
                alias(d),
                alias(p + "/" + str(k)),
                proto,
                n,
                b,
                u,
                m,
                1,
                alias(p + "/" + str(o)),
            )

    for w, items in reader(work, name):
        labels.clear()
        yield w, rows(items)


def verdict(bits):
    if bits & 1:
        return 1 if not bits & 2 else 3
    if bits & 4:
        return 4
    return bits


def prepare(work, name, *, reader=raw_windows):
    previous = PeerHistory()
    detector = classifier()
    counts = Counter()
    totals = Counter()
    labels = defaultdict(int)
    h = hashlib.sha256()
    groups = tagged(work, name, labels, totals, reader=reader)
    tmp = work / (name + ".pending")
    start = end = None
    with tmp.open("wb") as out:
        for w, batch in windows(groups):
            if start is None:
                start = w
            end = w
            baseline = previous.extend(w, {s: x for s, (x, *_) in batch.items()})
            for s in sorted(batch):
                x, edges, n, pairs = batch[s]
                flags = detector(baseline[s])
                v = verdict(labels[s])
                if name in CTU and v == 3:
                    v = 0
                counts[str(v)] += 1
                line = (
                    json.dumps(
                        [w, s, v, x, edges, n, pairs, int(flags[4]), int(flags[-1])],
                        separators=(",", ":"),
                    ).encode()
                    + b"\n"
                )
                out.write(line)
                h.update(line)
    check(sum(counts.values()) > 0)
    meta = dict(
        flow_labels=dict(totals),
        source_windows=dict(counts),
        start=start,
        end=end,
        sha256=h.hexdigest(),
    )
    tmp.replace(work / (name + ".jsonl"))
    (work / (name + ".json")).write_text(
        json.dumps(meta, sort_keys=True, indent=2) + "\n"
    )
    print(
        name,
        sum(totals.values()),
        "flows",
        sum(counts.values()),
        "windows",
        dict(counts),
        flush=True,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("names", nargs="+", choices=(*PANELS, "fit", "test"))
    args = p.parse_args()
    for key in args.names:
        for site in FIT if key == "fit" else TEST if key == "test" else (key,):
            prepare(args.work, site)
