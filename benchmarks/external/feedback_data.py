"""Pinned alert metadata. Never load a model or execute downloaded code."""

from __future__ import annotations

import argparse
import json
import subprocess
from contextlib import closing
from datetime import date
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory

from flow_independent import check
from netflow_fetch import verified
from priority_data import unpack

ROOT = Path(__file__).resolve().parents[1] / "results" / "selective-feedback"
BASE = "https://media.githubusercontent.com/media/ristov/nad-cd/a2b83daf10b463d13d3ccc7cb095ef250a1ff122/"
PIN = {
    "bytes": 533393496,
    "sha256": "ec8738e456f055e48ee99b73e377c4d54e7defa7ed6c7aea7c25f803add52c39",
}
RAW = {
    "bytes": 3980994769,
    "sha256": "14ad4edc21558fbe032ad7f17fb284bd924234bd76d304a1509d652ea73bf55d",
}
TASKS = ("nad", "guide")
CAP = {"nad": 33, "guide": 3}


def day(iso):
    return (date.fromisoformat(iso) - date(1970, 1, 1)).days


CUTS = tuple(
    map(
        day,
        (
            "2022-10-01",
            "2022-11-01",
            "2023-04-01",
            "2023-07-01",
            "2023-10-01",
            "2024-01-01",
            "2024-04-01",
        ),
    )
)
BEGIN, WARM, END = map(day, ("2024-06-03", "2024-06-06", "2024-06-17"))


def panel(task, org, d):
    if task == "guide":
        return -1 if d < WARM else cohort(org)
    return sum(d >= s for s in CUTS[1:]) - 1


def cohort(org):
    return int.from_bytes(sha256(f"di-feedback-1/{org}".encode()).digest(), "big") % 5


def acquire(folder):
    archive = folder / "nad-cd.csv.bz2"
    raw = folder / "nad.csv"
    if not archive.exists():
        pending = folder / "nad.partial"
        check(not pending.exists() and not pending.is_symlink())
        try:
            subprocess.run(
                [
                    "curl",
                    "-q",
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--max-filesize",
                    str(PIN["bytes"]),
                    "--max-time",
                    "1100",
                    "--retry",
                    "3",
                    BASE + archive.name,
                    "-o",
                    str(pending),
                ],
                check=True,
            )
            verified(pending, PIN)
            pending.rename(archive)
        finally:
            pending.unlink(missing_ok=True)
    verified(archive, PIN)
    if not raw.exists():
        with raw.open("xb") as out, archive.open("rb") as src:
            subprocess.run(["bzip2", "-dc"], stdin=src, stdout=out, check=True)
    verified(raw, RAW)
    return raw


def nad(db, folder, audit):
    raw = acquire(folder)
    # File position defines the tie alias. Scan in a single ordered stream.
    db.execute("SET threads=1; SET preserve_insertion_order=true")
    stop = CUTS[-1] if audit else CUTS[2]
    db.execute(
        """CREATE TABLE signal AS
      WITH src AS (SELECT row_number() OVER () AS idx, epoch(substr(Timestamp,1,10)::DATE)::BIGINT//86400 AS t,
         SignatureID::BIGINT AS detector, Proto::INTEGER AS protocol,
         ExtPort::BIGINT AS ep,IntPort::BIGINT AS ip,IntIP::BIGINT AS host,
         AlertCount::BIGINT AS n,SCAS::INT AS unusual,Label AS verdict
         FROM read_csv(?,all_varchar=true,header=true,delim=',',parallel=false))
      SELECT 0 AS org,t,detector, protocol*16+(ep=-1)::INT*8+(ip=-1)::INT*4+
         (host=-1)::INT*2+(ip>=0 AND ip<1024)::INT AS ctx,
         least(12,floor(log2(n)))::INT AS size_bin,unusual,
         sha256('di-nad-row/' || idx) AS key,
         CASE verdict WHEN '1' THEN 1 WHEN '0' THEN 0 ELSE -2 END AS y,t AS last_day
         FROM src WHERE t>=? AND t<?""",
        [str(raw), CUTS[0], stop],
    )
    if audit:
        check(db.execute("SELECT count(*) FROM signal").fetchone()[0] == 11735173)


def guide(db, folder, audit):
    unpack(folder)
    db.execute("SET threads=4; SET preserve_insertion_order=false")
    for i, part in enumerate(("Train", "Test")):
        start = "CREATE TABLE evidence AS" if i == 0 else "INSERT INTO evidence"
        db.execute(
            start
            + """ SELECT OrgId::BIGINT AS org,IncidentId::BIGINT AS inc,
        AlertId::BIGINT AS alert,Timestamp::TIMESTAMP AS at_time,
        DetectorId::BIGINT AS detector,coalesce(Category,'') AS ctx,IncidentGrade AS verdict
        FROM read_csv(?,all_varchar=true,header=true,delim=',')""",
            [str(folder / (part + ".csv"))],
        )
    orgs = [
        r[0]
        for r in db.execute("SELECT DISTINCT org FROM evidence").fetchall()
        if bool(cohort(r[0])) == audit
    ]
    db.execute("CREATE TEMP TABLE selected(org BIGINT)")
    db.executemany("INSERT INTO selected VALUES (?)", [(x,) for x in orgs])
    db.execute(
        """CREATE TABLE signal AS
        WITH inputs AS (SELECT * FROM evidence SEMI JOIN selected USING(org)),
        details AS (SELECT org,inc,min((at_time,alert,detector)) AS initial,
        epoch(max(at_time)::DATE)::BIGINT//86400 AS last_day,
        CASE WHEN count(verdict)=count(*) AND min(verdict)=max(verdict)
        THEN CASE min(verdict) WHEN 'TruePositive' THEN 1 WHEN 'BenignPositive' THEN 0
        WHEN 'FalsePositive' THEN 2 ELSE -1 END ELSE -1 END AS y
        FROM inputs GROUP BY org,inc),
        grouped AS (SELECT i.org,i.inc,i.detector,epoch(i.at_time::DATE)::BIGINT//86400 AS t,
        min(i.ctx) AS ctx,count(*) AS n,d.y,d.last_day FROM inputs i JOIN details d USING(org,inc)
        WHERE (i.at_time,i.alert,i.detector)=d.initial GROUP BY ALL)
        SELECT org,t,detector,ctx,least(12,floor(log2(n)))::INT AS size_bin,0 AS unusual,
        sha256('di-guide-row/' || org || '/' || inc) AS key,y,last_day FROM grouped
        WHERE t>=? AND t<?""",
        [BEGIN, END],
    )


def build(work, task, audit):
    import duckdb

    folder = work / "source"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    check(not folder.is_symlink())
    path = work / (task + ("-audit" if audit else "-dev"))
    with (
        TemporaryDirectory(dir=work, prefix="sorting-") as temp,
        closing(
            duckdb.connect(
                config={
                    "memory_limit": "2600MB",
                    "threads": 3,
                    "temp_directory": temp,
                }
            )
        ) as db,
    ):
        (nad if task == "nad" else guide)(db, folder, audit)
        db.execute("SET threads=3; SET preserve_insertion_order=false")
        check(
            db.execute("""SELECT count(*) FROM signal WHERE y NOT IN (-1,0,1,2) OR unusual NOT IN (0,1)
         OR size_bin NOT BETWEEN 0 AND 12 OR coalesce(detector,-1)<0 OR ctx IS NULL
         OR t IS NULL OR unusual IS NULL OR size_bin IS NULL OR last_day<t""").fetchone()[
                0
            ]
            == 0
        )
        result = db.execute("""SELECT org,t,detector,ctx,size_bin,unusual,count(*),max(key),
        arg_max(y,key),arg_max(last_day,key),sum((y=1)::INT),sum((y<>-1)::INT)
        FROM signal GROUP BY ALL ORDER BY org,t,max(key)""")

        def stream():
            while batch := result.fetchmany(16384):
                yield from batch

        cnt = days = total = 0
        with (
            path.with_suffix(".jsonl").open("x") as f,
            path.with_suffix(".grades").open("x") as g,
        ):
            for (org, t), group in groupby(stream(), lambda r: r[:2]):
                rows = [list(r[2:]) for r in group]
                a = [r[:-4] for r in rows]
                b = [r[-4:] for r in rows]
                check(len(a) == len({r[-1] for r in a}))
                for out, val in ((f, a), (g, b)):
                    print(json.dumps([org, t, val], separators=(",", ":")), file=out)
                total += sum(x[4] for x in a)
                cnt += len(a)
                days += 1
    print(path.name, total, cnt, days, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("work", type=Path)
    ap.add_argument("phase", choices=("dev", "audit"))
    ap.add_argument("--task", choices=TASKS)
    args = ap.parse_args()
    for task in [args.task] if args.task else TASKS:
        build(args.work, task, args.phase == "audit")
