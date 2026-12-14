"""Read GUIDE alert metadata, with expert ranks kept separate. No remediation fields or analyst text."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import csv
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
from zipfile import ZipFile

from dynamic_immunity.control.incident_priority import snapshots
from guide import HASH
from flow_independent import check
from flow_prepare import digest, write
from netflow_fetch import verified

FILES = {
    "Train": (
        2425409087,
        "3d6c286e1353236b3457a011a20cb9a8cec26a589ab685dab31dad261d47b8c3",
    ),
    "Test": (
        1087963831,
        "fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3",
    ),
    "Test_Queue_Rankings": (
        136325,
        "e4ea9308f45821128a3cd446ab19e6559edfc50709e72034ce957b6f0e2e65d6",
    ),
}
URL = "https://www.kaggle.com/api/v1/datasets/download/microsoft/microsoft-security-incident-prediction"
AUDIT = ("alpha", "bravo", "charlie", "delta")
DEV = "development"
ROOT = Path(__file__).resolve().parents[1] / "results" / "incident-priority"


def unpack(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not folder.is_symlink())
    archive = folder / "guide.zip"
    if not archive.exists():
        pending = folder / "guide.partial"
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
                    "--retry",
                    "3",
                    "--max-filesize",
                    "538287656",
                    "--max-time",
                    "900",
                    URL,
                    "-o",
                    str(pending),
                ],
                check=True,
            )
            verified(pending, dict(bytes=538287656, sha256=HASH))
            pending.rename(archive)
        finally:
            pending.unlink(missing_ok=True)
    verified(archive, dict(bytes=538287656, sha256=HASH))
    with ZipFile(archive) as z:
        for k, (size, h) in FILES.items():
            dest = folder / (k + ".csv")
            entry = z.getinfo("GUIDE_" + dest.name)
            check(entry.file_size == size)
            if not dest.exists():
                with z.open(entry) as f, dest.open("xb") as out:
                    shutil.copyfileobj(f, out, 1 << 20)
            verified(dest, dict(bytes=size, sha256=h))


def split(orgs):
    check(len(orgs) == 499)
    ids = sorted(orgs, key=lambda a: sha256(f"di-priority-v1/{a}".encode()).digest())
    return {
        DEV: ids[:99],
        **{name: ids[99 + 100 * i : 199 + 100 * i] for i, name in enumerate(AUDIT)},
    }


def alias(org, key):
    return sha256(f"di-guide-case/{org}/{key}".encode()).hexdigest()


def labels(folder, panel):
    # Allocate by organization membership alone, before accessing individual ranks.
    file = folder / "Test_Queue_Rankings.csv"
    with file.open() as f:
        groups = split({int(r["OrgId"]) for r in csv.DictReader(f)})
    mapping = {k: i for i, k in enumerate(groups[panel])}
    marks = defaultdict(dict)
    with file.open() as f:
        for r in csv.DictReader(f):
            org = int(r["OrgId"])
            if org in mapping:
                marks[mapping[org]][alias(org, int(r["IncidentId"]))] = int(
                    r["QueueRank"]
                )
    check(
        len(marks) == len(mapping)
        and all(sorted(p.values()) == list(range(1, 21)) for p in marks.values())
    )
    return sorted(x for a in groups.values() for x in a), mapping, dict(marks)


def tables(path, orgs, reference, work):
    import duckdb

    query = """SELECT OrgId::BIGINT,IncidentId::BIGINT,AlertId::BIGINT,epoch(Timestamp::TIMESTAMP)::BIGINT,
        DetectorId::BIGINT,list(distinct MitreTechniques order by MitreTechniques)
        FROM read_csv(?,all_varchar=true,header=true,delim=',')
        WHERE OrgId::BIGINT {} (SELECT UNNEST(?))
        GROUP BY 1,2,3,4,5 ORDER BY 4,1,2,3,5""".format("NOT IN" if reference else "IN")
    with closing(
        duckdb.connect(
            config={
                "threads": 4,
                "memory_limit": "2700MB",
                "temp_directory": str(work / "temp"),
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
                "preserve_insertion_order": False,
            }
        )
    ) as db:
        db.execute(query, [str(path), list(orgs)])
        while batch := db.fetchmany(4096):
            yield from batch


@lru_cache(65536)
def component(kind, value):
    return kind, sha256(f"di-guide-key/{kind}/{value}".encode()).hexdigest()


def records(folder, orgs, reference, work, *, within=False):
    name = "Train.csv" if reference else "Test.csv"
    for org, case, alarm, t, d, raw in tables(
        folder / name, orgs, reference and not within, work
    ):
        check(type(d) is int and type(alarm) is int and type(t) is int)
        values = {k for codes in raw if codes for k in codes.split(";")}
        check(all(re.fullmatch(r"T[0-9.]+", k) for k in values))
        yield (
            t,
            0 if reference and not within else orgs[org],
            alias(org, case),
            component(0, d),
            tuple(sorted(component(1, v) for v in values)),
        )


def prepare(work, panel):
    folder = work / "source"
    orgs, mapping, ranks = labels(folder, panel)
    raw = records(folder, mapping, False, work)
    reference = records(folder, orgs, True, work)
    cases = Counter()
    total = Counter()
    path = work / (panel + ".jsonl")
    h = sha256()
    with path.open("wb") as f:
        for view, org, key, w, details in snapshots(reference, raw):
            # Component aliases exist only in the local, non-exportable event stream.
            values = [x for _, x in details]
            total[view] += 1
            if view == "full":
                cases[org] += 1
            line = (
                json.dumps([view, org, key, w, values], separators=(",", ":")).encode()
                + b"\n"
            )
            h.update(line)
            f.write(line)
    check(
        set(cases) == set(ranks)
        and total["opening"] == total["full"]
        and min(cases.values()) >= 50
    )
    info = dict(
        organizations=len(mapping),
        cases=total["full"],
        smallest=min(cases.values()),
        largest=max(cases.values()),
        observations=h.hexdigest(),
        split=digest(list(mapping)),
        grades=digest(ranks),
    )
    write(work / (panel + ".json"), info)
    print(
        panel,
        info["organizations"],
        info["cases"],
        info["observations"][:15],
        flush=True,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("panel", choices=(DEV, *AUDIT, "audit"))
    args = p.parse_args()
    unpack(args.work / "source")
    for k in AUDIT if args.panel == "audit" else (args.panel,):
        prepare(args.work, k)
