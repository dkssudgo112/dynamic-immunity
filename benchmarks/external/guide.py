"""Offline incident association on pinned, anonymized GUIDE evidence. Requires DuckDB for preparation."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
from pathlib import Path
from zipfile import ZipFile

HASH = "23ea64ee8f950c77142935064b3e515f3be1e17120bc229233d932ed4a079ed3"


def require(ok):
    if not ok:
        raise ValueError("invalid GUIDE corpus or score")


def database(root):
    import duckdb

    db = duckdb.connect(str(root / "guide.duckdb"))
    db.execute(
        "SET threads=4; SET memory_limit='2600MB'; SET preserve_insertion_order=false; SET enable_progress_bar=false"
    )
    return db


def prepare(root):
    archive = root / "guide.zip"
    with archive.open("rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    require(h.hexdigest() == HASH)
    db = database(root)
    with ZipFile(archive) as z:
        for part in ("Test", "Train"):
            dest = root / (part + ".csv")
            with z.open(f"GUIDE_{part}.csv") as stream, dest.open("wb") as f:
                shutil.copyfileobj(stream, f, 1 << 20)
            with dest.open() as f:
                fields = next(csv.reader(f))
            require(len(fields) == (46 if part == "Test" else 45))
            types = {key: "VARCHAR" for key in fields}
            db.execute(
                f"""CREATE OR REPLACE TABLE evidence_{part} AS
                SELECT OrgId::INT org,IncidentId::INT inc,AlertId::INT alert,
                epoch(Timestamp::TIMESTAMP)::BIGINT t, DetectorId::INT detector,Category cat,
                IncidentGrade verdict, EntityType typ, DeviceId::BIGINT device,
                AccountSid::BIGINT sid,AccountObjectId::BIGINT account,AccountUpn::BIGINT upn,
                NetworkMessageId::BIGINT mail,Sha256::BIGINT filehash,ResourceIdName::BIGINT resource
                FROM read_csv(?, auto_detect=false,header=true,delim=',',columns=?,quote='"',escape='"')""",
                [str(dest), types],
            )
            print(
                part,
                db.execute(
                    f"SELECT count(*),count(distinct org),count(distinct alert),"
                    f"(max(t)-min(t))/86400 FROM evidence_{part}"
                ).fetchone(),
                flush=True,
            )
    db.close()


# Mode learned from training only. Missing-value codes in this anonymized
# dataset are numeric IDs, not SQL nulls. Never turn them into shared entities.
ANCHORS = ("account", "sid", "upn", "device", "mail", "filehash")
SPLITS = {"Train": "org % 5 != 0", "Test": "org % 5 = 0"}


def collapse(root):
    db = database(root)
    missing = {}
    for name in ANCHORS:
        value, n = db.execute(f"""SELECT {name},count(*) AS n FROM evidence_Train WHERE org%5!=0
                                 GROUP BY 1 ORDER BY n DESC LIMIT 1""").fetchone()
        require(n > 500000)
        missing[name] = value
    columns = ", ".join(f"list(DISTINCT {k} ORDER BY {k}) FILTER({k}!={int(v)}) AS {k}" for k, v in missing.items())
    result = {}
    for part, group in SPLITS.items():
        name = "alerts_" + part
        db.execute(f"""CREATE OR REPLACE TABLE {name} AS
            SELECT org,alert,min(t) AS t,min(inc) AS inc,min(detector) AS detector,min(cat) AS cat,
                   min(verdict) AS verdict,{columns}
              FROM evidence_{part} WHERE {group} GROUP BY org,alert
              HAVING count(DISTINCT inc)=1 AND count(DISTINCT verdict)=1 AND count(DISTINCT detector)=1
                  AND count(DISTINCT t)=1 AND count(DISTINCT cat)=1""")
        n, cases, orgs, days, different = db.execute(f"""WITH lengths AS (
            SELECT org,inc,count(*) n,max(t)-min(t) span, count(DISTINCT detector) AS sources
              FROM {name} GROUP BY org,inc)
              SELECT sum(n),count(*),count(distinct org),sum((span>=86400)::INT),
                 sum((span>=86400 AND sources>=2)::INT) FROM lengths""").fetchone()
        result[part] = {
            "alerts": n,
            "cases": cases,
            "tenants": orgs,
            "multiday": days,
            "multiday_detectors": different,
        }
    require(not db.execute("SELECT org FROM alerts_Train INTERSECT SELECT org FROM alerts_Test").fetchone())
    db.close()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--collapse", action="store_true")
    args = parser.parse_args()
    if not args.collapse:
        prepare(args.root)
    print(json.dumps(collapse(args.root), sort_keys=True, indent=2))
