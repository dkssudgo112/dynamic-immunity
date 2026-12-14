"""Sensitivity to KU Leuven's reconstruction of the same CIC traffic. Never a new holdout."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime
from functools import lru_cache
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from queue_fetch import check, copy_table, download, verified
from queue_prepare import prepare
from queue_eval import unique_arms, lineage, tags
from queue_study import ROOT, apply, load, write, read
from queue_second import merge

URL = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
META = {
    "bytes": 343549013,
    "sha256": "97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883",
}
MEMBERS = ("monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv")


def normalized(work, name):
    import duckdb

    check(name == "campus")
    archive = work / "cic.zip"
    verified(archive, META)
    with (
        TemporaryDirectory(dir=work) as d,
        closing(
            duckdb.connect(
                config={
                    "threads": 2,
                    "memory_limit": "1650MB",
                    "temp_directory": d,
                    "autoinstall_known_extensions": False,
                    "autoload_known_extensions": False,
                    "preserve_insertion_order": False,
                }
            )
        ) as db,
    ):
        files = []
        for m in MEMBERS:
            f = Path(d) / m
            copy_table(archive, m, f)
            files.append(str(f))
        db.execute(
            """
            SELECT (epoch_us("Timestamp"::timestamp)+greatest(0,"Flow Duration"::bigint))//1000000 AS closed,
                   "Src IP","Dst IP",case "Protocol" when '6' then 'tcp' when '17' then 'udp' else 'other' end,
                   "Src Port"::integer,"Dst Port"::integer,"Total Fwd Packet"::bigint+"Total Bwd packets"::bigint,
                   "Total Length of Fwd Packet"::bigint+"Total Length of Bwd Packet"::bigint,
                   "Total Length of Fwd Packet"::bigint,greatest(0,"Flow Duration"::bigint)//1000,
                   case when lower(trim("Label"))='benign' or "Attempted Category"::integer <> -1 then 2 else 1 end
            FROM read_csv(?,all_varchar=true,header=true,delim=',') ORDER BY closed//300""",
            [files],
        )

        def raw():
            while part := db.fetchmany(8192):
                yield from part

        yield from groupby(raw(), lambda r: r[0] // 300)


def crosscheck(work, labels, meta):
    @lru_cache(65536)
    def alias(v):
        return sha256(b"campus\0" + v).hexdigest()

    facts = defaultdict(int)
    totals = Counter()
    attempts = 0
    epoch = datetime(1970, 1, 1)
    with ZipFile(work / "cic.zip") as z:
        for m in MEMBERS:
            with z.open(m) as f:
                header = next(f).strip().split(b",")
                check(
                    len(header) == 91
                    and header[7] == b"Timestamp"
                    and header[-1] == b"Attempted Category"
                )
                for line in f:
                    fields = line.strip().split(b",")
                    check(len(fields) == 91 and fields[89])
                    t = datetime.fromisoformat(fields[7].decode()) - epoch
                    duration = int(fields[8])
                    w = (
                        (t.days * 86400 + t.seconds) * 1000000
                        + t.microseconds
                        + max(duration, 0)
                    ) // 300000000
                    attempted = int(fields[90]) != -1
                    attempts += int(attempted)
                    y = (
                        1
                        if not attempted and fields[89].strip().lower() != b"benign"
                        else 2
                    )
                    totals[str(y)] += 1
                    facts[w, alias(fields[2])] |= y
    check(totals == meta["flow_labels"] and facts == labels)
    return attempts


def workspace(work):
    folder = work / "sensitivity"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not folder.is_symlink())
    return folder


def run(work):
    folder = workspace(work)
    download(folder, URL, META, "cic.zip")
    prepare(folder, "campus", reader=normalized)
    model = load(ROOT / "frozen.json")
    second = load(ROOT / "second.json")
    path, _ = lineage(model)
    rows, labels = read(folder, "campus")
    meta = load(folder / "campus.json")
    attempts = crosscheck(folder, labels, meta)
    table, picks = apply({"campus": (rows, labels)}, unique_arms(model, second))
    base = picks[path[0]]["campus"]
    return dict(
        input=meta,
        attempts_as_benign=attempts,
        shared_traffic=True,
        primary_gate=False,
        outcomes={k: v["campus"] for k, v in table.items()},
        changes={k: tags(labels, v["campus"], base) for k, v in picks.items()},
        second_choices=[
            tags(labels, merge(base, picks[k]["campus"]), base)
            for k in second["seconds"]
        ],
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("--verify", action="store_true")
    a = p.parse_args()
    result = run(a.work)
    print(
        "Corrected replay",
        result["input"]["source_windows"],
        result["attempts_as_benign"],
        flush=True,
    )
    if a.verify:
        check(result == load(ROOT / "corrected.json"))
    else:
        write(a.work / "corrected.json", result)
