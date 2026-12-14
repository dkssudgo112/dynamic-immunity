"""Build disposable, local caches for web representation studies from pinned public corpora."""
from __future__ import annotations

import argparse
from collections import Counter, deque
import csv
import hashlib
import json
from pathlib import Path
import sqlite3

from common import guard
from dynamic_immunity.events import http_event
from dynamic_immunity.immune import discovery
from dynamic_immunity.innate import web_profile as profile
from features import SR_BH
import http_panels as panels

CSIC_TRAIN = {"normalTrafficTraining.txt": "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63"}
ECML_TRAIN = {"xml_train.txt": "b4e85e85a315eb522f5175e11ed0d35d0e0aab5cd41c4618102b624772692a86"}
SITES = ("csic", "ecml", "wcp", "sr-bh")
# Public fixture fingerprints are deterministic. Installed profiles get a fresh private salt.
SALT = b"sample-format-1"


def manifest(site):
    return (site, profile.VERSION, discovery.baseline("web"))


def sr_cases(root, *, include_labeled_history=False):
    # One recorded source address across the timed rows. This is a pooled stream.
    csv.field_size_limit(16 << 20)
    file = next(panels.verified(root, SR_BH))
    with file.open(encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        profile.require(header[0] == "timestamp" and header[24] == "000 - Normal" and len(header) == 38)
        for row in reader:
            profile.require(len(row) == 38 and row[24] in ("0", "1") and (row[24] == "0") == ("1" in row[25:]))
            if not row[0]:
                continue
            stamp = row[0]
            day = int(stamp[:2]) if stamp[3:11] == "Jul/2020" else 124
            profile.require((day == 124 and stamp.startswith("01/Nov/2020:")) or
                            (17 <= day <= 29 and stamp[3:11] == "Jul/2020"))
            hour, minute, second = map(int, stamp[12:20].split(":"))
            tick = day * 86400 + hour * 3600 + minute * 60 + second
            if day == 17:
                if row[24] != "1" and not include_labeled_history:
                    continue
                phase = "train"
            else:
                phase = "dev" if day == 18 and hour < 6 else "test"
            headers = {key: row[i] for i, key in ((8, "user-agent"), (9, "referer"), (10, "host"),
                       (11, "origin"), (13, "content-type"), (14, "accept")) if row[i]}
            yield phase, tick, row[24] == "0", row[5], panels.origin_form(row[6]), headers, row[19].encode()


def cases(root, site):
    if site == "sr-bh":
        yield from sr_cases(root)
    elif site == "wcp":
        # One pass over all four disjoint clean buckets, with grouped development and test positives.
        from zipfile import ZipFile
        counts = Counter()
        for path in panels.verified(root, panels.WCP):
            positive = path.name == "malicious.zip"
            with ZipFile(path) as archive:
                for item in sorted(archive.infolist(), key=lambda e: e.filename):
                    if not item.filename.endswith(".json") or item.filename.startswith("__MACOSX"):
                        continue
                    order = deque()
                    def keep(i):
                        counts[positive] += 1
                        slot = hashlib.sha256(f"{item.filename}/{i}".encode()).digest()[0] // 16
                        if positive or 4 <= slot <= 7:
                            order.append(slot)
                            return True
                        return False
                    with archive.open(item) as f:
                        for row in panels.records(f, keep):
                            slot = order.popleft()
                            phase = "group" if positive else ("fit", "cal", "dev", "test")[slot-4]
                            fields = {str(k).lower(): str(v) for k, v in row["headers"].items()}
                            yield phase, 0, positive, row["method"], panels.origin_form(row["url"]), fields, row["data"].encode()
        profile.require(counts == {True: 73924, False: 1040242})
    else:
        train = (panels.csic(root, Counter(), manifest=CSIC_TRAIN) if site == "csic" else
                 panels.ecml(root, Counter(), manifest=ECML_TRAIN, size=24504))
        for record in train:
            profile.require(not record[0])
            yield "train", 0, *record
        for record in getattr(panels, site)(root, Counter()):
            yield "test", 0, *record


def partition(db, site):
    if site == "sr-bh":
        # Preserve chronology, including all observations with an identical timestamp.
        cut = db.execute("SELECT tick FROM cases WHERE phase='train' ORDER BY tick LIMIT 1 OFFSET 30910").fetchone()[0]
        db.execute("UPDATE cases SET phase=CASE WHEN tick<? THEN 'fit' ELSE 'cal' END WHERE phase='train'", (cut,))
    else:
        # Avoid a periodic split by row number. Keep repeated request triples in the same partition.
        db.execute("UPDATE cases SET phase=CASE WHEN substr(ref,1,2)<'40' THEN 'cal' ELSE 'fit' END WHERE phase='train'")


def build(root, site, directory):
    path = directory / (site + ".sqlite")
    profile.require(not path.exists())
    tmp = path.with_suffix(".tmp")
    profile.require(not tmp.exists())
    db = sqlite3.connect(tmp)
    db.execute("CREATE TABLE cases (phase TEXT, tick INTEGER, positive INTEGER, blocked INTEGER, sample TEXT, ref TEXT)")
    try:
        db.execute("CREATE TABLE manifest (site TEXT, version INTEGER, baseline TEXT)")
        db.execute("INSERT INTO manifest VALUES(?,?,?)", manifest(site))
        with guard() as engine:
            for phase, tick, positive, method, target, headers, body in cases(root, site):
                ref = hashlib.sha256(method.encode() + b"\0" + target.encode("utf-8", "replace") + b"\0" + body).hexdigest()
                if phase == "group":
                    phase = "dev" if int(ref[:2], 16) < 64 else "test"
                event = http_event(method, target, headers, body, "192.0.2.1", dry_run=True, ts=1700000000.0)
                decision = engine.evaluate(event) if phase != "fit" else None
                profile.require(not event.view.get("unreadable") and not (decision and decision.shed))
                record = profile.sample(event.view, SALT)
                db.execute("INSERT INTO cases VALUES(?,?,?,?,?,?)", (phase, tick, positive,
                           bool(decision and decision.blocked), json.dumps(record, separators=(",", ":")), ref))
        partition(db, site)
        counts = dict(db.execute("SELECT phase,count(*) FROM cases GROUP BY phase"))
        db.execute("CREATE INDEX timeline ON cases(phase,tick)")
        db.execute("CREATE INDEX fingerprints ON cases(ref,phase)")
        db.commit()
    finally:
        db.close()
    tmp.rename(path)
    print(site, dict(counts))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("site", choices=SITES)
    args = parser.parse_args()
    build(args.root, args.site, args.directory)
