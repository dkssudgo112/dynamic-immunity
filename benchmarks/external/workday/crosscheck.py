"""Cross-check enrollment from independent CSV parsing of complete sampled histories."""

from __future__ import annotations

import argparse
import csv
import hashlib
import tarfile
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import indexed_bzip2
import numpy as np
from corpus import source
from flow_independent import check, load
from grade import token

from dynamic_immunity.control.review_store import private_journal
from dynamic_immunity.control.workday_events import summarize
from dynamic_immunity.control.workday_review import start


def alias(value):
    return hashlib.sha256(value).hexdigest()


def read(work, name):
    # A predeclared 1-in-100 suffix sample. This is a validation sample only.
    days = defaultdict(list)
    lookup = {}
    kinds = set()
    file = source(work, name)
    with indexed_bzip2.open(str(file), parallelization=3) as decompressed:
        with tarfile.open(mode="r|", fileobj=decompressed, bufsize=1 << 20) as bundle:
            for member in bundle:
                channel = member.name.rsplit("/", 1)[-1].split(".")[0]
                if (
                    channel not in ("logon", "device", "file", "email", "http")
                    or member.name != name + "/" + channel + ".csv"
                ):
                    continue
                check(member.isfile() and channel not in kinds)
                kinds.add(channel)
                with bundle.extractfile(member) as f:
                    header = next(csv.reader([f.readline().decode("ascii").strip()]))
                    for line in f:
                        if b"00," not in line[:64]:
                            continue
                        prefix = line.split(b",", 4)
                        if len(prefix) < 5 or not prefix[2].endswith(b"00"):
                            continue
                        fields = next(csv.reader([line.decode("utf8", "replace")]))
                        x = dict(zip(header, fields))
                        day, second = divmod(
                            int(
                                datetime.strptime(x["date"], "%m/%d/%Y %H:%M:%S")
                                .replace(tzinfo=timezone.utc)
                                .timestamp()
                            ),
                            86400,
                        )
                        user = alias(prefix[2])
                        lookup[user] = token(prefix[2])
                        event = {
                            "id": len(days[day]),
                            "actor": user,
                            "host": alias(prefix[3]),
                            "scope": "0" * 64,
                            "at": day * 86400 + second,
                            "kind": "presence",
                        }
                        if channel == "logon" and x["activity"] == "Logon":
                            event["kind"] = "login"
                        elif channel == "device" and x["activity"] == "Connect":
                            event["kind"] = "connect"
                        elif (
                            channel == "file"
                            and x.get("to_removable_media", "True") == "True"
                        ):
                            event["kind"] = "write"
                        elif channel == "email" and x.get("activity", "Send") == "Send":
                            recipients = [
                                r
                                for key in ("to", "cc", "bcc")
                                for r in x[key].split(";")
                                if "@" in r
                            ]
                            if any(
                                r.rsplit("@", 1)[-1] != "dtaa.com" for r in recipients
                            ):
                                attachment = (
                                    bool(x["attachments"])
                                    if "activity" in x
                                    else int(x["attachments"]) > 0
                                )
                                event.update(
                                    kind="external",
                                    attachment=attachment,
                                    bytes=int(x["size"]),
                                )
                        elif channel == "http":
                            url = x["url"]
                            site = urlsplit(
                                url if "://" in url else "//" + url
                            ).netloc.split(":")[0]
                            if site:
                                event.update(kind="site", site=alias(site.encode()))
                        days[day].append(event)
                print("parsed", channel, flush=True)
        while decompressed.read(1 << 20):
            pass
    check(len(kinds) == 5 and len(lookup) > 0)
    return days, lookup


def compare(work, name):
    days, lookup = read(work, name)
    stats = load(work / name / "input.json")
    raw = np.memmap(work / name / "daily.bin", mode="r", dtype="<u8").reshape(-1, 18)
    subset = raw[
        np.isin(
            raw[:, 1], np.array(list(lookup.values()), dtype=np.uint64), kind="sort"
        )
    ]
    expected = {
        (int(row[0]) + stats["origin"], int(row[1])): tuple(map(int, row[2:]))
        for row in subset
    }
    count = total = 0
    failures = defaultdict(int)
    with closing(private_journal(None, "workday.sqlite3")) as db:
        start(db)
        for day, events in sorted(days.items()):
            _, values, n = summarize(day, events, db, None)
            total += n
            for user, row in values.items():
                count += 1
                old = expected.pop((day, lookup[user]))
                for i, (a, b) in enumerate(zip(old, row, strict=True)):
                    if a != b:
                        failures[i] += 1
    print(
        "source cross-check",
        name,
        len(lookup),
        total,
        count,
        dict(failures),
        flush=True,
    )
    check(not expected and not failures and count == len(subset))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("name", choices=("r4.2", "r5.2"))
    args = p.parse_args()
    try:
        compare(args.work, args.name)
    except (ValueError, KeyError, IndexError, UnicodeError, csv.Error) as error:
        raise SystemExit("Cross-check failed (" + type(error).__name__ + ")") from None
