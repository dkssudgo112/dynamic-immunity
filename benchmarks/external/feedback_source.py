"""Second reader for the two pinned CSV releases. Standard library only.

No package or SQL imports. Reconstruct every unlabeled feature bin and its
separate outcomes from the files already verified during data preparation.
"""

from __future__ import annotations

import csv
import sys
from datetime import date
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from flow_independent import check, fingerprint, load

ROOT = Path(__file__).resolve().parents[1] / "results" / "selective-feedback"


@lru_cache(maxsize=2048)
def day(s):
    return (date.fromisoformat(s) - date(1970, 1, 1)).days


def hashkey(s):
    return sha256(s.encode()).hexdigest()


def record(book, org, d, rule, ctx, count, bit, alias, y, last):
    size = 0
    while size < 12 and count >= 2 ** (size + 1):
        size += 1
    signature = (rule, ctx, size, bit)
    group = book.setdefault((org, d), {}).setdefault(signature, [0, "", -1, 0, 0, 0])
    group[0] += 1
    if alias > group[1]:
        group[1:4] = [alias, y, last]
    group[4] += int(y == 1)
    group[5] += int(y != -1)


def nad(folder):
    with (folder / "nad.csv").open(encoding="utf-8", newline="") as src:
        data = csv.reader(src)
        header = next(data)
        check(header[12:14] == ["Label", "SCAS"])
        n = 0
        for n, row in enumerate(data, 1):
            d = day(row[1][:10])
            ports = (
                8 * (row[8] == "-1")
                + 4 * (row[10] == "-1")
                + 2 * (row[9] == "-1")
                + int(0 <= int(row[10]) < 1024)
            )
            ctx = int(row[6]) * 16 + ports
            yield (
                0,
                d,
                int(row[3]),
                ctx,
                int(row[5]),
                int(row[13]),
                hashkey("di-nad-row/" + str(n)),
                int(row[12]),
                d,
            )
    check(n == 11735173)


def guide(folder, site=None):
    events = {}
    labels = {"TruePositive": 1, "FalsePositive": 2, "BenignPositive": 0}
    for split in ("Train", "Test"):
        with (folder / (split + ".csv")).open(encoding="utf-8", newline="") as src:
            data = csv.reader(src)
            head = next(data)
            check(head[4] == "Timestamp" and head[9] == "IncidentGrade")
            for row in data:
                k = (int(row[1]), int(row[2]))
                if site is not None and k[0] != site:
                    continue
                stamp = row[4]
                check(len(stamp) == 24)
                seq = (stamp, int(row[3]), int(row[5]))
                grade = labels.get(row[9], -1)
                d = day(stamp[:10])
                e = events.get(k)
                if e is None:
                    events[k] = [seq, d, grade, row[7], 1]
                    continue
                e[1] = max(d, e[1])
                if grade != e[2]:
                    e[2] = -1
                if seq < e[0]:
                    e[0], e[3], e[4] = seq, row[7], 1
                elif seq == e[0]:
                    e[3] = min(e[3], row[7])
                    e[4] += 1
    for (org, case), (first, last, grade, ctx, count) in events.items():
        d = day(first[0][:10])
        if day("2024-06-03") <= d < day("2024-06-17"):
            yield (
                org,
                d,
                first[2],
                ctx,
                count,
                0,
                hashkey(f"di-guide-row/{org}/{case}"),
                grade,
                last,
            )


def verify(work, task):
    book = {}
    for item in (nad if task == "nad" else guide)(work / "source"):
        record(book, *item)
    for phase in ("dev", "audit"):
        obs, truth = sha256(), sha256()
        count = total = 0
        for (org, d), rows in sorted(book.items()):
            reserve = int(hashkey("di-feedback-1/" + str(org)), 16) % 5 != 0
            if task == "guide" and reserve != (phase == "audit"):
                continue
            if task == "nad" and phase == "dev" and d >= day("2023-04-01"):
                continue
            if task == "nad":
                part = (
                    sum(
                        d >= day(k)
                        for k in (
                            "2022-11-01",
                            "2023-04-01",
                            "2023-07-01",
                            "2023-10-01",
                            "2024-01-01",
                        )
                    )
                    - 1
                )
            else:
                part = (
                    -1
                    if d < day("2024-06-06")
                    else int(hashkey("di-feedback-1/" + str(org)), 16) % 5
                )
            features = []
            outcomes = {}
            for fields, values in sorted(rows.items(), key=lambda item: item[1][1]):
                features.append([*fields, *values[:2]])
                outcomes[values[1]] = values[2:]
                count += 1
                total += values[0]
            obs.update(fingerprint([org, d, part, features]).encode())
            truth.update(fingerprint(outcomes).encode())
        ref = (
            load(ROOT / "trajectory.json")["inputs"][task]
            if phase == "dev"
            else load(ROOT / (task + ".json"))["inputs"]
        )
        check(
            obs.hexdigest() == ref["inputs"]
            and truth.hexdigest() == ref["labels"]
            and total == sum(ref["population"].values())
        )
        print(task, phase, total, count, "original source verified", flush=True)


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[2] in ("nad", "guide"))
    verify(Path(sys.argv[1]), sys.argv[2])
