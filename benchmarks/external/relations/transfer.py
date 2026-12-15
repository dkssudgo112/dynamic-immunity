"""Convert two pinned, public login corpora to anonymous closed-window groups, locally."""

from __future__ import annotations

import argparse
import csv
import io
import subprocess
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from data import SHIFT, derive, hashfile, store
from flow_independent import check

FILES = {
    "iam": (
        "events.csv",
        "22871318/files/events.csv",
        227648807,
        "946d31b5398f9e48d217614c012e97205c3924def62cf93d82a69796c2162576",
    ),
    "rba": (
        "rba.zip",
        "6782156/files/rba-dataset.zip",
        1093700330,
        "ca1d974e97aebfb30878a613f4ca5c793860a98ba2acb5185c9bc610d7432a33",
    ),
}
BASE = "https://zenodo.org/records/"
EVENT = Struct("<4I2B")
GROUP = Struct("<8I")


def acquire(folder, task):
    name, ref, size, expected = FILES[task]
    path = folder / name
    check(not folder.is_symlink() and not path.is_symlink())
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def verify(p):
        check(p.is_file() and p.stat().st_size == size and hashfile(p) == expected)

    if not path.exists():
        with TemporaryDirectory(dir=folder) as tmp:
            pending = Path(tmp) / name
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
                    str(size),
                    "--retry",
                    "3",
                    "--connect-timeout",
                    "30",
                    "--max-time",
                    "2100",
                    "-o",
                    str(pending),
                    BASE + ref + "?download=1",
                ],
                check=True,
            )
            verify(pending)
            pending.rename(path)
    else:
        verify(path)
    return path


@contextmanager
def rows(path, task):
    if task == "rba":
        with ZipFile(path) as archive:
            info = archive.getinfo("rba-dataset.csv")
            check(info.file_size == 9052907531 and info.CRC == 2252440769)
            with (
                archive.open(info) as raw,
                io.TextIOWrapper(raw, encoding="utf-8-sig", newline="") as f,
            ):
                yield csv.reader(f)
    else:
        with path.open(encoding="utf-8-sig", newline="") as f:
            yield csv.reader(f)


def parse(source, task):
    header = next(source)
    if task == "iam":
        keys = (1, 3, 5, 8, 11, 14)
        check(
            [header[i] for i in keys]
            == ["timestamp", "actor", "action", "os_family", "browser_family", "geo_ip"]
        )
    else:
        keys = (1, 2, 4, 9, 13, 15)
        check(
            [header[i] for i in keys]
            == [
                "Login Timestamp",
                "User ID",
                "IP Address",
                "User Agent String",
                "Login Successful",
                "Is Account Takeover",
            ]
        )
    flag = {"False": 0, "True": 1}
    for row in source:
        check(len(row) == len(header))
        if task == "iam":
            if row[5] != "log_in":
                continue
            yield row[1], row[3], row[14], (row[8], row[11]), 0, 0
        else:
            yield row[1], row[2], row[4], row[9], 1 - flag[row[13]], flag[row[15]]


def split_windows(source, task, temp):
    # Original order is used only to assign anonymous ids. Group and rank chronologically.
    accounts, networks, clients = {}, {}, {}
    streams, seen = OrderedDict(), set()
    epoch = datetime(1970, 1, 1)
    total = missing_net = missing_client = 0
    try:
        for date, user, net, client, failed, marked in parse(source, task):
            check(user)
            now = datetime.fromisoformat(date)
            if now.tzinfo is not None:
                now = now.astimezone(timezone.utc).replace(tzinfo=None)
            delta = now - epoch
            window, offset = divmod(delta.days * 86400 + delta.seconds, SHIFT)
            if window not in streams:
                if len(streams) == 12:
                    streams.popitem(last=False)[1].close()
                streams[window] = (temp / str(window)).open("ab")
                seen.add(window)
            else:
                streams.move_to_end(window)
            a = accounts.setdefault(user, len(accounts) + 1)
            # A client token is never a network even if their text happens to match.
            b = networks.setdefault(net, 2 * len(networks) + 1)
            c = clients.setdefault(client, 2 * len(clients) + 2)
            missing_net += int(not net)
            missing_client += int(
                not (client if isinstance(client, str) else all(client))
            )
            streams[window].write(EVENT.pack(a, b, c, offset, failed, marked))
            total += 1
            if total % 5000000 == 0:
                print("read", total, flush=True)
    finally:
        for f in streams.values():
            f.close()
    stats = {
        "events": total,
        "users": len(accounts),
        "networks": len(networks),
        "clients": len(clients),
        "missing_network": missing_net,
        "missing_client": missing_client,
    }
    return sorted(seen), stats


def prepare(work, task):
    path = acquire(work / "source", task)
    dest = work / task
    dest.mkdir(mode=0o700)
    truth = dest / (task + "-marks.tsv")
    plain = dest / (task + ".bin")
    with TemporaryDirectory(dir=dest) as tmp:
        with rows(path, task) as source:
            windows, stats = split_windows(source, task, Path(tmp))
        check(task != "iam" or stats["events"] == 74482)
        base = windows[0] - windows[0] % 3
        start = 21 if windows[0] == base else 24
        stop = windows[-1] - base + 1
        check(stop > start)
        stats.update(occupied=len(windows), start=start, stop=stop)
        print(stats, flush=True)
        with (
            plain.open("xb") as out,
            truth.open("x", encoding="ascii", newline="\n") as labels,
        ):
            for w in windows:
                groups = {}
                t = w - base
                data = (Path(tmp) / str(w)).read_bytes()
                for a, b, c, second, fail, flag in EVENT.iter_unpack(data):
                    g = groups.setdefault((a, b, c), [second, second, 0, 0, 0])
                    g[0] = min(g[0], second)
                    g[1] = max(g[1], second)
                    g[2] += 1
                    g[3] += fail
                    g[4] += flag
                for key in sorted(groups):
                    first, last, n, fail, marked = groups[key]
                    out.write(GROUP.pack(t, *key, first, last, n, fail))
                    if marked:
                        print(t, *key, marked, file=labels)
    store(
        dest / "input.json",
        {"summary": stats, "data": derive(dest, task), "marks": hashfile(truth)},
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("task", choices=FILES)
    opt = parser.parse_args()
    prepare(opt.work, opt.task)
