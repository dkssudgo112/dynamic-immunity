"""Read pinned CERT archives privately. Never extract member paths or browse corpus URLs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

import indexed_bzip2
import numpy as np
from flow_independent import check

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "results" / "workday"
SOURCES = {
    "r4.2": [
        24856766,
        4824287500,
        "586446b00e83ce5cdabf9dc889b0b6e7a9f44556cee3c03d39445d790122556c",
    ],
    "r5.2": [
        24849938,
        11137370937,
        "9a7fadba71482474e8a2a7dddbf3620d450796d0059526db3362d41096d0f5bf",
    ],
    "answers": [
        24857828,
        1254678,
        "ed21bf921def01e97326b314f2d1fa77651a945bd31bf513095f8ac7658c9ddd",
    ],
}
CHANNELS = {"logon", "device", "file", "email", "http"}
DEV_STOP = 240
WARM = 60


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, x):
    with path.open("x", encoding="ascii", newline="\n") as f:
        json.dump(x, f, indent=2, sort_keys=True)
        f.write("\n")


def source(work, name, fetch=False):
    number, length, digest = SOURCES[name]
    folder = work / "source"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / (name + ".tar.bz2")
    check(not folder.is_symlink() and not path.is_symlink())
    if fetch and not path.exists():
        with TemporaryDirectory(dir=folder) as tmp:
            download = Path(tmp) / "part"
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
                    str(length),
                    "--max-time",
                    "3900",
                    "--retry",
                    "2",
                    "--connect-timeout",
                    "45",
                    "-o",
                    str(download),
                    f"https://ndownloader.figshare.com/files/{number}",
                ],
                check=True,
            )
            check(download.stat().st_size == length and sha(download) == digest)
            download.rename(path)
    check(path.is_file() and path.stat().st_size == length and sha(path) == digest)
    return path


def stream(path, name, pipe, threads):
    seen = set()
    with indexed_bzip2.open(str(path), parallelization=threads) as f:
        with tarfile.open(mode="r|", fileobj=f, bufsize=1024 * 1024) as tar:
            for item in tar:
                key = Path(item.name).stem
                if item.name != f"{name}/{key}.csv" or key not in CHANNELS:
                    continue
                check(
                    item.isfile()
                    and not item.islnk()
                    and key not in seen
                    and 0 < item.size < 64 * 1024**3
                )
                seen.add(key)
                pipe.write(key.encode("ascii") + b"\n")
                count = 0
                tail = b""
                with tar.extractfile(item) as data:
                    while block := data.read(1024 * 1024):
                        count += len(block)
                        pipe.write(block)
                        tail = block[-1:]
                check(count == item.size)
                pipe.write(b"\n" if tail == b"\n" else b"\n\n")
                print(name, key, count, flush=True)
        while f.read(1 << 20):
            pass
    check(seen == CHANNELS)


def prepare(work, name, threads, fetch=False):
    check(name in ("r4.2", "r5.2") and 1 <= threads <= 6)
    path = source(work, name, fetch)
    dest = work / name
    check(not dest.exists())
    with TemporaryDirectory(dir=work) as temp:
        folder = Path(temp) / "staging"
        folder.mkdir(mode=0o700)
        executable = Path(temp) / "collect"
        subprocess.run(
            [
                "c++",
                "-std=c++17",
                "-O3",
                str(HERE / "aggregate.cpp"),
                "-o",
                str(executable),
            ],
            check=True,
        )
        with subprocess.Popen(
            [str(executable), str(folder)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as proc:
            with proc.stdin:
                stream(path, name, proc.stdin, threads)
            receipts = proc.stdout.read(1024).decode("ascii").splitlines()
            check(proc.wait() == 0)
        counts = {s.split()[0]: int(s.split()[1]) for s in receipts}
        check(
            set(counts) == CHANNELS
            and sum(counts.values()) * 8 == (folder / "tags.bin").stat().st_size
        )
        raw = np.fromfile(folder / "daily.bin", dtype="<u8").reshape(-1, 18)
        by_day = raw[np.lexsort((raw[:, 1], raw[:, 0]))]
        check(
            len(by_day) > 0
            and not np.any(np.all(by_day[1:, :2] == by_day[:-1, :2], axis=1))
        )
        origin = int(by_day[0, 0])
        by_day[:, 0] -= origin
        stop = int(by_day[-1, 0]) + 1
        check(DEV_STOP < stop <= 1500)
        by_day.tofile(folder / "daily.bin")
        receipt = {
            "events": counts,
            "days": stop,
            "origin": origin,
            "rows": len(raw),
            "accounts": len(np.unique(raw[:, 1])),
            "groups": sha(folder / "daily.bin"),
            "tags": sha(folder / "tags.bin"),
        }
        save(folder / "input.json", receipt)
        folder.rename(dest)
        print(name, counts, stop, len(raw), flush=True)


def data(work, name, dev):
    from flow_independent import load

    folder = work / name
    stats = load(folder / "input.json")
    path = folder / "daily.bin"
    check(sha(path) == stats["groups"] and (not dev or name == "r4.2"))
    values = np.memmap(path, dtype="<u8", mode="r").reshape(-1, 18)
    check(len(values) == stats["rows"])
    if dev:
        values = values[: np.searchsorted(values[:, 0], DEV_STOP)]
    return stats, values


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("name", choices=("r4.2", "r5.2", "answers"))
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--fetch", action="store_true")
    opts = parser.parse_args()
    os.umask(0o077)
    if opts.name == "answers":
        source(opts.work, opts.name, opts.fetch)
    else:
        prepare(opts.work, opts.name, opts.threads, opts.fetch)
