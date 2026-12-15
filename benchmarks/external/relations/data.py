"""Preparation of private, pinned login streams for offline replay."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from flow_independent import check

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "results" / "relations"
TASKS = ("legacy", "remote")
NETWORK_FILES = ("auth", "redteam")
WIDTH = 36
CONTACT = 8
SHIFT = 28800


def hashfile(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def store(p, item):
    with p.open("x") as f:
        json.dump(item, f, sort_keys=True, indent=2)
        f.write("\n")


def cpp(folder, name, *args):
    with TemporaryDirectory(dir=folder) as tmp:
        binary = Path(tmp) / "reader"
        subprocess.run(
            [
                "c++",
                "-O3",
                "-std=c++17",
                str(HERE / (name + ".cpp")),
                "-lz",
                "-o",
                str(binary),
            ],
            check=True,
        )
        return subprocess.check_output(
            [str(binary), *map(str, args)], text=True
        ).strip()


def derive(folder, task):
    source = folder / (task + ".bin")
    final = source.with_suffix(".features")
    check(not final.exists())
    line = cpp(folder, "signals", source, final)
    n = source.stat().st_size // (4 * CONTACT)
    check(n > 0 and final.stat().st_size == n * 2 * WIDTH)
    print(task, line, flush=True)
    return {"rows": n, "observations": hashfile(source), "features": hashfile(final)}


def lanl(work, phase):
    source = work / "source"
    reference = json.loads((HERE.parent / "capacity/archive-digests.json").read_bytes())
    for name in NETWORK_FILES:
        file = source / (name + ".txt.gz")
        size, h = reference[name]
        check(
            not file.is_symlink()
            and file.is_file()
            and file.stat().st_size == size
            and hashfile(file) == h
        )
    dest = work / phase
    dest.mkdir(mode=0o700)
    stop = 30 if phase == "dev" else 174
    volumes = list(map(int, cpp(work, "lanl", source, dest, stop).split()))
    print(phase, volumes, flush=True)
    inputs = {k: derive(dest, k) for k in TASKS}
    info = {"volumes": volumes, "data": inputs, "marks": hashfile(dest / "marks.tsv")}
    if phase == "audit":
        old = json.loads((work / "dev/input.json").read_bytes())
        for k in TASKS:
            for ext, key, size in (
                (".bin", "observations", CONTACT * 4),
                (".features", "features", WIDTH * 2),
            ):
                with (dest / (k + ext)).open("rb") as f:
                    digest = hashlib.sha256()
                    remain = old["data"][k]["rows"] * size
                    while remain:
                        data = f.read(min(remain, 1048576))
                        check(data)
                        digest.update(data)
                        remain -= len(data)
                    check(digest.hexdigest() == old["data"][k][key])
    store(dest / "input.json", info)


def matrices(folder, task):
    data = np.memmap(folder / (task + ".bin"), mode="r", dtype="<u4").reshape(
        -1, CONTACT
    )
    signals = np.memmap(folder / (task + ".features"), mode="r", dtype="<u2").reshape(
        -1, WIDTH
    )
    check(len(data) == len(signals))
    borders = np.flatnonzero(data[:-1, 0] != data[1:, 0]) + 1
    prev = 0
    for end in [*borders, len(data)]:
        t = int(data[prev, 0])
        yield t, data[prev:end], signals[prev:end]
        prev = end


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("work", type=Path)
    ap.add_argument("phase", choices=("dev", "audit"))
    args = ap.parse_args()
    lanl(args.work, args.phase)
