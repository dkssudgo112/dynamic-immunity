"""Download only the pinned, labelled flow archives. Never extract an archive tree or execute inputs."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile

from flow_independent import check, load
from netflow_fetch import verified

PIN = load(Path(__file__).with_name("queue_inputs.json"))
CIDDS = "https://www.hs-coburg.de/wp-content/uploads/2024/11/"
CIC = "https://huggingface.co/datasets/bvsam/cic-ids-2017/resolve/"


def download(folder, url, meta, name):
    check(type(meta["bytes"]) is int and 0 < meta["bytes"] <= 430_000_000)
    dest = folder / name
    if not dest.exists():
        pending = folder / (name + ".partial")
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
                    "--connect-timeout",
                    "30",
                    "--max-time",
                    "1200",
                    "--max-filesize",
                    str(meta["bytes"]),
                    url,
                    "-o",
                    str(pending),
                ],
                check=True,
            )
            verified(pending, meta)
            pending.rename(dest)
        finally:
            pending.unlink(missing_ok=True)
    verified(dest, meta)
    print(name, meta["bytes"], "verified", flush=True)


def fetch(folder, name):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not folder.is_symlink())
    if name in ("1", "2"):
        entry = PIN["cidds"][name]
        file = "CIDDS-00" + name + ".zip"
        check(entry["file"] == file)
        download(folder, CIDDS + file, entry, file)
    else:
        check(name == "cic" and re.fullmatch("[a-f0-9]{40}", PIN["commit"]))

        def shard(i):
            entry = PIN["files"][str(i)]
            check(
                re.fullmatch(
                    r"traffic_labels/[A-Za-z0-9_-]+\.pcap_ISCX\.csv\.parquet",
                    entry["file"],
                )
            )
            download(
                folder,
                CIC + PIN["commit"] + "/" + entry["file"],
                entry,
                f"cic-{i}.parquet",
            )

        with ThreadPoolExecutor(3) as pool:
            list(pool.map(shard, range(8)))


def member(site, week):
    check(site in (1, 2) and 1 <= week <= (4 if site == 1 else 2))
    if site == 1:
        return f"CIDDS-001/traffic/OpenStack/CIDDS-001-internal-week{week}.csv"
    return f"CIDDS-002/traffic/week{week}.csv"


def copy_table(archive, name, dest):
    with ZipFile(archive) as z:
        entries = [item for item in z.infolist() if item.filename == name]
        check(len(entries) == 1 and 0 < entries[0].file_size <= 2_000_000_000)
        remaining = entries[0].file_size
        with z.open(entries[0]) as stream, dest.open("xb") as f:
            while chunk := stream.read(min(1 << 20, remaining + 1)):
                remaining -= len(chunk)
                check(remaining >= 0)
                f.write(chunk)
            check(remaining == 0)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("name", choices=("1", "2", "cic"))
    args = p.parse_args()
    fetch(args.work / "blind", args.name)
