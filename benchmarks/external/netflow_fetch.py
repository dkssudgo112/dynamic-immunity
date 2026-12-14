"""Pinned public Parquet inputs for offline evaluation. Never download packet archives or execute a dataset."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

MANIFEST = json.loads(Path(__file__).with_name("transfer_inputs.json").read_bytes())
NAMES = ("UNSW-NB15", "CICIDS2018", "ToN-IoT", "BoT-IoT")


def check(test):
    if not test:
        raise ValueError("unexpected evaluation input")


def verified(path, entry):
    check(not path.is_symlink() and path.is_file() and path.stat().st_size == entry["bytes"])
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    check(h.hexdigest() == entry["sha256"])


def fetch(folder, name):
    entry = MANIFEST["files"][name]
    check(name in NAMES and entry["file"] == f"data/NF-{name}-v3.parquet")
    check(0 < entry["bytes"] <= 1_000_000_000 and re.fullmatch("[a-f0-9]{40}", MANIFEST["commit"]))
    url = "https://huggingface.co/datasets/keys-i/netFlow/resolve/" + MANIFEST["commit"] + "/" + entry["file"]
    dest = folder / (name + ".parquet")
    if not dest.exists():
        pending = dest.with_suffix(".partial")
        check(not pending.exists() and not pending.is_symlink())
        subprocess.run(
            [
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--retry",
                "2",
                "--connect-timeout",
                "30",
                "--max-time",
                "1200",
                "--max-filesize",
                str(entry["bytes"]),
                url,
                "-o",
                str(pending),
            ],
            check=True,
        )
        verified(pending, entry)
        pending.rename(dest)
    verified(dest, entry)
    print("Verified input", name, entry["bytes"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("corpus", choices=(*NAMES, "all"))
    args = p.parse_args()
    folder = args.work / "blind"
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    check(not folder.is_symlink())
    for name in NAMES if args.corpus == "all" else [args.corpus]:
        fetch(folder, name)
