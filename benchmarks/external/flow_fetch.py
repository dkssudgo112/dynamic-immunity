"""Fetch just the published flow CSVs. Only pinned URLs on the named university host."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import time
from urllib.request import HTTPRedirectHandler, build_opener

from flow_prepare import DEV, TEST, HERE
from dynamic_immunity.control.model import require


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def check_csv(path, meta):
    require(path.stat().st_size == meta["bytes"] and path.is_file() and not path.is_symlink())
    h = sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    require(h.hexdigest() == meta["sha256"])


def fetch(raw, i, meta):
    require(
        re.fullmatch(
            r"https://mcfp\.felk\.cvut\.cz/publicDatasets/CTU-Malware-Capture-Botnet-"
            + str(i + 41)
            + r"/detailed-bidirectional-flow-labels/capture201108[0-9-]+\.binetflow",
            meta["url"],
        )
    )
    expected = meta["bytes"]
    require(type(expected) is int and 0 < expected <= 1_800_000_000)
    out = raw / f"{i}.csv"
    if not out.exists():
        for attempt in range(3):
            temp = raw / f"{i}.download-{attempt}"
            try:
                with temp.open("xb") as f, build_opener(NoRedirect).open(meta["url"], timeout=90) as response:
                    require(response.status == 200 and response.url == meta["url"])
                    left = expected
                    while chunk := response.read(min(left + 1, 1 << 20)):
                        left -= len(chunk)
                        require(left >= 0)
                        f.write(chunk)
                    if left:
                        raise OSError("short download")
                check_csv(temp, meta)
                temp.rename(out)
                break
            except FileExistsError:
                raise
            except OSError:
                temp.unlink(missing_ok=True)
                if attempt == 2:
                    raise
                time.sleep(3 * (attempt + 1))
    check_csv(out, meta)
    print("verified source", i, meta["sha256"][:12], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("stage", choices=("dev", "test", "all"))
    args = p.parse_args()
    root = args.work / "raw"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not root.is_symlink())
    sources = json.loads((HERE / "flow_inputs.json").read_bytes())
    indices = DEV if args.stage == "dev" else TEST if args.stage == "test" else DEV + TEST
    with ThreadPoolExecutor(3) as workers:
        list(workers.map(lambda i: fetch(root, i, sources[str(i)]), indices))
