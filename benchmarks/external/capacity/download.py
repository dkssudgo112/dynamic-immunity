"""Verify or fetch the public LANL mirror. No credentials and no execution of remote files."""

import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).parent
SOURCES = json.loads((HERE / "archive-digests.json").read_bytes())
BASE = "https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2015/"


def verify(file, size, h):
    digest = sha256()
    with file.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    if file.stat().st_size != size or digest.hexdigest() != h:
        raise ValueError("archive changed or incomplete")


def fetch(root, name):
    if name not in ("redteam", "auth", "dns", "proc", "flows"):
        raise ValueError("unknown stream")
    size, h = SOURCES[name]
    folder = root / "source"
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    file = folder / (name + ".txt.gz")
    if folder.is_symlink() or file.is_symlink():
        raise ValueError("symlink")
    if file.exists():
        verify(file, size, h)
    else:
        # Keep an interrupted download separate from an already verified archive.
        with TemporaryDirectory(dir=folder) as tmp:
            pending = Path(tmp) / file.name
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
                    "2",
                    "--connect-timeout",
                    "30",
                    "--max-time",
                    "1800",
                    "-o",
                    str(pending),
                    BASE + file.name,
                ],
                check=True,
            )
            verify(pending, size, h)
            pending.rename(file)
    print("verified", name, size, flush=True)


if __name__ == "__main__":
    for name in sys.argv[2:] or SOURCES:
        fetch(Path(sys.argv[1]), name)
