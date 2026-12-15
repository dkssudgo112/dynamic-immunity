"""Private, single-purpose SQLite folders for human review journals."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .model import require


def private_journal(folder, name):
    require(
        name
        in ("flow-reviews.sqlite3", "incident-reviews.sqlite3", "review-cycle.sqlite3", "workday.sqlite3")
    )
    if folder is None:
        return sqlite3.connect(":memory:", isolation_level=None)
    directory = Path(folder)
    require(not directory.is_symlink())
    directory.mkdir(mode=0o700, exist_ok=True, parents=True)
    require(directory.is_dir())
    if os.name == "posix":
        require(
            directory.stat().st_uid == os.getuid()
            and not directory.stat().st_mode & 0o077
        )
    path = directory / name
    for child in directory.iterdir():
        require(
            child.name in (name, name + "-journal")
            and not child.is_symlink()
            and child.is_file()
            and child.stat().st_nlink == 1
        )
    if not path.exists():
        require(not any(directory.iterdir()))
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    if os.name == "posix":
        require(path.stat().st_uid == os.getuid() and not path.stat().st_mode & 0o077)
    return sqlite3.connect(
        path.resolve().as_uri() + "?mode=rw", uri=True, timeout=10, isolation_level=None
    )
