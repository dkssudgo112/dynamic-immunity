"""Local files shared by the dependency inventory and the defender's project survey."""
from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

PRIVATE = frozenset({".git", ".immunity", "ai-keys", ".aws", ".ssh", ".gnupg", ".kube", ".codex-attachments"})
SKIP = PRIVATE | {"node_modules", ".venv", "venv", "__pycache__", "dist", "build"}


def private(name: str) -> bool:
    """Whether a file is likely to hold a secret, by its name. Such a file is not shown to a model."""
    name = name.lower()
    return (".env" in name or name.endswith((".key", ".p12", ".pem", ".pfx", ".jks", ".keystore"))
            or name.startswith(("id_rsa", "id_ed25519", "credentials", "secrets.", ".netrc", "immunity.db")))


def files(root: Path, skip: frozenset[str] = SKIP) -> Iterator[Path]:
    # A CI checkout may itself live under build/. Apply exclusions *inside* the
    # selected root, while keeping private guard state and Git metadata out.
    if PRIVATE.intersection(part.lower() for part in root.resolve().parts):
        return
    for base, dirs, names in os.walk(root):
        folder = Path(base)
        dirs[:] = [d for d in dirs if d.lower() not in skip and not (folder / d).is_symlink()]
        for name in names:
            path = folder / name
            if name.lower() not in skip and not path.is_symlink() and path.is_file():
                yield path
