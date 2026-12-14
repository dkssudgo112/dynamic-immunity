"""Opt-in local comparators. No dataset fetch, live adapter, model or service."""
from __future__ import annotations

import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from dynamic_immunity import config
from dynamic_immunity.engine import Engine
from dynamic_immunity.store import Store


def require_revision(root, expected, *paths):
    root = root.resolve()
    git = ["git", "-C", str(root), "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    changed = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=all", "--", *paths])
    if head != expected or changed:
        raise SystemExit("Use a clean checkout at " + expected)
    return root


@contextmanager
def guard(policy=None):
    with TemporaryDirectory() as home:
        settings = config.load(Path(home))
        settings["agent"]["headless"] = True
        if policy is not None:
            settings["agent"]["confirm_after_untrusted"] = policy
        engine = Engine(home, config=settings, store=Store(":memory:"), clock=lambda: 1700000000.0)
        try:
            yield engine
        finally:
            engine.store.close()


def timing(samples):
    ordered = sorted(samples)
    return {f"p{q}_us": round(ordered[(len(ordered) - 1) * q // 100] / 1000, 1) for q in (50, 95, 99)}


def paired(first, second):
    return {"both": sum(a and b for a, b in zip(first, second, strict=True)),
            "first_only": sum(a and not b for a, b in zip(first, second)),
            "second_only": sum(b and not a for a, b in zip(first, second)),
            "neither": sum(not a and not b for a, b in zip(first, second))}
