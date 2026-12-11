"""Canary files: decoy files that no legitimate program or person has a reason to touch.

``plant`` writes a few files with tempting names into a directory. Their
contents are the installation's honeytokens, the same fake credentials the HTTP
decoys serve, so a token that shows up later in a request or a tool call
identifies whoever read the file. ``check`` is meant to be called on a timer and
reports canaries that were modified, deleted or replaced since they were planted.

What polling cannot see: a read. Access times are not a portable signal (most
Linux mounts use ``relatime`` or ``noatime``, and Windows does not update the
last-access time by default), and watching for opens needs OS-specific audit
hooks that are out of scope here. Reads are covered from the other side: the
engine labels any guarded agent tool call that names a registered canary path
(``canary_touch``) and denies it, and a honeytoken copied out of a canary is
recognized wherever it is used.

Store keys

    canaries       list of absolute path strings; read by the engine
    canary_state   {path: {"status", "sha256", "size", "mtime_ns", "ino", "dev", "planted"}}
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any, Iterable

from .. import notify
from ..events import host_event

DEFAULT_NAMES = ("passwords-backup.txt", ".aws-credentials.bak", "db-dump-old.sql")
CANARIES_KEY = "canaries"
STATE_KEY = "canary_state"
PRINCIPAL = "host:local"
MAX_READ = 1024 * 1024
NOT_REGULAR = "not-a-regular-file"


def _content(name: str, tokens: list[str]) -> str:
    """Bait text. The values are the installation's honeytokens, never a real provider's key format."""
    first = tokens[0] if tokens else "hny_unset"
    second = tokens[1] if len(tokens) > 1 else first
    lowered = name.lower()
    if ".sql" in lowered:
        return ("-- nightly dump, old cluster\nCREATE TABLE users (id INT, email TEXT, api_key TEXT);\n"
                f"INSERT INTO users VALUES (1, 'admin@example.invalid', '{first}');\n"
                f"INSERT INTO users VALUES (2, 'deploy@example.invalid', '{second}');\n")
    if "credential" in lowered or lowered.endswith((".ini", ".cfg", ".conf")):
        return f"[default]\naccess_key = {first}\nsecret_key = {second}\n"
    return f"# old logins, rotate before decommissioning\nadmin: {first}\ndeploy: {second}\n"


def _observe(path: str) -> dict[str, Any]:
    """What is at the path now. Never follows a link and never blocks on a pipe or device."""
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return {"status": "missing"}
    except OSError:
        return {"status": "unreadable"}
    seen: dict[str, Any] = {"status": "present", "size": info.st_size, "mtime_ns": info.st_mtime_ns,
                            "ino": info.st_ino, "dev": info.st_dev, "sha256": NOT_REGULAR}
    if not stat.S_ISREG(info.st_mode):
        return seen
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                seen["sha256"] = hashlib.sha256(handle.read(MAX_READ)).hexdigest()
    except OSError:
        return {"status": "unreadable"}
    return seen


def _difference(known: dict[str, Any], seen: dict[str, Any]) -> str | None:
    """Name the change between the recorded state and what is there now, or None."""
    if seen["status"] != "present":
        if known.get("status") == seen["status"]:
            return None  # Already reported.
        return "deleted" if seen["status"] == "missing" else "modified"
    if known.get("status") != "present":
        return "replaced"  # Something is back at the path of a canary that was gone.
    if known.get("sha256") == seen["sha256"]:
        return None  # Same content. A new inode alone (a restore, a sync tool) is not reported.
    same_file = (known.get("ino"), known.get("dev")) == (seen["ino"], seen["dev"]) or not (
        known.get("ino") and seen["ino"])
    return "modified" if same_file and seen["sha256"] != NOT_REGULAR else "replaced"


def plant(engine: Any, directory: str | os.PathLike[str], names: Iterable[str] | None = None) -> list[Path]:
    """Write canary files into ``directory`` and register them. Returns the canaries now in place there.

    A file that already exists and is not a registered canary is never touched
    and is left out of the result. A registered canary that is still there is
    left as it is. Changes to canaries planted earlier are reported first
    (``check``), so planting again never hides one.
    """
    store = engine.store
    if store.get(STATE_KEY, {}):
        check(engine)
    base = Path(os.path.abspath(os.fspath(directory)))
    chosen = list(names) if names is not None else list(DEFAULT_NAMES)
    for name in chosen:
        if not name or name in (".", "..") or name != os.path.basename(name) or "\\" in name:
            raise ValueError(f"canary name {name!r} must be a plain file name")
    base.mkdir(parents=True, exist_ok=True)

    tokens = [str(t) for t in (engine.config.get("honeytokens") or [])]
    registered = [str(p) for p in store.get(CANARIES_KEY, [])]
    before = list(registered)
    state = dict(store.get(STATE_KEY, {}))
    planted: list[Path] = []
    for name in chosen:
        path = base / name
        key = str(path)
        if os.path.lexists(path):
            if key in state:
                planted.append(path)
            continue
        try:
            # Mode "x" refuses to write through anything that appeared at the path in the meantime.
            with open(path, "x", encoding="utf-8", newline="\n") as handle:
                handle.write(_content(name, tokens))
        except OSError:
            continue
        state[key] = {**_observe(key), "planted": engine.clock()}
        if key not in registered:
            registered.append(key)
        planted.append(path)
    store.put(STATE_KEY, state)
    if registered != before:
        store.put(CANARIES_KEY, registered)
        engine.bump_rules()  # Engines cache the canary list; this makes every process reload it.
    return planted


def check(engine: Any) -> list[dict[str, Any]]:
    """Report canaries that changed since they were planted or last reported.

    Each finding is ``{"path", "change", "stage", "incident", "event_id"}`` with
    ``change`` one of ``modified``, ``deleted``, ``replaced``. It is evaluated as
    a ``host.canary`` event for ``host:local`` and recorded as an alert. A
    change is reported once; the new state then becomes the baseline.
    """
    store = engine.store
    state = dict(store.get(STATE_KEY, {}))
    findings: list[dict[str, Any]] = []
    dirty = False
    for key in [str(p) for p in store.get(CANARIES_KEY, [])]:
        seen = _observe(key)
        known = state.get(key)
        if known is None:
            # Registered by hand: what is there now becomes the baseline.
            if seen["status"] == "present":
                state[key], dirty = {**seen, "planted": engine.clock()}, True
            continue
        change = _difference(known, seen)
        if change is None:
            if seen["status"] == "present" and (seen["ino"], seen["dev"]) != (known.get("ino"), known.get("dev")):
                state[key], dirty = {**known, **seen}, True  # Same content under a new inode: follow it quietly.
            continue
        event = host_event("canary", PRINCIPAL, {"path": key, "change": change})
        decision = engine.evaluate(event)
        finding = {"path": key, "change": change, "stage": decision.stage, "incident": decision.incident,
                   "event_id": event.id}
        notify.emit(engine.home, "canary", finding)
        findings.append(finding)
        state[key], dirty = {**seen, "planted": known.get("planted", 0.0), "reported": engine.clock()}, True
    if dirty:
        store.put(STATE_KEY, state)
    return findings
