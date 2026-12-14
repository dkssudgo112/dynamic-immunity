"""Opt-in retraining from an operator-controlled release directory. Never approves candidates."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

from .. import memory, notify
from ..innate.web_profile import require
from . import web_install as install

WATCH = "web_retraining"
MAX_BYTES = 256 << 20
MANIFEST = "ready.json"


def configure(engine, directory):
    state = None
    if directory is not None:
        folder = Path(directory).resolve(strict=True)
        require(folder.is_dir() and folder != engine.home.resolve())
        state = {"root": str(folder), "generation": secrets.token_hex(16)}
    with engine.store.atomic():
        install._lock(engine.store)
        engine.store.put(WATCH, state)
    return status(engine)


def status(engine):
    entry = engine.store.get(WATCH)
    if not entry:
        return {"enabled": False}
    return {"enabled": True, "running": entry.get("lease", 0)>engine.clock(),
            "last": entry.get("last"), "outcome": entry.get("outcome")}


def _read(path, limit):
    # Reject devices, FIFOs and symbolic links before opening even a manifest.
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        require(os.path.samestat(before, os.fstat(f.fileno())))
        raw = f.read(limit+1)
    require(len(raw) == before.st_size)
    return raw


def _valid(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value) is not None


def _manifest(root):
    require(root.resolve(strict=True) == root)
    item = json.loads(_read(root / MANIFEST, 65536))
    require(type(item) is dict and set(item) == {"version", "parent", "kind", "train", "calibrate",
                                                   "validate", "regression"})
    require(type(item["version"]) is int and item["version"] == 1 and item["kind"] in (*install.KINDS,"correction"))
    require(_valid(item["parent"]) and _valid(item["validate"]))
    require(type(item["regression"]) is list and 1 <= len(item["regression"]) <= 512
            and all(_valid(ref) for ref in item["regression"]))
    for key in ("train", "calibrate"):
        require(item[key] is None or _valid(item[key]))
    return item


def stage(engine, kind, train, calibrate, validate, regression):
    """Explicit local publisher for an already configured, private data directory."""
    watch = engine.store.get(WATCH)
    current = engine.store.get(install.ACTIVE)
    require(watch and current and kind in (*install.KINDS,"correction") and validate and regression)
    install.verify(current)
    require(len(regression) == len(current["record"].get("cohorts", [None])))
    require(bool(train) == (kind not in ("transfer", "patterns")) and bool(calibrate) == (kind not in ("patterns","correction")))
    root = Path(watch["root"])
    require(root.resolve(strict=True) == root)
    limit = MAX_BYTES

    def publish(data, name):
        with tempfile.NamedTemporaryFile(dir=root, prefix=".stage-", delete=False) as handle:
            tmp = Path(handle.name)
            handle.write(data)
        try:
            os.replace(tmp, root / name)
        finally:
            tmp.unlink(missing_ok=True)

    def send(path):
        nonlocal limit
        if not path:
            return None
        data = _read(Path(path), limit)
        limit -= len(data)
        ref = hashlib.sha256(data).hexdigest()
        publish(data, ref + ".jsonl")
        return ref

    entry = {"version": 1, "parent": current["proof"], "kind": kind, "train": send(train),
             "calibrate": send(calibrate), "validate": send(validate), "regression": [send(p) for p in regression]}
    publish(json.dumps(entry, sort_keys=True).encode(), MANIFEST)
    return {"staged": memory.fingerprint(entry), "parent": current["proof"]}


def _run(engine, root, payload, ticket):
    room = MAX_BYTES
    with tempfile.TemporaryDirectory() as temp:
        def snapshot(digest):
            nonlocal room
            if digest is None:
                return None
            raw = _read(root / (digest + ".jsonl"), room)
            room -= len(raw)
            require(hashlib.sha256(raw).hexdigest() == digest)
            dest = Path(temp) / digest
            dest.write_bytes(raw)
            return dest
        return install.prepare(engine, payload["kind"], snapshot(payload["validate"]),
                               snapshot(payload["train"]), snapshot(payload["calibrate"]),
                               regression=[snapshot(v) for v in payload["regression"]], ticket=ticket)


def refresh(engine):
    store = engine.store
    initial = store.get(WATCH)
    if not initial or not engine.config["learning"]["enabled"]:
        return {"skipped": "disabled"}
    now = engine.clock()
    root = Path(initial["root"])
    if not (root / MANIFEST).exists():
        return {"skipped": "waiting"}
    try:
        payload = _manifest(root)
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {"skipped": "invalid manifest"}
    token = secrets.token_hex(16)
    with store.atomic():
        install._lock(store)
        watch = store.get(WATCH)
        if watch != initial or watch.get("lease", 0) > now:
            return {"skipped": "worker changed or busy"}
        current = store.get(install.ACTIVE)
        if not current or current["proof"] != payload["parent"]:
            return {"skipped": "different incumbent"}
        stamp = memory.fingerprint([payload, store.get("rules_version", 0)])
        if watch.get("last") == stamp:
            return {"skipped": "already evaluated"}
        if store.get(install.PENDING):
            return {"skipped": "awaiting review"}
        watch.update(owner=token, lease=now+1800)
        store.put(WATCH, watch)
    try:
        result = _run(engine, root, payload, (token, payload["parent"], stamp))
        return {"outcome": "review" if result["proof"] else "refused", "study": stamp}
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, KeyError):
        with store.atomic():
            install._lock(store)
            watch = store.get(WATCH)
            if watch and watch.get("owner") == token:
                watch.update(owner=None, lease=0, last=stamp, outcome="invalid")
                store.put(WATCH, watch)
                notify.emit(engine.home, "web-retraining", {"outcome":"invalid"})
        return {"skipped": "invalid or superseded release"}


def commit(engine, ticket, current, ok):
    token, parent, stamp = ticket
    watch = engine.store.get(WATCH)
    require(watch and watch.get("owner") == token and watch["lease"] > engine.clock())
    require(current and current["proof"] == parent and not engine.store.get(install.PENDING))
    require(stamp == memory.fingerprint([_manifest(Path(watch["root"])), engine.store.get("rules_version", 0)]))
    watch.update(owner=None, lease=0, last=stamp, outcome="review" if ok else "refused")
    engine.store.put(WATCH, watch)
