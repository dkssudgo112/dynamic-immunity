"""Local, replay-only evidence for a single operator-selected tenant.

Commit a whole batch and its optional adjudications in one transaction. Keep observation
context only for the next six windows. No model credentials, Internet access or policy database.
"""

from __future__ import annotations

from collections import defaultdict, deque
from contextlib import closing
import hashlib
import heapq
from itertools import groupby
import json
import os
from pathlib import Path
import sqlite3

from . import flow_aggregate
from . import flow_review as flow
from .flow_timeline import CONTEXT, FirstHit, PeerHistory, rule
from .model import HEX, parse, require

PROFILE = "1f7d196ac5ab4678f84efe7a378e08ec5826e28dae835a6c6169a42ac3498c13"
VERSION = "1/" + flow.TRIAL_SHA256 + "/" + PROFILE
ARMS = flow.ARMS + ("peer_control", "timeline")
RETENTION = 90 * 86400 // flow.SPAN
LIMIT = 1_000_000
APP_ID = 0x4449464A


def classifier():
    initial = flow.study()
    with Path(__file__).with_name("flow_context.json").open("rb") as f:
        raw = f.read(65537)
    require(len(raw) <= 65536 and hashlib.sha256(raw.strip()).hexdigest() == PROFILE)
    data = parse(raw)
    require(data["fields"] == list(CONTEXT))
    additions = [(rule(p["code"]), p["cut"]) for p in data["extras"]]

    def compare(x):
        base = initial(x[: len(flow.FIELDS)])
        simple = base[-1] or x[19] * 1000 + x[30] > data["control"]
        research = base[-1] or any(method(x) > threshold for method, threshold in additions)
        return (*base, simple, research)

    return compare


def _connect(folder):
    if folder is None:
        return sqlite3.connect(":memory:", isolation_level=None)
    directory = Path(folder)
    require(not directory.is_symlink())
    directory.mkdir(mode=0o700, exist_ok=True, parents=True)
    require(directory.is_dir())
    if os.name == "posix":
        require(directory.stat().st_uid == os.getuid() and not directory.stat().st_mode & 0o077)
    name = "flow-reviews.sqlite3"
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
    return sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=10, isolation_level=None)


def _begin(db):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA secure_delete=ON")
    db.execute("BEGIN IMMEDIATE")
    marker = db.execute("PRAGMA application_id").fetchone()[0]
    if not marker:
        require(not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone())
        db.execute(f"PRAGMA application_id={APP_ID}")
        db.execute("CREATE TABLE version(profile TEXT NOT NULL)")
        db.execute("INSERT INTO version VALUES (?)", (VERSION,))
        db.execute(
            "CREATE TABLE facts(w INTEGER,src TEXT,flags INTEGER NOT NULL,label TEXT,"
            "PRIMARY KEY(w,src)) WITHOUT ROWID"
        )
        db.execute(
            "CREATE TABLE recent(w INTEGER,src TEXT,n INTEGER,peers TEXT,x BLOB,PRIMARY KEY(w,src)) WITHOUT ROWID"
        )
    else:
        require(marker == APP_ID and db.execute("SELECT profile FROM version").fetchall() == [(VERSION,)])


def _restore(db, last):
    recent = deque()
    peer = PeerHistory()
    rows = db.execute("SELECT w,src,n,peers,x FROM recent ORDER BY w,src")
    total = 0
    for w, items in groupby(rows, key=lambda r: r[0]):
        require(last is not None and last - flow.HISTORY < w <= last)
        groups = {}
        batch = {}
        size = 0
        for _, src, n, encoded, vector in items:
            require(HEX.fullmatch(src) and 0 < n <= flow.MAX_ROWS)
            peers = json.loads(encoded)
            require(type(peers) is list and 0 < len(peers) <= n and all(HEX.fullmatch(v) for v in peers))
            require(type(vector) is bytes and len(vector) == len(flow.FIELDS))
            groups[src] = (n, set(peers))
            batch[src] = tuple(vector)
            size += len(peers)
            total += len(peers)
            require(total <= flow.MAX_HISTORY)
        peer.extend(w, batch)
        recent.append((w, groups, size))
    require((last is None and not recent) or (recent and recent[-1][0] == last))
    return recent, peer


def _ingest(db, path, now, method):
    last = db.execute("SELECT max(w) FROM facts").fetchone()[0]
    recent, peer = _restore(db, last)
    groups = groupby(flow.read_rows(path, now, weighted=True), key=lambda r: r[0] // flow.SPAN)
    metadata = {}
    n = 0
    first = None
    for w, vectors in flow_aggregate.windows(groups, recent):
        if first is None:
            first = w
        require(w - first < RETENTION)
        extended = peer.extend(w, vectors)

        def decisions():
            for src, values in extended.items():
                flags = method(values)
                require(len(flags) == len(ARMS) and all(type(v) is bool for v in flags))
                yield w, src, sum(1 << i for i, flag in enumerate(flags) if flag)

        db.executemany("INSERT INTO facts(w,src,flags) VALUES (?,?,?)", decisions())
        n += len(vectors)
        require(n <= LIMIT)
        metadata[w] = vectors
        metadata = {t: x for t, x in metadata.items() if t > w - flow.HISTORY}
        last = w
    require(n > 0)
    # Retention is measured from the latest imported window, not wall-clock time.
    removed = db.execute("DELETE FROM facts WHERE w<=?", (last - RETENTION,)).rowcount
    require(db.execute("SELECT count(*) FROM facts").fetchone()[0] <= LIMIT)
    db.execute("DELETE FROM recent WHERE w<=?", (last - flow.HISTORY,))
    for w, snap, _ in recent:
        if w not in metadata:
            continue
        db.executemany(
            "INSERT INTO recent VALUES (?,?,?,?,?)",
            (
                (w, a, count, json.dumps(sorted(peers)), bytes(metadata[w][a]))
                for a, (count, peers) in snap.items()
            ),
        )
    return n, removed


def _judge(db, labels):
    changed = 0
    for (w, src), value in flow._labels(labels).items():
        require(w < 2**62)
        row = db.execute("SELECT label FROM facts WHERE w=? AND src=?", (w, src)).fetchone()
        require(row and row[0] in (None, value))
        if row[0] is None:
            db.execute("UPDATE facts SET label=? WHERE w=? AND src=?", (value, w, src))
            changed += 1
    return changed


def _summary(db, sample, refs):
    hits = {k: FirstHit() for k in ARMS}
    counts = {
        k: dict(
            reviews=0,
            tp=0,
            fp=0,
            fn=0,
            tn=0,
            unknown_reviews=0,
            cards=0,
            marked_at_open=0,
            additional_hits=0,
            additional_false=0,
            lost_hits=0,
        )
        for k in ARMS
    }
    expires = defaultdict(dict)
    totals = defaultdict(int)
    windows = set()
    selected = []
    cases = []
    flagged = 0
    for w, src, mask, y in db.execute("SELECT w,src,flags,label FROM facts ORDER BY w,src"):
        require(HEX.fullmatch(src) and 0 <= mask < (1 << len(ARMS)) and y in ("normal", "incident", None))
        windows.add(w)
        totals[y] += 1
        if sample and y is None:
            # Independent of every score. Do not expose model decisions in the blind sample.
            order = int.from_bytes(hashlib.sha256(f"{src}/{w}".encode("ascii")).digest(), "big")
            item = (-order, w, src)
            if len(selected) < sample:
                heapq.heappush(selected, item)
            else:
                heapq.heappushpop(selected, item)
        old = bool(mask & 1 << ARMS.index("combined"))
        for i, key in enumerate(ARMS):
            taken = bool(mask & 1 << i)
            hits[key].observe(w, src, y, taken)
            c = counts[key]
            if y == "incident":
                c["tp" if taken else "fn"] += 1
                c["additional_hits"] += int(taken and not old)
                c["lost_hits"] += int(old and not taken)
            elif y == "normal":
                c["fp" if taken else "tn"] += 1
                c["additional_false"] += int(taken and not old)
            if not taken:
                continue
            c["reviews"] += 1
            c["unknown_reviews"] += int(y is None)
            if expires[key].get(src, -1) <= w:
                c["cards"] += 1
                c["marked_at_open"] += int(y == "incident")
                expires[key][src] = w + flow.CARD_WINDOWS
        if mask:
            flagged += 1
            if refs and len(cases) < flow.MAX_REFERENCES:
                cases.append(dict(window=w, source=src, flags=[k for i, k in enumerate(ARMS) if mask & (1 << i)]))
    require(windows)
    for k in ARMS:
        counts[k].update(hits[k].report())
    result = dict(
        first_window=min(windows),
        last_window=max(windows),
        windows=len(windows),
        empty_or_missing=max(windows) - min(windows) + 1 - len(windows),
        source_windows=sum(totals.values()),
        unknown=totals[None],
        positive=totals["incident"],
        normal=totals["normal"],
        arms=counts,
    )
    if sample:
        result["sample"] = [dict(window=w, source=src) for _, w, src in sorted(selected, reverse=True)]
    if refs:
        result.update(references=cases, truncated=flagged > len(cases))
    return result


def review(path, now, *, folder=None, labels=None, references=False, sample=0):
    require(type(sample) is int and 0 <= sample <= flow.MAX_REFERENCES and not (references and sample))
    require(path is not None or (folder is not None and (Path(folder) / "flow-reviews.sqlite3").is_file()))
    method = classifier()
    with closing(_connect(folder)) as db:
        _begin(db)
        added, expired = _ingest(db, path, now, method) if path is not None else (0, 0)
        changed = _judge(db, labels)
        result = _summary(db, sample, references)
        db.commit()
    return dict(
        result,
        profile=PROFILE,
        persistent=folder is not None,
        mode="offline_timeline",
        timeline_evidence="failed_external_transfer",
        baseline="combined",
        policy_changed=False,
        added=added,
        expired=expired,
        new_verdicts=changed,
    )
