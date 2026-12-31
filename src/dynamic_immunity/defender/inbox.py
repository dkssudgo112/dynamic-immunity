"""The defender's inbox and timers.

The defender is not a process that thinks continuously. It is a series of
short runs, each started by one event: an incident to look at, a timer that
came due, a person's answer to an approval request. Every source writes to one
durable inbox and a single worker reads it, so two runs never work on the same
incident at once and a crash loses nothing.

A timer never starts a run directly. When it is due it puts an event in the
inbox like every other source.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable

from ..store import Store

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS inbox (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT UNIQUE, kind TEXT NOT NULL, "
    "payload TEXT NOT NULL DEFAULT '{}', ts REAL NOT NULL, state TEXT NOT NULL DEFAULT 'pending', "
    "attempts INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '', done_at REAL NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS inbox_state ON inbox (state, id)",
    "CREATE TABLE IF NOT EXISTS timers (name TEXT PRIMARY KEY, every REAL NOT NULL DEFAULT 0, next_at REAL NOT NULL, "
    "kind TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}')",
)
MAX_ATTEMPTS = 3
LOCK_STALE = 90.0


class Inbox:
    def __init__(self, store: Store, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.clock = clock
        for statement in SCHEMA:
            store._run(statement)

    # ── events ────────────────────────────────────────────
    def put(self, kind: str, payload: dict[str, Any] | None = None, source: str = "") -> bool:
        """Add an event. ``source`` de-duplicates: the same source id is only ever accepted once."""
        source = source or f"{kind}:{self.clock():.6f}:{os.urandom(3).hex()}"
        cursor = self.store._run(
            "INSERT OR IGNORE INTO inbox (source, kind, payload, ts) VALUES (?, ?, ?, ?)",
            (source, kind, json.dumps(payload or {}), self.clock()),
        )
        return cursor.rowcount > 0

    def claim(self, owner: str | None = None, *, hold: str = "") -> dict[str, Any] | None:
        """The next event. One of the kind ``hold`` stays where it is."""
        rows = self.store._all("SELECT * FROM inbox WHERE state = 'pending' AND kind != ? ORDER BY "
                               "CASE kind WHEN 'approval' THEN 0 WHEN 'feed' THEN 1 WHEN 'review-question' THEN 2 "
                               "WHEN 'repair' THEN 4 WHEN 'advisory' THEN 5 ELSE 3 END, "      # whoever attacks now comes first
                               "id LIMIT 1", (hold,))
        if not rows:
            return None
        row = dict(rows[0])
        where, params = "", [row["id"], row["attempts"]]
        if owner is not None:
            lease = self.store.get("defender_worker", {})
            if lease.get("owner") != owner:
                return None
            where = " AND EXISTS (SELECT 1 FROM kv WHERE key='defender_worker' AND value=?)"
            params.append(json.dumps(lease))
        if not self.store._run("UPDATE inbox SET state='running', attempts=attempts+1 "
                               "WHERE id=? AND state='pending' AND attempts=?" + where, params).rowcount:
            return None
        try:
            row["payload"] = json.loads(row["payload"])
            if not isinstance(row["payload"], dict):
                raise ValueError
        except (ValueError, RecursionError):
            self.store._run("UPDATE inbox SET state='failed',result='invalid payload',done_at=? "
                            "WHERE id=? AND state='running' AND attempts=?",
                            (self.clock(), row["id"], row["attempts"] + 1))
            return None
        row["attempts"] += 1
        return row

    def done(self, event_id: int, result: Any = None, *, attempt: int | None = None) -> bool:
        # An old process can finish after another owner has recovered this row.
        return bool(self.store._run(
            "UPDATE inbox SET state='done',result=?,done_at=? WHERE id=? AND state='running' "
            "AND (? IS NULL OR attempts=?)",
            (json.dumps(result, default=str)[:4000], self.clock(), event_id, attempt, attempt)).rowcount)

    def fail(self, event_id: int, error: str, attempts: int) -> None:
        state = "pending" if attempts < MAX_ATTEMPTS else "failed"
        self.store._run("UPDATE inbox SET state=?,result=? WHERE id=? AND state='running' AND attempts=?",
                        (state, error[:1000], event_id, attempts))

    def recover(self) -> int:
        """Return events a crashed worker left in 'running' to the queue."""
        self.store._run("UPDATE inbox SET state='failed',result='worker interrupted repeatedly',done_at=? "
                        "WHERE state='running' AND attempts>=?", (self.clock(), MAX_ATTEMPTS))
        return self.store._run("UPDATE inbox SET state='pending' WHERE state='running'").rowcount

    def counts(self) -> dict[str, int]:
        rows = self.store._all("SELECT state, COUNT(*) AS n FROM inbox GROUP BY state")
        return {r["state"]: r["n"] for r in rows}

    def health(self) -> dict[str, Any]:
        now = self.clock()
        worker = self.store.get("defender_worker", {})
        oldest = self.store._all("SELECT MIN(ts) AS ts FROM inbox WHERE state='pending'")[0]["ts"]
        age = now - worker["ts"] if worker else None
        return {"lease": "idle" if age is None else "stale" if abs(age) >= LOCK_STALE else "held",
                "heartbeat_age_seconds": age,
                "oldest_pending_seconds": max(now - oldest, 0) if oldest is not None else None}

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.store._all("SELECT id, kind, state, ts, done_at, result FROM inbox ORDER BY id DESC LIMIT ?",
                               (limit,))
        return [dict(r) for r in rows]

    def trim(self, keep: int = 2000) -> None:
        self.store._run("DELETE FROM inbox WHERE state IN ('done', 'failed') AND id <= "
                        "(SELECT MAX(id) FROM inbox) - ?", (keep,))

    # ── timers ────────────────────────────────────────────
    def schedule(self, name: str, kind: str, every: float, payload: dict[str, Any] | None = None,
                 first_in: float | None = None) -> None:
        """A recurring timer. Calling it again keeps the existing next run and updates the interval."""
        rows = self.store._all("SELECT next_at FROM timers WHERE name = ?", (name,))
        next_at = rows[0]["next_at"] if rows else self.clock() + (every if first_in is None else first_in)
        self.store._run(
            "INSERT INTO timers (name, every, next_at, kind, payload) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET every = excluded.every, kind = excluded.kind, payload = excluded.payload",
            (name, every, next_at, kind, json.dumps(payload or {})),
        )

    def follow_up(self, name: str, kind: str, in_seconds: float, payload: dict[str, Any] | None = None) -> None:
        """A one-off timer, for example 'look at this incident again in ten minutes'."""
        self.store._run(
            "INSERT INTO timers (name, every, next_at, kind, payload) VALUES (?, 0, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET next_at = excluded.next_at, payload = excluded.payload",
            (name, self.clock() + in_seconds, kind, json.dumps(payload or {})),
        )

    def due(self) -> int:
        """Move every due timer into the inbox. Returns how many fired."""
        now = self.clock()
        fired = 0
        for row in self.store._all("SELECT * FROM timers WHERE next_at <= ?", (now,)):
            with self.store.atomic():
                if row["every"] > 0:
                    missed = int((now - row["next_at"]) // row["every"]) + 1
                    changed = self.store._run("UPDATE timers SET next_at=? WHERE name=? AND next_at=? AND every=?",
                                              (row["next_at"] + missed * row["every"], row["name"],
                                               row["next_at"], row["every"]))
                else:
                    changed = self.store._run("DELETE FROM timers WHERE name=? AND next_at=? AND every=0",
                                              (row["name"], row["next_at"]))
                if row["kind"] == "dream" and self.store._all(
                        "SELECT 1 FROM inbox WHERE state IN ('pending','running') AND kind='dream' LIMIT 1"):
                    continue
                if changed.rowcount and self.put(row["kind"], json.loads(row["payload"]),
                                                source=f"timer:{row['name']}:{row['next_at']}"):
                    fired += 1
        return fired

    def timers(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.store._all("SELECT name, kind, every, next_at FROM timers ORDER BY next_at")]

    # ── one worker at a time ──────────────────────────────
    def acquire(self, owner: str, *, recovering: bool = False) -> bool:
        now = self.clock()
        current = self.store.get("defender_worker")
        if current and current.get("owner") != owner and abs(now - current.get("ts", 0)) < LOCK_STALE:
            return False
        # Compare with the lease we read, including its timestamp. A worker
        # that won a simultaneous takeover cannot be overwritten.
        with self.store.atomic():
            row = self.store._run(
                "INSERT INTO kv(key,value) VALUES('defender_worker',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE kv.value=?",
                (json.dumps({"owner": owner, "ts": now}), json.dumps(current)))
            if row.rowcount and (recovering or not current or current.get("owner") != owner):
                self.recover()
            return bool(row.rowcount)

    def renew(self, owner: str) -> bool:
        current = self.store.get("defender_worker")
        if not current or current.get("owner") != owner:
            return False
        if 0 <= self.clock() - current["ts"] < LOCK_STALE / 4:
            return True
        row = self.store._run("UPDATE kv SET value=? WHERE key='defender_worker' AND value=?",
                              (json.dumps({"owner": owner, "ts": self.clock()}), json.dumps(current)))
        return bool(row.rowcount) or self.store.get("defender_worker", {}).get("owner") == owner

    @contextmanager
    def heartbeat(self, owner: str):
        """Renew during long I/O without acquiring another worker's lease."""
        stop = threading.Event()

        def beat():
            while not stop.wait(LOCK_STALE / 3):
                try:
                    self.renew(owner)
                except sqlite3.OperationalError:
                    # A busy store can recover. The foreground fences each handoff.
                    continue

        thread = threading.Thread(target=beat, name="defender-lease", daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()

    def release(self, owner: str) -> None:
        current = self.store.get("defender_worker")
        if current and current.get("owner") == owner:
            self.store._run("UPDATE kv SET value='{}' WHERE key='defender_worker' AND value=?",
                            (json.dumps(current),))
