"""Refresh only the short-lived access rows provisioned for direct SQL clients. No DDL or business SQL here."""
from __future__ import annotations

import os
import secrets
import time
from contextlib import closing, suppress
from pathlib import Path

from ..onboarding import databases, sources, sql_views
from . import service
from .managed_client import Client
from .model import HEX, Refused, digest, require


def _value(cursor, sql, values=None):
    cursor.execute(sql, values)
    row, = cursor.fetchall()
    value, = row
    return value


def _token():
    return secrets.randbelow(2**62 - 1) + 1


class Writer:
    """A dedicated DB session. Releasing its lock invalidates even a reader's old transaction snapshot."""

    def __init__(self, root, cfg, reviewed):
        self.root = Path(root).resolve(strict=True)
        self.cfg = cfg
        self.pg = sql_views.validate(cfg)
        require(HEX.fullmatch(reviewed) and reviewed == digest(cfg), "review the exact database worker settings")
        self.plan = reviewed
        self.leader = 2**62 + int(self.plan[:15], 16)
        self.relation = sql_views.qualified(cfg, sql_views.window_table(cfg))
        self.actors = [entry["actor"] for entry in cfg["rules"]["accounts"]]
        self.write = bool(cfg["rules"]["update"])
        self.client = Client(self.root, cfg["client"])
        self.db, self.current, self.backend, self.high = None, {}, None, 0
        self.expires = 0
        self.applied = None

    def _lock(self, cur, token, *, release=False):
        if self.pg:
            sql = "SELECT pg_catalog.pg_advisory_unlock(%s)" if release else \
                  "SELECT pg_catalog.pg_try_advisory_lock(%s)"
            result = _value(cur, sql, (token,))
        else:
            sql = "SELECT RELEASE_LOCK(%s)" if release else "SELECT GET_LOCK(%s, 0)"
            result = _value(cur, sql, ("di-window-" + str(token),))
        require(result == 1, "database worker session lock unavailable")

    def _open(self):
        worker, db = self.cfg["rules"]["worker"], self.cfg["database"]
        require(os.environ.get(worker["username_env"]) == worker["login"])
        connection = dict(db, catalog=db["database"], username_env=worker["username_env"], key_env=worker["key_env"])
        self.db = databases._connect(self.root, connection, application=True)
        with closing(self.db.cursor()) as cur:
            if self.pg:
                cur.execute("SET search_path = pg_catalog")
                cur.execute("SET statement_timeout = 2000")
                cur.execute("SET lock_timeout = 800")
                self.backend = _value(cur, "SELECT pg_backend_pid()")
                require(_value(cur, "SELECT session_user") == worker["login"])
                require(_value(cur, "SELECT current_database()") == db["database"])
            else:
                cur.execute("SET SESSION innodb_lock_wait_timeout = 1")
                cur.execute("SET SESSION lock_wait_timeout = 2")
                cur.execute("SET SESSION time_zone = '+00:00'")
                require(_value(cur, "SELECT CURRENT_USER()") == worker["login"] + "@" + worker["host"])
                require(_value(cur, "SELECT DATABASE()") == db["database"])
                self.backend = _value(cur, "SELECT CONNECTION_ID()")
                # A configured alias to NOW() cannot safely enforce expiry. Probe only our own session.
                cur.execute("SET SESSION timestamp = 1")
                require(_value(cur, "SELECT UNIX_TIMESTAMP(SYSDATE(6))") > 2)
                cur.execute("SET SESSION timestamp = 0")
            self._lock(cur, self.leader)
            cur.execute(f"SELECT slot_id FROM {self.relation} ORDER BY slot_id")
            require(cur.fetchall() == [(n,) for n in range(1, len(self.actors)+1)])
        self.db.commit()

    def _apply(self, window):
        start, end = window["from_ms"], window["until_ms"]
        revision, levels = window["revision"], window["levels"]
        require(revision >= self.high and 0 < end - start <= 5000)
        require(len(levels) == len(self.actors) and all(type(level) is int and
                0 <= level <= (2 if self.write else 1) for level in levels))
        # A single shared token would invalidate unrelated clients' repeatable-read snapshots.
        # A changed, expired or withdrawn permission must never regain its previous lock.
        next_locks, rows = {}, []
        previous = {token for _, token in self.current.values()}
        with closing(self.db.cursor()) as cur:
            for slot, level in enumerate(levels, start=1):
                token = 0
                if level:
                    old = self.current.get(slot)
                    if old and old[0] == level and revision == self.high and start < self.expires:
                        token = old[1]
                    else:
                        token = _token()
                        require(token not in previous and all(token != item[1] for item in next_locks.values()))
                        self._lock(cur, token)
                    next_locks[slot] = level, token
                rows.append((self.backend, token, start, end, revision, level, slot))
            cur.executemany(f"UPDATE {self.relation} SET worker_id=%s, lock_token=%s, from_ms=%s, "
                            "until_ms=%s, policy_version=%s, level_code=%s WHERE slot_id=%s", rows)
            cur.execute(f"SELECT {sql_views.STATE_COLUMNS}, slot_id FROM {self.relation} ORDER BY slot_id")
            require(cur.fetchall() == rows)
            db_time = _value(cur, "SELECT EXTRACT(EPOCH FROM pg_catalog.clock_timestamp()) * 1000" if self.pg
                             else "SELECT UNIX_TIMESTAMP(SYSDATE(6)) * 1000")
            require(start <= db_time < end and abs(float(db_time) - time.time()*1000) < 500, "check DB clock")
        self.db.commit()
        retired = previous - {token for _, token in next_locks.values()}
        if retired:
            with closing(self.db.cursor()) as cur:
                for token in retired:
                    self._lock(cur, token, release=True)
            self.db.commit()
        require(start <= time.time() * 1000 < end)
        self.current, self.high, self.expires = next_locks, revision, end
        return {"stage": "published", "revision": revision, "until_ms": end, "profiles": len(levels),
                "hidden": levels.count(0), "read_only": levels.count(1), "editable": levels.count(2)}

    def tick(self):
        try:
            require(self.plan == digest(self.cfg))
            if self.db is None:
                self._open()
            window = self.client.sql_window(self.cfg["member"], self.actors, self.write, self.plan, self.applied)
            report = self._apply(window)
            self.applied = window["request"]
            return report
        except Exception:  # noqa: BLE001 - close on any driver error and suppress private SQL, credentials and actors
            self.close()
            return {"stage": "unavailable", "profiles": len(self.actors)}

    def close(self):
        db, self.db, self.current = self.db, None, {}
        self.applied = None
        if db is not None:
            # No driver details on shutdown. Expiry covers an incomplete disconnect.
            with suppress(Exception):
                db.close()


def serve(path, reviewed, interval, emit):
    require(.25 <= interval <= 2)
    cfg = service.read(path)
    writer = Writer(path.parent, cfg, reviewed)
    files = [path] + [sources.local(path.parent, cfg["client"][k]) for k in ("cert", "key", "ca")]
    files.append(sources.local(path.parent, cfg["database"]["ca"]))

    def bindings():
        return [(p.stat().st_ino, p.stat().st_ctime_ns, p.stat().st_size) for p in files]

    pinned = bindings()
    last = None
    try:
        while True:
            if bindings() != pinned or digest(service.read(path)) != reviewed:
                raise Refused("restart and verify after a database configuration or certificate change")
            report = writer.tick()
            state = {k: v for k, v in report.items() if k != "until_ms"}
            if state != last:
                emit(report)
                last = state
            time.sleep(interval)
    except KeyboardInterrupt:
        return {"stage": "stopped"}
    finally:
        writer.close()
