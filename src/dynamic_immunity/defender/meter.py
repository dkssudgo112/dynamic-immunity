"""Atomic per-installation cost reservations. The ledger never receives prompts, keys or replies."""
from __future__ import annotations

import sqlite3
import threading
import time
import weakref
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path

from .catalog import check
from .providers import ProviderError

SCHEMA = """
CREATE TABLE IF NOT EXISTS calls(
 id INTEGER PRIMARY KEY, at INTEGER NOT NULL, profile TEXT NOT NULL, role TEXT NOT NULL,
 state TEXT NOT NULL, input INTEGER NOT NULL, output INTEGER NOT NULL, micros INTEGER NOT NULL,
 estimated INTEGER NOT NULL, latency INTEGER);
CREATE INDEX IF NOT EXISTS usage_day ON calls(at,profile);
CREATE TABLE IF NOT EXISTS health(id TEXT PRIMARY KEY, until INTEGER, state TEXT, checked INTEGER);
CREATE TABLE IF NOT EXISTS denied(day INTEGER, reason TEXT, total INTEGER, PRIMARY KEY(day, reason));
"""


def charge(price, counts):
    if "flat_usd" in price:
        cost = Decimal(str(price["flat_usd"])) * 1000000
    elif "input_per_million" in price:
        cost = sum(n * Decimal(str(price[k])) for n, k in zip(counts, ("input_per_million", "output_per_million")))
    else:
        return -1
    return int(cost.to_integral_value(rounding="ROUND_CEILING"))


class _Ledger:
    def __init__(self):
        self.lock = threading.Lock()
        self.connection = None


_registry_lock = threading.Lock()
_by_path: weakref.WeakValueDictionary[Path, _Ledger] = weakref.WeakValueDictionary()


def _ledger(store, path):
    """Serialize local connections, including creation of a new usage database."""
    with _registry_lock:
        if path is not None:
            return _by_path.setdefault(path.absolute(), _Ledger())
        if store is None:
            return _Ledger()
        # The dashboard and worker construct separate meters for the same in-memory home.
        if not hasattr(store, "_ai_ledger"):
            store._ai_ledger = _Ledger()
        return store._ai_ledger


class Meter:
    def __init__(self, store=None):
        path = getattr(store, "path", ":memory:")
        self.path = None if path == ":memory:" else Path(str(path) + ".ai")
        self._ledger = _ledger(store, self.path)

    @contextmanager
    def transaction(self):
        with self._ledger.lock:
            db = None
            try:
                if self.path:
                    check(not self.path.is_symlink(), "invalid AI usage database")
                    db = sqlite3.connect(self.path, timeout=5)
                else:
                    if self._ledger.connection is None:
                        self._ledger.connection = sqlite3.connect(":memory:", check_same_thread=False)
                        weakref.finalize(self._ledger, self._ledger.connection.close)
                    db = self._ledger.connection
                with db:
                    # Cross-process exclusion must cover schema creation too. An executescript()
                    # on an already open transaction would implicitly commit another caller's work.
                    db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
                    yield db
            except sqlite3.Error:
                raise ProviderError("cannot account for AI usage") from None
            finally:
                if self.path and db is not None:
                    db.close()

    def health(self, key):
        if self._ledger.connection is None and (not self.path or not self.path.exists()):
            return {}
        with self.transaction() as db:
            row = db.execute("SELECT until,state,checked FROM health WHERE id=?", (key,)).fetchone()
        return dict(zip(("until", "state", "checked"), row)) if row else {}

    def mark(self, key, state, seconds=0):
        now = int(time.time())
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO health VALUES(?,?,?,?)", (key, now + seconds, state, now))

    @staticmethod
    def _denied(db, day, reason):
        db.execute("INSERT INTO denied VALUES(?,?,1) ON CONFLICT(day,reason) DO UPDATE SET total=total+1",
                   (day, reason))

    def deny(self, reason):
        with self.transaction() as db:
            self._denied(db, int(time.time()) // 86400, reason)
        raise ProviderError("AI gateway refused: " + reason)

    def used(self, limits, name=None):
        """How much of a day's limits is gone, from 0 to 1 and beyond, by whichever is closest to its end."""
        if not limits or self._ledger.connection is None and (not self.path or not self.path.exists()):
            return 0.0
        query, args = "SELECT count(*),coalesce(sum(input+output),0),coalesce(sum(max(micros,0)),0) FROM calls WHERE at>=?", [int(time.time()) // 86400 * 86400]
        if name:
            query += " AND profile=?"
            args.append(name)
        with self.transaction() as db:
            calls, tokens, micros = db.execute(query, args).fetchone()
        spent = {"daily_calls": calls, "daily_tokens": tokens, "daily_usd": micros / 1000000}
        return max((spent[key] / float(limits[key]) if float(limits[key]) > 0 else 1.0 for key in spent if key in limits), default=0.0)

    def reserve(self, name, role, counts, micros, global_limits, local_limits):
        now = int(time.time())
        day = now // 86400
        reason = ""
        with self.transaction() as db:
            db.execute("DELETE FROM calls WHERE at<?", ((day-89)*86400,))
            db.execute("DELETE FROM denied WHERE day<?", (day-89,))
            db.execute("DELETE FROM health WHERE checked<?", ((day-89)*86400,))
            for alias, limits in ((None, global_limits), (name, local_limits)):
                if not limits:
                    continue
                query = ("SELECT count(*),coalesce(sum(input+output),0),coalesce(sum(max(micros,0)),0),"
                         "count(case when micros<0 then 1 end) FROM calls WHERE at>=?")
                args = [day * 86400]
                if alias:
                    query += " AND profile=?"
                    args.append(alias)
                runs, tokens, cost, unknown = db.execute(query, args).fetchone()
                if runs >= limits.get("daily_calls", 2**60):
                    reason = "daily_calls"
                elif tokens + sum(counts) > limits.get("daily_tokens", 2**60):
                    reason = "daily_tokens"
                elif "daily_usd" in limits:
                    if micros < 0 or unknown:
                        reason = "price_required"
                    elif cost + micros > Decimal(str(limits["daily_usd"])) * 1000000:
                        reason = "daily_usd"
                if reason:
                    break
            if reason:
                self._denied(db, day, reason)
            else:
                return db.execute("INSERT INTO calls(at,profile,role,state,input,output,micros,estimated) "
                                  "VALUES(?,?,?,'reserved',?,?,?,1)", (now, name, role, *counts, micros)).lastrowid
        raise ProviderError("AI gateway refused: " + reason)

    def finish(self, ticket, state, elapsed, counts=None, micros=None):
        with self.transaction() as db:
            if counts is not None:
                db.execute("UPDATE calls SET input=?,output=?,micros=?,estimated=0 WHERE id=?",
                           (*counts, micros, ticket))
            db.execute("UPDATE calls SET state=?,latency=? WHERE id=?", (state, int(1000*elapsed), ticket))

    def usage(self, days=1):
        check(type(days) is int and 1 <= days <= 90, "choose 1 to 90 days")
        start = int(time.time())//86400-days+1
        groups = []
        if self.path and not self.path.exists():
            return {"days": days, "groups": [], "denied": {}, "calls": 0, "input": 0, "output": 0,
                    "estimated_calls": 0, "unpriced_calls": 0, "cost_usd": 0}
        columns = ("day_utc", "profile", "role", "state", "calls", "input", "output", "estimated_calls",
                   "unpriced_calls", "cost_usd", "mean_ms")
        with self.transaction() as db:
            for row in db.execute(
                "SELECT date(at,'unixepoch'),profile,role,state,count(*),sum(input),sum(output),sum(estimated),"
                "sum(micros<0),sum(max(micros,0))/1000000.0,round(avg(latency)) FROM calls WHERE at>=? "
                "GROUP BY 1,2,3,4 ORDER BY 1 DESC,2,3,4", (start*86400,)):
                groups.append(dict(zip(columns, row)))
            denied = dict(db.execute("SELECT reason,sum(total) FROM denied WHERE day>=? GROUP BY reason", (start,)))
        return {"days": days, "groups": groups, "denied": denied,
                **{k: sum(r[k] for r in groups) for k in ("calls", "input", "output", "estimated_calls",
                                                            "unpriced_calls", "cost_usd")}}
