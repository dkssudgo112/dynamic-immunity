"""SQLite store: the immune memory.

One file holds principal state, the audit trail, antibodies, the sample of
normal traffic ("self"), pinned tool definitions and advisories. SQLite is used
because agent hooks run as a new process for every tool call and still need to
share session state, and because it is in the standard library on every OS.
"""

from __future__ import annotations

import json
import random
import sqlite3
import threading
import time
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    key TEXT PRIMARY KEY,
    danger REAL NOT NULL DEFAULT 0,
    updated REAL NOT NULL DEFAULT 0,
    blocked_until REAL NOT NULL DEFAULT 0,
    offenses INTEGER NOT NULL DEFAULT 0,
    labels TEXT NOT NULL DEFAULT '{}',
    first_seen REAL NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    incident TEXT NOT NULL DEFAULT '',
    incident_ts REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    surface TEXT NOT NULL,
    opened REAL NOT NULL,
    updated REAL NOT NULL,
    events INTEGER NOT NULL DEFAULT 0,
    danger REAL NOT NULL DEFAULT 0,
    stage TEXT NOT NULL DEFAULT 'normal',
    rules TEXT NOT NULL DEFAULT '[]',
    reviewed_events INTEGER NOT NULL DEFAULT 0,
    reviewed REAL NOT NULL DEFAULT 0,
    verdict TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    actions TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS incidents_updated ON incidents (updated);
CREATE TABLE IF NOT EXISTS case_opinions (
    incident TEXT NOT NULL, surface TEXT NOT NULL, family TEXT NOT NULL,
    actor TEXT NOT NULL, events INTEGER NOT NULL, evidence TEXT NOT NULL,
    prediction TEXT NOT NULL, confidence REAL NOT NULL, sampled INTEGER NOT NULL,
    created REAL NOT NULL, proof TEXT NOT NULL, human TEXT NOT NULL DEFAULT '', decided REAL,
    PRIMARY KEY (incident, events)
);
CREATE INDEX IF NOT EXISTS case_opinions_time ON case_opinions (created);
CREATE TABLE IF NOT EXISTS case_protected (
    event TEXT PRIMARY KEY, reviewed REAL NOT NULL, payload_digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    surface TEXT NOT NULL,
    kind TEXT NOT NULL,
    principal TEXT NOT NULL,
    action TEXT NOT NULL,
    danger REAL NOT NULL DEFAULT 0,
    rules TEXT NOT NULL DEFAULT '[]',
    stage TEXT NOT NULL DEFAULT 'normal',
    payload TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT '',
    flagged INTEGER NOT NULL DEFAULT 0,
    drill INTEGER NOT NULL DEFAULT 0,
    incident TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_flagged ON events (flagged, ts);
CREATE TABLE IF NOT EXISTS recent_requests (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    principal TEXT NOT NULL,
    surface TEXT NOT NULL,
    action TEXT NOT NULL,
    danger REAL NOT NULL DEFAULT 0,
    rules TEXT NOT NULL DEFAULT '[]',
    payload TEXT NOT NULL,
    ref TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS recent_requests_principal ON recent_requests (principal, ts);
CREATE TABLE IF NOT EXISTS antibodies (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    retirement TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL,
    surface TEXT NOT NULL,
    rule TEXT NOT NULL,
    signature TEXT NOT NULL,
    created REAL NOT NULL,
    updated REAL NOT NULL,
    expires REAL NOT NULL DEFAULT 0,
    observe_started REAL NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    hostile_matches INTEGER NOT NULL DEFAULT 0,
    benign_matches INTEGER NOT NULL DEFAULT 0,
    evidence TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS antibodies_signature ON antibodies (signature);
CREATE TABLE IF NOT EXISTS corpus (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    surface TEXT NOT NULL,
    payload TEXT NOT NULL,
    principal TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL DEFAULT '',
    vouched INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS corpus_seen (
    surface TEXT NOT NULL,
    win INTEGER NOT NULL,
    seen INTEGER NOT NULL,
    PRIMARY KEY (surface, win)
);
CREATE TABLE IF NOT EXISTS pins (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    digest TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    updated REAL NOT NULL,
    definition TEXT NOT NULL,
    pending_digest TEXT NOT NULL DEFAULT '',
    pending_definition TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (server, tool)
);
CREATE TABLE IF NOT EXISTS advisories (
    id TEXT NOT NULL,
    package TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    version TEXT NOT NULL,
    fixed TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    ts REAL NOT NULL,
    PRIMARY KEY (id, package, version)
);
CREATE TABLE IF NOT EXISTS keeps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    surface TEXT NOT NULL,
    example TEXT NOT NULL,
    source TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL,
    UNIQUE (surface, example)
);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS owner_answers (
    page TEXT NOT NULL, field TEXT NOT NULL, who TEXT NOT NULL, value TEXT NOT NULL, n INTEGER NOT NULL, seen REAL NOT NULL,
    PRIMARY KEY (page, field, who, value)
);
CREATE TABLE IF NOT EXISTS owner_asked (
    target TEXT NOT NULL, field TEXT NOT NULL, who TEXT NOT NULL, value TEXT NOT NULL, seen REAL NOT NULL,
    PRIMARY KEY (target, field, who)
);
CREATE TABLE IF NOT EXISTS weak_spots (
    id TEXT PRIMARY KEY, page TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL,
    created REAL NOT NULL, updated REAL NOT NULL, record TEXT NOT NULL,
    UNIQUE (page, kind)
);
CREATE TABLE IF NOT EXISTS defense_outcomes (
    identity TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    verdict TEXT NOT NULL,
    seconds REAL,
    family TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS outcome_time ON defense_outcomes(ts);
CREATE INDEX IF NOT EXISTS outcome_source_time ON defense_outcomes(source, ts);
CREATE INDEX IF NOT EXISTS outcome_evidence ON defense_outcomes(source, kind, verdict, ts);
-- Read model. Links are meaningful only inside one partition.
CREATE TABLE IF NOT EXISTS knowledge_nodes (
    id TEXT PRIMARY KEY, scope TEXT NOT NULL, kind TEXT NOT NULL,
    status TEXT NOT NULL, first_seen REAL NOT NULL, updated REAL NOT NULL,
    expires REAL NOT NULL, details TEXT NOT NULL,
    UNIQUE(scope,id)
);
CREATE INDEX IF NOT EXISTS knowledge_recent ON knowledge_nodes(updated DESC,id);
CREATE INDEX IF NOT EXISTS knowledge_type ON knowledge_nodes(scope,kind,updated DESC);
CREATE INDEX IF NOT EXISTS knowledge_expiry ON knowledge_nodes(expires);
CREATE TABLE IF NOT EXISTS knowledge_edges (
    scope TEXT NOT NULL, src TEXT NOT NULL, relation TEXT NOT NULL, dst TEXT NOT NULL,
    updated REAL NOT NULL, expires REAL NOT NULL,
    PRIMARY KEY(scope,src,relation,dst),
    CHECK(src<>dst),
    FOREIGN KEY(scope,src) REFERENCES knowledge_nodes(scope,id) ON DELETE CASCADE,
    FOREIGN KEY(scope,dst) REFERENCES knowledge_nodes(scope,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS knowledge_reverse ON knowledge_edges(scope,dst,relation,src);
CREATE INDEX IF NOT EXISTS knowledge_edge_expiry ON knowledge_edges(expires);
CREATE TABLE IF NOT EXISTS memory_sources (
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    revision INTEGER NOT NULL,
    checked REAL NOT NULL,
    last_ok REAL,
    status TEXT NOT NULL,
    cursor TEXT NOT NULL,
    PRIMARY KEY(kind, subject)
);
CREATE TABLE IF NOT EXISTS memory_journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    result TEXT NOT NULL,
    metrics TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS journal_subject ON memory_journal(kind, subject, seq);
CREATE INDEX IF NOT EXISTS journal_kind ON memory_journal(kind, seq);
CREATE INDEX IF NOT EXISTS journal_time ON memory_journal(ts);
CREATE INDEX IF NOT EXISTS journal_kind_time ON memory_journal(kind, ts);
CREATE INDEX IF NOT EXISTS journal_evidence ON memory_journal(kind, result, ts);
CREATE TABLE IF NOT EXISTS sensor_cases (
    id TEXT PRIMARY KEY, tenant TEXT NOT NULL, actor TEXT NOT NULL, ts INTEGER NOT NULL,
    fact TEXT NOT NULL, counts TEXT NOT NULL, decision TEXT, label TEXT NOT NULL DEFAULT '', reviewed_at REAL
);
CREATE INDEX IF NOT EXISTS sensor_cases_time ON sensor_cases(tenant,ts);
CREATE INDEX IF NOT EXISTS sensor_cases_review ON sensor_cases(tenant,label,ts);
CREATE TABLE IF NOT EXISTS workflow_studies (
    id TEXT PRIMARY KEY, created REAL NOT NULL, state TEXT NOT NULL, owner TEXT,
    lease REAL, samples TEXT NOT NULL, history TEXT NOT NULL, stamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS knowledge_studies (
    study TEXT PRIMARY KEY REFERENCES workflow_studies(id) ON DELETE CASCADE, scope TEXT UNIQUE NOT NULL
);
CREATE TRIGGER IF NOT EXISTS knowledge_forget AFTER DELETE ON knowledge_studies BEGIN
    DELETE FROM knowledge_nodes WHERE scope=OLD.scope;
END;
CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY, group_id TEXT NOT NULL, account TEXT NOT NULL, started INTEGER NOT NULL,
    updated INTEGER NOT NULL, steps TEXT NOT NULL, goal TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS workflow_recency ON workflow_runs(updated);
CREATE INDEX IF NOT EXISTS workflow_owner ON workflow_runs(account);
CREATE TABLE IF NOT EXISTS workflow_metrics (
    group_id TEXT NOT NULL, day INTEGER NOT NULL, study TEXT NOT NULL,
    completed INTEGER NOT NULL, correct INTEGER NOT NULL, unknown INTEGER NOT NULL,
    PRIMARY KEY(group_id, day, study)
);
CREATE TABLE IF NOT EXISTS web_users (
    ref TEXT PRIMARY KEY,
    touched INTEGER NOT NULL,
    oldest INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS web_users_retention ON web_users(touched);
CREATE INDEX IF NOT EXISTS web_users_trim ON web_users(oldest);
CREATE TABLE IF NOT EXISTS web_studies (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    phase TEXT NOT NULL,
    data TEXT NOT NULL,
    digest TEXT NOT NULL,
    lease REAL,
    owner TEXT
);
CREATE TABLE IF NOT EXISTS signal_studies (
    id TEXT PRIMARY KEY,
    surface TEXT NOT NULL,
    created REAL NOT NULL,
    phase TEXT NOT NULL,
    data TEXT NOT NULL,
    digest TEXT NOT NULL,
    lease REAL,
    owner TEXT
);
CREATE INDEX IF NOT EXISTS signal_queue ON signal_studies(phase,created);
CREATE TABLE IF NOT EXISTS signal_approvals (
    surface TEXT PRIMARY KEY,
    study TEXT NOT NULL,
    feature TEXT NOT NULL UNIQUE,
    proof TEXT NOT NULL,
    approved REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS benchmark_studies (
    id TEXT PRIMARY KEY,
    surface TEXT NOT NULL,
    created REAL NOT NULL,
    basis TEXT NOT NULL,
    state TEXT NOT NULL,
    lease REAL,
    proposal TEXT,
    stamp TEXT
);
CREATE INDEX IF NOT EXISTS benchmark_queue ON benchmark_studies(state, created);
CREATE TABLE IF NOT EXISTS benchmark_measurements (
    study TEXT NOT NULL,
    corpus TEXT NOT NULL,
    measured REAL NOT NULL,
    digest TEXT NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY(study, corpus)
);
CREATE TRIGGER IF NOT EXISTS benchmark_cleanup AFTER DELETE ON benchmark_studies
BEGIN
    DELETE FROM benchmark_measurements WHERE study=OLD.id;
END;
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    created REAL NOT NULL,
    proposal TEXT NOT NULL,
    comparison TEXT NOT NULL UNIQUE,
    learner TEXT NOT NULL,
    due REAL,
    verdict TEXT NOT NULL,
    chain TEXT NOT NULL DEFAULT '',
    activated INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    withdrawn REAL
);
CREATE INDEX IF NOT EXISTS hypotheses_due ON hypotheses(due);
CREATE INDEX IF NOT EXISTS hypotheses_learner ON hypotheses(learner);
CREATE INDEX IF NOT EXISTS hypotheses_withdrawn ON hypotheses(learner) WHERE withdrawn IS NOT NULL;
CREATE INDEX IF NOT EXISTS hypotheses_created ON hypotheses(created);
CREATE TABLE IF NOT EXISTS hypothesis_checks (
    study TEXT NOT NULL,
    day INTEGER NOT NULL,
    measured REAL NOT NULL,
    evidence TEXT NOT NULL,
    stamp TEXT NOT NULL,
    PRIMARY KEY(study, day)
);
CREATE TRIGGER IF NOT EXISTS hypothesis_cleanup AFTER DELETE ON hypotheses
BEGIN
    DELETE FROM hypothesis_checks WHERE study=OLD.id;
END;
CREATE TABLE IF NOT EXISTS fleet_verdicts (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    node TEXT NOT NULL,
    record TEXT NOT NULL
);
"""


class _Connection(sqlite3.Connection):
    """A subclass only so that connections can be weakly referenced; the built-in type cannot be."""


class _ConnectionHolder:
    """The store or thread owns a handle independently of SQLite's reference cycles."""

    def __init__(self, connection: _Connection):
        self.connection = connection
        # CPython can keep a sqlite connection alive through statement-cache
        # cycles after its thread has ended. The holder itself has no cycle.
        # Never capture the holder or Store in this callback.
        weakref.finalize(self, connection.close)


class Store:
    def __init__(self, path: Path | str, *, read_only: bool = False):
        self.path = str(path)
        self._read_only = read_only
        self._local = threading.local()
        if not read_only and self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._memory: _ConnectionHolder | None = None
        self._lock = threading.RLock()
        # Track handles weakly so close() can also reach other live workers.
        self._open: weakref.WeakSet[_Connection] = weakref.WeakSet()
        if not read_only:
            with self._lock:
                self.conn.executescript(SCHEMA)
                self._migrate()
                self.conn.commit()

    def _migrate(self) -> None:
        """Bring a database written by an earlier version up to the current layout."""
        if "retirement" not in {r["name"] for r in self.conn.execute("PRAGMA table_info(antibodies)")}:
            # Historical notes may contain operator or model text. Never infer
            # permission to retry a retired rule from that text.
            self.conn.execute("ALTER TABLE antibodies ADD COLUMN retirement TEXT NOT NULL DEFAULT ''")
        if "reviewed_at" not in {r["name"] for r in self.conn.execute("PRAGMA table_info(sensor_cases)")}:
            # Existing verdicts have no defensible availability time. Never backdate them.
            self.conn.execute("ALTER TABLE sensor_cases ADD COLUMN reviewed_at REAL")
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS sensor_cases_prior_reviews ON sensor_cases "
            "(tenant,substr(fact,1,instr(fact,'.')-1),reviewed_at DESC,id DESC) WHERE reviewed_at IS NOT NULL"
        )
        columns = {row["name"] for row in self.conn.execute("PRAGMA table_info(corpus)")}
        for name in ("principal", "event"):
            if name not in columns:
                self.conn.execute(f"ALTER TABLE corpus ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
        if "vouched" not in columns:
            self.conn.execute("ALTER TABLE corpus ADD COLUMN vouched INTEGER NOT NULL DEFAULT 0")
        self.conn.execute("CREATE INDEX IF NOT EXISTS corpus_principal ON corpus (principal)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS corpus_event ON corpus (event)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS corpus_surface_ts ON corpus (surface, ts)")
        # Few clients are blocked at any time, and every process asks who they are every few seconds.
        self.conn.execute("CREATE INDEX IF NOT EXISTS principals_blocked ON principals (blocked_until) "
                          "WHERE blocked_until > 0")

    # An in-memory database exists per connection, so tests share a single one.
    @property
    def conn(self) -> sqlite3.Connection:
        if self.path == ":memory:":
            if self._memory is None:
                self._memory = _ConnectionHolder(self._connect())
            return self._memory.connection
        holder = getattr(self._local, "holder", None)
        if holder is None:
            holder = _ConnectionHolder(self._connect())
            self._local.holder = holder
        return holder.connection

    def _connect(self) -> _Connection:
        target = Path(self.path).resolve().as_uri() + "?mode=ro" if self._read_only else self.path
        conn = sqlite3.connect(target, uri=self._read_only, timeout=10, check_same_thread=False, factory=_Connection)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            if not self._read_only and self.path != ":memory:":
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.Error:
            conn.close()
            raise
        with self._lock:
            self._open.add(conn)
        return conn

    def _run(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cursor = self.conn.execute(sql, tuple(params))
            if not getattr(self._local, "batch", 0):
                self.conn.commit()
            return cursor

    @contextmanager
    def batch(self) -> Iterator[None]:
        """Write several statements with one commit.

        A decision about one request reads two records and writes two or more. Committed one by one,
        each write is a transaction of its own. What was written is committed when the block ends,
        also when it ends in an error: a statement that ran stays, as it does outside a block.

        The store's lock is held for the whole block, so no other thread of this process writes while
        the transaction is open. Take it after the engine's lock, never before it.
        """
        with self._lock:
            depth = getattr(self._local, "batch", 0)
            self._local.batch = depth + 1
            try:
                yield
            finally:
                self._local.batch = depth
                if not depth:
                    self.conn.commit()

    @contextmanager
    def atomic(self) -> Iterator[None]:
        """Keep a durable handoff and its acknowledgement together, or roll back both."""
        with self.batch():
            self.conn.execute("SAVEPOINT handoff")
            try:
                yield
            except BaseException:
                self.conn.execute("ROLLBACK TO handoff")
                raise
            finally:
                self.conn.execute("RELEASE handoff")

    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def close(self) -> None:
        """Close the connections of every thread, not only the caller's.

        A server handles requests on other threads; their connections would otherwise keep the
        database file open, which on Windows also keeps it locked.
        """
        with self._lock:
            for conn in list(self._open):
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._open = weakref.WeakSet()
            self._memory = None
            self._local = threading.local()

    # ── key/value ─────────────────────────────────────────
    def get(self, key: str, default: Any = None) -> Any:
        rows = self._all("SELECT value FROM kv WHERE key = ?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def put(self, key: str, value: Any) -> None:
        self._run("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                  (key, json.dumps(value)))

    def update(self, key: str, change: Callable[[Any], Any], default: Any = None) -> None:
        """Change a value that others write as well. Nobody does between reading it and writing it back."""
        with self.atomic():
            self._run("UPDATE kv SET value = value WHERE key = ?", (key,))
            self.put(key, change(self.get(key, default)))

    # ── principals ────────────────────────────────────────
    def principal(self, key: str) -> dict[str, Any]:
        rows = self._all("SELECT * FROM principals WHERE key = ?", (key,))
        if not rows:
            return {"key": key, "danger": 0.0, "updated": 0.0, "blocked_until": 0.0, "offenses": 0,
                    "labels": {}, "first_seen": 0.0, "hits": 0, "incident": "", "incident_ts": 0.0}
        row = dict(rows[0])
        row["labels"] = json.loads(row["labels"])
        return row

    def save_principal(self, state: dict[str, Any]) -> None:
        self._run(
            "INSERT INTO principals (key, danger, updated, blocked_until, offenses, labels, first_seen, hits, "
            "incident, incident_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET "
            "danger = excluded.danger, updated = excluded.updated, blocked_until = excluded.blocked_until, "
            "offenses = excluded.offenses, labels = excluded.labels, hits = excluded.hits, "
            "incident = excluded.incident, incident_ts = excluded.incident_ts",
            (state["key"], state["danger"], state["updated"], state["blocked_until"], state["offenses"],
             json.dumps(state["labels"]), state["first_seen"], state["hits"], state.get("incident", ""),
             state.get("incident_ts", 0.0)),
        )

    def principals(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM principals ORDER BY updated DESC LIMIT ?", (limit,))
        return [{**dict(r), "labels": json.loads(r["labels"])} for r in rows]

    def principals_noted(self, now: float, danger: float) -> list[dict[str, Any]]:
        """Every principal that may be in a stage other than normal: blocked, holding at least ``danger``,
        or held in a stage for a while. Reads through all of them."""
        rows = self._all("SELECT * FROM principals WHERE danger >= ? OR blocked_until > ? "
                         "OR instr(labels, '_hold_') > 0", (danger, now))
        return [{**dict(r), "labels": json.loads(r["labels"])} for r in rows]

    def blocked(self, now: float) -> list[dict[str, Any]]:
        """Every principal whose block has not run out."""
        rows = self._all("SELECT key, blocked_until, incident, labels FROM principals WHERE blocked_until > ?", (now,))
        return [{**dict(r), "labels": json.loads(r["labels"])} for r in rows]

    def add_hits(self, counts: dict[str, int]) -> None:
        """Add requests that were counted in memory to the stored counts."""
        with self.batch():
            for key, count in counts.items():
                self._run("UPDATE principals SET hits = hits + ? WHERE key = ?", (count, key))

    def reset_principal(self, key: str) -> bool:
        return self._run("DELETE FROM principals WHERE key = ?", (key,)).rowcount > 0

    # ── audit trail ───────────────────────────────────────
    def add_event(self, *, id: str, ts: float, surface: str, kind: str, principal: str, action: str,
                  danger: float, rules: list[str], stage: str, payload: str, flagged: bool, drill: bool,
                  incident: str = "") -> None:
        self._run(
            "INSERT OR REPLACE INTO events (id, ts, surface, kind, principal, action, danger, rules, stage, payload, "
            "flagged, drill, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (id, ts, surface, kind, principal, action, danger, json.dumps(rules), stage, payload,
             int(flagged), int(drill), incident),
        )

    def add_recent(self, *, ts: float, principal: str, surface: str, action: str, danger: float,
                   rules: list[str], payload: str, ref: str = "", keep: int = 2000) -> None:
        """Bounded recent request log used only as incident context when enabled by configuration."""
        keep = max(50, int(keep))
        self._run(
            "INSERT INTO recent_requests (ts, principal, surface, action, danger, rules, payload, ref) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, principal, surface, action, danger, json.dumps(rules), payload, ref),
        )
        self._run("DELETE FROM recent_requests WHERE seq <= (SELECT COALESCE(MAX(seq), 0) FROM recent_requests) - ?",
                  (keep,))

    def recent_requests(self, principal: str, since: float, until: float, limit: int = 15) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT * FROM recent_requests WHERE principal = ? AND ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT ?",
            (principal, since, until, max(1, int(limit))),
        )
        out: list[dict[str, Any]] = []
        for row in reversed(rows):
            data = dict(row)
            data["id"] = "recent-%s" % data["seq"]
            data["rules"] = json.loads(data["rules"])
            data["stage"] = ""
            data["kind"] = "http.request"
            out.append(data)
        return out

    def timeline(self, principal: str, limit: int = 40) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM events WHERE principal = ? AND drill = 0 ORDER BY ts DESC LIMIT ?",
                         (principal, limit))
        return [self._event_row(r) for r in reversed(rows)]

    def incident_events(self, incident: str, limit: int = 40) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM events WHERE incident = ? ORDER BY ts DESC LIMIT ?", (incident, limit))
        return [self._event_row(r) for r in reversed(rows)]

    # ── incidents: flagged events grouped per principal ───
    def touch_incident(self, *, id: str, principal: str, surface: str, ts: float, danger: float, stage: str,
                       rules: list[str]) -> None:
        rows = self._all("SELECT rules, danger FROM incidents WHERE id = ?", (id,))
        if rows:
            merged = sorted(set(json.loads(rows[0]["rules"])) | set(rules))[:40]
            self._run("UPDATE incidents SET updated = ?, events = events + 1, danger = ?, stage = ?, rules = ? "
                      "WHERE id = ?", (ts, max(danger, rows[0]["danger"]), stage, json.dumps(merged), id))
        else:
            self._run("INSERT INTO incidents (id, principal, surface, opened, updated, events, danger, stage, rules) "
                      "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)",
                      (id, principal, surface, ts, ts, danger, stage, json.dumps(sorted(set(rules)))))

    def incidents(self, limit: int = 50, pending: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM incidents"
        if pending:
            sql += " WHERE events > reviewed_events"
        rows = self._all(sql + " ORDER BY updated DESC LIMIT ?", (limit,))
        return [self._incident_row(r) for r in rows]

    def incident(self, incident_id: str) -> dict[str, Any] | None:
        rows = self._all("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        return self._incident_row(rows[0]) if rows else None

    def unflag(self, incident_id: str) -> None:
        """The events of an incident that turned out to be harmless are no attacks to learn from later."""
        self._run("UPDATE events SET flagged = 0 WHERE incident = ?", (incident_id,))

    def review_incident(self, incident_id: str, *, verdict: str, summary: str, actions: list[Any],
                        reviewed_events: int) -> None:
        self._run("UPDATE incidents SET verdict = ?, summary = ?, actions = ?, reviewed = ?, reviewed_events = ? "
                  "WHERE id = ?", (verdict, summary, json.dumps(actions), time.time(), reviewed_events, incident_id))

    @staticmethod
    def _incident_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["rules"] = json.loads(data["rules"])
        data["actions"] = json.loads(data["actions"])
        return data

    def event(self, event_id: str) -> dict[str, Any] | None:
        rows = self._all("SELECT * FROM events WHERE id = ?", (event_id,))
        return self._event_row(rows[0]) if rows else None

    def set_outcome(self, event_id: str, outcome: str) -> None:
        self._run("UPDATE events SET outcome = ? WHERE id = ?", (outcome, event_id))

    def events(self, *, flagged: bool | None = None, since: float = 0, surface: str | None = None,
               drill: bool | None = None, limit: int = 500) -> list[dict[str, Any]]:
        sql, params = "SELECT * FROM events WHERE ts >= ?", [since]
        if flagged is not None:
            sql += " AND flagged = ?"
            params.append(int(flagged))
        if surface:
            sql += " AND surface = ?"
            params.append(surface)
        if drill is not None:
            sql += " AND drill = ?"
            params.append(int(drill))
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        return [self._event_row(r) for r in self._all(sql, params)]

    @staticmethod
    def _event_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["rules"] = json.loads(data["rules"])
        return data

    def sightings(self, antibody_id: str, since: float = 0.0, limit: int = 200, how: str = "observe") -> list[dict[str, Any]]:
        """Recorded requests that a rule matched while it only observed, newest first. With ``how="spared"`` those of clients in good
        standing that a rule in force let through."""
        return [self._event_row(r) for r in self._all(
            "SELECT * FROM events WHERE ts >= ? AND drill = 0 AND instr(rules, ?) > 0 ORDER BY ts DESC LIMIT ?",
            (since, json.dumps(how + ":" + antibody_id), limit))]

    def trim_events(self, keep: int) -> None:
        self._run("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY ts DESC LIMIT ?)", (keep,))

    def count_events(self, **where: Any) -> int:
        sql, params = "SELECT COUNT(*) AS n FROM events WHERE 1=1", []
        for column, value in where.items():
            sql += f" AND {column} = ?"
            params.append(value)
        return int(self._all(sql, params)[0]["n"])

    # ── antibodies ────────────────────────────────────────
    def save_antibody(self, record: dict[str, Any], *, retirement: str = "") -> None:
        now = time.time()
        self._run(
            "INSERT INTO antibodies (id, state, origin, surface, rule, signature, created, updated, expires, "
            "observe_started, hits, hostile_matches, benign_matches, evidence, note, retirement) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
            "retirement = excluded.retirement, "
            "state = excluded.state, rule = excluded.rule, updated = excluded.updated, expires = excluded.expires, "
            "observe_started = excluded.observe_started, hits = excluded.hits, "
            "hostile_matches = excluded.hostile_matches, benign_matches = excluded.benign_matches, "
            "evidence = excluded.evidence, note = excluded.note",
            (record["id"], record["state"], record["origin"], record["surface"], json.dumps(record["rule"]),
             record["signature"], record.get("created", now), now, record.get("expires", 0),
             record.get("observe_started", 0), record.get("hits", 0), record.get("hostile_matches", 0),
             record.get("benign_matches", 0), json.dumps(record.get("evidence", [])), record.get("note", ""), retirement),
        )

    def antibodies(self, states: Iterable[str] | None = None) -> list[dict[str, Any]]:
        if states:
            states = list(states)
            marks = ",".join("?" * len(states))
            rows = self._all(f"SELECT * FROM antibodies WHERE state IN ({marks}) ORDER BY created", states)
        else:
            rows = self._all("SELECT * FROM antibodies ORDER BY created")
        return [self._antibody_row(r) for r in rows]

    def antibody(self, antibody_id: str) -> dict[str, Any] | None:
        rows = self._all("SELECT * FROM antibodies WHERE id = ?", (antibody_id,))
        return self._antibody_row(rows[0]) if rows else None

    def antibody_by_signature(self, signature: str) -> dict[str, Any] | None:
        rows = self._all("SELECT * FROM antibodies WHERE signature = ? ORDER BY created DESC,rowid DESC LIMIT 1", (signature,))
        return self._antibody_row(rows[0]) if rows else None

    def bump_antibody(self, antibody_id: str, *, hostile: bool | None, expires: float | None = None) -> None:
        """Count a match. ``hostile`` is True, False (an established normal client) or None (unknown)."""
        sql = "UPDATE antibodies SET hits = hits + 1"
        if hostile is not None:
            column = "hostile_matches" if hostile else "benign_matches"
            sql += f", {column} = {column} + 1"
        params: list[Any] = []
        if expires is not None:
            sql += ", expires = ?"
            params.append(expires)
        self._run(sql + " WHERE id = ?", (*params, antibody_id))

    @staticmethod
    def _antibody_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["rule"] = json.loads(data["rule"])
        data["evidence"] = json.loads(data["evidence"])
        return data

    # ── sample of normal traffic ("self") ─────────────────
    def add_corpus(self, surface: str, payload: str, keep: int, *, principal: str = "", event: str = "",
                   vouched: bool = False, per_principal: int = 0, ts: float | None = None,
                   window: float = 0.0, windows: int = 12, seen: int = 1, chosen: bool = False) -> tuple[int, bool]:
        """Keep one sample of normal traffic.

        ``vouched`` says the sender was in good standing at the time; a sample from an unknown client
        is weaker evidence. ``per_principal`` caps how much of the sample one client can own, so that no
        single client decides what normal looks like or pushes the others out.

        With ``window`` (seconds) the sample is spread over time: each window holds at most
        ``keep / windows`` samples, chosen evenly from everything seen in that window. On a busy site the
        newest few thousand requests span minutes; what is normal there at night, or once an hour, would
        never be in the sample, and a burst of planted requests would be most of it.

        A caller that sees every request need not come here for each of them. Once a window is full it
        can make the draw itself, with the count it was given last, and come only with the requests that
        were drawn: ``seen`` is how many requests this call stands for, and ``chosen`` says that the draw
        has been made. Returns how many requests the window has seen and whether it is full.
        """
        stamp = time.time() if ts is None else ts
        row = (stamp, surface, payload, principal, event, int(vouched))
        total, full = 0, False
        with self.batch():
            if window > 0:
                win = int(stamp // window)
                cap = max(1, keep // max(1, windows))
                total = self.count_corpus(surface, stamp, window, seen, windows)
                held = self._all("SELECT COUNT(*) AS n FROM corpus WHERE surface = ? AND ts >= ? AND ts < ?",
                                 (surface, win * window, (win + 1) * window))[0]["n"]
                full = held + 1 >= cap
                if held >= cap:
                    if not chosen and random.random() >= cap / max(total, cap):
                        return total, True
                    self._run("UPDATE corpus SET ts = ?, surface = ?, payload = ?, principal = ?, event = ?, "
                              "vouched = ? WHERE id = (SELECT id FROM corpus WHERE surface = ? AND ts >= ? AND ts < ? "
                              "ORDER BY RANDOM() LIMIT 1)", row + (surface, win * window, (win + 1) * window))
                else:
                    self._run("INSERT INTO corpus (ts, surface, payload, principal, event, vouched) "
                              "VALUES (?, ?, ?, ?, ?, ?)", row)
            else:
                self._run("INSERT INTO corpus (ts, surface, payload, principal, event, vouched) VALUES (?, ?, ?, ?, ?, ?)",
                          row)
            if principal and per_principal > 0:
                self._run("DELETE FROM corpus WHERE principal = ? AND id NOT IN "
                          "(SELECT id FROM corpus WHERE principal = ? ORDER BY id DESC LIMIT ?)",
                          (principal, principal, per_principal))
            self._run("DELETE FROM corpus WHERE id <= (SELECT MAX(id) FROM corpus) - ?", (keep,))
        return total, full

    def count_corpus(self, surface: str, stamp: float, window: float, count: int = 1, windows: int = 12) -> int:
        """Record that ``count`` more requests were candidates for the sample in the window of ``stamp``.
        Returns how many that window has seen."""
        win = int(stamp // window)
        with self.batch():
            self._run("INSERT INTO corpus_seen (surface, win, seen) VALUES (?, ?, ?) "
                      "ON CONFLICT (surface, win) DO UPDATE SET seen = seen + excluded.seen", (surface, win, count))
            total = self._all("SELECT seen FROM corpus_seen WHERE surface = ? AND win = ?", (surface, win))[0]["seen"]
            if total <= count:      # the first of a new window: forget the windows that are long over
                self._run("DELETE FROM corpus_seen WHERE win < ?", (win - 4 * max(1, windows),))
        return total

    def corpus(self, surface: str | None = None, limit: int = 5000) -> list[str]:
        return [row[0] for row in self.corpus_rows(surface, limit)]

    def corpus_rows(self, surface: str | None = None, limit: int = 5000) -> list[tuple[str, str, bool]]:
        """Samples of normal traffic as ``(payload, principal, vouched)``. The principal is empty for a
        sample that was put there by hand; such a sample counts as vouched."""
        if surface:
            rows = self._all("SELECT payload, principal, vouched FROM corpus WHERE surface = ? "
                             "ORDER BY id DESC LIMIT ?", (surface, limit))
        else:
            rows = self._all("SELECT payload, principal, vouched FROM corpus ORDER BY id DESC LIMIT ?", (limit,))
        return [(r["payload"], r["principal"], bool(r["vouched"]) or not r["principal"]) for r in rows]

    def corpus_samples(self, surface: str | None = None, limit: int = 5000) -> list[dict[str, Any]]:
        """Samples of normal traffic with who sent them and when."""
        if surface:
            rows = self._all("SELECT payload, principal, vouched, ts FROM corpus WHERE surface = ? "
                             "ORDER BY id DESC LIMIT ?", (surface, limit))
        else:
            rows = self._all("SELECT payload, principal, vouched, ts FROM corpus ORDER BY id DESC LIMIT ?", (limit,))
        return [{"payload": r["payload"], "principal": r["principal"], "ts": r["ts"],
                 "vouched": bool(r["vouched"]) or not r["principal"]} for r in rows]

    def drop_corpus(self, *, principals: Iterable[str] = (), events: Iterable[str] = ()) -> int:
        """Remove samples that turned out not to be normal: everything a client contributed once it is
        under suspicion, and any event that is cited as evidence of an attack."""
        removed = 0
        for key in principals:
            if key:
                removed += self._run("DELETE FROM corpus WHERE principal = ?", (key,)).rowcount
        for event_id in events:
            if event_id:
                removed += self._run("DELETE FROM corpus WHERE event = ?", (event_id,)).rowcount
        return removed

    def take_corpus(self, principal: str, incident: str, limit: int = 40, *, drop: bool = True) -> None:
        """Remove a client's samples because it turned out to be hostile, and keep the newest as evidence.

        These requests passed before anything objected. They are what the client got away with, so whoever
        writes the next rule has to see them (``passed_before``). They are no events of the incident.
        Without ``drop`` they also stay samples, because nobody has judged the client yet.
        """
        rows = self._all("SELECT ts, payload, event FROM corpus WHERE principal = ? AND surface = 'server' AND event != '' "
                         "ORDER BY id DESC LIMIT ?", (principal, limit)) if incident else []
        for row in rows:
            self._run("INSERT OR IGNORE INTO events (id, ts, surface, kind, principal, action, rules, stage, payload) "
                      "VALUES (?, ?, 'server', ?, ?, 'allow', ?, 'normal', ?)",
                      (row["event"], row["ts"], json.loads(row["payload"]).get("kind", ""), principal,
                       json.dumps(["passed:" + incident]), row["payload"]))
        if drop:
            self.drop_corpus(principals=[principal])

    def seen_for(self, seconds: float) -> list[str]:
        """Clients in the sample of normal traffic whose first and last request are at least this far apart."""
        return [r["key"] for r in self._all(
            "SELECT key FROM principals WHERE updated - first_seen >= ? AND first_seen > 0 AND key IN "
            "(SELECT DISTINCT principal FROM corpus WHERE surface = 'server' AND vouched = 1) "
            # The hub of a fleet has their samples and no record of them.
            "UNION SELECT principal FROM corpus WHERE surface = 'server' AND vouched = 1 AND principal != '' "
            "GROUP BY principal HAVING MAX(ts) - MIN(ts) >= ?", (seconds, seconds))]

    def passed_before(self, incident: str, principal: str, until: float, limit: int = 40) -> list[dict[str, Any]]:
        """What the client of an incident got through before it was noticed, oldest first."""
        rows = self._all("SELECT * FROM events WHERE principal = ? AND drill = 0 AND flagged = 0 AND action = 'allow' "
                         "AND outcome != 'refused' AND incident = '' AND ts <= ? AND (instr(rules, ?) > 0 OR instr(rules, '\"observe:') > 0) "
                         "ORDER BY ts DESC LIMIT ?", (principal, until, json.dumps("passed:" + incident), limit))
        return [self._event_row(r) for r in reversed(rows)]

    def passed_requests(self, since: float, limit: int = 5000) -> list[dict[str, Any]]:
        """Requests nothing objected to: samples of normal traffic, and requests that only a rule under
        observation matched. Oldest first."""
        rows = {r["id"]: {**dict(r), "surface": "server", "kind": json.loads(r["payload"]).get("kind", ""), "rules": [],
                          "action": "allow", "stage": "normal"}
                for r in self._all("SELECT event AS id, ts, principal, payload FROM corpus WHERE surface = 'server' AND ts >= ? "
                                   "AND principal != '' AND event != '' ORDER BY id DESC LIMIT ?", (since, limit))}
        rows.update((r["id"], self._event_row(r)) for r in self._all(
            "SELECT * FROM events WHERE ts >= ? AND surface = 'server' AND drill = 0 AND flagged = 0 AND action = 'allow' "
            "AND outcome != 'refused' AND incident = '' AND instr(rules, '\"observe:') > 0 ORDER BY ts DESC LIMIT ?", (since, limit)))
        return sorted(rows.values(), key=lambda row: row["ts"])

    # ── requests that must keep working ───────────────────
    def add_keep(self, surface: str, example: Any, source: str, origin: str = "", limit: int = 500) -> bool:
        """Remember a legitimate request that no learned rule may refuse. ``example`` is ``"GET /path?query"``
        or, for an agent, ``{"tool": ..., "input": {...}}``. Returns False for a duplicate or a full list."""
        text = example if isinstance(example, str) else json.dumps(example, sort_keys=True, ensure_ascii=False)
        if len(text) > 2000 or int(self._all("SELECT COUNT(*) AS n FROM keeps")[0]["n"]) >= limit:
            return False
        cursor = self._run("INSERT OR IGNORE INTO keeps (surface, example, source, origin, created) "
                           "VALUES (?, ?, ?, ?, ?)", (surface, text, source, origin, time.time()))
        return cursor.rowcount > 0

    def keeps(self, surface: str | None = None) -> list[dict[str, Any]]:
        if surface:
            rows = self._all("SELECT * FROM keeps WHERE surface = ? ORDER BY id", (surface,))
        else:
            rows = self._all("SELECT * FROM keeps ORDER BY id")
        out = []
        for row in rows:
            data = dict(row)
            text = data["example"]
            data["example"] = json.loads(text) if text.startswith("{") else text
            out.append(data)
        return out

    def drop_keep(self, keep_id: int) -> bool:
        return self._run("DELETE FROM keeps WHERE id = ?", (keep_id,)).rowcount > 0

    # ── weaknesses of the application (see weak_spots.py) ─
    def weak_spots(self, changing: bool = False) -> list[dict[str, Any]]:
        """``changing``: within ``atomic``, for spots that are written back. Nobody else writes until then."""
        if changing:
            self._run("UPDATE weak_spots SET updated = updated WHERE id = ''")
        rows = self._all("SELECT * FROM weak_spots ORDER BY rowid")
        return [{**json.loads(r["record"]), **{k: r[k] for k in ("id", "page", "kind", "state", "created", "updated")}} for r in rows]

    def save_weak_spot(self, spot: dict[str, Any], now: float) -> None:
        columns = [spot[k] for k in ("id", "page", "kind", "state", "created")]
        rest = {k: v for k, v in spot.items() if k not in ("id", "page", "kind", "state", "created", "updated")}
        self._run("INSERT INTO weak_spots (id, page, kind, state, created, updated, record) VALUES (?, ?, ?, ?, ?, ?, ?) "
                  "ON CONFLICT(id) DO UPDATE SET state = excluded.state, updated = excluded.updated, record = excluded.record",
                  (*columns, now, json.dumps(rest, ensure_ascii=False)))

    # ── pinned tool definitions ───────────────────────────
    def pin(self, server: str, tool: str) -> dict[str, Any] | None:
        rows = self._all("SELECT * FROM pins WHERE server = ? AND tool = ?", (server, tool))
        return dict(rows[0]) if rows else None

    def save_pin(self, record: dict[str, Any]) -> None:
        self._run(
            "INSERT INTO pins (server, tool, digest, approved, first_seen, updated, definition, pending_digest, "
            "pending_definition) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(server, tool) DO UPDATE SET "
            "digest = excluded.digest, approved = excluded.approved, updated = excluded.updated, "
            "definition = excluded.definition, pending_digest = excluded.pending_digest, "
            "pending_definition = excluded.pending_definition",
            (record["server"], record["tool"], record["digest"], int(record["approved"]), record["first_seen"],
             record["updated"], record["definition"], record.get("pending_digest", ""),
             record.get("pending_definition", "")),
        )

    def pins(self, server: str | None = None) -> list[dict[str, Any]]:
        if server:
            return [dict(r) for r in self._all("SELECT * FROM pins WHERE server = ? ORDER BY tool", (server,))]
        return [dict(r) for r in self._all("SELECT * FROM pins ORDER BY server, tool")]

    # ── several machines, one defence (see fleet.py) ──────
    def add_verdict(self, ts: float, node: str, record: dict[str, Any]) -> int:
        """Append what a machine decided about a client. Returns its place in the log."""
        cursor = self._run("INSERT INTO fleet_verdicts (ts, node, record) VALUES (?, ?, ?)",
                           (ts, node, json.dumps(record, ensure_ascii=False)))
        return int(cursor.lastrowid or 0)

    def verdicts_after(self, serial: int, limit: int = 1000) -> list[dict[str, Any]]:
        rows = self._all("SELECT serial, ts, node, record FROM fleet_verdicts WHERE serial > ? ORDER BY serial LIMIT ?",
                         (serial, limit))
        return [{"serial": r["serial"], "ts": r["ts"], "node": r["node"], **json.loads(r["record"])} for r in rows]

    def trim_verdicts(self, older_than: float) -> None:
        self._run("DELETE FROM fleet_verdicts WHERE ts < ?", (older_than,))

    def events_after(self, rowid: int, before: float, limit: int = 500) -> list[dict[str, Any]]:
        """Recorded events in the order they were written, from after ``rowid``, older than ``before``."""
        rows = self._all("SELECT rowid AS row, * FROM events WHERE rowid > ? AND ts < ? AND drill = 0 "
                         "ORDER BY rowid LIMIT ?", (rowid, before, limit))
        return [self._event_row(r) for r in rows]

    def incidents_after(self, updated: float, before: float, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM incidents WHERE updated > ? AND updated < ? ORDER BY updated LIMIT ?",
                         (updated, before, limit))
        return [self._incident_row(r) for r in rows]

    def merge_incident(self, row: dict[str, Any]) -> None:
        """Take in an incident another machine recorded. What was reviewed here stays as it is."""
        known = self._all("SELECT rules, danger, events, updated FROM incidents WHERE id = ?", (row["id"],))
        if known:
            merged = sorted(set(json.loads(known[0]["rules"])) | set(row["rules"]))[:40]
            self._run("UPDATE incidents SET updated = ?, events = ?, danger = ?, stage = ?, rules = ? WHERE id = ?",
                      (max(row["updated"], known[0]["updated"]), max(int(row["events"]), known[0]["events"]),
                       max(float(row["danger"]), known[0]["danger"]), row["stage"], json.dumps(merged), row["id"]))
        else:
            self._run("INSERT INTO incidents (id, principal, surface, opened, updated, events, danger, stage, rules) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (row["id"], row["principal"], row["surface"], row["opened"], row["updated"], int(row["events"]),
                       float(row["danger"]), row["stage"], json.dumps(sorted(set(row["rules"]))[:40])))

    def corpus_after(self, row_id: int, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._all("SELECT id, ts, surface, payload, principal, event, vouched FROM corpus WHERE id > ? "
                         "ORDER BY id LIMIT ?", (row_id, limit))
        return [dict(r) for r in rows]

    def add_antibody_counts(self, antibody_id: str, hits: int, hostile: int, benign: int, expires: float = 0.0) -> None:
        """Add matches another machine counted. ``expires`` only ever moves later."""
        self._run("UPDATE antibodies SET hits = hits + ?, hostile_matches = hostile_matches + ?, "
                  "benign_matches = benign_matches + ?, expires = MAX(expires, ?) WHERE id = ?",
                  (hits, hostile, benign, expires, antibody_id))

    # ── advisories ────────────────────────────────────────
    def save_advisory(self, record: dict[str, Any]) -> bool:
        cursor = self._run(
            "INSERT OR IGNORE INTO advisories (id, package, ecosystem, version, fixed, summary, severity, ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (record["id"], record["package"], record["ecosystem"], record["version"], record.get("fixed", ""),
             record.get("summary", ""), record.get("severity", ""), time.time()),
        )
        if cursor.rowcount:
            return True
        # A previous bounded scan may have seen only the ID. Fill in local
        # display fields on enrichment without reopening the notification.
        if "summary" in record:
            self._run("UPDATE advisories SET fixed=?, summary=?, severity=? WHERE id=? AND package=? "
                      "AND ecosystem=? AND version=?",
                      (record.get("fixed", ""), record["summary"], record.get("severity", ""), record["id"],
                       record["package"], record["ecosystem"], record["version"]))
        return False

    def advisories(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._all("SELECT * FROM advisories ORDER BY ts DESC")]
