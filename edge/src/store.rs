//! The store the Python engine created, read and written the way `store.py` does it.
//!
//! One `Db` is one connection. The schema is Python's to create and to change: a database that
//! does not have it is refused. Every statement here is the statement `store.py` runs, with the
//! same values in the same types, so that the two engines leave the same rows behind; the one
//! exception is how a client's request count is written (`save_principal`).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};

use crate::pyjson::{self, Json};
use crate::world::World;

/// Something went wrong inside the engine. It ends as a decision the caller can act on and an
/// alert, never as a panic.
#[derive(Debug)]
pub struct Fault(pub String);

/// What a statement ends with when another connection, of this process or of another, holds the
/// lock it needs for longer than it may wait (`Db::wait_at_most`). The engine takes that for a
/// store that has no time, not for one that is broken.
pub const BUSY: &str = "the store is busy";
/// How long a statement waits for a lock where nothing says how long it may.
const PATIENCE: Duration = Duration::from_secs(10);

impl From<rusqlite::Error> for Fault {
    fn from(error: rusqlite::Error) -> Fault {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy) => Fault(BUSY.to_string()),
            _ => Fault(format!("store: {error}")),
        }
    }
}

pub type Outcome<T> = Result<T, Fault>;

/// What the engine needs of each table. A column that is missing means the database was written by
/// another version of `immunity`, or by something else.
const SCHEMA: [(&str, &[&str]); 7] = [
    ("principals", &["key", "danger", "updated", "blocked_until", "offenses", "labels", "first_seen", "hits", "incident", "incident_ts"]),
    ("incidents", &["id", "principal", "surface", "opened", "updated", "events", "danger", "stage", "rules"]),
    ("events", &["id", "ts", "surface", "kind", "principal", "action", "danger", "rules", "stage", "payload", "outcome", "flagged", "drill", "incident"]),
    (
        "antibodies",
        &["id", "state", "origin", "surface", "rule", "signature", "created", "updated", "expires", "observe_started", "hits", "hostile_matches", "benign_matches", "evidence", "note"],
    ),
    ("corpus", &["id", "ts", "surface", "payload", "principal", "event", "vouched"]),
    ("corpus_seen", &["surface", "win", "seen"]),
    ("kv", &["key", "value"]),
];

/// A client's record, as `Store.principal` returns it.
#[derive(Clone, Debug, PartialEq)]
pub struct State {
    /// False for a client the store has no record of: the values are then those of a new one.
    pub found: bool,
    pub key: String,
    pub danger: f64,
    pub updated: f64,
    pub blocked_until: f64,
    pub offenses: i64,
    pub labels: Vec<(String, Json)>,
    pub first_seen: f64,
    pub hits: i64,
    pub incident: String,
    pub incident_ts: f64,
}

impl State {
    pub fn blank(key: &str) -> State {
        State {
            found: false,
            key: key.to_string(),
            danger: 0.0,
            updated: 0.0,
            blocked_until: 0.0,
            offenses: 0,
            labels: Vec::new(),
            first_seen: 0.0,
            hits: 0,
            incident: String::new(),
            incident_ts: 0.0,
        }
    }
}

pub struct BlockedRow {
    pub key: String,
    pub blocked_until: f64,
    pub incident: String,
    pub labels: String,
}

pub struct EventRow {
    pub surface: String,
    pub principal: String,
    pub rules: Json,
    pub stage: String,
    pub payload: String,
    pub flagged: bool,
}

/// A row of `antibodies`, as `Store.antibody` returns it.
pub struct Antibody {
    pub id: String,
    pub state: String,
    pub origin: String,
    pub surface: String,
    pub rule: Json,
    pub signature: String,
    pub created: f64,
    pub expires: f64,
    pub observe_started: f64,
    pub hits: i64,
    pub hostile_matches: i64,
    pub benign_matches: i64,
    pub evidence: Json,
    pub note: String,
}

pub struct Sample<'a> {
    pub payload: &'a str,
    pub keep: i64,
    pub principal: &'a str,
    pub event: &'a str,
    pub vouched: bool,
    pub per_principal: i64,
    pub ts: f64,
    pub window: f64,
    pub windows: i64,
    pub seen: i64,
    pub chosen: bool,
}

pub struct Db {
    conn: Connection,
}

/// Where the store stands, as far as can be told without asking it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tide {
    /// A fingerprint of everything the head of the write-ahead log's index says. Never zero.
    pub mark: u64,
    /// The count of transactions committed. One more for every commit, by anybody.
    pub change: u32,
}

/// The head of the index of the store's write-ahead log, read from the file SQLite shares between
/// the processes that have the store open (`immunity.db-shm`).
///
/// SQLite itself reads these 48 bytes at the start of every transaction to see whether anything
/// was committed since its last one (https://www.sqlite.org/walformat.html, "WAL-Index Header").
/// Reading them here answers the same question without a transaction: if they are what they
/// were, no connection of any process has committed anything in between. That is what lets the
/// engine keep the records of clients in memory and still judge by what is in the store.
pub struct Watch {
    file: std::fs::File,
}

impl Watch {
    pub fn open(database: &Path) -> Option<Watch> {
        let mut name = database.as_os_str().to_os_string();
        name.push("-shm");
        std::fs::File::open(name).ok().map(|file| Watch { file })
    }

    /// None when the head cannot be read or is being rewritten at this moment: then nothing is known.
    pub fn read(&self) -> Option<Tide> {
        let mut head = [0u8; 96];
        #[cfg(unix)]
        std::os::unix::fs::FileExt::read_exact_at(&self.file, &mut head, 0).ok()?;
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = &self.file;
            file.seek(SeekFrom::Start(0)).ok()?;
            file.read_exact(&mut head).ok()?;
        }
        // Two copies, written one after the other: equal when no writer is between them.
        let (first, second) = head.split_at(48);
        if first != second {
            return None;
        }
        let word = |at: usize| u32::from_ne_bytes([first[at], first[at + 1], first[at + 2], first[at + 3]]);
        // The version of the format, and the flag that says the head was written.
        if word(0) != 3_007_000 || first[12] == 0 {
            return None;
        }
        let mut mark: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in first {
            mark = (mark ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(Tide { mark: mark | 1, change: word(8) })
    }
}

/// A number column as a float. SQLite hands back an integer where one was stored in a column
/// without a type, and Python does arithmetic with either.
fn real(row: &Row, index: usize) -> rusqlite::Result<f64> {
    Ok(match row.get_ref(index)? {
        ValueRef::Real(value) => value,
        ValueRef::Integer(value) => value as f64,
        _ => 0.0,
    })
}

fn whole(row: &Row, index: usize) -> rusqlite::Result<i64> {
    Ok(match row.get_ref(index)? {
        ValueRef::Integer(value) => value,
        ValueRef::Real(value) => value as i64,
        _ => 0,
    })
}

fn parsed(text: &str, what: &str) -> Outcome<Json> {
    pyjson::loads(text).map_err(|error| Fault(format!("{what} is not JSON: {error}")))
}

impl Db {
    /// Open the database Python created. Never creates one.
    pub fn open(path: &Path, world: &Arc<dyn World>) -> Result<Db, String> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .map_err(|error| format!("{}: {error} (the store is created by `immunity`, not by the edge)", path.display()))?;
        let setup = |conn: &Connection| -> rusqlite::Result<()> {
            conn.busy_timeout(PATIENCE)?;
            conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
            conn.execute_batch("PRAGMA synchronous=NORMAL")?;
            conn.set_prepared_statement_cache_capacity(64);
            Ok(())
        };
        setup(&conn).map_err(|error| format!("{}: {error}", path.display()))?;
        if world.scripts_sqlite() {
            let world = Arc::clone(world);
            conn.create_scalar_function("random", 0, FunctionFlags::SQLITE_UTF8, move |_| Ok(world.sqlite_random()))
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Ok(Db { conn })
    }

    /// Fail with a message that says what is missing if this is not the store `immunity` makes.
    pub fn check_schema(&self, path: &Path) -> Result<(), String> {
        for (table, wanted) in SCHEMA {
            let mut statement = self.conn.prepare(&format!("PRAGMA table_info({table})")).map_err(|error| format!("{}: {error}", path.display()))?;
            let columns: Vec<String> = statement
                .query_map([], |row| row.get::<_, String>(1))
                .and_then(|rows| rows.collect())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if columns.is_empty() {
                return Err(format!(
                    "{}: there is no table '{table}'. The edge does not create or change the store; run `immunity init` (or any `immunity` command) on this directory first",
                    path.display()
                ));
            }
            if let Some(missing) = wanted.iter().find(|name| !columns.iter().any(|column| column == *name)) {
                return Err(format!(
                    "{}: table '{table}' has no column '{missing}'. The store was written by another version of `immunity`; run that version once so that it brings the store up to date",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    /// How long a statement on this connection waits for a lock that another connection holds,
    /// from now on: `wait`, or what a connection waits by itself where a request may wait as long
    /// as it takes. A statement that waited that long in vain ends with `BUSY`.
    ///
    /// Another process (the Python side, a person with `sqlite3`) can hold the store's write lock
    /// for seconds. Without this a request that has something to write waited for it as long as
    /// SQLite's own patience lasts, whatever `server.max_wait_ms` said.
    pub fn wait_at_most(&self, wait: Option<Duration>) {
        // In whole milliseconds; with none left the statement does not wait at all.
        let _ = self.conn.busy_timeout(wait.unwrap_or(PATIENCE).min(Duration::from_secs(3600)));
    }

    // ── transactions ──────────────────────────────────────
    pub fn begin(&self) -> Outcome<()> {
        Ok(self.conn.execute_batch("BEGIN IMMEDIATE")?)
    }

    pub fn commit(&self) -> Outcome<()> {
        Ok(self.conn.execute_batch("COMMIT")?)
    }

    pub fn rollback(&self) {
        let _ = self.conn.execute_batch("ROLLBACK");
    }

    // ── key/value ─────────────────────────────────────────
    pub fn get(&self, key: &str) -> Outcome<Option<Json>> {
        let mut statement = self.conn.prepare_cached("SELECT value FROM kv WHERE key = ?")?;
        let text: Option<String> = statement.query_row([key], |row| row.get(0)).optional()?;
        text.map(|text| parsed(&text, key)).transpose()
    }

    pub fn put(&self, key: &str, value: &Json) -> Outcome<()> {
        let mut statement =
            self.conn.prepare_cached("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")?;
        statement.execute(params![key, pyjson::dumps(value, true)])?;
        Ok(())
    }

    // ── principals ────────────────────────────────────────
    pub fn principal(&self, key: &str) -> Outcome<State> {
        Ok(self.principals(std::slice::from_ref(&key))?.pop().unwrap_or_else(|| State::blank(key)))
    }

    /// `Store.principal` for each key, in their order, read in one statement: one look at the
    /// store for all the principals of a request.
    pub fn principals<K: AsRef<str>>(&self, keys: &[K]) -> Outcome<Vec<State>> {
        const COLUMNS: &str = "SELECT key, danger, updated, blocked_until, offenses, labels, first_seen, hits, incident, incident_ts FROM principals WHERE key";
        let mut statement = match keys.len() {
            0 => return Ok(Vec::new()),
            1 => self.conn.prepare_cached(&format!("{COLUMNS} = ?"))?,
            2 => self.conn.prepare_cached(&format!("{COLUMNS} IN (?, ?)"))?,
            more => self.conn.prepare_cached(&format!("{COLUMNS} IN (?{})", ", ?".repeat(more - 1)))?,
        };
        let mut found: Vec<(State, String)> = Vec::with_capacity(keys.len());
        let mut rows = statement.query(rusqlite::params_from_iter(keys.iter().map(AsRef::as_ref)))?;
        while let Some(row) = rows.next()? {
            found.push((
                State {
                    found: true,
                    key: row.get(0)?,
                    danger: real(row, 1)?,
                    updated: real(row, 2)?,
                    blocked_until: real(row, 3)?,
                    offenses: whole(row, 4)?,
                    labels: Vec::new(),
                    first_seen: real(row, 6)?,
                    hits: whole(row, 7)?,
                    incident: row.get(8)?,
                    incident_ts: real(row, 9)?,
                },
                row.get(5)?,
            ));
        }
        let mut states = Vec::with_capacity(keys.len());
        for key in keys {
            let key = key.as_ref();
            // Each record is there once, and nearly always each key is asked for once.
            let state = match found.iter().position(|(state, _)| state.key == key) {
                None => State::blank(key),
                Some(at) => {
                    let (mut state, labels) = if keys.iter().filter(|other| other.as_ref() == key).count() == 1 { found.swap_remove(at) } else { found[at].clone() };
                    if labels != "{}" {
                        match parsed(&labels, "a client's labels")? {
                            Json::Dict(members) => state.labels = members,
                            _ => return Err(Fault(format!("the labels of {key} are not an object"))),
                        }
                    }
                    state
                }
            };
            states.push(state);
        }
        Ok(states)
    }

    /// `Store.save_principal`.
    ///
    /// `added` is how many requests this decision adds to the count that was read. Python writes
    /// the sum. With `added` the stored count is raised by that much instead, which is the same
    /// number when nobody else wrote the record in between, and does not lose what was added in
    /// between when somebody did: here the counts kept in memory are written by whichever thread
    /// finds them due, for clients it holds no lock for.
    pub fn save_principal(&self, state: &State, added: Option<i64>) -> Outcome<()> {
        let labels = pyjson::dumps(&Json::Dict(state.labels.clone()), true);
        match added {
            None => {
                let mut statement = self.conn.prepare_cached(
                    "INSERT INTO principals (key, danger, updated, blocked_until, offenses, labels, first_seen, hits, \
                     incident, incident_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET \
                     danger = excluded.danger, updated = excluded.updated, blocked_until = excluded.blocked_until, \
                     offenses = excluded.offenses, labels = excluded.labels, hits = excluded.hits, \
                     incident = excluded.incident, incident_ts = excluded.incident_ts",
                )?;
                statement.execute(params![
                    state.key, state.danger, state.updated, state.blocked_until, state.offenses, labels, state.first_seen, state.hits,
                    state.incident, state.incident_ts
                ])?;
            }
            Some(added) => {
                let mut statement = self.conn.prepare_cached(
                    "INSERT INTO principals (key, danger, updated, blocked_until, offenses, labels, first_seen, hits, \
                     incident, incident_ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) ON CONFLICT(key) DO UPDATE SET \
                     danger = excluded.danger, updated = excluded.updated, blocked_until = excluded.blocked_until, \
                     offenses = excluded.offenses, labels = excluded.labels, hits = principals.hits + ?11, \
                     incident = excluded.incident, incident_ts = excluded.incident_ts",
                )?;
                statement.execute(params![
                    state.key, state.danger, state.updated, state.blocked_until, state.offenses, labels, state.first_seen, state.hits,
                    state.incident, state.incident_ts, added
                ])?;
            }
        }
        Ok(())
    }

    /// Every principal whose block has not run out.
    pub fn blocked(&self, now: f64) -> Outcome<Vec<BlockedRow>> {
        let mut statement = self.conn.prepare_cached("SELECT key, blocked_until, incident, labels FROM principals WHERE blocked_until > ?")?;
        let rows = statement.query_map([now], |row| {
            Ok(BlockedRow { key: row.get(0)?, blocked_until: real(row, 1)?, incident: row.get(2)?, labels: row.get(3)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<BlockedRow>>>()?)
    }

    /// Add requests that were counted in memory to the stored counts.
    pub fn add_hits(&self, counts: &[(String, i64)]) -> Outcome<()> {
        let mut statement = self.conn.prepare_cached("UPDATE principals SET hits = hits + ? WHERE key = ?")?;
        for (key, count) in counts {
            statement.execute(params![count, key])?;
        }
        Ok(())
    }

    // ── audit trail ───────────────────────────────────────
    #[allow(clippy::too_many_arguments)]
    pub fn add_event(
        &self, id: &str, ts: f64, principal: &str, action: &str, danger: f64, rules: &[String], stage: &str, payload: &str, flagged: bool,
        incident: &str,
    ) -> Outcome<()> {
        let rules = pyjson::dumps(&Json::List(rules.iter().map(|rule| Json::text(rule)).collect()), true);
        let mut statement = self.conn.prepare_cached(
            "INSERT OR REPLACE INTO events (id, ts, surface, kind, principal, action, danger, rules, stage, payload, \
             flagged, drill, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )?;
        statement.execute(params![id, ts, "server", "http.request", principal, action, danger, rules, stage, payload, i64::from(flagged), 0i64, incident])?;
        Ok(())
    }

    pub fn event(&self, id: &str) -> Outcome<Option<EventRow>> {
        let mut statement = self.conn.prepare_cached("SELECT surface, principal, rules, stage, payload, flagged FROM events WHERE id = ?")?;
        let found = statement
            .query_row([id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, String>(4)?, whole(row, 5)?))
            })
            .optional()?;
        let Some((surface, principal, rules, stage, payload, flagged)) = found else { return Ok(None) };
        Ok(Some(EventRow { surface, principal, rules: parsed(&rules, "an event's rules")?, stage, payload, flagged: flagged != 0 }))
    }

    pub fn set_outcome(&self, id: &str, outcome: &str) -> Outcome<()> {
        let mut statement = self.conn.prepare_cached("UPDATE events SET outcome = ? WHERE id = ?")?;
        statement.execute(params![outcome, id])?;
        Ok(())
    }

    // ── incidents ─────────────────────────────────────────
    pub fn touch_incident(&self, id: &str, principal: &str, ts: f64, danger: f64, stage: &str, rules: &[String]) -> Outcome<()> {
        let mut names: Vec<String> = rules.to_vec();
        let mut select = self.conn.prepare_cached("SELECT rules, danger FROM incidents WHERE id = ?")?;
        let found: Option<(String, f64)> = select.query_row([id], |row| Ok((row.get(0)?, real(row, 1)?))).optional()?;
        let spelled = |names: &[String]| pyjson::dumps(&Json::List(names.iter().map(|name| Json::text(name)).collect()), true);
        match found {
            Some((stored, highest)) => {
                let Json::List(known) = parsed(&stored, "an incident's rules")? else { return Err(Fault("an incident's rules are not a list".to_string())) };
                for rule in known {
                    match rule {
                        Json::Str(name) => names.push(name),
                        _ => return Err(Fault("an incident's rules are not all text".to_string())),
                    }
                }
                names.sort();
                names.dedup();
                names.truncate(40);
                let mut statement =
                    self.conn.prepare_cached("UPDATE incidents SET updated = ?, events = events + 1, danger = ?, stage = ?, rules = ? WHERE id = ?")?;
                // max(danger, stored): the first of two equal ones.
                statement.execute(params![ts, if highest > danger { highest } else { danger }, stage, spelled(&names), id])?;
            }
            None => {
                names.sort();
                names.dedup();
                let mut statement = self.conn.prepare_cached(
                    "INSERT INTO incidents (id, principal, surface, opened, updated, events, danger, stage, rules) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)",
                )?;
                statement.execute(params![id, principal, "server", ts, ts, danger, stage, spelled(&names)])?;
            }
        }
        Ok(())
    }

    // ── antibodies ────────────────────────────────────────
    pub fn antibody(&self, id: &str) -> Outcome<Option<Antibody>> {
        let mut statement = self.conn.prepare_cached(
            "SELECT state, origin, surface, rule, signature, created, expires, observe_started, hits, hostile_matches, \
             benign_matches, evidence, note FROM antibodies WHERE id = ?",
        )?;
        let found = statement
            .query_row([id], |row| {
                Ok((
                    Antibody {
                        id: id.to_string(),
                        state: row.get(0)?,
                        origin: row.get(1)?,
                        surface: row.get(2)?,
                        rule: Json::Null,
                        signature: row.get(4)?,
                        created: real(row, 5)?,
                        expires: real(row, 6)?,
                        observe_started: real(row, 7)?,
                        hits: whole(row, 8)?,
                        hostile_matches: whole(row, 9)?,
                        benign_matches: whole(row, 10)?,
                        evidence: Json::Null,
                        note: row.get(12)?,
                    },
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(11)?,
                ))
            })
            .optional()?;
        let Some((mut record, rule, evidence)) = found else { return Ok(None) };
        record.rule = parsed(&rule, "an antibody's rule")?;
        record.evidence = parsed(&evidence, "an antibody's evidence")?;
        Ok(Some(record))
    }

    /// `Store.save_antibody` for a record that was read from the store. `now` is Python's `time.time()`.
    pub fn save_antibody(&self, record: &Antibody, now: f64) -> Outcome<()> {
        let mut statement = self.conn.prepare_cached(
            "INSERT INTO antibodies (id, state, origin, surface, rule, signature, created, updated, expires, \
             observe_started, hits, hostile_matches, benign_matches, evidence, note) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             state = excluded.state, rule = excluded.rule, updated = excluded.updated, expires = excluded.expires, \
             observe_started = excluded.observe_started, hits = excluded.hits, \
             hostile_matches = excluded.hostile_matches, benign_matches = excluded.benign_matches, \
             evidence = excluded.evidence, note = excluded.note",
        )?;
        statement.execute(params![
            record.id, record.state, record.origin, record.surface, pyjson::dumps(&record.rule, true), record.signature, record.created, now,
            record.expires, record.observe_started, record.hits, record.hostile_matches, record.benign_matches,
            pyjson::dumps(&record.evidence, true), record.note
        ])?;
        Ok(())
    }

    /// Count a match. `hostile` is true, false (a client in good standing) or unknown.
    pub fn bump_antibody(&self, id: &str, hostile: Option<bool>, expires: Option<f64>) -> Outcome<()> {
        let column = match hostile {
            Some(true) => ", hostile_matches = hostile_matches + 1",
            Some(false) => ", benign_matches = benign_matches + 1",
            None => "",
        };
        match expires {
            Some(expires) => {
                let mut statement = self.conn.prepare_cached(&format!("UPDATE antibodies SET hits = hits + 1{column}, expires = ? WHERE id = ?"))?;
                statement.execute(params![expires, id])?;
            }
            None => {
                let mut statement = self.conn.prepare_cached(&format!("UPDATE antibodies SET hits = hits + 1{column} WHERE id = ?"))?;
                statement.execute(params![id])?;
            }
        }
        Ok(())
    }

    // ── the sample of normal traffic ──────────────────────
    /// `Store.add_corpus` for the server surface. Returns how many requests the window has seen
    /// and whether it is full.
    pub fn add_corpus(&self, sample: &Sample, world: &dyn World) -> Outcome<(i64, bool)> {
        const INSERT: &str = "INSERT INTO corpus (ts, surface, payload, principal, event, vouched) VALUES (?, ?, ?, ?, ?, ?)";
        let (mut total, mut full) = (0, false);
        let vouched = i64::from(sample.vouched);
        if sample.window > 0.0 {
            let win = pyjson::floor_div(sample.ts, sample.window) as i64;
            let cap = (sample.keep / sample.windows.max(1)).max(1);
            total = self.count_corpus(sample.ts, sample.window, sample.seen, sample.windows)?;
            let (from, to) = (win as f64 * sample.window, (win + 1) as f64 * sample.window);
            let held: i64 = self
                .conn
                .prepare_cached("SELECT COUNT(*) AS n FROM corpus WHERE surface = ? AND ts >= ? AND ts < ?")?
                .query_row(params!["server", from, to], |row| row.get(0))?;
            full = held + 1 >= cap;
            if held >= cap {
                if !sample.chosen && world.random() >= cap as f64 / total.max(cap) as f64 {
                    return Ok((total, true));
                }
                let mut statement = self.conn.prepare_cached(
                    "UPDATE corpus SET ts = ?, surface = ?, payload = ?, principal = ?, event = ?, \
                     vouched = ? WHERE id = (SELECT id FROM corpus WHERE surface = ? AND ts >= ? AND ts < ? \
                     ORDER BY RANDOM() LIMIT 1)",
                )?;
                statement.execute(params![sample.ts, "server", sample.payload, sample.principal, sample.event, vouched, "server", from, to])?;
            } else {
                self.conn.prepare_cached(INSERT)?.execute(params![sample.ts, "server", sample.payload, sample.principal, sample.event, vouched])?;
            }
        } else {
            self.conn.prepare_cached(INSERT)?.execute(params![sample.ts, "server", sample.payload, sample.principal, sample.event, vouched])?;
        }
        if !sample.principal.is_empty() && sample.per_principal > 0 {
            let mut statement = self.conn.prepare_cached(
                "DELETE FROM corpus WHERE principal = ? AND id NOT IN \
                 (SELECT id FROM corpus WHERE principal = ? ORDER BY id DESC LIMIT ?)",
            )?;
            statement.execute(params![sample.principal, sample.principal, sample.per_principal])?;
        }
        self.conn.prepare_cached("DELETE FROM corpus WHERE id <= (SELECT MAX(id) FROM corpus) - ?")?.execute(params![sample.keep])?;
        Ok((total, full))
    }

    /// Record that `count` more requests were candidates for the sample in the window of `stamp`.
    /// Returns how many that window has seen.
    pub fn count_corpus(&self, stamp: f64, window: f64, count: i64, windows: i64) -> Outcome<i64> {
        let win = pyjson::floor_div(stamp, window) as i64;
        self.conn
            .prepare_cached(
                "INSERT INTO corpus_seen (surface, win, seen) VALUES (?, ?, ?) \
                 ON CONFLICT (surface, win) DO UPDATE SET seen = seen + excluded.seen",
            )?
            .execute(params!["server", win, count])?;
        let total: i64 =
            self.conn.prepare_cached("SELECT seen FROM corpus_seen WHERE surface = ? AND win = ?")?.query_row(params!["server", win], |row| row.get(0))?;
        if total <= count {
            // The first of a new window: forget the windows that are long over.
            self.conn.prepare_cached("DELETE FROM corpus_seen WHERE win < ?")?.execute(params![win - 4 * windows.max(1)])?;
        }
        Ok(total)
    }

    /// `Store.take_corpus`: remove what a client contributed to the sample once it is under suspicion, and
    /// keep the newest of it as events. These requests passed before anything objected, so whoever writes
    /// the next rule has to see them.
    pub fn take_corpus(&self, principal: &str, incident: &str) -> Outcome<()> {
        const KEPT: i64 = 40;
        if principal.is_empty() {
            return Ok(());
        }
        if !incident.is_empty() {
            let mut select = self.conn.prepare_cached(
                "SELECT ts, payload, event FROM corpus WHERE principal = ? AND surface = 'server' AND event != '' \
                 ORDER BY id DESC LIMIT ?",
            )?;
            let samples = select
                .query_map(params![principal, KEPT], |row| Ok((real(row, 0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let rules = pyjson::dumps(&Json::List(vec![Json::Str(format!("passed:{incident}"))]), true);
            let mut insert = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO events (id, ts, surface, kind, principal, action, rules, stage, payload) \
                 VALUES (?, ?, 'server', ?, ?, 'allow', ?, 'normal', ?)",
            )?;
            for (ts, payload, event) in samples {
                let sample = parsed(&payload, "a sample of normal traffic")?;
                let kind = sample.get("kind").and_then(Json::as_str).unwrap_or("");
                insert.execute(params![event, ts, kind, principal, rules, payload])?;
            }
        }
        self.conn.prepare_cached("DELETE FROM corpus WHERE principal = ?")?.execute(params![principal])?;
        Ok(())
    }

    // ── what the application answered whom ────────────────
    /// `Owners._count`.
    pub fn owner_answer(&self, page: &str, field: &str, who: &str, value: &str, now: f64) -> Outcome<()> {
        let mut statement = self.conn.prepare_cached(
            "INSERT INTO owner_answers (page, field, who, value, n, seen) VALUES (?, ?, ?, ?, 1, ?) \
             ON CONFLICT(page, field, who, value) DO UPDATE SET n = n + 1, seen = excluded.seen",
        )?;
        statement.execute(params![page, field, who, value, now])?;
        Ok(())
    }

    /// `Owners._asked_for`.
    pub fn owner_asked(&self, target: &str, field: &str, who: &str, value: &str, now: f64) -> Outcome<()> {
        let mut statement = self.conn.prepare_cached(
            "INSERT INTO owner_asked (target, field, who, value, seen) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(target, field, who) DO UPDATE SET value = excluded.value, seen = excluded.seen",
        )?;
        statement.execute(params![target, field, who, value, now])?;
        Ok(())
    }

    /// The values that a client got in a field of a page.
    pub fn owner_values(&self, page: &str, field: &str, who: &str) -> Outcome<Vec<String>> {
        let mut statement = self.conn.prepare_cached("SELECT value FROM owner_answers WHERE page = ? AND field = ? AND who = ?")?;
        let rows = statement.query_map([page, field, who], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<String>>>()?)
    }

    pub fn owner_forget(&self, page: &str, field: &str, who: &str) -> Outcome<()> {
        self.conn.prepare_cached("DELETE FROM owner_answers WHERE page = ? AND field = ? AND who = ?")?.execute([page, field, who])?;
        Ok(())
    }

    /// The newest answers: page, field, client, value, and how often.
    #[allow(clippy::type_complexity)]
    pub fn owner_answers(&self, most: i64) -> Outcome<Vec<(String, String, String, String, i64)>> {
        let mut statement = self.conn.prepare_cached("SELECT page, field, who, value, n FROM owner_answers ORDER BY seen DESC LIMIT ?")?;
        let rows = statement.query_map([most], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, whole(row, 4)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The newest questions: the words, the field of the answer, who asked, and the value.
    pub fn owner_questions(&self, most: i64) -> Outcome<Vec<(String, String, String, String)>> {
        let mut statement = self.conn.prepare_cached("SELECT target, field, who, value FROM owner_asked ORDER BY seen DESC LIMIT ?")?;
        let rows = statement.query_map([most], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}
