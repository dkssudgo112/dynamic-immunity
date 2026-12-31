//! The reflex layer for the `server` surface: `Engine.evaluate` and `Engine.feedback` of
//! `engine.py`, on every core.
//!
//! The specification is the Python code. For one sequence of requests this engine gives the
//! decisions the Python engine gives and leaves the same rows in the store and the same lines in
//! `alerts.jsonl`; `tests/test_edge_engine.py` compares the two step by step. The Python engine
//! stays the control plane: it reads the rules and publishes them (`published.rs`), runs the
//! defender, and reaches this engine through the store (a client it blocks, a fever it starts).
//!
//! # Many threads
//!
//! The Python engine judges under one lock. Here (`locks.rs`):
//!
//! * A request holds the lock of its first principal, the client, from before the client's record
//!   is read until what the decision writes is committed. Requests of one client are judged one
//!   after the other, as in Python; requests of different clients do not wait for each other. A
//!   request that would wait longer than `server.max_wait_ms` is not judged (`not_judged`).
//! * A fingerprint is shared by many clients, so holding it like that would bring back the one
//!   lock. Its record is read without a lock. Most requests only count against it, in memory. A
//!   request that rewrites it takes the record's lock first, reads the record again if anybody
//!   wrote it in the meantime, and holds the lock until its own write is committed. Nothing is
//!   lost; what is given up is that a decision may be made with a fingerprint's record as it was
//!   a moment before a concurrent request changed it. That matters only for a fingerprint somebody
//!   escalated, and the request is then judged as if it had arrived that moment earlier.
//! * An event of another shape (a fingerprint first, a client second, the same principal twice) is
//!   judged with every other decision locked out, and waits for that as long as it takes.
//!   `http_event` makes no such event.
//! * Everything a decision writes goes through one connection, in one transaction, behind a mutex
//!   that is taken after the locks above and only when there is something to write. Rows that are
//!   read, changed and written back and belong to no client (an antibody, the escalations, the
//!   sample) are read there as well.
//! * Records are read on a connection of the thread's own, and not more often than needed.
//!   Threads that read the same database meet inside SQLite, however many connections they have,
//!   so a record that was read is kept in memory and used again for as long as it is certain that
//!   the store still holds the same: until somebody commits (`Kept`, `store::Watch`). What this
//!   engine commits it writes down in memory as well; a commit by anybody else makes everything
//!   that was kept void. Whether somebody committed is looked up for every request.
//! * The requests counted in memory are written by whichever thread finds them due, for clients
//!   it holds no lock for. That write adds to the stored count, and so does every other write of
//!   a count (`Db::save_principal`), so the two commute.
//! * What is kept in memory beside that (rates, misses, counts not yet written, decisions that wait
//!   for their outcome) is kept in parts, by key or by thread, each behind a lock of its own that
//!   is held for a few instructions.
//!
//! # When something fails
//!
//! Nothing here panics on purpose, and a panic is caught. An error inside `evaluate` (the store
//! cannot be read, a record is not what the engine wrote) becomes a decision with `shed` set:
//! a client known to be blocked is refused, any other request gets what `server.overload` says
//! (`allow` unless configured otherwise), exactly as for a request there was no time for. What the
//! decision had written is rolled back, a `guard-failure` alert is recorded at most once a
//! minute, and `counters().failed` counts it.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::decoy;
use crate::locks::{self, briefly, locked, Count, Gate, Records, Shards, Stripes, Tally};
pub use crate::reader::redact_body;
use crate::published::{learned, rank, Config, Published, Rule};
use crate::py;
use crate::pyjson::{self, Json};
use crate::store::{Db, Fault, Outcome, Sample, State, Tide, Watch};
use crate::world::World;

const STAGES: [&str; 4] = ["normal", "watch", "quarantine", "blocked"];
const NORMAL: usize = 0;
const WATCH: usize = 1;
const QUARANTINE: usize = 2;
const BLOCKED: usize = 3;
const STRONG_REFLEXES: [&str; 2] = ["reflex.decoy", "reflex.honeytoken"];
const INCIDENT_GAP: f64 = 1800.0;
/// Responses that say the client asked for something that is not there, or that it may not have.
const MISSES: [u16; 6] = [400, 401, 403, 404, 405, 410];
/// How many clients the engine remembers something about in memory before it starts over.
const REMEMBERED: usize = 50000;
/// How many decisions wait for their outcome before the oldest is forgotten.
const WAITING: usize = 10000;

/// One request, read: `events.http_event`.
pub struct Event {
    pub id: String,
    /// The client first (`ip:…`), then what else identifies it (`fp:…`).
    pub principals: Vec<String>,
    /// What `http_event` read, with its fields in the order Python has them: the stored payload
    /// is written in that order.
    pub view: Value,
    /// Parameters whose value was sent in another spelling than the view has.
    pub respelled: Vec<String>,
}

impl Event {
    pub fn new(id: String, principals: Vec<String>, view: Value) -> Event {
        Event { id, principals, view, respelled: Vec::new() }
    }

    /// `events.beside`: what rules see of a request that is not part of the view it is stored as.
    pub fn beside(mut self, respelled: Vec<String>, more: Vec<String>) -> Event {
        let list = |items: &[String]| Value::Array(items.iter().map(|item| Value::from(item.as_str())).collect());
        if let Some(members) = self.view.as_object_mut() {
            for (name, items) in [("_respelled", &respelled), ("_more", &more)] {
                if !items.is_empty() {
                    members.insert(name.to_string(), list(items));
                }
            }
        }
        self.respelled = respelled;
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reason {
    pub rule: String,
    pub title: String,
    pub action: String,
    pub danger: f64,
    pub origin: String,
    pub taxonomy: Vec<String>,
}

impl Reason {
    fn stage(rule: &str, title: &str) -> Reason {
        Reason { rule: rule.to_string(), title: title.to_string(), action: "deny".to_string(), danger: 0.0, origin: "stage".to_string(), taxonomy: Vec::new() }
    }

    fn reflex(rule: &str, title: &str, action: &str, danger: f64, taxonomy: &str) -> Reason {
        Reason {
            rule: rule.to_string(),
            title: title.to_string(),
            action: action.to_string(),
            danger,
            origin: "reflex".to_string(),
            taxonomy: vec![taxonomy.to_string()],
        }
    }

    fn rank(&self) -> u8 {
        rank(&self.action).unwrap_or(0)
    }
}

/// `Decision` in `engine.py`.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub action: String,
    pub stage: String,
    pub principal: String,
    pub event_id: String,
    pub reasons: Vec<Reason>,
    pub danger: f64,
    pub total: f64,
    pub delay_ms: i64,
    pub decoy: Option<Value>,
    pub observed: Vec<String>,
    /// Learned rules that matched a client in good standing: `spared` let it through, `disputed`
    /// refused it although nothing else objected.
    pub spared: Vec<String>,
    pub disputed: Vec<String>,
    pub incident: String,
    pub fever: bool,
    pub enforced: bool,
    /// True when the request was not judged. Nothing was recorded for it, so there is nothing to
    /// report back with `feedback`.
    pub shed: bool,
}

impl Decision {
    fn plain(action: &str, stage: &str, event: &Event) -> Decision {
        Decision {
            action: action.to_string(),
            stage: stage.to_string(),
            principal: event.principals.first().cloned().unwrap_or_default(),
            event_id: event.id.clone(),
            reasons: Vec::new(),
            danger: 0.0,
            total: 0.0,
            delay_ms: 0,
            decoy: None,
            observed: Vec::new(),
            spared: Vec::new(),
            disputed: Vec::new(),
            incident: String::new(),
            fever: false,
            enforced: true,
            shed: false,
        }
    }

    /// True when the request must not be let through.
    pub fn blocked(&self) -> bool {
        self.enforced && (self.action == "deny" || self.action == "decoy")
    }

    /// The reasons that decided the outcome, strictest first.
    pub fn explain(&self) -> String {
        if self.reasons.is_empty() {
            return "No rule matched.".to_string();
        }
        let mut ordered: Vec<&Reason> = self.reasons.iter().collect();
        ordered.sort_by(|a, b| b.rank().cmp(&a.rank()).then(b.danger.total_cmp(&a.danger)));
        ordered.iter().take(3).map(|reason| format!("{} [{}]", reason.title, reason.rule)).collect::<Vec<String>>().join("; ")
    }
}

/// Since the engine was opened. `refused` is the part of `judged` that was refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Requests that were answered by what was decided about them while the store had no time to
    /// record it.
    pub not_recorded: u64,
    pub judged: u64,
    pub refused: u64,
    pub refused_from_memory: u64,
    pub not_judged: u64,
    /// Requests that ended in an error inside the engine, and outcomes that could not be recorded.
    pub failed: u64,
    /// Rules of the policy in force that this engine cannot evaluate and treats as not matching.
    pub rules_not_portable: u64,
    /// Records of clients that were read from the store, and that were taken from memory because
    /// nothing had been committed since they were read.
    pub records_read: u64,
    pub records_kept: u64,
}

// ── short-window counters, kept in memory on purpose ──────

struct Behavior {
    hits: Shards<VecDeque<f64>>,
    misses: Shards<VecDeque<f64>>,
    /// When a key was last flagged, and the window that was asked about.
    flagged: Mutex<HashMap<String, (f64, f64)>>,
}

impl Behavior {
    fn new() -> Behavior {
        Behavior { hits: Shards::new(256), misses: Shards::new(256), flagged: Mutex::new(HashMap::new()) }
    }

    /// Add `now` and return how many are within the window. `keep` is the largest count that is
    /// ever compared with: older entries than that many cannot change the comparison, so a client
    /// that sends without pause does not grow a list without end.
    fn push(bucket: &mut VecDeque<f64>, now: f64, window: f64, keep: usize) -> usize {
        bucket.push_back(now);
        while bucket.front().is_some_and(|first| *first < now - window) {
            bucket.pop_front();
        }
        while bucket.len() > keep.max(1) {
            bucket.pop_front();
        }
        bucket.len()
    }

    fn hit(&self, key: &str, now: f64, window: f64, keep: usize) -> usize {
        if self.hits.len() > REMEMBERED {
            self.hits.clear();
        }
        self.hits.with(key, VecDeque::new, |bucket| Behavior::push(bucket, now, window, keep))
    }

    fn miss(&self, key: &str, now: f64, window: f64, keep: usize) -> usize {
        if self.misses.len() > REMEMBERED {
            self.misses.clear();
        }
        self.misses.with(key, VecDeque::new, |bucket| Behavior::push(bucket, now, window, keep))
    }

    fn misses(&self, key: &str, now: f64, window: f64) -> usize {
        self.misses
            .peek(key, |bucket| {
                while bucket.front().is_some_and(|first| *first < now - window) {
                    bucket.pop_front();
                }
                bucket.len()
            })
            .unwrap_or(0)
    }

    /// True the first time a key is seen within a window.
    fn once(&self, key: &str, now: f64, window: f64) -> bool {
        let mut flagged = locked(&self.flagged);
        if flagged.len() > REMEMBERED {
            // An entry whose window is over answers as if it were not there.
            flagged.retain(|_, (last, window)| now - *last < *window);
        }
        match flagged.get_mut(key) {
            Some((last, _)) if now - *last < window => false,
            Some(entry) => {
                *entry = (now, window);
                true
            }
            None => {
                if now < window {
                    // `now - 0.0 < window`: Python finds no entry and compares with zero.
                    return false;
                }
                flagged.insert(key.to_string(), (now, window));
                true
            }
        }
    }
}

/// How many entries of a window of requests can matter for `count > limit`.
fn keep_above(limit: f64) -> usize {
    if limit.is_finite() && limit >= 0.0 {
        (limit.floor() as usize).saturating_add(1)
    } else {
        1
    }
}

/// How many entries can matter for `count >= limit`.
fn keep_from(limit: f64) -> usize {
    if limit.is_finite() && limit >= 1.0 {
        limit.ceil() as usize
    } else {
        1
    }
}

// ── decisions that wait for their outcome ─────────────────

struct Waiting {
    payload: String,
    observed: Vec<String>,
    benign: bool,
    principal: String,
    stored: bool,
}

/// `_pending`: by event id, in the order they came, the oldest forgotten beyond `WAITING`.
///
/// Every request puts one in and its outcome takes it out, on whatever threads. The decisions are
/// kept in parts by their id; the order they came in is a queue every thread adds to and one
/// thread at a time reads, when there are too many or when most of the queue has been answered.
/// On one thread that forgets exactly what the Python engine forgets. With several, the order is
/// the order the queue was added to, and there may be a few more than `WAITING` for a moment.
struct Pending {
    parts: Vec<Mutex<HashMap<String, (u64, Waiting)>>>,
    /// How many came, how many wait, and how many ids have left the queue.
    came: AtomicU64,
    waiting: AtomicUsize,
    left: AtomicU64,
    arrived: std::sync::mpsc::Sender<Arrival>,
    order: Mutex<(std::sync::mpsc::Receiver<Arrival>, VecDeque<Arrival>)>,
}

/// The number a decision came under, and its id.
type Arrival = (u64, String);

impl Pending {
    fn new() -> Pending {
        let (arrived, received) = std::sync::mpsc::channel();
        Pending {
            parts: (0..256).map(|_| Mutex::new(HashMap::new())).collect(),
            came: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
            left: AtomicU64::new(0),
            arrived,
            order: Mutex::new((received, VecDeque::new())),
        }
    }

    fn part(&self, id: &str) -> &Mutex<HashMap<String, (u64, Waiting)>> {
        &self.parts[locks::spread(id) % self.parts.len()]
    }

    fn insert(&self, id: &str, waiting: Waiting) {
        let key = id.to_string();
        let number = {
            let mut part = briefly(self.part(id));
            if let Some(entry) = part.get_mut(id) {
                // An id that is there keeps its place in the order.
                entry.1 = waiting;
                return;
            }
            let number = self.came.fetch_add(1, Ordering::AcqRel) + 1;
            part.insert(key, (number, waiting));
            number
        };
        let _ = self.arrived.send((number, id.to_string()));
        let waiting = self.waiting.fetch_add(1, Ordering::AcqRel) + 1;
        let queued = self.came.load(Ordering::Acquire).saturating_sub(self.left.load(Ordering::Acquire)) as usize;
        if waiting > WAITING || queued > 4 * (waiting + 1024) {
            self.tidy();
        }
    }

    fn take(&self, id: &str) -> Option<Waiting> {
        let taken = briefly(self.part(id)).remove(id);
        if taken.is_some() {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
        }
        taken.map(|entry| entry.1)
    }

    /// Forget the oldest while there are too many, and let go of the ids whose outcome has arrived.
    fn tidy(&self) {
        let mut order = match self.order.try_lock() {
            Ok(order) => order,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return, // another thread is at it
        };
        let (received, line) = &mut *order;
        line.extend(received.try_iter());
        let before = line.len();
        let waits = |number: u64, id: &str| briefly(self.part(id)).get(id).is_some_and(|entry| entry.0 == number);
        while self.waiting.load(Ordering::Acquire) > WAITING {
            let Some((number, oldest)) = line.pop_front() else { break };
            let mut part = briefly(self.part(&oldest));
            if part.get(&oldest).is_some_and(|entry| entry.0 == number) {
                part.remove(&oldest);
                self.waiting.fetch_sub(1, Ordering::AcqRel);
            }
        }
        while line.front().is_some_and(|(number, id)| !waits(*number, id)) {
            line.pop_front();
        }
        if line.len() > 4 * (self.waiting.load(Ordering::Acquire) + 1024) {
            line.retain(|(number, id)| waits(*number, id));
        }
        self.left.fetch_add((before - line.len()) as u64, Ordering::AcqRel);
    }
}

/// A record as the store has it, and the round of reading it belongs to (`Engine::epoch`).
struct Entry {
    epoch: u64,
    state: State,
}

/// The records of clients as the store has them, kept in memory.
///
/// The Python engine reads a client's record from the store for every request. Many threads
/// doing that meet inside SQLite, at the one lock a process has for a database's shared memory.
/// So a record that was read is kept, and used again for as long as it is certain that it is
/// still what the store holds:
///
/// * Nobody else has committed anything. `store::Watch` reads the head of the write-ahead log's
///   index, which changes with every commit by any process; a request looks at it once, and if it
///   is not the head this engine last knew (`Engine::known`), nothing kept is used. When a commit
///   by somebody else is seen, everything kept until then is void (`Engine::epoch` goes up).
/// * What this engine itself commits it writes down here as well, record by record, after the
///   commit and before it lets go of the lock that covers the record.
///
/// So a record taken from here is the record a `SELECT` would have returned at the moment the head
/// was looked at. `immunity-edge replay --check` reads it from the store as well, every time, and
/// fails the request if the two differ.
struct Kept {
    parts: Vec<RwLock<HashMap<String, Arc<Entry>>>>,
    count: AtomicUsize,
}

impl Kept {
    fn new(parts: usize) -> Kept {
        Kept { parts: (0..parts.max(1)).map(|_| RwLock::new(HashMap::new())).collect(), count: AtomicUsize::new(0) }
    }

    fn part(&self, key: &str) -> &RwLock<HashMap<String, Arc<Entry>>> {
        &self.parts[locks::spread(key) % self.parts.len()]
    }

    fn get(&self, key: &str, epoch: u64) -> Option<Arc<Entry>> {
        let part = self.part(key).read().unwrap_or_else(|poisoned| poisoned.into_inner());
        part.get(key).filter(|entry| entry.epoch == epoch).cloned()
    }

    /// Keep what was read, if `still` holds: asked with the entry's part locked, so that whoever
    /// makes it false and then changes the entry cannot come in between.
    fn put(&self, key: &str, entry: Entry, still: impl FnOnce() -> bool) {
        if self.count.load(Ordering::Relaxed) > 4 * REMEMBERED {
            self.clear();
        }
        let mut part = self.part(key).write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if still() && part.insert(key.to_string(), Arc::new(entry)).is_none() {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Replace what is kept for `key` by what `with` makes of it, or drop it. Nothing kept stays nothing.
    fn change(&self, key: &str, with: impl FnOnce(&Entry) -> Option<Entry>) {
        let mut part = self.part(key).write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(old) = part.get(key) else { return };
        match with(old) {
            Some(new) => {
                part.insert(key.to_string(), Arc::new(new));
            }
            None => {
                part.remove(key);
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn clear(&self) {
        for part in &self.parts {
            let mut part = part.write().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.count.fetch_sub(part.len(), Ordering::Relaxed);
            part.clear();
        }
    }
}

/// Whether the head of the write-ahead log's index, as it is read here, is the live one.
const UNCONFIRMED: u8 = 0;
const LIVE: u8 = 1;
const NOT_LIVE: u8 = 2;

/// What is remembered about a blocked client so that its requests can be refused without reading
/// its record: blocked until, record read at, incident, start of the minute, judged in it.
struct Blocked {
    until: f64,
    read_at: f64,
    incident: String,
    minute: f64,
    judged: i64,
}

/// The window of the sample of normal traffic as it was last heard of from the store.
struct Reservoir {
    window: i64,
    seen: i64,
    full: bool,
    checked: f64,
    waiting: i64,
}

/// What a thread works with while it handles one call: a connection of its own for reading, and
/// the policy as of the last time it looked.
struct Seat {
    db: Option<Db>,
    watch: Option<Watch>,
    /// When this thread last looked whether the store had changed, and what it found (`Engine::stamp`).
    looked: Option<(Instant, Option<u64>)>,
    published: Arc<Published>,
    generation: u64,
}

pub struct Engine {
    world: Arc<dyn World>,
    db_path: PathBuf,
    policy_path: PathBuf,
    alerts_path: PathBuf,
    current: RwLock<Arc<Published>>,
    generation: AtomicU64,
    seats: Vec<Mutex<Seat>>,
    writer: Mutex<Db>,
    /// Whose turn it is to write. A decision takes it before the writer, and waits for it no longer
    /// than a request may wait at all: see `Work::begin`.
    turn: Stripes,
    door: Door,
    /// How many requests are waiting for a seat, and how many for their turn to write. They are
    /// counted apart: a request that is waiting to write keeps its seat, and those that wait for
    /// a seat must not take the places of those that wait to write.
    waiting_for_a_seat: AtomicUsize,
    waiting_to_write: AtomicUsize,
    gate: Gate,
    stripes: Stripes,
    records: Records,
    behavior: Behavior,
    web_history: Mutex<crate::web_profile::History>,
    pending: Pending,
    blocked: RwLock<HashMap<String, Blocked>>,
    blocked_count: AtomicUsize,
    /// Requests not yet added to a principal's stored count.
    uncounted: Tally,
    /// The records of clients as the store has them: see `Kept`.
    kept: Kept,
    /// The head of the write-ahead log's index after the last commit this engine made or took
    /// note of (`Tide::mark`); zero when that is not known.
    known: AtomicU64,
    /// Goes up whenever somebody else was seen to have committed: what was kept before is void.
    epoch: AtomicU64,
    /// Odd while a transaction of this engine is being committed and what is kept in memory is
    /// being brought in line with it; goes up by two for every commit.
    commits: AtomicU64,
    trusted: AtomicU8,
    /// For how long a thread goes by what it last saw of the store's head before it looks again.
    /// Zero: every request looks. See `looking_every`.
    look_every: Duration,
    /// Read every record from the store as well and fail if what was kept differs (`replay --check`).
    check: bool,
    reservoir: Mutex<Option<Reservoir>>,
    /// When the counts kept in memory were last written, when the store was last looked at, and
    /// until when the fever lasts: floats, as their bits.
    counted: AtomicU64,
    checked: AtomicU64,
    fever_until: AtomicU64,
    judged: Count,
    refused: Count,
    refused_from_memory: Count,
    not_judged: AtomicU64,
    not_recorded: AtomicU64,
    failed: AtomicU64,
    records_read: Count,
    records_kept: Count,
    /// The rules an alert was written for, and the version of the rules they belong to.
    not_portable: Mutex<(String, HashSet<String>)>,
    alerts: Mutex<()>,
}

/// What `Work::begin` answers when the store's writer is not free in time, and what a statement
/// ends with that waited in vain for a lock another process holds.
const STORE_BUSY: &str = crate::store::BUSY;
/// How many requests may be waiting at a time, for a connection or for their turn to write. With
/// that many already waiting, the next one would wait for nothing: it gets its answer at once.
const MAY_WAIT: usize = 64;

/// How many requests are judged at a time: about as many as there are processors to judge them.
///
/// A server gives every connection a thread, and there may be a thousand connections. If all of
/// them were let in at once, most would hold a seat or a lock while their thread waits for a
/// processor, and the others would find nothing free. So a request waits at the door, where it
/// costs nothing, and those inside get on with it.
struct Door {
    inside: Mutex<usize>,
    left: Condvar,
    room: usize,
    waiting: AtomicUsize,
}

/// A request that is inside.
struct Inside<'a>(&'a Door);

impl Door {
    fn new(room: usize) -> Door {
        Door { inside: Mutex::new(0), left: Condvar::new(), room, waiting: AtomicUsize::new(0) }
    }

    /// Come in, by `deadline` at the latest. None if there is no room by then.
    ///
    /// Whoever waits here is asleep and in nobody's way, so everybody may wait. Turning requests
    /// away at once when many are waiting was tried: answering them cost the processors that the
    /// requests inside needed, and fewer were judged, not more.
    fn enter(&self, deadline: Option<Instant>) -> Option<Inside<'_>> {
        let mut inside = locked(&self.inside);
        if *inside >= self.room {
            self.waiting.fetch_add(1, Ordering::Relaxed);
            let _waiting = InLine(&self.waiting);
            while *inside >= self.room {
                inside = match deadline {
                    None => self.left.wait(inside).unwrap_or_else(|poisoned| poisoned.into_inner()),
                    Some(deadline) => {
                        let left = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
                        self.left.wait_timeout(inside, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0
                    }
                };
            }
        }
        *inside += 1;
        Some(Inside(self))
    }
}

impl Drop for Inside<'_> {
    fn drop(&mut self) {
        *locked(&self.0.inside) -= 1;
        self.0.left.notify_one();
    }
}

/// One of the requests that are waiting.
struct InLine<'a>(&'a AtomicUsize);

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn store_busy(fault: &Fault) -> bool {
    fault.0 == STORE_BUSY
}

fn float_of(bits: &AtomicU64) -> f64 {
    f64::from_bits(bits.load(Ordering::Acquire))
}

/// `0.5 ** exponent`, by the `pow` of the C library, as Python computes it. The base is hidden
/// from the compiler, which would otherwise turn this into `exp2(-exponent)`: the same number
/// mathematically, and not always the same float.
fn half_to_the(exponent: f64) -> f64 {
    std::hint::black_box(0.5f64).powf(exponent)
}

/// A label that Python does arithmetic with: an integer, a float or a boolean.
fn label_number(state: &State, name: &str, default: f64) -> Outcome<f64> {
    match pyjson::find(&state.labels, name) {
        None => Ok(default),
        Some(value) => value.number().ok_or_else(|| Fault(format!("the label {name} of {} is not a number", state.key))),
    }
}

/// `int(labels.get(name, 0))`.
fn label_int(state: &State, name: &str) -> Outcome<i64> {
    match pyjson::find(&state.labels, name) {
        None => Ok(0),
        Some(value) => value.int().ok_or_else(|| Fault(format!("the label {name} of {} is not a number", state.key))),
    }
}

/// A fingerprint is shared by many people. It only stands for a client once somebody escalated it
/// on purpose.
fn fingerprint(key: &str) -> bool {
    key.starts_with("fp:")
}

fn escalated(state: &State) -> bool {
    pyjson::find(&state.labels, "escalated").is_some()
}

/// The shape every request read by `http_event` has: a client, then fingerprints, none twice.
fn usual(principals: &[String]) -> bool {
    match principals.split_first() {
        None => false,
        Some((first, rest)) => {
            !fingerprint(first) && rest.iter().enumerate().all(|(index, key)| fingerprint(key) && !rest[..index].contains(key))
        }
    }
}

/// A text field of a view, as `view.get(name, "")` used as text.
fn text_of<'a>(view: &'a Value, name: &str) -> Outcome<&'a str> {
    match view.get(name) {
        None => Ok(""),
        Some(Value::String(text)) => Ok(text),
        Some(_) => Err(Fault(format!("'{name}' of a view is not text"))),
    }
}

/// `view.get("path_clean", "/")`, or None for a value Python reads as false.
fn path_of(view: &Value) -> Outcome<Option<&str>> {
    match view.get("path_clean") {
        None => Ok(Some("/")),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(other) if !pyjson::truthy(Some(other)) => Ok(None),
        Some(_) => Err(Fault("'path_clean' of a view is not text".to_string())),
    }
}

/// `engine._payload((surface, kind, principals, stored_view(view)), respelled)`: the text an event is stored as.
///
/// The fields come in the order the view has them, which is the order `http_event` gave them:
/// `serde_json` is built here with "preserve_order", and the stored text depends on it.
pub(crate) fn payload(event: &Event) -> String {
    let mut out = String::with_capacity(768);
    out.push_str("{\"surface\": \"server\", \"kind\": \"http.request\", \"principals\": [");
    for (index, principal) in event.principals.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        pyjson::write_str(&mut out, principal, false);
    }
    out.push_str("], \"view\": {");
    if let Some(members) = event.view.as_object() {
        // `stored_view`: the part of a view that is safe to keep on disk.
        let mut first = true;
        // Fields that start with an underscore hold what must not be kept: the raw secrets. One of
        // them, `_kept`, holds what is kept in the place of other fields: the query, the target and
        // the parameters without the values of those that are named like credentials. Rules saw
        // the values; what is written down does not have them. As `dict.update` does it: a field
        // the view has keeps its place, any other comes last.
        let replaced = members.get("_kept").and_then(Value::as_object);
        let request = members.contains_key("method") || replaced.is_some_and(|replaced| replaced.contains_key("method"));
        let shown = members.iter().filter(|(key, _)| !key.starts_with('_')).map(|(key, value)| (key, replaced.and_then(|replaced| replaced.get(key)).unwrap_or(value)));
        let added = replaced.into_iter().flatten().filter(|(key, _)| key.starts_with('_') || !members.contains_key(key.as_str()));
        for (key, value) in shown.chain(added) {
            if !first {
                out.push_str(", ");
            }
            first = false;
            pyjson::write_str(&mut out, key, false);
            out.push_str(": ");
            match value {
                Value::String(text) if matches!(key.as_str(), "body" | "input" | "command") => {
                    let kept = &text[..text.char_indices().nth(4096).map_or(text.len(), |(at, _)| at)];
                    if key == "body" && request {
                        // A request's body, not a tool's.
                        pyjson::write_str(&mut out, &redact_body(kept), false);
                    } else {
                        pyjson::write_str(&mut out, kept, false);
                    }
                }
                other => pyjson::write_serde(&mut out, other, false),
            }
        }
    }
    out.push('}');
    if !event.respelled.is_empty() {
        out.push_str(", \"respelled\": [");
        for (index, name) in event.respelled.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            pyjson::write_str(&mut out, name, false);
        }
        out.push(']');
    }
    out.push('}');
    out
}

impl Engine {
    /// Open the engine on a home directory the Python side prepared: `HOME/edge/policy.json` and
    /// `HOME/immunity.db`.
    pub fn open(home: &Path, world: Arc<dyn World>) -> Result<Engine, String> {
        let policy_path = home.join("edge").join("policy.json");
        let published = Arc::new(Published::read(&policy_path)?);
        let db_path = home.join("immunity.db");
        let writer = Db::open(&db_path, &world)?;
        writer.check_schema(&db_path)?;
        let now = world.now();
        let fever = Engine::stored_fever(&writer).map_err(|fault| format!("{}: {}", db_path.display(), fault.0))?;
        let threads = std::thread::available_parallelism().map_or(8, usize::from);
        let seats: Vec<Mutex<Seat>> =
            // More seats than requests may be waiting for their turn to write, each of which keeps its
            // seat: a request that writes nothing must still find one.
            (0..(8 * threads).clamp(2 * MAY_WAIT, 512)).map(|_| Mutex::new(Seat { db: None, watch: None, looked: None, published: Arc::clone(&published), generation: 0 })).collect();
        let known = Watch::open(&db_path).and_then(|watch| watch.read()).map_or(0, |tide| tide.mark);
        let lanes = seats.len();
        let engine = Engine {
            world,
            db_path,
            policy_path,
            alerts_path: home.join("alerts.jsonl"),
            current: RwLock::new(Arc::clone(&published)),
            generation: AtomicU64::new(0),
            seats,
            writer: Mutex::new(writer),
            turn: Stripes::new(1),
            door: Door::new((2 * threads).clamp(4, MAY_WAIT)),
            waiting_for_a_seat: AtomicUsize::new(0),
            waiting_to_write: AtomicUsize::new(0),
            gate: Gate::new(threads.clamp(4, 64)),
            stripes: Stripes::new(16384),
            records: Records::new(1024),
            behavior: Behavior::new(),
            web_history: Mutex::new(crate::web_profile::History::default()),
            pending: Pending::new(),
            blocked: RwLock::new(HashMap::new()),
            blocked_count: AtomicUsize::new(0),
            uncounted: Tally::new(lanes),
            kept: Kept::new(256),
            known: AtomicU64::new(known),
            epoch: AtomicU64::new(0),
            commits: AtomicU64::new(0),
            trusted: AtomicU8::new(UNCONFIRMED),
            look_every: Duration::ZERO,
            check: false,
            reservoir: Mutex::new(None),
            counted: AtomicU64::new(now.to_bits()),
            checked: AtomicU64::new(now.to_bits()),
            fever_until: AtomicU64::new(fever.to_bits()),
            judged: Count::new(),
            refused: Count::new(),
            refused_from_memory: Count::new(),
            not_judged: AtomicU64::new(0),
            not_recorded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            records_read: Count::new(),
            records_kept: Count::new(),
            not_portable: Mutex::new((String::new(), HashSet::new())),
            alerts: Mutex::new(()),
        };
        engine.report_not_portable(&published);
        Ok(engine)
    }

    /// A client's lock, as a request of that client holds it while it is judged. For tests and for
    /// `replay`, which stand for a busy engine by holding it.
    pub fn hold_client(&self, key: &str) -> locks::Held<'_> {
        self.stripes.hold(key, None).expect("without a deadline the lock is had in the end")
    }

    /// The turn at the store's writer, as a decision holds it while it writes. For tests.
    #[cfg(test)]
    pub fn hold_writer(&self) -> locks::Held<'_> {
        self.turn.hold("", None).expect("without a deadline the turn is had in the end")
    }

    /// The clients whose record as kept in memory is not the record in the store. With nothing in
    /// progress there must be none.
    #[cfg(test)]
    pub fn kept_wrongly(&self) -> Vec<String> {
        let epoch = self.epoch.load(Ordering::Acquire);
        let db = Db::open(&self.db_path, &self.world).expect("the store opens");
        let mut wrong = Vec::new();
        for part in &self.kept.parts {
            for (key, entry) in part.read().unwrap().iter() {
                if entry.epoch == epoch && db.principal(key).expect("a record is read") != entry.state {
                    wrong.push(format!("{key}: kept {:?}", entry.state));
                }
            }
        }
        wrong
    }

    /// The same engine, looking whether another process committed something not for every request
    /// but at most this often on each thread.
    ///
    /// Looking is a system call on a file that every thread reads, and on some systems (macOS)
    /// those calls wait for each other. With an interval, what another process writes (an operator
    /// who blocks a client, the defender) is seen by the requests that begin more than that long
    /// after it; what this engine writes itself is always known at once. The Python engine takes
    /// some 50 microseconds to judge a request and does not see what is written meanwhile either,
    /// so an interval of that order changes nothing anybody could tell. It is still a choice, and
    /// it is left to whoever runs the engine: the default is to look every time.
    #[allow(dead_code)] // for the server layer, which is the next stage; the measurements use it
    pub fn looking_every(mut self, every: Duration) -> Engine {
        self.look_every = every;
        self
    }

    /// The same engine, checking every record it kept in memory against the store: for a run on one
    /// thread that is compared with the Python engine.
    pub fn checking_records(mut self) -> Engine {
        self.check = true;
        self
    }

    /// The policy in force: the rules and the configuration as Python published them.
    pub fn published(&self) -> Arc<Published> {
        Arc::clone(&self.current.read().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    pub fn counters(&self) -> Counters {
        Counters {
            not_recorded: self.not_recorded.load(Ordering::Relaxed),
            judged: self.judged.total(),
            refused: self.refused.total(),
            refused_from_memory: self.refused_from_memory.total(),
            not_judged: self.not_judged.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            rules_not_portable: locked(&self.not_portable).1.len() as u64,
            records_read: self.records_read.total(),
            records_kept: self.records_kept.total(),
        }
    }

    // ── alerts: `notify.emit` ─────────────────────────────
    pub(crate) fn alert(&self, kind: &str, payload: Vec<(&str, Json)>) {
        let mut record = vec![("ts".to_string(), Json::Float(self.world.now())), ("kind".to_string(), Json::text(kind))];
        for (name, value) in payload {
            pyjson::set(&mut record, name, value);
        }
        let mut line = pyjson::dumps(&Json::Dict(record), false);
        line.push('\n');
        let _one_at_a_time = locked(&self.alerts);
        // Recording an alert must never break request handling.
        if let Ok(mut file) = std::fs::OpenOptions::new().append(true).create(true).open(&self.alerts_path) {
            let _ = file.write_all(line.as_bytes());
        }
    }

    fn report_not_portable(&self, published: &Published) {
        let version = pyjson::dumps(&published.version, true);
        {
            let mut reported = locked(&self.not_portable);
            if reported.0 != version {
                reported.0 = version;
                reported.1.clear();
            }
        }
        for rule in &published.rules {
            if let Some(why) = &rule.not_portable {
                self.not_portable(rule, why);
            }
        }
    }

    /// Normal and overloaded evaluation use the same limit policy. A failed observation cannot veto.
    fn matches_rule(&self, rule: &Rule, view: &Value, reasons: &mut Vec<Reason>) -> bool {
        if rule.not_portable.is_some() {
            return false;
        }
        match rule.matcher.checked(view) {
            (Ok(hit), _) => hit,
            (Err(fault), limited) => {
                self.not_portable(rule, &fault.0);
                if limited && !rule.observing && rule.action != "tag" {
                    reasons.push(Reason::stage("guard.rule_limit", "A protective rule could not finish"));
                }
                false
            }
        }
    }

    /// A rule this engine cannot evaluate: say so once for each rule and version of the rules.
    fn not_portable(&self, rule: &Rule, why: &str) {
        if locked(&self.not_portable).1.insert(rule.id.clone()) {
            self.alert("rule-not-portable", vec![("id", Json::text(&rule.id)), ("title", Json::text(&rule.title)), ("why", Json::text(why))]);
        }
    }

    // ── the policy and what other processes did ───────────
    /// Join the requests that are waiting for the same thing, unless there are too many already.
    fn wait_with_the_others(waiting: &AtomicUsize) -> Option<InLine<'_>> {
        if waiting.fetch_add(1, Ordering::AcqRel) >= MAY_WAIT {
            waiting.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(InLine(waiting))
    }

    fn seat(&self) -> MutexGuard<'_, Seat> {
        self.seat_by(None).unwrap_or_else(|| locked(&self.seats[locks::seat() % self.seats.len()]))
    }

    /// A seat: a connection to the store and the policy in force, for the time of one request.
    /// There are fewer of them than there may be requests at a time. None if no seat is free by
    /// `deadline`; without a deadline the wait is as long as it takes.
    fn seat_by(&self, deadline: Option<Instant>) -> Option<MutexGuard<'_, Seat>> {
        let count = self.seats.len();
        let mine = locks::seat() % count;
        let mut waiting = None;
        loop {
            for step in 0..count {
                match self.seats[(mine + step) % count].try_lock() {
                    Ok(seat) => return Some(seat),
                    Err(std::sync::TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
                    Err(std::sync::TryLockError::WouldBlock) => {}
                }
            }
            match deadline {
                None => return Some(locked(&self.seats[mine])),
                Some(deadline) if Instant::now() >= deadline => return None,
                Some(_) => {
                    if waiting.is_none() {
                        waiting = Some(Engine::wait_with_the_others(&self.waiting_for_a_seat)?);
                    }
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        }
    }

    /// Give the seat its connection and the policy in force.
    fn ready(&self, seat: &mut Seat) -> Outcome<()> {
        if seat.db.is_none() {
            seat.db = Some(Db::open(&self.db_path, &self.world).map_err(Fault)?);
            seat.watch = Watch::open(&self.db_path);
        }
        let generation = self.generation.load(Ordering::Acquire);
        if seat.generation != generation {
            seat.published = Arc::clone(&self.current.read().unwrap_or_else(|poisoned| poisoned.into_inner()));
            seat.generation = generation;
        }
        Ok(())
    }

    fn in_force(&self) -> Arc<Published> {
        Arc::clone(&self.current.read().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    fn install(&self, published: Published) {
        let published = Arc::new(published);
        *self.current.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::clone(&published);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.report_not_portable(&published);
    }

    fn stored_fever(db: &Db) -> Outcome<f64> {
        match db.get("fever_until")? {
            None => Ok(0.0),
            Some(value) => value.float().ok_or_else(|| Fault("'fever_until' in the store is not a number".to_string())),
        }
    }

    /// Read the policy again, whatever it says.
    pub fn reload(&self) -> Result<(), String> {
        let now = self.world.now();
        self.install(Published::read(&self.policy_path)?);
        self.checked.store(now.to_bits(), Ordering::Release);
        let mut seat = self.seat();
        self.ready(&mut seat).map_err(|fault| fault.0)?;
        let fever = seat.db.as_ref().map_or(Ok(0.0), Engine::stored_fever).map_err(|fault| fault.0)?;
        self.fever_until.store(fever.to_bits(), Ordering::Release);
        Ok(())
    }

    /// `_refresh`: every two seconds, see whether the rules changed, whether there is a fever, and
    /// who is blocked.
    fn refresh(&self, seat: &mut Seat, now: f64) -> Outcome<()> {
        let checked = self.checked.load(Ordering::Acquire);
        if now - f64::from_bits(checked) < 2.0 {
            return Ok(());
        }
        // One thread looks; the others go on with what they have.
        if self.checked.compare_exchange(checked, now.to_bits(), Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Ok(());
        }
        let stored = match &seat.db {
            Some(db) => db.get("rules_version")?.unwrap_or(Json::Int(0)),
            None => return Err(Fault("no connection to the store".to_string())),
        };
        if !stored.same(&seat.published.version) {
            // The rules changed. The Python side publishes them again; until the file carries
            // another version than the one in force, the rules in force stay.
            match Published::read(&self.policy_path) {
                Ok(published) if !published.version.same(&seat.published.version) => self.install(published),
                Ok(_) => {}
                Err(error) => {
                    if self.behavior.once("edge-policy", now, 60.0) {
                        self.alert("guard-failure", vec![("where", Json::text("edge policy")), ("error", Json::Str(error))]);
                    }
                }
            }
            self.ready(seat)?;
        }
        let Some(db) = &seat.db else { return Err(Fault("no connection to the store".to_string())) };
        self.fever_until.store(Engine::stored_fever(db)?.to_bits(), Ordering::Release);
        self.sync_blocked(db, &seat.published, now)
    }

    /// Bring what is remembered about blocked clients in line with the store: another process may
    /// have blocked a client or released one.
    fn sync_blocked(&self, db: &Db, published: &Published, now: f64) -> Outcome<()> {
        if published.config.observe {
            return Ok(());
        }
        let mut stored = HashMap::new();
        for row in db.blocked(now)? {
            if fingerprint(&row.key) {
                let labels = pyjson::loads(&row.labels).map_err(|error| Fault(format!("the labels of {} are not JSON: {error}", row.key)))?;
                if labels.get("escalated").is_none() {
                    continue;
                }
            }
            stored.insert(row.key, (row.blocked_until, row.incident));
        }
        let mut blocked = self.blocked.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        blocked.retain(|key, _| stored.contains_key(key));
        for (key, (until, incident)) in stored {
            match blocked.get_mut(&key) {
                Some(known) => known.until = until,
                None => {
                    blocked.insert(key, Blocked { until, read_at: now, incident, minute: now, judged: 0 });
                }
            }
        }
        self.blocked_count.store(blocked.len(), Ordering::Release);
        Ok(())
    }

    // ── records kept in memory ────────────────────────────
    /// The round of reading whose records may be used right now, or None if the store has to be asked.
    fn stamp(&self, watch: &Watch) -> Option<u64> {
        if self.trusted.load(Ordering::Acquire) != LIVE {
            return None;
        }
        let tide = watch.read()?;
        if tide.mark == self.known.load(Ordering::Acquire) {
            // In this order: whoever voids what was kept raises the epoch before it sets `known`.
            return Some(self.epoch.load(Ordering::Acquire));
        }
        // Somebody committed. If it is this engine, in a transaction that is still open or just
        // over, it will say so itself in a moment; if not, start a new round.
        let _no_transaction_of_ours = match self.writer.try_lock() {
            Ok(writer) => writer,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        let tide = watch.read()?;
        if tide.mark != self.known.load(Ordering::Acquire) {
            self.epoch.fetch_add(1, Ordering::AcqRel);
            self.known.store(tide.mark, Ordering::Release);
        }
        Some(self.epoch.load(Ordering::Acquire))
    }

    /// `stamp`, looked up again only if this thread's last look is older than `look_every`.
    fn look(&self, watch: Option<&Watch>, looked: &mut Option<(Instant, Option<u64>)>) -> Option<u64> {
        if let Some((at, stamp)) = looked {
            if !self.look_every.is_zero() && at.elapsed() < self.look_every {
                return *stamp;
            }
        }
        let stamp = watch.and_then(|watch| self.stamp(watch));
        if !self.look_every.is_zero() {
            *looked = Some((Instant::now(), stamp));
        }
        stamp
    }

    /// The records of an event's principals as the store has them, from memory where that is certain
    /// (`stamp`).
    fn records(&self, reader: &Db, stamp: Option<u64>, event: &Event) -> Outcome<Vec<State>> {
        let Some(epoch) = stamp else {
            self.records_read.add(event.principals.len() as u64);
            return reader.principals(&event.principals);
        };
        let commits = self.commits.load(Ordering::Acquire);
        let mut states: Vec<Option<State>> = event.principals.iter().map(|key| self.kept.get(key, epoch).map(|entry| entry.state.clone())).collect();
        let missing: Vec<usize> = (0..states.len()).filter(|index| states[*index].is_none()).collect();
        self.records_kept.add((states.len() - missing.len()) as u64);
        self.records_read.add(missing.len() as u64);
        if !missing.is_empty() {
            let keys: Vec<&str> = missing.iter().map(|index| event.principals[*index].as_str()).collect();
            for (index, state) in missing.iter().zip(reader.principals(&keys)?) {
                // Kept, unless it may be out of date already: a new round began, or this engine
                // committed something while the record was being read. (Which record that commit
                // wrote is not asked: commits are rare next to reads, and a record that is not
                // kept is read again.)
                let still = || self.epoch.load(Ordering::Acquire) == epoch && commits.is_multiple_of(2) && self.commits.load(Ordering::Acquire) == commits;
                self.kept.put(&event.principals[*index], Entry { epoch, state: state.clone() }, still);
                states[*index] = Some(state);
            }
        }
        let states: Vec<State> = states.into_iter().flatten().collect();
        if self.check {
            for (kept, stored) in states.iter().zip(reader.principals(&event.principals)?) {
                if *kept != stored {
                    return Err(Fault(format!("the record of {} kept in memory is not the one in the store", stored.key)));
                }
            }
        }
        Ok(states)
    }

    /// A transaction of this engine was committed. Bring what is kept in memory in line with it,
    /// and take note of where the store now stands. Called with the connection that writes still held.
    fn committed(&self, before: Option<Tide>, after: Option<Tide>, foreign: bool, written: Vec<(String, State, Option<i64>)>, flushed: Vec<(String, i64)>) {
        let wrote = !written.is_empty();
        // What became of the head: nothing (the transaction changed no row), one commit more (ours),
        // or something that cannot be accounted for.
        let (ours, same) = match (before, after) {
            (Some(before), Some(after)) => (after.change == before.change.wrapping_add(1), after.mark == before.mark),
            _ => (false, false),
        };
        if same && wrote {
            // Records were written and the head did not move: what is read here is not the live head.
            self.trusted.store(NOT_LIVE, Ordering::Release);
        } else if ours && self.trusted.load(Ordering::Acquire) == UNCONFIRMED {
            self.trusted.store(LIVE, Ordering::Release);
        }
        if !ours && !same {
            self.epoch.fetch_add(1, Ordering::AcqRel);
        }
        let epoch = self.epoch.load(Ordering::Acquire);
        // What is kept is brought up to date only if it was the store's record until this commit.
        let sure = ours && !foreign;
        for (key, state, added) in written {
            self.kept.change(&key, |old| match added {
                Some(added) if sure && old.epoch == epoch => Some(Entry {
                    epoch,
                    state: State {
                        found: true,
                        // The store keeps the first time it was given; the count is raised, not set.
                        first_seen: if old.state.found { old.state.first_seen } else { state.first_seen },
                        hits: if old.state.found { old.state.hits + added } else { state.hits },
                        ..state
                    },
                }),
                _ => None,
            });
        }
        for (key, count) in flushed {
            self.kept.change(&key, |old| {
                if sure && old.epoch == epoch {
                    let hits = old.state.hits + if old.state.found { count } else { 0 };
                    Some(Entry { epoch, state: State { hits, ..old.state.clone() } })
                } else {
                    None
                }
            });
        }
        match after {
            Some(after) if ours || same => self.known.store(after.mark, Ordering::Release),
            _ => self.known.store(0, Ordering::Release),
        }
    }

    // ── principal state ───────────────────────────────────
    fn fever(&self, now: f64) -> bool {
        now < float_of(&self.fever_until)
    }

    /// `_load`: the stored record with its danger decayed to now.
    fn load(&self, reader: &Db, config: &Config, key: &str, now: f64) -> Outcome<State> {
        let mut state = reader.principal(key)?;
        self.decay(config, &mut state, now);
        Ok(state)
    }

    fn decay(&self, config: &Config, state: &mut State, now: f64) {
        if state.first_seen == 0.0 {
            state.first_seen = now;
        }
        let elapsed = now - if state.updated != 0.0 { state.updated } else { now };
        if elapsed > 0.0 && state.danger != 0.0 {
            state.danger *= half_to_the(elapsed / config.half_life);
            if state.danger < 0.5 {
                state.danger = 0.0;
            }
        }
    }

    fn stage_of(&self, config: &Config, state: &State, now: f64) -> Outcome<usize> {
        if state.blocked_until > now {
            return Ok(BLOCKED);
        }
        let scale = if self.fever(now) { config.fever_multiplier } else { 1.0 };
        if state.danger >= config.quarantine / scale || label_number(state, "_hold_quarantine", 0.0)? > now {
            return Ok(QUARANTINE);
        }
        if state.danger >= config.watch / scale || label_number(state, "_hold_watch", 0.0)? > now {
            return Ok(WATCH);
        }
        Ok(NORMAL)
    }

    /// `standing(...) == "clean"`: may this client be given the benefit of the doubt?
    fn clean(&self, config: &Config, state: &State, now: f64) -> Outcome<bool> {
        if state.blocked_until > now || self.stage_of(config, state, now)? != NORMAL {
            return Ok(false);
        }
        let recent = state.incident_ts != 0.0 && now - state.incident_ts < config.standing_recovery;
        // An incident in which nothing but learned rules objected is not held against the client
        // once its stage is back to normal.
        if recent && pyjson::find(&state.labels, "_soft").and_then(Json::as_str) != Some(state.incident.as_str()) {
            return Ok(false);
        }
        // Requests that matched a learned rule do not earn standing.
        let earned = state.hits - label_int(state, "_lm")?;
        let since = if state.first_seen != 0.0 { state.first_seen } else { now };
        Ok(earned as f64 >= config.established_requests && now - since >= config.established_seconds)
    }

    /// Use one of the passes a client in good standing has for a scoped learned rule.
    fn take_pass(config: &Config, state: &mut State, rule_id: &str, now: f64) -> Outcome<bool> {
        if config.pass_budget <= 0 {
            return Ok(false);
        }
        let (since, used) = (format!("_pt:{rule_id}"), format!("_pn:{rule_id}"));
        if now - label_number(state, &since, 0.0)? >= config.pass_window {
            pyjson::set(&mut state.labels, &since, Json::Float(now));
            pyjson::set(&mut state.labels, &used, Json::Int(0));
        }
        if label_number(state, &used, 0.0)? >= config.pass_budget as f64 {
            return Ok(false);
        }
        let more = match pyjson::find(&state.labels, &used) {
            None => Json::Int(1),
            Some(Json::Int(count)) => Json::Int(count + 1),
            Some(Json::Bool(count)) => Json::Int(i64::from(*count) + 1),
            Some(other) => Json::Float(other.number().unwrap_or(0.0) + 1.0),
        };
        pyjson::set(&mut state.labels, &used, more);
        Ok(true)
    }

    /// Keep a stage for a minimum time. Danger decays every second, so without this a client that
    /// lands exactly on a threshold would drop back below it before its next request.
    fn hold(config: &Config, state: &mut State, stage: usize, now: f64) -> Outcome<()> {
        let until = now + config.hold;
        let names: &[&str] = match stage {
            QUARANTINE | BLOCKED => &["_hold_quarantine", "_hold_watch"],
            WATCH => &["_hold_watch"],
            _ => &[],
        };
        for name in names {
            // max(until, held): what is held stays, as it is, if it lasts longer.
            if label_number(state, name, 0.0)? <= until {
                pyjson::set(&mut state.labels, name, Json::Float(until));
            } else if pyjson::find(&state.labels, name).is_none() {
                pyjson::set(&mut state.labels, name, Json::Int(0));
            }
        }
        Ok(())
    }

    /// A client in good standing matched a learned rule and nothing else objected. From
    /// `clean_quorum` independent clients on, an active rule stops applying to clients in good
    /// standing. True if that is the rule's scope afterwards.
    ///
    /// `db` is the connection that writes, inside its transaction: the rule is read, changed and
    /// written back.
    fn dispute(&self, published: &Published, db: &Db, rule_id: &str, principal: &str, now: f64) -> Outcome<bool> {
        let Some(mut record) = db.antibody(rule_id)? else { return Ok(false) };
        let Json::Dict(mut rule) = std::mem::replace(&mut record.rule, Json::Null) else {
            return Err(Fault(format!("the rule of antibody {rule_id} is not an object")));
        };
        if pyjson::find(&rule, "disputed_by").is_none() {
            rule.push(("disputed_by".to_string(), Json::List(Vec::new())));
        }
        let Some((_, Json::List(who))) = rule.iter_mut().find(|(name, _)| name == "disputed_by") else {
            return Err(Fault(format!("'disputed_by' of antibody {rule_id} is not a list")));
        };
        let fresh = !who.iter().any(|known| known.as_str() == Some(principal));
        if fresh {
            who.push(Json::text(principal));
            let extra = who.len().saturating_sub(50);
            who.drain(..extra);
        }
        let disputing = who.len();
        record.hits += 1;
        record.benign_matches += 1;
        let for_all = pyjson::find(&rule, "scope").is_none_or(|scope| scope.as_str() == Some("all"));
        let scoped = record.state == "active" && for_all && disputing as i64 >= published.config.clean_quorum;
        if scoped {
            pyjson::set(&mut rule, "scope", Json::text("untrusted"));
            record.note = format!("{disputing} clients in good standing matched it; it now applies to other clients only");
        }
        let title = pyjson::find(&rule, "title").cloned().unwrap_or(Json::text(""));
        let untrusted = pyjson::find(&rule, "scope").and_then(Json::as_str) == Some("untrusted");
        record.rule = Json::Dict(rule);
        db.save_antibody(&record, self.world.now())?;
        if scoped {
            // `bump_rules`: tell every process sharing this store that rules changed. The Python
            // side reads the rules again and publishes them; until then the rule in memory is
            // narrowed here.
            db.put("rules_version", &Json::Float(self.world.now()))?;
            published.narrow(rule_id);
            self.in_force().narrow(rule_id);
            self.checked.store(now.to_bits(), Ordering::Release);
            self.fever_until.store(Engine::stored_fever(db)?.to_bits(), Ordering::Release);
        }
        if scoped || fresh {
            let (state, why) = if scoped {
                ("scoped", Json::text(&record.note))
            } else {
                ("disputed", Json::text("a client in good standing matched this rule"))
            };
            self.alert("antibody", vec![("id", Json::text(rule_id)), ("state", Json::text(state)), ("title", title), ("why", why)]);
        }
        Ok(untrusted)
    }

    // ── the decision ──────────────────────────────────────
    /// Decide about a request before it reaches the application.
    pub fn evaluate(&self, event: &Event) -> Decision {
        let now = self.world.now();
        match catch_unwind(AssertUnwindSafe(|| self.evaluate_at(event, now))) {
            Ok(Ok(decision)) => decision,
            // Another process held the store for longer than a request may wait, where it had to
            // be read: as for a request there was no time for.
            Ok(Err(fault)) if store_busy(&fault) => self.no_time(&self.in_force(), event, now),
            Ok(Err(fault)) => self.failure(event, now, &fault.0),
            Err(_) => self.failure(event, now, "panic"),
        }
    }

    /// Until when a request may wait, if there is a limit.
    fn deadline(wait: f64) -> Option<Instant> {
        if wait > 0.0 { Duration::try_from_secs_f64(wait).ok().and_then(|wait| Instant::now().checked_add(wait)) } else { None }
    }

    /// How long a statement may still wait for a lock on the store: what is left of the request's time.
    fn left(deadline: Option<Instant>) -> Option<Duration> {
        deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    fn evaluate_at(&self, event: &Event, now: f64) -> Outcome<Decision> {
        // A guard that makes every request wait is an outage of its own. A request waits at most
        // `server.max_wait_ms` in all: for a connection to the store, for its client's lock, for
        // its turn to write. One that would wait longer gets what stands without the store.
        let wait = self.in_force().config.max_wait;
        let deadline = Engine::deadline(wait);
        let Some(_inside) = self.door.enter(deadline) else {
            return Ok(self.no_time(&self.in_force(), event, now));
        };
        let Some(mut seat) = self.seat_by(deadline) else {
            return Ok(self.no_time(&self.in_force(), event, now));
        };
        self.ready(&mut seat)?;
        // What another process holds of the store is waited for within the same time.
        if let Some(db) = &seat.db {
            db.wait_at_most(Engine::left(deadline));
        }
        self.refresh(&mut seat, now)?;
        let Seat { db, watch, looked, published, .. } = &mut *seat;
        let (published, watch): (&Published, Option<&Watch>) = (published, watch.as_ref());
        let Some(reader) = db.as_ref() else { return Err(Fault("no connection to the store".to_string())) };
        if let Some(refused) = self.still_blocked(published, event, now, false) {
            return Ok(refused);
        }
        let (alone, _passage, _held) = if usual(&event.principals) {
            let passage = self.gate.shared();
            match self.stripes.hold(&event.principals[0], deadline) {
                Some(held) => (false, passage, Some(held)),
                None => return Ok(self.no_time(published, event, now)),
            }
        } else {
            (true, self.gate.alone(), None)
        };
        if event.principals.is_empty() {
            return Err(Fault("an event without principals".to_string()));
        }
        if !event.view.is_object() {
            return Err(Fault("the view of an event is not an object".to_string()));
        }
        // Before the records are read: see `Records::version`.
        let versions: Vec<u64> = event.principals.iter().enumerate().map(|(index, key)| if index > 0 { self.records.version(self.records.stripe(key)) } else { 0 }).collect();
        // An event of an unusual shape is judged alone and reads the store, as the Python engine does.
        let stamp = if alone { None } else { self.look(watch, looked) };
        let mut states = self.records(reader, stamp, event)?;
        for state in &mut states {
            self.decay(&published.config, state, now);
        }
        let mut work = Work::new(self, published, reader, watch, now, alone, versions, deadline);
        let decision = work.decide(event, &mut states)?;
        if decision.shed {
            drop(work);
            self.unrecorded(published, now);
            return Ok(decision);
        }
        if self.uncounted.len() > 0 {
            let counted = self.counted.load(Ordering::Acquire);
            if now - f64::from_bits(counted) >= 60.0
                && self.counted.compare_exchange(counted, now.to_bits(), Ordering::AcqRel, Ordering::Acquire).is_ok()
            {
                match work.begin() {
                    Ok(()) => work.write_counts()?,
                    // The counts stay in memory until there is time to write them.
                    Err(fault) if store_busy(&fault) => self.counted.store(counted, Ordering::Release),
                    Err(fault) => return Err(fault),
                }
            }
        }
        work.commit()?;
        self.judged.add(1);
        if decision.blocked() {
            self.refused.add(1);
        }
        Ok(decision)
    }

    /// `_still_blocked`: refuse a client that was blocked a moment ago without reading its record
    /// again.
    ///
    /// Its requests are judged and recorded in full up to `server.blocked_recorded_per_minute`, and
    /// after that one every `server.blocked_recheck_seconds`; the rest are refused from memory and
    /// counted. `whenever` leaves the two allowances out.
    fn still_blocked(&self, published: &Published, event: &Event, now: f64, whenever: bool) -> Option<Decision> {
        let config = &published.config;
        if self.blocked_count.load(Ordering::Acquire) == 0 || config.observe {
            return None;
        }
        let incident = {
            let blocked = self.blocked.read().unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut found = None;
            for key in &event.principals {
                let Some(entry) = blocked.get(key) else { continue };
                if entry.until <= now {
                    return None;
                }
                if !whenever
                    && (config.blocked_recheck <= 0.0 || now - entry.read_at >= config.blocked_recheck || now - entry.minute >= 60.0 || entry.judged < config.blocked_recorded)
                {
                    return None;
                }
                found = Some((key, entry.incident.clone()));
                break;
            }
            found
        };
        let (key, incident) = incident?;
        if self.uncounted.len() > REMEMBERED {
            self.uncounted.clear();
        }
        self.uncounted.add(key);
        self.refused_from_memory.add(1);
        let mut decision = Decision::plain("deny", "blocked", event);
        decision.reasons.push(Reason::stage("stage.blocked", "This client is blocked"));
        decision.incident = incident;
        decision.fever = self.fever(now);
        Some(decision)
    }

    fn remember_blocked(&self, states: &[State], now: f64) {
        let mut blocked = self.blocked.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        for state in states {
            let counts = !fingerprint(&state.key) || escalated(state);
            if counts && state.blocked_until > now {
                if blocked.len() > REMEMBERED {
                    blocked.retain(|_, entry| entry.until > now);
                }
                let (minute, judged) = match blocked.get(&state.key) {
                    Some(known) if now - known.minute < 60.0 => (known.minute, known.judged + 1),
                    _ => (now, 1),
                };
                blocked.insert(state.key.clone(), Blocked { until: state.blocked_until, read_at: now, incident: state.incident.clone(), minute, judged });
            } else {
                blocked.remove(&state.key);
            }
        }
        self.blocked_count.store(blocked.len(), Ordering::Release);
    }

    /// The answer for a request there was no time for: a client known to be blocked is refused,
    /// any other gets what `server.overload` says. For a server layer that sheds load before it
    /// asks, and what `evaluate` answers when a request would wait too long.
    pub fn not_judged(&self, event: &Event) -> Decision {
        let now = self.world.now();
        match catch_unwind(AssertUnwindSafe(|| self.unjudged(&self.in_force(), event, now))) {
            Ok(decision) => decision,
            Err(_) => self.failure(event, now, "panic"),
        }
    }

    fn unjudged(&self, published: &Published, event: &Event, now: f64) -> Decision {
        // Not judging a request must never let a client through that is known to be blocked.
        if let Some(refused) = self.still_blocked(published, event, now, true) {
            return refused;
        }
        // It is still counted against its sender's rate, and a client that sends faster than a
        // person does is refused while this lasts, whatever `server.overload` says.
        let config = &published.config;
        let key = event.principals.first().map_or("", String::as_str);
        let fast = self.behavior.hit(key, now, config.burst_seconds, keep_above(config.burst_requests)) as f64 > config.burst_requests;
        let deny = fast || config.overload_deny;
        let count = self.not_judged.fetch_add(1, Ordering::AcqRel) + 1;
        if self.behavior.once("guard-overload", now, 60.0) {
            self.alert(
                "guard-overload",
                vec![("waited_ms", config.max_wait_said.clone()), ("not_judged", Json::Int(count as i64)), ("action", config.overload_said.clone())],
            );
        }
        let mut decision = Decision::plain(if deny { "deny" } else { "allow" }, "normal", event);
        if deny {
            decision.reasons.push(Reason::stage(
                "guard.overload",
                if fast {
                    "The guard is overloaded and this client sends faster than a person does"
                } else {
                    "The guard is overloaded; this request was refused without being judged"
                },
            ));
        }
        decision.fever = self.fever(now);
        decision.enforced = !config.observe;
        decision.shed = true;
        decision
    }

    /// The answer when the engine itself failed. See the head of this file.
    /// The reflexes that need nothing but the request: one that could not be read, a decoy
    /// credential, a decoy path. Returns what a decoy path is answered with.
    fn reflexes_of_the_request(published: &Published, view: &Value, reasons: &mut Vec<Reason>) -> Outcome<Option<Value>> {
        let config = &published.config;
        let mut decoy = None;
        if pyjson::truthy(view.get("unreadable")) || pyjson::truthy(view.get("query_over_limit")) {
            reasons.push(Reason::reflex("reflex.unreadable", "A request the guard could not read", "deny", 30.0, "CWE-20"));
        }

        let (secrets, target, body) = (text_of(view, "_secrets")?, text_of(view, "target")?, text_of(view, "body")?);
        let mut haystack = String::with_capacity(secrets.len() + target.len() + body.len() + 2);
        haystack.push_str(secrets);
        haystack.push(' ');
        haystack.push_str(target);
        haystack.push(' ');
        haystack.push_str(body);
        if published.tokens.occur_in(&py::text::lower(&haystack)) {
            reasons.push(Reason::reflex("reflex.honeytoken", "A decoy credential was used", "deny", 100.0, "T1078"));
        }

        if config.decoys_enabled {
            let path = decoy::normalize_path(path_of(view)?.unwrap_or(""));
            if published.decoy_paths.contains(&path) {
                reasons.push(Reason::reflex("reflex.decoy", "Request for a decoy path", "decoy", 60.0, "T1595.003"));
                decoy = Some(decoy::render(&path, &config.honeytokens));
            }
        }
        Ok(decoy)
    }

    /// What stands for a request there is no time for: no time to wait for a connection to the
    /// store, or for the request of the same client that is being judged.
    ///
    /// The Python engine does not judge such a request at all. Here the rules are in memory and
    /// cost a microsecond, so they are asked: a request that a rule refuses is refused by that
    /// rule, with nothing known of the client and nothing recorded. Whoever floods the guard does
    /// not get an attack through by it. Any other request gets what `unjudged` gives it.
    fn no_time(&self, published: &Published, event: &Event, now: f64) -> Decision {
        if let Some(refused) = self.still_blocked(published, event, now, true) {
            return refused;
        }
        match self.by_rules_alone(published, event, now) {
            Ok(Some(decision)) => {
                self.unrecorded(published, now);
                decision
            }
            _ => self.unjudged(published, event, now),
        }
    }

    /// The decision the rules and the reflexes of the request give by themselves, if it is a
    /// refusal. The client is taken for one without standing, which is what an unknown client is.
    fn by_rules_alone(&self, published: &Published, event: &Event, now: f64) -> Outcome<Option<Decision>> {
        let config = &published.config;
        let view = &event.view;
        if !view.is_object() {
            return Ok(None);
        }
        let mut reasons: Vec<Reason> = Vec::new();
        let mut decoy = Engine::reflexes_of_the_request(published, view, &mut reasons)?;
        for position in published.index.candidates(view) {
            let Some(rule) = published.rules.get(position) else { continue };
            if !self.matches_rule(rule, view, &mut reasons) {
                continue;
            }
            if rule.observing && !(rule.proven && config.contain_while_observing) {
                continue;
            }
            reasons.push(Reason {
                rule: rule.id.clone(),
                title: rule.title.clone(),
                action: rule.action.clone(),
                danger: rule.danger,
                origin: rule.origin.clone(),
                taxonomy: rule.taxonomy.clone(),
            });
        }
        let mut action = "allow";
        for reason in &reasons {
            if reason.rank() > rank(action).unwrap_or(0) {
                action = if reason.action == "decoy" { "decoy" } else { reason.action.as_str() };
            }
        }
        if action == "ask" {
            action = "deny";
        }
        if rank(action).unwrap_or(0) < 2 {
            return Ok(None);
        }
        if action != "decoy" {
            decoy = None;
        }
        let mut decision = Decision::plain(action, "normal", event);
        decision.danger = pyjson::sum(reasons.iter().map(|reason| reason.danger)).map_or(0.0, |total| if total < 100.0 { total } else { 100.0 });
        decision.reasons = reasons;
        decision.decoy = decoy;
        decision.fever = self.fever(now);
        decision.enforced = !config.observe;
        decision.shed = true;
        Ok(Some(decision))
    }

    /// A request was answered and nothing about it was written down, because the store was busy
    /// for longer than a request may wait.
    fn unrecorded(&self, published: &Published, now: f64) {
        let count = self.not_recorded.fetch_add(1, Ordering::Relaxed) + 1;
        if self.behavior.once("guard-overload-store", now, 60.0) {
            self.alert(
                "guard-overload",
                vec![("waited_ms", Json::Float(published.config.max_wait * 1000.0)), ("not_recorded", Json::Int(count as i64)), ("action", Json::text("judged, not recorded"))],
            );
        }
    }

    fn failure(&self, event: &Event, now: f64, what: &str) -> Decision {
        self.note_failure(now, what);
        let published = self.in_force();
        if let Some(refused) = self.still_blocked(&published, event, now, true) {
            return refused;
        }
        let deny = published.config.overload_deny;
        let mut decision = Decision::plain(if deny { "deny" } else { "allow" }, "normal", event);
        if deny {
            decision.reasons.push(Reason::stage("guard.failure", "The guard failed; this request was refused without being judged"));
        }
        decision.fever = self.fever(now);
        decision.enforced = !published.config.observe;
        decision.shed = true;
        decision
    }

    fn note_failure(&self, now: f64, what: &str) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        if self.behavior.once("guard-failure", now, 60.0) {
            self.alert("guard-failure", vec![("where", Json::text("edge engine")), ("error", Json::text(what))]);
        }
    }

    // ── after the request was answered ────────────────────
    /// A downstream veto has no upstream status, penalty or normal sample. This engine let the request through, so
    /// without a word on its record it would read as one that arrived.
    pub fn not_forwarded(&self, event_id: &str) {
        if self.pending.take(event_id).is_none_or(|waiting| !waiting.stored) {
            return;
        }
        let now = self.world.now();
        self.noted(now, catch_unwind(AssertUnwindSafe(|| self.not_forwarded_at(event_id, now))));
    }

    fn not_forwarded_at(&self, event_id: &str, now: f64) -> Outcome<()> {
        let mut seat = self.seat();
        self.ready(&mut seat)?;
        let published: &Published = &seat.published;
        let Some(reader) = &seat.db else { return Err(Fault("no connection to the store".to_string())) };
        let deadline = Engine::deadline(published.config.max_wait);
        reader.wait_at_most(Engine::left(deadline));
        let mut work = Work::new(self, published, reader, seat.watch.as_ref(), now, false, Vec::new(), deadline);
        work.begin()?;
        work.db()?.set_outcome(event_id, "refused")?;
        work.commit()
    }

    /// What became of writing an outcome down. The request has been answered by now, so nobody waits for it.
    fn noted(&self, now: f64, done: std::thread::Result<Outcome<()>>) {
        match done {
            Ok(Ok(())) => {}
            Ok(Err(fault)) if store_busy(&fault) => self.unrecorded(&self.in_force(), now),
            Ok(Err(fault)) => self.note_failure(now, &fault.0),
            Err(_) => self.note_failure(now, "panic"),
        }
    }

    /// Report how an allowed request turned out: the status of the response and its length in bytes, or
    /// just that it went well.
    pub fn feedback(&self, event_id: &str, status: Option<u16>, ok: Option<bool>, size: Option<u64>) {
        let now = self.world.now();
        self.noted(now, catch_unwind(AssertUnwindSafe(|| self.feedback_at(event_id, status, ok, size, now))));
    }

    fn feedback_at(&self, event_id: &str, status: Option<u16>, ok: Option<bool>, size: Option<u64>, now: f64) -> Outcome<()> {
        let mut seat = self.seat();
        self.ready(&mut seat)?;
        let published: &Published = &seat.published;
        let config = &published.config;
        let Some(reader) = &seat.db else { return Err(Fault("no connection to the store".to_string())) };
        let deadline = Engine::deadline(config.max_wait);
        reader.wait_at_most(Engine::left(deadline));
        let waiting = self.pending.take(event_id);
        let waiting = match waiting {
            Some(waiting) => waiting,
            None => {
                let Some(row) = reader.event(event_id)? else { return Ok(()) };
                if row.surface != "server" {
                    // Recorded by the Python engine for an agent or a host. Its outcome is Python's to take.
                    return Ok(());
                }
                let Json::List(rules) = row.rules else { return Err(Fault(format!("the rules of event {event_id} are not a list"))) };
                let observed = rules.iter().filter_map(|rule| rule.as_str()?.strip_prefix("observe:").map(str::to_string)).collect();
                Waiting { payload: row.payload, observed, benign: !row.flagged && row.stage == "normal", principal: row.principal, stored: true }
            }
        };
        let good = ok.unwrap_or(status.is_some_and(|status| status < 400));
        let mut work = Work::new(self, published, reader, seat.watch.as_ref(), now, false, Vec::new(), deadline);
        if let Some(status) = status {
            // Most requests leave no event behind to write the outcome to.
            if waiting.stored {
                work.begin()?;
                let outcome = match size {
                    Some(size) => format!("{status} {size}"),
                    None => status.to_string(),
                };
                work.db()?.set_outcome(event_id, &outcome)?;
            }
            if MISSES.contains(&status) {
                self.behavior.miss(&waiting.principal, now, config.probe_seconds, keep_from(config.probe_misses));
            }
        }
        let benign = waiting.benign && good;
        // As it is now: danger decays, and a record read as it was written would put a client
        // under watch that no longer is.
        let mut state = if waiting.observed.is_empty() {
            None
        } else {
            let mut state = reader.principal(&waiting.principal)?;
            self.decay(config, &mut state, now);
            Some(state)
        };
        let mut questioned = false;
        if let Some(state) = &state {
            // An observing rule matched a request nothing else objected to. That only speaks against
            // the rule if the sender is in good standing; a newcomer may be the next address of the
            // same campaign, so its match is counted but proves nothing, and its request is not
            // kept as a sample of normal traffic.
            let clean = benign && self.clean(config, state, now)?;
            questioned = !clean;
            work.begin()?;
            for rule_id in &waiting.observed {
                if clean {
                    self.dispute(published, work.db()?, rule_id, &waiting.principal, now)?;
                } else {
                    work.db()?.bump_antibody(rule_id, None, None)?;
                }
            }
        }
        if benign && !questioned {
            work.keep_sample(&waiting, event_id, &mut state, size)?;
        }
        work.commit()
    }
}

/// One decision, or one outcome, in progress: what it holds and the transaction it writes in.
struct Work<'e> {
    engine: &'e Engine,
    published: &'e Published,
    reader: &'e Db,
    now: f64,
    /// True when every other decision is locked out.
    alone: bool,
    writer: Option<MutexGuard<'e, Db>>,
    /// The turn at the writer, held as long as the writer is; and until when to wait for it.
    turn: Option<locks::Held<'e>>,
    deadline: Option<Instant>,
    /// The locks of the fingerprints' records this decision rewrites, and their stripes.
    held: Vec<MutexGuard<'e, ()>>,
    stripes: Vec<usize>,
    /// For each principal but the first, `Records::version` from before its record was read.
    versions: Vec<u64>,
    /// Where the store stood when the transaction began, and whether somebody else had committed
    /// since this engine last knew.
    watch: Option<&'e Watch>,
    before: Option<Tide>,
    foreign: bool,
    /// The records this transaction writes, as written, with how many requests each adds to the
    /// stored count (None for a count that was set), and the counts it adds for other records.
    written: Vec<(String, State, Option<i64>)>,
    flushed: Vec<(String, i64)>,
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            writer.rollback();
        }
    }
}

impl<'e> Work<'e> {
    #[allow(clippy::too_many_arguments)]
    fn new(engine: &'e Engine, published: &'e Published, reader: &'e Db, watch: Option<&'e Watch>, now: f64, alone: bool, versions: Vec<u64>, deadline: Option<Instant>) -> Work<'e> {
        Work {
            engine,
            published,
            reader,
            now,
            alone,
            writer: None,
            turn: None,
            deadline,
            held: Vec::new(),
            stripes: Vec::new(),
            versions,
            watch,
            before: None,
            foreign: false,
            written: Vec::new(),
            flushed: Vec::new(),
        }
    }

    /// Start the transaction of this decision if it has none yet.
    fn begin(&mut self) -> Outcome<()> {
        if self.writer.is_none() {
            // Everything that is written goes through one connection, one decision at a time. A
            // request that would wait for it longer than it may wait at all gives up, and its
            // caller decides what stands without a record (`decide`).
            let busy = || Fault(STORE_BUSY.to_string());
            let turn = match self.deadline {
                None => self.engine.turn.hold("", None).ok_or_else(busy)?,
                Some(deadline) => match self.engine.turn.hold("", Some(Instant::now())) {
                    Some(turn) => turn,
                    None => {
                        let _waiting = Engine::wait_with_the_others(&self.engine.waiting_to_write).ok_or_else(busy)?;
                        self.engine.turn.hold("", Some(deadline)).ok_or_else(busy)?
                    }
                },
            };
            let writer = locked(&self.engine.writer);
            // The turn is this engine's own. The store's lock may be held by another process, and
            // waiting for that counts towards the same time: with none left, the request is one
            // the store has no time for.
            writer.wait_at_most(Engine::left(self.deadline));
            writer.begin()?;
            self.turn = Some(turn);
            // From here on nobody else can commit. If somebody did since this engine last knew
            // where the store stood, what is kept in memory is void.
            self.before = self.watch.and_then(Watch::read);
            self.foreign = self.before.is_none_or(|before| before.mark != self.engine.known.load(Ordering::Acquire));
            if self.foreign {
                self.engine.epoch.fetch_add(1, Ordering::AcqRel);
            }
            self.writer = Some(writer);
        }
        Ok(())
    }

    /// The connection that writes, inside the transaction `begin` started.
    fn db(&self) -> Outcome<&Db> {
        self.writer.as_deref().ok_or_else(|| Fault("a write outside a transaction".to_string()))
    }

    fn commit(mut self) -> Outcome<()> {
        let engine = self.engine;
        let writer = self.writer.take();
        if let Some(writer) = &writer {
            // From before the commit until what is kept in memory is in line with it, a record
            // that is read from the store is not kept: it may be from before or after (`records`).
            engine.commits.fetch_add(1, Ordering::AcqRel);
            if let Err(fault) = writer.commit() {
                writer.rollback();
                engine.commits.fetch_add(1, Ordering::AcqRel);
                return Err(fault);
            }
            let after = self.watch.and_then(Watch::read);
            engine.committed(self.before, after, self.foreign, std::mem::take(&mut self.written), std::mem::take(&mut self.flushed));
            engine.commits.fetch_add(1, Ordering::AcqRel);
        }
        // After what is kept in memory was brought up to date: a request that took a fingerprint's
        // record from memory before that reads it again when it comes to rewrite it (`hold_records`).
        for stripe in &self.stripes {
            engine.records.wrote(*stripe);
        }
        // The connection that writes is let go after the engine knows where the store stands, the
        // locks of the records (`self.held`) after that.
        drop(writer);
        Ok(())
    }

    /// Take the locks of the records in `which` (fingerprints) and make sure that what was read of
    /// them is what is stored. Must come before `begin`.
    fn hold_records(&mut self, event: &Event, states: &mut [State], which: &[usize]) -> Outcome<()> {
        if self.alone || which.is_empty() || !self.held.is_empty() {
            return Ok(());
        }
        if self.writer.is_some() {
            return Err(Fault("a record's lock asked for inside a transaction".to_string()));
        }
        let records = &self.engine.records;
        let mut stripes: Vec<usize> = which.iter().map(|index| records.stripe(&event.principals[*index])).collect();
        stripes.sort_unstable();
        stripes.dedup();
        for stripe in &stripes {
            self.held.push(records.lock(*stripe));
        }
        self.stripes = stripes;
        for index in which {
            let key = &event.principals[*index];
            if records.version(records.stripe(key)) != self.versions[*index] {
                states[*index] = self.engine.load(self.reader, &self.published.config, key, self.now)?;
            }
        }
        Ok(())
    }

    /// `_decide`.
    fn decide(&mut self, event: &Event, states: &mut [State]) -> Outcome<Decision> {
        let (engine, published, now) = (self.engine, self.published, self.now);
        let config = &published.config;
        let view = &event.view;
        let stage_before = self.combined_stage(states)?;
        let mut reasons: Vec<Reason> = Vec::new();
        let mut observed: Vec<String> = Vec::new();
        let mut spared: Vec<String> = Vec::new();
        let mut doubted: Vec<String> = Vec::new();
        let mut decoy = None;
        let mut delay = 0;
        let clean = engine.clean(config, &states[0], now)?;

        if stage_before == BLOCKED {
            reasons.push(Reason::stage("stage.blocked", "This client is blocked"));
        } else {
            decoy = self.reflexes(event, &states[0], stage_before, &mut reasons)?;
            for position in published.index.candidates(view) {
                let Some(rule) = published.rules.get(position) else { continue };
                if !engine.matches_rule(rule, view, &mut reasons) {
                    continue;
                }
                if rule.observing {
                    observed.push(rule.id.clone());
                    // Optional: a rule written from an attack recorded here already refuses clients
                    // without standing while it observes.
                    if !(rule.proven && !clean && config.contain_while_observing) {
                        continue;
                    }
                }
                if rule.learned && clean {
                    if !rule.untrusted_only.load(Ordering::Acquire) {
                        doubted.push(rule.id.clone());
                    } else if Engine::take_pass(config, &mut states[0], &rule.id, now)? {
                        spared.push(rule.id.clone());
                        continue;
                    }
                }
                reasons.push(Reason {
                    rule: rule.id.clone(),
                    title: rule.title.clone(),
                    action: rule.action.clone(),
                    danger: rule.danger,
                    origin: rule.origin.clone(),
                    taxonomy: rule.taxonomy.clone(),
                });
            }
            if let Some(model) = &published.web_profile {
                if model.matches(view, &states[0].key, now, &engine.web_history) && !reasons.iter().any(|r| r.rank() >= 2) {
                    reasons.push(Reason {
                        rule: "web.profile".to_string(),
                        title: "Request departs from the approved application profile".to_string(),
                        action: "deny".to_string(), danger: 0.0, origin: "operator".to_string(), taxonomy: vec![],
                    });
                }
            }
            if !doubted.is_empty() && reasons.iter().any(|reason| !doubted.contains(&reason.rule) && (reason.danger > 0.0 || reason.rank() > 0)) {
                // Something else objects as well, so this says nothing about the learned rule.
                doubted.clear();
            }
            if !doubted.is_empty() {
                // A dispute rewrites the rule, and a decision with a dispute rewrites every record.
                let rest: Vec<usize> = (1..states.len()).collect();
                self.hold_records(event, states, &rest)?;
                let writing = match self.begin() {
                    Ok(()) => true,
                    // No time to write the dispute down: the rule applies as it stands.
                    Err(fault) if store_busy(&fault) => false,
                    Err(fault) => return Err(fault),
                };
                for rule_id in doubted.clone().into_iter().filter(|_| writing) {
                    let key = states[0].key.clone();
                    if engine.dispute(published, self.db()?, &rule_id, &key, now)? && Engine::take_pass(config, &mut states[0], &rule_id, now)? {
                        reasons.retain(|reason| reason.rule != rule_id);
                        if let Some(at) = doubted.iter().position(|id| *id == rule_id) {
                            doubted.remove(at);
                        }
                        spared.push(rule_id);
                    }
                }
            }
            if stage_before == QUARANTINE {
                delay = config.tarpit_ms;
                if reasons.iter().any(|reason| reason.danger > 0.0) && !reasons.iter().any(|reason| reason.rank() == 2) {
                    reasons.push(Reason::stage("stage.quarantine", "Quarantined client sent another suspicious request"));
                }
            }
        }

        let mut danger = pyjson::sum(reasons.iter().map(|reason| reason.danger)).map_or(0.0, |total| if total < 100.0 { total } else { 100.0 });
        if !doubted.is_empty() {
            danger = 0.0; // refused, but not held against a client in good standing
        }
        if danger != 0.0 && engine.fever(now) {
            let raised = danger * config.fever_multiplier;
            danger = if raised < 100.0 { raised } else { 100.0 };
        }
        let mut action = "allow";
        for reason in &reasons {
            if reason.rank() > rank(action).unwrap_or(0) {
                action = if reason.action == "decoy" { "decoy" } else { reason.action.as_str() };
            }
        }
        if action == "ask" {
            action = "deny"; // nobody to ask on this surface
        }
        if action != "decoy" {
            decoy = None;
        }
        let mut decision = Decision {
            action: action.to_string(),
            stage: STAGES[stage_before].to_string(),
            principal: states[0].key.clone(),
            event_id: event.id.clone(),
            reasons,
            danger,
            total: states[0].danger,
            delay_ms: delay,
            decoy,
            observed,
            spared,
            disputed: doubted,
            incident: String::new(),
            fever: engine.fever(now),
            enforced: !config.observe,
            shed: false,
        };
        match self.apply(event, states, &mut decision, stage_before) {
            Ok(()) => Ok(decision),
            Err(fault) if store_busy(&fault) => {
                // The store had no time for this request. What was decided about it stands: a rule
                // that refuses it refuses it. What would have been recorded is not, and the
                // client's record stays as it was.
                decision.shed = true;
                decision.incident.clear();
                decision.stage = STAGES[stage_before].to_string();
                Ok(decision)
            }
            Err(fault) => Err(fault),
        }
    }

    /// Stage across the principals of one event. Danger collected on a fingerprint is kept for the
    /// defender to look at but does not touch anyone until someone escalates that fingerprint.
    fn combined_stage(&self, states: &[State]) -> Outcome<usize> {
        let mut best = NORMAL;
        for (index, state) in states.iter().enumerate() {
            if index > 0 && fingerprint(&state.key) && !escalated(state) {
                continue;
            }
            best = best.max(self.engine.stage_of(&self.published.config, state, self.now)?);
        }
        Ok(best)
    }

    /// `_server_reflexes`: what the engine notices without a rule.
    fn reflexes(&self, event: &Event, primary: &State, stage: usize, reasons: &mut Vec<Reason>) -> Outcome<Option<Value>> {
        let (engine, published, now) = (self.engine, self.published, self.now);
        let config = &published.config;
        let view = &event.view;
        let decoy = Engine::reflexes_of_the_request(published, view, reasons)?;

        // An edge in front of the engine passes most requests without asking, so the engine counts
        // too few. The edge counts all of them and says how many when it does ask.
        let told = match view.get("_rate") {
            Some(Value::Number(number)) if number.is_i64() || number.is_u64() => number.as_f64().unwrap_or(0.0),
            Some(Value::Bool(flag)) => f64::from(u8::from(*flag)),
            _ => 0.0,
        };
        let sent = engine.behavior.hit(&primary.key, now, config.burst_seconds, keep_above(config.burst_requests)) as f64;
        if sent.max(told) > config.burst_requests {
            reasons.push(Reason::reflex("reflex.burst", "Request rate beyond what a person produces", "tag", 8.0, "T1595"));
        }
        if engine.behavior.misses(&primary.key, now, config.probe_seconds) as f64 >= config.probe_misses
            && engine.behavior.once(&format!("probe:{}", primary.key), now, config.probe_seconds)
        {
            reasons.push(Reason::reflex("reflex.probing", "Many requests for things that do not exist", "tag", 30.0, "T1595"));
        }

        if stage == QUARANTINE && !published.sensitive.is_empty() {
            let path = match view.get("path_clean") {
                None => "/",
                Some(Value::String(text)) => text.as_str(),
                Some(_) => return Err(Fault("'path_clean' of a view is not text".to_string())),
            };
            if published.sensitive.iter().any(|prefix| path.starts_with(prefix.as_str())) {
                let mut reason = Reason::stage("stage.quarantine-sensitive", "Quarantined client asked for a sensitive path");
                reason.danger = 10.0;
                reasons.push(reason);
            }
        }
        Ok(decoy)
    }

    /// `_apply`: bookkeeping after a decision.
    fn apply(&mut self, event: &Event, states: &mut [State], decision: &mut Decision, stage_before: usize) -> Outcome<()> {
        let (engine, published, now) = (self.engine, self.published, self.now);
        let config = &published.config;
        // A refusal that only a learned rule asked for, of a client in good standing, is a dispute
        // about the rule. It is recorded, and it is not held against the client.
        let hostile = decision.disputed.is_empty() && (decision.danger != 0.0 || decision.action != "allow");
        // Learned rules are the least proven rules there are. They can refuse a request and put a
        // client under watch; on their own they cannot quarantine or block it.
        let weighty: Vec<&Reason> = decision.reasons.iter().filter(|reason| reason.danger > 0.0 || reason.rank() > 0).collect();
        let learned_only = !weighty.is_empty() && weighty.iter().all(|reason| learned(&reason.origin));
        let other_than_learned = weighty.iter().any(|reason| !learned(&reason.origin));
        // Evidence that does not depend on a guess: a decoy, a decoy credential, or a refusal by a
        // rule that shipped with the system or that an operator wrote.
        let strong = decision
            .reasons
            .iter()
            .any(|reason| STRONG_REFLEXES.contains(&reason.rule.as_str()) || ((reason.origin == "innate" || reason.origin == "operator") && reason.rank() == 2));
        // Everything a client does while it is under suspicion is kept, matched or not.
        let suspect = stage_before != NORMAL;
        let flagged = hostile || suspect;
        let matched_learned = !decision.observed.is_empty()
            || !decision.spared.is_empty()
            || !decision.disputed.is_empty()
            || decision.reasons.iter().any(|reason| learned(&reason.origin));
        // A request nothing is noted about changes two things in a client's record: the count and
        // the time. Once the client has its history, neither decides anything, so the record is
        // rewritten once in a while instead of on every request.
        let plain = config.touch > 0.0 && !flagged && decision.danger == 0.0 && !matched_learned;
        let established = config.established_requests.trunc() as i64;
        let quiet = |state: &State| -> Outcome<bool> {
            Ok(plain && state.updated != 0.0 && now - state.updated < config.touch && state.hits - label_int(state, "_lm")? >= established)
        };
        let rest: Vec<usize> = (1..states.len()).filter_map(|index| quiet(&states[index]).map(|quiet| (!quiet).then_some(index)).transpose()).collect::<Outcome<_>>()?;
        self.hold_records(event, states, &rest)?;

        let mut stage_after = stage_before;
        for (index, state) in states.iter_mut().enumerate() {
            // Asked again for a record that was read again: somebody may just have rewritten it.
            let quiet = quiet(state)?;
            let capped = index > 0 && fingerprint(&state.key);
            state.hits += 1;
            state.updated = now;
            if matched_learned {
                let matched = label_int(state, "_lm")? + 1;
                pyjson::set(&mut state.labels, "_lm", Json::Int(matched));
            }
            if decision.danger != 0.0 {
                state.danger += decision.danger;
                if capped {
                    state.danger = state.danger.min(config.quarantine - 1.0);
                } else if learned_only {
                    let scale = if engine.fever(now) { config.fever_multiplier } else { 1.0 };
                    state.danger = state.danger.min(config.quarantine / scale - 1.0);
                } else if state.danger >= config.blocked && state.blocked_until <= now {
                    state.offenses += 1;
                    let doubled = config.block * 2f64.powi(i32::try_from(state.offenses - 1).unwrap_or(i32::MAX));
                    state.blocked_until = now + if doubled < config.block_max { doubled } else { config.block_max };
                    state.danger = config.quarantine;
                }
                if !capped {
                    let reached = engine.stage_of(config, state, now)?;
                    if reached != NORMAL {
                        Engine::hold(config, state, reached, now)?;
                    }
                }
            }
            if index == 0 {
                stage_after = engine.stage_of(config, state, now)?;
                if flagged {
                    if state.incident.is_empty() || now - state.incident_ts > INCIDENT_GAP {
                        let unique = engine.world.uuid_hex();
                        state.incident = format!("inc_{}", unique.get(..10).unwrap_or(&unique));
                        if learned_only {
                            pyjson::set(&mut state.labels, "_soft", Json::text(&state.incident));
                        }
                    }
                    if other_than_learned {
                        pyjson::remove(&mut state.labels, "_soft");
                    }
                    if strong {
                        // Whatever this client sent before no longer counts as a sample of normal traffic.
                        pyjson::set(&mut state.labels, "_strong", Json::Float(now));
                        self.begin()?;
                        self.db()?.take_corpus(&state.key, &state.incident)?;
                    }
                    state.incident_ts = now;
                    decision.incident = state.incident.clone();
                }
            }
            if quiet {
                if engine.uncounted.len() > REMEMBERED {
                    engine.uncounted.clear();
                }
                engine.uncounted.add(&state.key);
                continue;
            }
            let waiting = if engine.uncounted.len() > 0 { engine.uncounted.take(&state.key) } else { 0 };
            if self.writer.is_none() {
                if let Err(fault) = self.begin() {
                    for _ in 0..waiting {
                        engine.uncounted.add(&state.key);
                    }
                    return Err(fault);
                }
            }
            state.hits += waiting;
            self.begin()?;
            // With everything else locked out the record is written as Python writes it.
            let added = if self.alone { None } else { Some(1 + waiting) };
            self.db()?.save_principal(state, added)?;
            self.written.push((state.key.clone(), state.clone(), added));
        }
        if engine.blocked_count.load(Ordering::Acquire) > 0 || states.iter().any(|state| state.blocked_until > now) {
            engine.remember_blocked(states, now);
        }

        decision.total = states[0].danger;
        decision.stage = STAGES[stage_after].to_string();
        if stage_after > stage_before {
            self.note_escalation()?;
            if stage_after as u8 >= config.notify_from {
                engine.alert(
                    "stage",
                    vec![
                        ("principal", Json::text(&states[0].key)),
                        ("stage", Json::text(STAGES[stage_after])),
                        ("incident", Json::text(&decision.incident)),
                        ("why", Json::Str(decision.explain())),
                    ],
                );
            }
        }

        let stored = flagged || !decision.observed.is_empty() || !decision.spared.is_empty() || !decision.disputed.is_empty();
        let payload = payload(event);
        if stored {
            let mut rules: Vec<String> = decision.reasons.iter().map(|reason| reason.rule.clone()).collect();
            rules.extend(decision.observed.iter().map(|id| format!("observe:{id}")));
            rules.extend(decision.spared.iter().map(|id| format!("spared:{id}")));
            rules.extend(decision.disputed.iter().map(|id| format!("dispute:{id}")));
            self.begin()?;
            self.db()?.add_event(&event.id, now, &states[0].key, &decision.action, decision.danger, &rules, STAGES[stage_after], &payload, flagged, &decision.incident)?;
        }
        if flagged && !decision.incident.is_empty() {
            let rules: Vec<String> = decision.reasons.iter().map(|reason| reason.rule.clone()).collect();
            self.begin()?;
            self.db()?.touch_incident(&decision.incident, &states[0].key, now, states[0].danger, STAGES[stage_after], &rules)?;
        }
        let refused = decision.action == "deny" || decision.action == "decoy";
        // An observing rule that matched a request something else was held against: counted now.
        // Otherwise the outcome of the request says what the match was.
        let counted_now = !decision.observed.is_empty() && flagged && !refused;
        if counted_now {
            self.begin()?;
            for rule_id in &decision.observed {
                self.db()?.bump_antibody(rule_id, Some(true), None)?;
            }
        }
        let waiting = Waiting {
            payload,
            observed: if counted_now { Vec::new() } else { decision.observed.clone() },
            benign: !flagged,
            principal: states[0].key.clone(),
            stored,
        };
        engine.pending.insert(&event.id, waiting);

        for reason in &decision.reasons {
            if learned(&reason.origin) && !decision.disputed.contains(&reason.rule) {
                self.begin()?;
                self.db()?.bump_antibody(&reason.rule, Some(true), Some(now + config.antibody_ttl))?;
            }
        }
        for rule_id in &decision.spared {
            self.begin()?;
            self.db()?.bump_antibody(rule_id, Some(false), None)?;
        }
        if !decision.observed.is_empty() && refused {
            self.begin()?;
            for rule_id in &decision.observed {
                self.db()?.bump_antibody(rule_id, Some(true), None)?;
            }
        }
        Ok(())
    }

    /// A client's stage went up. Enough of that within a short time starts a fever, in which every
    /// threshold is lower.
    fn note_escalation(&mut self) -> Outcome<()> {
        self.begin()?;
        let (engine, config, now) = (self.engine, &self.published.config, self.now);
        let db = self.db()?;
        // Another process may have started a fever since this one last looked.
        let stored = Engine::stored_fever(db)?;
        if stored > float_of(&engine.fever_until) {
            engine.fever_until.store(stored.to_bits(), Ordering::Release);
        }
        let mut recent: Vec<Json> = match db.get("escalations")? {
            None => Vec::new(),
            Some(Json::List(times)) => times,
            Some(_) => return Err(Fault("'escalations' in the store is not a list".to_string())),
        };
        for time in &recent {
            if time.number().is_none() {
                return Err(Fault("'escalations' in the store holds something that is not a time".to_string()));
            }
        }
        recent.retain(|time| time.number().is_some_and(|time| time > now - config.fever_window));
        recent.push(Json::Float(now));
        let count = recent.len();
        db.put("escalations", &Json::List(recent.split_off(count.saturating_sub(200))))?;
        if count as f64 >= config.fever_trigger && !engine.fever(now) {
            let until = now + config.fever_duration;
            engine.fever_until.store(until.to_bits(), Ordering::Release);
            db.put("fever_until", &Json::Float(until))?;
            engine.alert("fever", vec![("until", Json::Float(until)), ("escalations", Json::Int(count as i64))]);
        }
        Ok(())
    }

    /// `_write_counts`: store the requests that were only counted in memory. A client that sent
    /// them and left would otherwise keep the count it had when its record was last written.
    fn write_counts(&mut self) -> Outcome<()> {
        let counts = self.engine.uncounted.drain();
        self.begin()?;
        self.db()?.add_hits(&counts)?;
        self.flushed = counts;
        Ok(())
    }

    /// `_keep_sample`: offer a request nothing was noted about to the sample of normal traffic.
    fn keep_sample(&mut self, waiting: &Waiting, event_id: &str, state: &mut Option<State>, size: Option<u64>) -> Outcome<()> {
        let (engine, config, now) = (self.engine, &self.published.config, self.now);
        if !config.learning || engine.world.random() > config.corpus_sample {
            return Ok(());
        }
        let window = config.normal_window;
        let drawn = if window > 0.0 { self.draw_sample()? } else { Some((1, false)) };
        let Some((seen, chosen)) = drawn else { return Ok(()) };
        if state.is_none() {
            let mut read = self.reader.principal(&waiting.principal)?;
            engine.decay(config, &mut read, now);
            *state = Some(read);
        }
        let Some(state) = state.as_ref() else { return Ok(()) };
        // A sample remembers who sent it. One from a client in good standing is strong evidence;
        // one from an unknown address counts for less.
        let vouched = engine.clean(config, state, now)?;
        // How long the answer was is part of the sample. What it said is not.
        let payload = match (size, waiting.payload.strip_suffix('}')) {
            (Some(size), Some(open)) => Cow::Owned(format!("{open}, \"answer\": {size}}}")),
            _ => Cow::Borrowed(waiting.payload.as_str()),
        };
        self.begin()?;
        let sample = Sample {
            payload: &payload,
            keep: config.corpus_size,
            principal: &waiting.principal,
            event: event_id,
            vouched,
            per_principal: config.corpus_per_client,
            ts: now,
            window,
            windows: config.corpus_windows,
            seen,
            chosen,
        };
        let (total, full) = self.db()?.add_corpus(&sample, engine.world.as_ref())?;
        if window > 0.0 {
            if let Some(slot) = briefly(&engine.reservoir).as_mut() {
                if slot.window == pyjson::floor_div(now, window) as i64 {
                    (slot.seen, slot.full, slot.checked) = (total, full, now);
                }
            }
        }
        Ok(())
    }

    /// `_draw_sample`: decide whether a request goes to the sample without asking the store.
    ///
    /// While a window has room every request is kept; after that a request replaces a kept one with
    /// a probability that falls as the window sees more. That draw is made here, with the count
    /// the store gave last. None for a request that is not kept, otherwise how many requests the
    /// call stands for and whether the draw has been made.
    fn draw_sample(&mut self) -> Outcome<Option<(i64, bool)>> {
        let (engine, config, now) = (self.engine, &self.published.config, self.now);
        let window = config.normal_window;
        let cap = (config.corpus_size / config.corpus_windows.max(1)).max(1);
        let current = pyjson::floor_div(now, window) as i64;
        let waiting = {
            let mut reservoir = briefly(&engine.reservoir);
            if reservoir.as_ref().is_none_or(|slot| slot.window != current) {
                *reservoir = Some(Reservoir { window: current, seen: 0, full: false, checked: now, waiting: 0 });
            }
            let Some(slot) = reservoir.as_mut() else { return Ok(None) };
            slot.waiting += 1;
            // Samples are also removed, so a full window is looked at again now and then.
            if !slot.full || now - slot.checked >= 5.0 {
                return Ok(Some((std::mem::take(&mut slot.waiting), false)));
            }
            if engine.world.random() < cap as f64 / (slot.seen + slot.waiting).max(cap) as f64 {
                return Ok(Some((std::mem::take(&mut slot.waiting), true)));
            }
            if slot.waiting < 256 {
                return Ok(None);
            }
            std::mem::take(&mut slot.waiting)
        };
        self.begin()?;
        let seen = self.db()?.count_corpus(now, window, waiting, config.corpus_windows)?;
        if let Some(slot) = briefly(&engine.reservoir).as_mut() {
            if slot.window == current {
                slot.seen = seen;
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_is_stored_of_a_request() {
        let view = json!({"method": "POST", "path": "/login", "body": "user=al&password=x", "headers": {"host": "a", "accept": "b"},
            "length": 18, "has_null": false, "args": ["user=al"], "ratio": 1.5, "_secrets": "s3cret", "_rate": 3});
        let event = Event::new("e1".to_string(), vec!["ip:203.0.113.7".to_string(), "fp:0123456789ab".to_string()], view);
        assert_eq!(
            payload(&event),
            r#"{"surface": "server", "kind": "http.request", "principals": ["ip:203.0.113.7", "fp:0123456789ab"], "view": {"method": "POST", "path": "/login", "body": "user=al&password=<redacted>", "headers": {"host": "a", "accept": "b"}, "length": 18, "has_null": false, "args": ["user=al"], "ratio": 1.5}}"#
        );
        // Without a method it is not a request: its body is kept as it is. Text is cut at 4,096 characters.
        let long = "é".repeat(5000);
        let tool = Event::new("e2".to_string(), vec!["ip:é".to_string()], json!({"body": "password=x", "input": long, "other": long}));
        let stored = payload(&tool);
        assert!(stored.contains(r#""body": "password=x""#) && stored.contains("ip:é"));
        assert_eq!(stored.matches('é').count(), 1 + 4096 + 5000);
        // Which values came in another spelling is written after the view, and only if there are any.
        let mut spelled = Event::new("e3".to_string(), vec!["ip:a".to_string()], json!({"method": "GET", "args": ["stage=open"]}));
        spelled.respelled = vec!["stage".to_string(), "say \"é\"".to_string()];
        assert_eq!(
            payload(&spelled),
            r#"{"surface": "server", "kind": "http.request", "principals": ["ip:a"], "view": {"method": "GET", "args": ["stage=open"]}, "respelled": ["stage", "say \"é\""]}"#
        );
    }

    #[test]
    fn what_is_kept_stands_in_the_place_of_what_was_seen() {
        let stored = |view: Value| payload(&Event::new("e1".to_string(), vec!["ip:203.0.113.7".to_string()], view));
        let before = r#"{"surface": "server", "kind": "http.request", "principals": ["ip:203.0.113.7"], "view": "#;
        // The view of a request with a parameter that is named like a credential, as the reader gives it.
        let view = json!({"method": "GET", "path": "/login", "query": "user=a&token=s3", "target": "/login?user=a&token=s3", "body": "", "args": ["token=s3", "user=a"],
            "length": 0, "_secrets": "s3",
            "_kept": {"query": "user=a&token=<redacted>", "target": "/login?user=a&token=<redacted>", "args": ["token=<redacted>", "user=a"]}});
        assert_eq!(
            stored(view),
            format!(r#"{before}{{"method": "GET", "path": "/login", "query": "user=a&token=<redacted>", "target": "/login?user=a&token=<redacted>", "body": "", "args": ["token=<redacted>", "user=a"], "length": 0}}}}"#)
        );
        // As `dict.update` does it: a field the view has keeps its place, any other comes last; what
        // is kept of a body is cut and cleared like any body.
        let odd = json!({"method": "POST", "body": "user=a&password=x&y=1", "args": ["a=1"], "_secrets": "s", "length": 3,
            "_kept": {"extra": 1, "_x": 2, "args": ["a=<redacted>"], "body": "q=1&token=t&z=2", "method": "PUT"}});
        assert_eq!(stored(odd), format!(r#"{before}{{"method": "PUT", "body": "q=1&token=<redacted>", "args": ["a=<redacted>"], "length": 3, "extra": 1, "_x": 2}}}}"#));
        let tool = stored(json!({"tool": "Write", "body": "password=x", "input": "y".repeat(5000), "_kept": {"body": "password=y", "input": "z".repeat(5000)}}));
        assert!(tool.starts_with(&format!(r#"{before}{{"tool": "Write", "body": "password=y", "input": "zzzz"#)) && tool.matches('z').count() == 4096 && !tool.contains("yy"));
        for nothing in [json!({}), Value::Null] {
            assert_eq!(stored(json!({"method": "GET", "target": "/a", "_kept": nothing})), format!(r#"{before}{{"method": "GET", "target": "/a"}}}}"#));
        }
    }

    #[test]
    fn decisions_that_wait_are_forgotten_oldest_first() {
        let waiting = |principal: &str| Waiting { payload: String::new(), observed: Vec::new(), benign: true, principal: principal.to_string(), stored: false };
        let pending = Pending::new();
        let name = |number: usize| format!("e{number}");
        let count = |pending: &Pending| pending.waiting.load(Ordering::Acquire);
        for number in 0..WAITING {
            pending.insert(&name(number), waiting("a"));
        }
        assert!(pending.take("e5").is_some() && pending.take("e5").is_none());
        pending.insert(&name(0), waiting("again")); // an id that is there keeps its place
        pending.insert(&name(WAITING), waiting("a")); // room was made: nothing goes
        assert_eq!(count(&pending), WAITING);
        pending.insert(&name(WAITING + 1), waiting("a")); // the oldest goes, with what was written to it last
        assert!(pending.take("e0").is_none());
        assert_eq!(pending.take("e1").map(|waiting| waiting.principal), Some("a".to_string()));
        assert_eq!(count(&pending), WAITING - 1);
        // Outcomes that arrive make room, and the ids they leave in the queue are let go in time.
        for number in 0..60_000 {
            pending.insert(&format!("late{number}"), waiting("b"));
            assert!(pending.take(&format!("late{number}")).is_some());
        }
        assert_eq!(count(&pending), WAITING - 1);
        let queue = pending.order.lock().unwrap().1.len();
        assert!((WAITING - 1..5 * (WAITING + 1024)).contains(&queue), "{queue}");
        assert!(pending.take("e2").is_some()); // and those that still wait were not let go with them
    }

    #[test]
    fn the_shape_of_an_event() {
        let keys = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<String>>();
        assert!(usual(&keys(&["ip:203.0.113.7", "fp:0123456789ab"])));
        assert!(usual(&keys(&["ip:203.0.113.7"])));
        assert!(usual(&keys(&["session:abc", "fp:a", "fp:b"])));
        for odd in [&[][..], &["fp:a"], &["fp:a", "ip:x"], &["ip:x", "ip:y"], &["ip:x", "fp:a", "fp:a"]] {
            assert!(!usual(&keys(odd)), "{odd:?}");
        }
    }

    #[test]
    fn counts_of_a_window_are_kept_as_far_as_they_can_matter() {
        let behavior = Behavior::new();
        // More than 3 in ten seconds: the fourth, and every one after it while they keep coming.
        let counts: Vec<usize> = (0..8).map(|step| behavior.hit("a", 100.0 + step as f64, 10.0, keep_above(3.0))).collect();
        assert_eq!(counts, [1, 2, 3, 4, 4, 4, 4, 4]);
        assert_eq!(behavior.hit("a", 116.0, 10.0, keep_above(3.0)), 3); // 106 and 107 are still within the window
        assert_eq!(behavior.misses("b", 100.0, 60.0), 0);
        for step in 0..5 {
            behavior.miss("b", 100.0 + step as f64, 60.0, keep_from(3.0));
        }
        assert_eq!((behavior.misses("b", 105.0, 60.0), behavior.misses("b", 163.5, 60.0), behavior.misses("b", 170.0, 60.0)), (3, 1, 0));
        assert!(!behavior.once("early", 30.0, 60.0)); // as the Python engine: nothing is new in the first minute of time
        assert!(behavior.once("k", 100.0, 60.0) && !behavior.once("k", 159.0, 60.0) && behavior.once("k", 160.0, 60.0));
        assert_eq!((keep_above(60.0), keep_above(-1.0), keep_above(2.5), keep_from(15.0), keep_from(0.0), keep_from(2.5)), (61, 1, 3, 15, 1, 3));
    }
}
