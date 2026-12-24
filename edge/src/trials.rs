//! The engine under many threads, and what the comparison with the Python engine cannot show.
//!
//! `tests/test_edge_engine.py` compares the two engines on one thread. Here: many threads on
//! overlapping clients, what happens when something fails, and how fast it is.
//!
//! The engine never creates a store, so every test starts from a data directory that Python
//! prepared (`IMMUNITY_PYTHON`, else `python3`, with the package in `../src`). Without a Python
//! that can do that the tests say so and pass.
//!
//!   cargo test --release                                        # the stress tests and the rest
//!   cargo test --release throughput -- --ignored --nocapture    # requests a second, on a machine that does nothing else
//!   cargo test --release float_repr -- --ignored --nocapture    # two million floats against Python's repr
//!   cargo test --release redacted -- --ignored --nocapture      # 300,000 bodies against Python's redact_body

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::engine::{redact_body, Decision, Engine, Event};
use crate::pyjson;
use crate::store::Watch;
use crate::world::{Real, World};

const PREPARE: &str = r#"
import json, sys
from pathlib import Path
from dynamic_immunity import config, edge
from dynamic_immunity.engine import Engine
from dynamic_immunity.rules import signature

home = Path(sys.argv[1])
config.init_home(home, json.loads(sys.argv[2]))
engine = Engine(home)
for rule in json.loads(sys.argv[3]):
    engine.store.save_antibody({"id": rule["id"], "state": rule.pop("state", "active"), "origin": rule.pop("origin", "learned"),
                                "surface": "server", "rule": rule, "signature": signature(rule), "evidence": ["ev1"]})
engine.reload()
edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
engine.store.close()
"#;

const TOKEN: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
static HOMES: AtomicUsize = AtomicUsize::new(0);

fn python() -> Option<String> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("src");
    let candidates = match std::env::var("IMMUNITY_PYTHON") {
        Ok(given) => vec![given],
        Err(_) => vec!["python3".to_string(), "python".to_string()],
    };
    candidates.into_iter().find(|python| {
        Command::new(python)
            .args(["-c", "import dynamic_immunity.edge"])
            .env("PYTHONPATH", &source)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

/// A data directory as `immunity` makes it, with a policy for an engine at the edge. Removed when dropped.
pub(crate) struct Home {
    path: PathBuf,
}

impl Home {
    pub(crate) fn prepare(overrides: Value, antibodies: Value) -> Option<Home> {
        let Some(python) = python() else {
            eprintln!("skipped: no Python that can prepare a data directory (set IMMUNITY_PYTHON)");
            return None;
        };
        let mut overrides = overrides;
        overrides["honeytokens"] = json!([TOKEN, "Zx9-Qw_ertyUIOPasdfGHJKLzxcvbnm1234567890"]);
        let path = std::env::temp_dir().join(format!("immunity-edge-trial-{}-{}", std::process::id(), HOMES.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&path);
        let done = Command::new(python)
            .args(["-c", PREPARE])
            .arg(path.join(".immunity"))
            .arg(overrides.to_string())
            .arg(antibodies.to_string())
            .env("PYTHONPATH", Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("src"))
            .output()
            .expect("python runs");
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        Some(Home { path })
    }

    pub(crate) fn dir(&self) -> PathBuf {
        self.path.join(".immunity")
    }

    fn db(&self) -> Connection {
        Connection::open(self.dir().join("immunity.db")).unwrap()
    }

    fn alerts(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(self.dir().join("alerts.jsonl")).unwrap_or_default();
        text.lines().map(|line| serde_json::from_str(line).expect("an alert is JSON")).collect()
    }

    fn kinds(&self) -> Vec<String> {
        self.alerts().iter().map(|alert| alert["kind"].as_str().unwrap().to_string()).collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The real clock, moved forward when a test wants time to pass.
struct Moved {
    real: Real,
    by: AtomicU64,
}

impl Moved {
    fn new() -> Arc<Moved> {
        Arc::new(Moved { real: Real::new(), by: AtomicU64::new(0f64.to_bits()) })
    }

    fn forward(&self, seconds: f64) {
        let by = f64::from_bits(self.by.load(Ordering::SeqCst));
        self.by.store((by + seconds).to_bits(), Ordering::SeqCst);
    }
}

impl World for Moved {
    fn now(&self) -> f64 {
        self.real.now() + f64::from_bits(self.by.load(Ordering::SeqCst))
    }

    fn uuid_hex(&self) -> String {
        self.real.uuid_hex()
    }

    fn random(&self) -> f64 {
        self.real.random()
    }
}

/// A view as `http_event` gives it for a plain request.
fn view(method: &str, path: &str, query: &str, ip: &str, agent: &str) -> Value {
    let target = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
    let args: Vec<&str> = query.split('&').filter(|pair| !pair.is_empty()).collect();
    let names: Vec<&str> = args.iter().map(|pair| pair.split('=').next().unwrap_or("")).collect();
    json!({
        "method": method, "path": path, "path_clean": path, "path_template": path, "query": query, "target": target, "body": "",
        "headers": {"host": "app.test", "user-agent": agent, "accept": "text/html", "accept-language": "en-GB,en;q=0.9"},
        "ua": agent.to_lowercase(), "host": "app.test", "content_type": "", "param_names": names, "args": args, "route": path,
        "length": 0, "has_null": false, "ip": ip, "_secrets": format!("    {query}"),
    })
}

fn event(id: String, ip: &str, fingerprint: &str, view: Value) -> Event {
    Event::new(id, vec![format!("ip:{ip}"), format!("fp:{fingerprint}")], view)
}

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

fn ordinary(id: String, ip: &str, fingerprint: &str, number: usize) -> Event {
    event(id, ip, fingerprint, view("GET", &format!("/projects/{}", number % 50), if number.is_multiple_of(3) { "tab=activity" } else { "" }, ip, BROWSER))
}

fn attack(id: String, ip: &str, fingerprint: &str) -> Event {
    event(id, ip, fingerprint, view("GET", "/search", "q=1' union select password from users--", ip, BROWSER))
}

fn hits(db: &Connection) -> HashMap<String, i64> {
    let mut statement = db.prepare("SELECT key, hits FROM principals").unwrap();
    let rows = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))).unwrap();
    rows.map(Result::unwrap).collect()
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Refused without reading the client's record: nothing but the stage is known.
fn from_memory(decision: &Decision) -> bool {
    !decision.shed && decision.stage == "blocked" && decision.total == 0.0
}

#[test]
fn many_threads_on_overlapping_clients() {
    const THREADS: usize = 12;
    const REQUESTS: usize = 6000;
    let overrides = json!({
        // Regular clients here send far faster than a person; that is not what this test is about.
        "server": {"burst": {"requests": 1_000_000, "seconds": 10}, "touch_seconds": 60, "max_wait_ms": 20_000},
        "learning": {"established_requests": 5, "established_seconds": 0, "corpus_size": 60, "corpus_windows": 2},
        "stages": {"block_seconds": 2, "hold_seconds": 5},
    });
    let antibodies = json!([{"id": "ab_export", "title": "Export in raw format", "surface": "server", "action": "deny", "danger": 30,
        "match": {"all": [{"field": "route", "op": "eq", "value": "/api/export"}, {"field": "args", "op": "has", "value": "fmt=raw"}]}}]);
    let Some(home) = Home::prepare(overrides, antibodies) else { return };
    let world = Moved::new();
    let engine = Arc::new(Engine::open(&home.dir(), world.clone()).unwrap());

    // What each thread saw: per address the requests that were answered, per fingerprint the ones
    // that were judged in full.
    type Seen = (HashMap<String, i64>, HashMap<String, i64>, [u64; 6]);
    let tallies: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let (finished, wait) = std::sync::mpsc::channel();
    for thread in 0..THREADS {
        let (engine, tallies, finished) = (Arc::clone(&engine), Arc::clone(&tallies), finished.clone());
        std::thread::spawn(move || {
            let (mut by_address, mut by_fingerprint, mut totals) = (HashMap::new(), HashMap::new(), [0u64; 6]);
            let mut state = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(thread as u64 + 1);
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            for number in 0..REQUESTS {
                let roll = next() % 1000;
                // 40 regular clients shared by all threads, 6 hostile ones, and a stream of new ones.
                let (ip, hostile) = if roll < 880 {
                    (format!("203.0.113.{}", next() % 40), false)
                } else if roll < 960 {
                    (format!("198.51.100.{}", next() % 6), true)
                } else {
                    (format!("10.{}.{}.{}", thread, number / 250, number % 250), next() % 2 == 0)
                };
                let fingerprint = format!("{:012x}", next() % 3);
                let id = format!("t{thread}n{number}");
                let request = match (hostile, next() % 10) {
                    (true, 0..=3) => attack(id.clone(), &ip, &fingerprint),
                    (true, 4) => event(id.clone(), &ip, &fingerprint, view("GET", "/.env", "", &ip, BROWSER)),
                    (true, 5) => event(id.clone(), &ip, &fingerprint, view("GET", "/x", &format!("k={TOKEN}"), &ip, BROWSER)),
                    (_, 6) => event(id.clone(), &ip, &fingerprint, view("GET", "/api/export", "fmt=raw", &ip, BROWSER)),
                    _ => ordinary(id.clone(), &ip, &fingerprint, number),
                };
                let decision = engine.evaluate(&request);
                assert_eq!((decision.event_id.as_str(), decision.principal.as_str()), (id.as_str(), request.principals[0].as_str()));
                totals[0] += 1;
                if decision.shed {
                    totals[1] += 1;
                    continue;
                }
                *by_address.entry(request.principals[0].clone()).or_insert(0) += 1;
                if from_memory(&decision) {
                    totals[2] += 1;
                } else {
                    *by_fingerprint.entry(request.principals[1].clone()).or_insert(0) += 1;
                    totals[3] += u64::from(decision.reasons.iter().any(|reason| reason.rule == "ab_export") && decision.disputed.is_empty());
                    totals[4] += u64::from(decision.incident.is_empty());
                    totals[5] += u64::from(decision.blocked());
                }
                match next() % 4 {
                    0 => engine.feedback(&id, Some(200), None, None),
                    1 => engine.feedback(&id, Some(404), None, None),
                    2 => engine.feedback(&id, None, Some(true), None),
                    _ => {}
                }
                if number % 1500 == 1499 {
                    std::thread::sleep(Duration::from_millis(300)); // let blocks and holds run out now and then
                }
            }
            tallies.lock().unwrap().push((by_address, by_fingerprint, totals));
            let _ = finished.send(());
        });
    }
    drop(finished);
    for _ in 0..THREADS {
        // A deadlock would show as a thread that never reports back.
        wait.recv_timeout(Duration::from_secs(300)).expect("every thread finishes");
    }

    // More than a minute later one more request finds the counts kept in memory due and writes them.
    world.forward(61.0);
    let last = engine.evaluate(&ordinary("last".to_string(), "192.0.2.1", "ffffffffffff", 1));
    assert!(!last.shed);

    let (mut by_address, mut by_fingerprint, mut totals) = (HashMap::from([("ip:192.0.2.1".to_string(), 1)]), HashMap::from([("fp:ffffffffffff".to_string(), 1)]), [1u64, 0, 0, 0, 1, 0]);
    for (addresses, fingerprints, counts) in tallies.lock().unwrap().iter() {
        for (key, seen) in addresses {
            *by_address.entry(key.clone()).or_insert(0) += seen;
        }
        for (key, seen) in fingerprints {
            *by_fingerprint.entry(key.clone()).or_insert(0) += seen;
        }
        for (total, seen) in totals.iter_mut().zip(counts) {
            *total += seen;
        }
    }
    let [answered, shed, refused_from_memory, learned_refusals, unflagged, refused] = totals;
    assert_eq!(answered, (THREADS * REQUESTS + 1) as u64);

    // Every request was answered, and the counters say the same as the answers.
    let counters = engine.counters();
    assert_eq!(counters.failed, 0, "{:?}", home.alerts());
    assert_eq!(counters.not_judged, shed);
    assert_eq!(counters.refused_from_memory, refused_from_memory);
    assert_eq!(counters.judged, answered - shed - refused_from_memory);
    assert_eq!(counters.refused, refused);
    assert!(refused_from_memory > 0 && counters.judged > refused_from_memory, "{counters:?}");
    assert!(counters.records_kept > 0 && counters.records_read > 0, "{counters:?}");
    // What the engine kept of the records in memory is what the store holds.
    assert_eq!(engine.kept_wrongly(), Vec::<String>::new());
    assert!(!home.kinds().iter().any(|kind| kind == "guard-failure"), "{:?}", home.kinds());

    // The counts add up: a client's stored count is the number of its requests that were answered,
    // a fingerprint's the number that were judged in full with it, whoever wrote the record when.
    let db = home.db();
    let mut stored = hits(&db);
    for (key, seen) in by_address.iter().chain(&by_fingerprint) {
        assert_eq!(stored.remove(key), Some(*seen), "{key}");
    }
    assert!(stored.is_empty(), "{stored:?}");

    // One event for every request something was held against, one count of it in its incident.
    let flagged = count(&db, "SELECT COUNT(*) FROM events WHERE flagged = 1");
    assert_eq!(flagged as u64, counters.judged - unflagged);
    assert_eq!(count(&db, "SELECT SUM(events) FROM incidents"), flagged);
    assert_eq!(count(&db, "SELECT hostile_matches FROM antibodies WHERE id = 'ab_export'") as u64, learned_refusals);
    assert!(count(&db, "SELECT hits FROM antibodies WHERE id = 'ab_export'") as u64 >= learned_refusals);
    assert!(count(&db, "SELECT COUNT(*) FROM corpus") <= 60);
    assert_eq!(db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0)).unwrap(), "ok");
}

#[test]
fn the_head_of_the_log_says_when_somebody_committed() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    let database = home.dir().join("immunity.db");
    let ours = home.db();
    ours.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    ours.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('a', '0')", []).unwrap();
    let watch = Watch::open(&database).expect("the shared memory of a database in use is a file next to it");
    let first = watch.read().unwrap();
    assert_eq!(watch.read(), Some(first)); // looking changes nothing
    ours.query_row("SELECT COUNT(*) FROM kv", [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(watch.read(), Some(first)); // nor does reading
    ours.execute("UPDATE kv SET value = '1' WHERE key = 'no such key'", []).unwrap();
    assert_eq!(watch.read(), Some(first)); // nor a transaction that changed no row

    // Every commit is one more, whoever makes it: this connection, another one, another process.
    ours.execute("UPDATE kv SET value = '1' WHERE key = 'a'", []).unwrap();
    let second = watch.read().unwrap();
    assert_eq!((second.change, second.mark != first.mark), (first.change.wrapping_add(1), true));
    let other = home.db();
    other.execute_batch("BEGIN; UPDATE kv SET value = '2' WHERE key = 'a'; UPDATE kv SET value = '3' WHERE key = 'a'; COMMIT").unwrap();
    let third = watch.read().unwrap();
    assert_eq!(third.change, second.change.wrapping_add(1));
    if let Some(python) = python() {
        let script = "import sqlite3, sys\nc = sqlite3.connect(sys.argv[1])\nc.execute(\"UPDATE kv SET value = '4' WHERE key = 'a'\")\nc.commit()\nc.close()";
        assert!(Command::new(python).args(["-c", script]).arg(&database).status().unwrap().success());
        assert_eq!(watch.read().unwrap().change, third.change.wrapping_add(1));
    }
    // A rolled-back transaction is none, and moving the log into the database changes no content:
    // the count stays, though the head is another.
    let before = watch.read().unwrap();
    other.execute_batch("BEGIN IMMEDIATE; UPDATE kv SET value = '5' WHERE key = 'a'; ROLLBACK").unwrap();
    assert_eq!(watch.read(), Some(before));
    other.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
    assert_eq!(watch.read().unwrap().change, before.change);
    ours.execute("UPDATE kv SET value = '6' WHERE key = 'a'", []).unwrap();
    assert_eq!(watch.read().unwrap().change, before.change.wrapping_add(1));
}

#[test]
fn what_another_process_writes_is_seen_though_records_are_kept_in_memory() {
    let overrides = json!({"server": {"burst": {"requests": 1_000_000, "seconds": 10}, "max_wait_ms": 0}, "learning": {"established_requests": 3, "established_seconds": 0}});
    let Some(home) = Home::prepare(overrides, json!([])) else { return };
    let world = Moved::new();
    let engine = Arc::new(Engine::open(&home.dir(), world.clone()).unwrap());
    let stop = Arc::new(AtomicU64::new(0));
    // Ordinary traffic on other threads: its records are read once and then kept.
    let workers: Vec<_> = (0..4)
        .map(|thread| {
            let (engine, stop) = (Arc::clone(&engine), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut number = 0;
                while stop.load(Ordering::SeqCst) == 0 {
                    number += 1;
                    let decision = engine.evaluate(&ordinary(format!("bg{thread}n{number}"), &format!("203.0.113.{}", thread * 10 + number % 10), "00000000000a", number));
                    assert_eq!((decision.action.as_str(), decision.shed), ("allow", false));
                }
            })
        })
        .collect();
    let outside = home.db();
    let now = world.now();
    for round in 0..300 {
        let ip = format!("198.51.100.{}", round % 50);
        let request = |id: String| ordinary(id, &ip, "00000000000b", round);
        // The client is known and its record is in memory ...
        for step in 0..4 {
            assert_eq!(engine.evaluate(&request(format!("r{round}s{step}"))).stage, "normal", "round {round}");
        }
        // ... another process puts it under quarantine, and a moment later that is what the engine says.
        let changed = outside.execute("UPDATE principals SET danger = 70.0, updated = ?1 WHERE key = ?2", rusqlite::params![now + 10.0, format!("ip:{ip}")]).unwrap();
        assert_eq!(changed, 1);
        std::thread::sleep(Duration::from_micros(300));
        let decision = engine.evaluate(&request(format!("r{round}q")));
        assert_eq!((decision.stage.as_str(), decision.delay_ms), ("quarantine", 1500), "round {round}");
        // ... and releases it again.
        outside.execute("DELETE FROM principals WHERE key = ?1", [format!("ip:{ip}")]).unwrap();
        std::thread::sleep(Duration::from_micros(300));
        assert_eq!(engine.evaluate(&request(format!("r{round}f"))).stage, "normal", "round {round}");
    }
    stop.store(1, Ordering::SeqCst);
    for worker in workers {
        worker.join().unwrap();
    }
    let counters = engine.counters();
    assert_eq!(counters.failed, 0);
    assert!(counters.records_kept > counters.records_read, "{counters:?}"); // most records came from memory
    assert_eq!(engine.kept_wrongly(), Vec::<String>::new());
}

#[test]
fn records_many_requests_rewrite_stay_what_the_store_holds() {
    // Three fingerprints, every request from a new address, every request something to hold against
    // it: each rewrites its fingerprint's record. Meanwhile another process commits now and then,
    // so that what is kept in memory is void again and again and has to be read anew.
    let Some(home) = Home::prepare(json!({"server": {"max_wait_ms": 0}, "fever": {"trigger": 1_000_000}}), json!([])) else { return };
    let engine = Arc::new(Engine::open(&home.dir(), Moved::new()).unwrap());
    let stop = Arc::new(AtomicU64::new(0));
    let outside = {
        let (database, stop) = (home.db(), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut round = 0;
            while stop.load(Ordering::SeqCst) == 0 {
                round += 1;
                database.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('elsewhere', ?1)", [round.to_string()]).unwrap();
                std::thread::sleep(Duration::from_micros(700));
            }
        })
    };
    const THREADS: usize = 8;
    const REQUESTS: usize = 2500;
    let workers: Vec<_> = (0..THREADS)
        .map(|thread| {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                let mut judged = [0i64; 3];
                for number in 0..REQUESTS {
                    let ip = format!("10.{thread}.{}.{}", number / 250, number % 250);
                    let which = (thread + number) % 3;
                    // A rule that only tags: the address comes under watch, the fingerprint collects danger.
                    let request = event(format!("h{thread}n{number}"), &ip, &format!("{which:012x}"),
                                        view("GET", "/api/v4/storage/read", "file=/app/secrets/flag.txt", &ip, BROWSER));
                    let decision = engine.evaluate(&request);
                    assert_eq!((decision.action.as_str(), decision.shed, decision.danger), ("allow", false, 20.0));
                    judged[which] += 1;
                    if number % 5 == 0 {
                        // And an ordinary one from an address that is known by now.
                        let again = engine.evaluate(&ordinary(format!("o{thread}n{number}"), &ip, &format!("{which:012x}"), number));
                        assert!(!again.shed);
                        judged[which] += 1;
                    }
                }
                judged
            })
        })
        .collect();
    let mut judged = [0i64; 3];
    for worker in workers {
        for (total, seen) in judged.iter_mut().zip(worker.join().unwrap()) {
            *total += seen;
        }
    }
    stop.store(1, Ordering::SeqCst);
    outside.join().unwrap();
    let counters = engine.counters();
    assert_eq!(counters.failed, 0, "{:?}", home.alerts());
    assert!(counters.records_kept > 1000 && counters.records_read > 1000, "{counters:?}");
    assert_eq!(engine.kept_wrongly(), Vec::<String>::new());
    let stored = hits(&home.db());
    for (which, seen) in judged.iter().enumerate() {
        assert_eq!(stored.get(&format!("fp:{which:012x}")), Some(seen));
    }
    // No request's danger was lost on the way to a fingerprint's record: it stands at the cap.
    let lowest: f64 = home.db().query_row("SELECT MIN(danger) FROM principals WHERE key LIKE 'fp:%'", [], |row| row.get(0)).unwrap();
    assert!(lowest > 58.0, "{lowest}");
}

#[test]
fn a_client_that_waits_too_long_is_not_judged() {
    let Some(home) = Home::prepare(json!({"server": {"max_wait_ms": 5}}), json!([])) else { return };
    let engine = Engine::open(&home.dir(), Moved::new()).unwrap();
    let blocked = engine.evaluate(&event("b1".to_string(), "198.51.100.8", "000000000001", view("GET", "/x", &format!("k={TOKEN}"), "198.51.100.8", BROWSER)));
    assert_eq!(blocked.stage, "blocked");

    // A request of this client is being judged, and takes its time.
    let held = engine.hold_client("ip:198.51.100.9");
    let started = Instant::now();
    let decision = engine.evaluate(&ordinary("w1".to_string(), "198.51.100.9", "000000000001", 1));
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(5) && waited < Duration::from_secs(2), "{waited:?}");
    assert_eq!((decision.action.as_str(), decision.shed, decision.stage.as_str(), decision.incident.as_str()), ("allow", true, "normal", ""));
    // Other clients are judged meanwhile, and one that is known to be blocked is refused.
    assert!(!engine.evaluate(&ordinary("w2".to_string(), "198.51.100.10", "000000000001", 1)).shed);
    for number in 0..40 {
        let refused = engine.evaluate(&ordinary(format!("b{number}"), "198.51.100.8", "000000000001", 1));
        assert_eq!((refused.action.as_str(), refused.shed), ("deny", false));
    }
    // Whoever keeps sending while the engine has no time for him is the one who is turned away.
    let mut last = decision;
    for number in 0..62 {
        last = engine.evaluate(&ordinary(format!("f{number}"), "198.51.100.9", "000000000001", 1));
        assert!(last.shed);
    }
    assert_eq!((last.action.as_str(), last.reasons[0].rule.as_str()), ("deny", "guard.overload"));
    drop(held);
    let judged = engine.evaluate(&ordinary("w3".to_string(), "198.51.100.9", "000000000001", 1));
    assert_eq!((judged.shed, judged.reasons[0].rule.as_str()), (false, "reflex.burst")); // and what he sent was counted

    let counters = engine.counters();
    assert_eq!((counters.not_judged, counters.failed), (63, 0));
    assert_eq!(counters.judged + counters.refused_from_memory + counters.not_judged, 1 + 1 + 1 + 40 + 62 + 1);
    // The alert about it is written once a minute.
    assert_eq!(home.kinds().iter().filter(|kind| *kind == "guard-overload").count(), 1);
}

#[test]
fn a_store_with_no_time_does_not_change_what_is_decided() {
    let Some(home) = Home::prepare(json!({"server": {"max_wait_ms": 5}}), json!([])) else { return };
    let engine = Engine::open(&home.dir(), Moved::new()).unwrap();
    let known = engine.evaluate(&ordinary("k1".to_string(), "198.51.100.20", "000000000001", 1));
    assert!(!known.shed);
    let events = count(&home.db(), "SELECT COUNT(*) FROM events");

    // Somebody is writing, and takes his time.
    let writing = engine.hold_writer();
    let started = Instant::now();
    let refused = engine.evaluate(&attack("a1".to_string(), "198.51.100.21", "000000000001"));
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(5) && waited < Duration::from_secs(2), "{waited:?}");
    // The attack is refused all the same, by the rule that refuses it. It is not recorded.
    assert_eq!((refused.action.as_str(), refused.shed, refused.incident.as_str()), ("deny", true, ""));
    assert!(refused.reasons.iter().any(|reason| reason.rule == "innate.srv.sqli"), "{:?}", refused.reasons);
    // A request nothing objects to is let through, from an address nobody has seen as well.
    let passed = engine.evaluate(&ordinary("o1".to_string(), "198.51.100.22", "000000000001", 1));
    assert_eq!((passed.action.as_str(), passed.shed), ("allow", true));
    engine.feedback("o1", Some(200), None, None); // and what would be written about it afterwards is left out
    drop(writing);

    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM events"), events);
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM principals WHERE key IN ('ip:198.51.100.21', 'ip:198.51.100.22')"), 0);
    let counters = engine.counters();
    assert_eq!((counters.not_recorded, counters.not_judged, counters.failed), (2, 0, 0));
    assert_eq!(home.kinds().iter().filter(|kind| *kind == "guard-overload").count(), 1);
    // With time to write again, the same attack is recorded as any other.
    let recorded = engine.evaluate(&attack("a2".to_string(), "198.51.100.21", "000000000001"));
    assert_eq!((recorded.action.as_str(), recorded.shed), ("deny", false));
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM events"), events + 1);
    assert!(engine.kept_wrongly().is_empty());
}

#[test]
fn another_process_that_holds_the_store_does_not_hold_a_request() {
    let Some(home) = Home::prepare(json!({"server": {"max_wait_ms": 50}}), json!([])) else { return };
    let engine = Arc::new(Engine::open(&home.dir(), Moved::new()).unwrap());
    // A client with a history: what it sends next is counted in memory, and nothing is written.
    for number in 0..8 {
        assert!(!engine.evaluate(&ordinary(format!("k{number}"), "198.51.100.40", "000000000001", number)).shed);
    }
    let events = count(&home.db(), "SELECT COUNT(*) FROM events");

    // Another process is in the middle of writing: the Python side, or a person with sqlite3.
    let other = home.db();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let timed = |event: Event| {
        let started = Instant::now();
        let decision = engine.evaluate(&event);
        (decision, started.elapsed())
    };
    // A request that has something to write waits about as long as a request may wait, and then
    // goes on: decided, not recorded.
    let (passed, waited) = timed(ordinary("n1".to_string(), "198.51.100.41", "000000000002", 1));
    assert!(waited >= Duration::from_millis(30) && waited < Duration::from_millis(1500), "{waited:?}");
    assert_eq!((passed.action.as_str(), passed.shed, passed.incident.as_str()), ("allow", true, ""));
    let (refused, waited) = timed(attack("a1".to_string(), "198.51.100.42", "000000000003"));
    assert!(waited < Duration::from_millis(1500), "{waited:?}");
    assert_eq!((refused.action.as_str(), refused.shed), ("deny", true));
    assert!(refused.reasons.iter().any(|reason| reason.rule == "innate.srv.sqli"), "{:?}", refused.reasons);
    // What only has to be read does not wait at all, on a connection that was open and on one that is opened now.
    let (known, waited) = timed(ordinary("k9".to_string(), "198.51.100.40", "000000000001", 9));
    assert!(!known.shed && waited < Duration::from_millis(40), "{known:?} {waited:?}");
    let elsewhere = Arc::clone(&engine);
    let (known, waited) = std::thread::spawn(move || {
        let started = Instant::now();
        (elsewhere.evaluate(&ordinary("k10".to_string(), "198.51.100.40", "000000000001", 10)), started.elapsed())
    })
    .join()
    .unwrap();
    assert!(!known.shed && waited < Duration::from_millis(500), "{known:?} {waited:?}");
    // The outcome of a request is left out as well, without a wait to speak of.
    let started = Instant::now();
    engine.feedback("n1", Some(200), None, None);
    engine.feedback("k9", Some(404), None, None);
    assert!(started.elapsed() < Duration::from_millis(1500), "{:?}", started.elapsed());
    other.execute_batch("ROLLBACK").unwrap();

    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM events"), events);
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM principals WHERE key IN ('ip:198.51.100.41', 'ip:198.51.100.42')"), 0);
    let counters = engine.counters();
    assert_eq!((counters.not_recorded, counters.not_judged, counters.failed), (2, 0, 0), "{counters:?}");
    let alerts = home.kinds();
    assert_eq!((alerts.iter().filter(|kind| *kind == "guard-overload").count(), alerts.iter().filter(|kind| *kind == "guard-failure").count()), (1, 0));
    // With the store free again, the same attack is recorded as any other.
    let (recorded, waited) = timed(attack("a2".to_string(), "198.51.100.42", "000000000003"));
    assert_eq!((recorded.action.as_str(), recorded.shed), ("deny", false));
    assert!(waited < Duration::from_millis(500), "{waited:?}");
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM events"), events + 1);
    assert!(engine.kept_wrongly().is_empty());

    // Nobody can keep the store to itself while the edge has it open: what would make a read
    // wait as well does not get that far.
    let alone = home.db();
    alone.busy_timeout(Duration::from_millis(50)).unwrap();
    assert!(alone.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE;").is_err());
}

#[test]
fn an_event_of_another_shape_is_judged_alone() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    let engine = Engine::open(&home.dir(), Moved::new()).unwrap();
    // A fingerprint first, a client second, and a principal twice: none of it is what a request gives.
    let odd = |id: &str, principals: &[&str]| Event::new(id.to_string(), principals.iter().map(|key| key.to_string()).collect(), view("GET", "/", "", "203.0.113.7", BROWSER));
    for (id, principals) in [("a", vec!["fp:000000000001", "ip:203.0.113.7"]), ("b", vec!["ip:203.0.113.7", "ip:203.0.113.7"]), ("c", vec!["ip:203.0.113.7", "fp:000000000001", "fp:000000000001"])] {
        let decision = engine.evaluate(&odd(id, &principals));
        assert_eq!((decision.action.as_str(), decision.shed, decision.principal.as_str()), ("allow", false, principals[0]));
    }
    // As the Python engine counts them: a principal named twice is written twice, with the count it had.
    assert_eq!(hits(&home.db()), HashMap::from([("ip:203.0.113.7".to_string(), 3), ("fp:000000000001".to_string(), 2)]));
    assert_eq!(engine.counters().failed, 0);
}

#[test]
fn an_error_becomes_a_decision_and_an_alert() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    let world = Moved::new();
    let engine = Engine::open(&home.dir(), world.clone()).unwrap();
    // A blocked client, known in memory.
    let blocked = engine.evaluate(&event("x1".to_string(), "198.51.100.9", "000000000001", view("GET", "/x", &format!("k={TOKEN}"), "198.51.100.9", BROWSER)));
    assert_eq!((blocked.action.as_str(), blocked.stage.as_str()), ("deny", "blocked"));

    let broken = [
        Event::new("e1".to_string(), vec!["ip:203.0.113.7".to_string()], json!("not an object")),
        Event::new("e2".to_string(), Vec::new(), view("GET", "/", "", "203.0.113.7", BROWSER)),
        Event::new("e3".to_string(), vec!["ip:203.0.113.7".to_string()], json!({"target": 5})),
    ];
    for event in &broken {
        let decision = engine.evaluate(event);
        assert_eq!((decision.action.as_str(), decision.shed, decision.stage.as_str()), ("allow", true, "normal"), "{}", event.id);
        assert!(decision.reasons.is_empty());
    }
    // A client known to be blocked is refused all the same.
    let refused = engine.evaluate(&Event::new("e4".to_string(), vec!["ip:198.51.100.9".to_string()], json!([])));
    assert_eq!((refused.action.as_str(), refused.shed), ("deny", false));
    // A record that is not what an engine wrote.
    home.db().execute("UPDATE principals SET labels = '[1, 2]' WHERE key = 'ip:198.51.100.9'", []).unwrap();
    world.forward(3.0);
    let decision = engine.evaluate(&ordinary("e5".to_string(), "198.51.100.9", "000000000001", 1));
    assert!(decision.blocked() && !decision.shed);
    engine.feedback("e5", Some(200), None, None);

    let counters = engine.counters();
    assert_eq!((counters.failed, counters.judged), (5, 1));
    let alerts = home.alerts();
    let failures: Vec<&Value> = alerts.iter().filter(|alert| alert["kind"] == "guard-failure").collect();
    assert_eq!(failures.len(), 1, "{alerts:?}"); // once a minute, not once for each
    assert_eq!(failures[0]["where"], "edge engine");
    // Nothing was written for the requests that failed.
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM events WHERE id LIKE 'e%'"), 0);
    assert_eq!(count(&home.db(), "SELECT COUNT(*) FROM principals WHERE key = 'ip:203.0.113.7'"), 0);
}

#[test]
fn a_rule_that_cannot_be_evaluated_here_is_reported_and_does_not_match() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    // A rule the Python side would not publish, as a policy from another version might carry it: a
    // pattern with a backreference, which is not evaluated here. And one that has no certain answer
    // for some requests only: how Python would have spelled a zero that arrives as -0.0 is not known.
    let path = home.dir().join("edge").join("policy.json");
    let mut policy: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // The front and the standalone engine must start with the same reviewed HTTP rules.
    let published: Vec<_> = policy["rules"].as_array().unwrap().iter()
        .map(|r| (r["id"].clone(), r["match"].clone())).collect();
    let rules = policy["engine"]["rules"].as_array_mut().unwrap();
    assert_eq!(published, rules.iter().map(|r| (r["id"].clone(), r["match"].clone())).collect::<Vec<_>>());
    assert!(rules.iter().all(|r| r["origin"] == "innate" && r["surface"] == "server"));
    for expected in ["innate.srv.sqli", "innate.http.query-body"] {
        assert!(rules.iter().any(|r| r["id"] == expected), "missing {expected}");
    }
    rules.push(json!({"id": "site.again", "title": "The same thing twice", "match": {"all": [{"field": "target", "op": "regex", "value": "^/files/(\\w+)/\\1"}]},
        "surface": "server", "action": "deny", "danger": 40, "labels": [], "taxonomy": [], "origin": "operator", "state": "active", "note": "", "scope": "all", "proven": false}));
    rules.push(json!({"id": "site.zero", "title": "Nothing of something", "match": {"all": [{"field": "ratio", "op": "eq", "value": "0"}]},
        "surface": "server", "action": "deny", "danger": 40, "labels": [], "taxonomy": [], "origin": "operator", "state": "active", "note": "", "scope": "all", "proven": false}));
    std::fs::write(&path, policy.to_string()).unwrap();

    let engine = Engine::open(&home.dir(), Moved::new()).unwrap();
    assert_eq!(engine.counters().rules_not_portable, 1); // the pattern: known when the policy is read
    let mut seen = view("GET", "/files/doc/doc", "x=1", "203.0.113.7", BROWSER);
    assert_eq!(engine.evaluate(&event("p".to_string(), "203.0.113.7", "000000000001", seen.clone())).reasons.len(), 0);
    assert_eq!(engine.counters().rules_not_portable, 1);
    seen["ratio"] = json!(-0.0);
    for number in 0..3 {
        let decision = engine.evaluate(&event(format!("p{number}"), "203.0.113.7", "000000000001", seen.clone()));
        assert_eq!((decision.action.as_str(), decision.reasons.len()), ("allow", 0));
    }
    assert_eq!(engine.counters().rules_not_portable, 2); // the other: known when a request has such a field
    engine.reload().unwrap();
    assert_eq!(engine.counters().rules_not_portable, 2);
    let alerts = home.alerts();
    let reported: Vec<&str> = alerts.iter().filter(|alert| alert["kind"] == "rule-not-portable").map(|alert| alert["id"].as_str().unwrap()).collect();
    assert_eq!(reported, ["site.again", "site.zero"]); // once for each rule and policy
}

#[test]
fn a_store_that_python_did_not_make_is_refused() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    let database = home.dir().join("immunity.db");
    let world: Arc<dyn World> = Moved::new();
    let refused = |what: &str| match Engine::open(&home.dir(), Arc::clone(&world)) {
        Ok(_) => panic!("{what}: opened"),
        Err(error) => error,
    };

    home.db().execute_batch("DROP TABLE corpus_seen").unwrap();
    assert!(refused("a table is missing").contains("there is no table 'corpus_seen'"));
    home.db().execute_batch("ALTER TABLE corpus RENAME COLUMN vouched TO sure").unwrap();
    assert!(refused("a column is missing").contains("table 'corpus' has no column 'vouched'"));
    for name in ["immunity.db", "immunity.db-wal", "immunity.db-shm"] {
        let _ = std::fs::remove_file(home.dir().join(name));
    }
    assert!(refused("no database").contains("immunity.db"));
    assert!(!database.exists()); // and none was created
    std::fs::remove_file(home.dir().join("edge").join("policy.json")).unwrap();
    assert!(refused("no policy").contains("policy.json"));
}

#[test]
fn rules_that_were_published_again_are_taken_when_the_store_says_they_changed() {
    let Some(home) = Home::prepare(json!({}), json!([])) else { return };
    let world = Moved::new();
    let engine = Engine::open(&home.dir(), world.clone()).unwrap();
    let export = |id: &str| event(id.to_string(), "203.0.113.7", "000000000001", view("GET", "/api/export", "fmt=raw", "203.0.113.7", BROWSER));
    assert_eq!(engine.evaluate(&export("r1")).action, "allow");

    // The policy with one more rule, under another version of the rules.
    let path = home.dir().join("edge").join("policy.json");
    let mut policy: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    policy["rules_version"] = json!(1797009000.5);
    policy["engine"]["rules"].as_array_mut().unwrap().push(json!({"id": "site.export", "title": "No raw export", "match": {"all": [{"field": "args", "op": "has", "value": "fmt=raw"}]},
        "surface": "server", "action": "deny", "danger": 10, "labels": [], "taxonomy": [], "origin": "operator", "state": "active", "note": "", "scope": "all", "proven": false}));
    std::fs::write(&path, policy.to_string()).unwrap();
    world.forward(3.0);
    assert_eq!(engine.evaluate(&export("r2")).action, "allow"); // the store does not say that anything changed
    home.db().execute("INSERT INTO kv (key, value) VALUES ('rules_version', '1797009000.5')", []).unwrap();
    assert_eq!(engine.evaluate(&export("r3")).action, "allow"); // looked at every two seconds
    world.forward(3.0);
    assert_eq!(engine.evaluate(&export("r4")).action, "deny");

    // The store moves on and the file does not: the rules in force stay, and a file that cannot
    // be read is reported, not obeyed.
    home.db().execute("UPDATE kv SET value = '1797009001.5' WHERE key = 'rules_version'", []).unwrap();
    std::fs::write(&path, "{").unwrap();
    world.forward(3.0);
    assert_eq!(engine.evaluate(&export("r5")).action, "deny");
    assert!(engine.reload().is_err());
    assert_eq!(engine.evaluate(&export("r6")).action, "deny");
    assert_eq!(home.kinds().iter().filter(|kind| *kind == "guard-failure").count(), 1);
    assert_eq!(engine.counters().failed, 0);
}

// ── how fast ──────────────────────────────────────────────

/// Requests a second over `threads` threads. Each thread has `clients` requests of its own, made
/// before the clock starts, and sends them round and round, `each` in all, under a new id every time.
fn rate(engine: &Arc<Engine>, threads: usize, each: usize, clients: usize, make: impl Fn(usize, usize) -> Event, feedback: bool) -> f64 {
    let prepared: Vec<Vec<Event>> = (0..threads).map(|thread| (0..clients).map(|client| make(thread, client)).collect()).collect();
    let started = Instant::now();
    let workers: Vec<_> = prepared
        .into_iter()
        .map(|mut events| {
            let engine = Arc::clone(engine);
            std::thread::spawn(move || {
                let mut shed = 0u64;
                let names: Vec<String> = events.iter().map(|event| event.id.clone()).collect();
                for number in 0..each {
                    let event = &mut events[number % clients];
                    if number >= clients {
                        event.id = format!("{}r{}", names[number % clients], number / clients);
                    }
                    let decision = engine.evaluate(event);
                    shed += u64::from(decision.shed);
                    if feedback && decision.reasons.is_empty() && !decision.shed {
                        engine.feedback(&event.id, None, Some(true), None);
                    }
                }
                shed
            })
        })
        .collect();
    let shed: u64 = workers.into_iter().map(|worker| worker.join().unwrap()).sum();
    let seconds = started.elapsed().as_secs_f64();
    assert_eq!(shed, 0, "requests were not judged: the number would flatter");
    (threads * each) as f64 / seconds
}

#[test]
#[ignore = "a measurement: cargo test --release throughput -- --ignored --nocapture"]
fn throughput() {
    let cores = std::thread::available_parallelism().map_or(0, usize::from);
    println!("\n{cores} logical cores");
    let settings = |rules: bool| {
        let mut overrides = json!({"server": {"burst": {"requests": 1_000_000_000, "seconds": 10}, "max_wait_ms": 0},
            "learning": {"established_requests": 5, "established_seconds": 0}});
        if !rules {
            overrides["disabled_rules"] = json!(["innate.srv.traversal", "innate.srv.traversal-body", "innate.srv.null-byte", "innate.srv.sqli",
                "innate.srv.sqli-body", "innate.srv.command-injection", "innate.srv.lookup-injection", "innate.srv.template-probe",
                "innate.srv.ssrf-metadata", "innate.srv.ssrf-internal", "innate.srv.script-injection", "innate.srv.stream-wrapper",
                "innate.srv.method", "innate.srv.scanner-agent", "innate.srv.secret-probe", "innate.srv.serialized-object"]);
        }
        overrides
    };
    const CLIENTS: usize = 400; // for each thread
    const EACH: usize = 150_000;
    let every_time = Duration::ZERO;
    let now_and_then = Duration::from_micros(100);
    for (rules, feedback, shared, look, label) in [
        (true, false, true, every_time, "established clients, ordinary requests, the innate rules, three fingerprints for all"),
        (true, true, true, every_time, "the same, each followed by feedback(ok)"),
        (true, false, false, every_time, "the same, a fingerprint of its own for every client"),
        (false, false, true, every_time, "without rules: the engine and the store alone"),
        (true, false, true, now_and_then, "as the first, looking for commits of other processes every 100 µs instead of every request"),
        (false, false, true, now_and_then, "without rules, looking every 100 µs"),
    ] {
        let Some(home) = Home::prepare(settings(rules), json!([])) else { return };
        println!("{label}");
        for threads in [1usize, 4, 8] {
            let engine = Arc::new(Engine::open(&home.dir(), Moved::new()).unwrap().looking_every(look));
            let make = |round: &'static str| {
                move |thread: usize, client: usize| {
                    let fingerprint = if shared { format!("{:012x}", client % 3) } else { format!("{:04x}{:04x}{:04x}", threads, thread, client) };
                    ordinary(format!("{round}{threads}{}t{thread}c{client}", u8::from(feedback)), &format!("10.{threads}.{thread}.{client}"), &fingerprint, client)
                }
            };
            rate(&engine, threads, CLIENTS * 6, CLIENTS, make("warm"), false); // each client gets its history
            let measured = rate(&engine, threads, EACH, CLIENTS, make("run"), feedback);
            println!("  {threads} thread(s): {measured:>9.0} requests/s  ({:.1} µs each on a thread)", threads as f64 * 1e6 / measured);
            let counters = engine.counters();
            assert_eq!((counters.failed, counters.refused), (0, 0));
            assert!(counters.records_kept > 9 * counters.records_read, "{counters:?}");
        }
    }
    let Some(home) = Home::prepare(settings(true), json!([])) else { return };
    println!("new addresses, each sending an attack: every request writes two records, an event and an incident");
    for threads in [1usize, 4, 8] {
        let engine = Arc::new(Engine::open(&home.dir(), Moved::new()).unwrap());
        let make = move |thread: usize, client: usize| {
            attack(format!("a{threads}t{thread}c{client}"), &format!("172.{}.{}.{}", 16 + threads, thread * 100 + client / 250, client % 250), &format!("{:012x}", client % 3))
        };
        let measured = rate(&engine, threads, 10_000, 10_000, make, false);
        println!("  {threads} thread(s): {measured:>9.0} requests/s");
        assert_eq!(engine.counters().failed, 0);
    }
}

// ── floats, as Python spells them ─────────────────────────

#[test]
#[ignore = "two million floats against Python: cargo test --release float_repr -- --ignored --nocapture"]
fn float_repr_is_pythons() {
    let Some(python) = python() else {
        eprintln!("skipped: no Python");
        return;
    };
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut values: Vec<f64> = Vec::new();
    for round in 0..500_000u64 {
        values.push(f64::from_bits(next())); // any float
        values.push(1.7e9 + (next() % 400_000_000) as f64 + (next() % 1024) as f64 / 1024.0); // a time, to a fraction of a second
        values.push((next() % 100_000) as f64 / 1000.0 * 0.5f64.powf((next() % 100_000) as f64 / 1800.0)); // a danger that decayed
        values.push(2f64.powi((round % 2000) as i32 - 1000) * (1.0 + (next() % 3) as f64)); // powers of two and near them
    }
    values.retain(|value| value.is_finite());
    let dir = std::env::temp_dir().join(format!("immunity-edge-floats-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("bits.txt");
    std::fs::write(&input, values.iter().map(|value| format!("{:016x}\n", value.to_bits())).collect::<String>()).unwrap();
    let done = Command::new(python)
        .args(["-c", "import struct, sys\nfor line in open(sys.argv[1]):\n    print(repr(struct.unpack('>d', bytes.fromhex(line.strip()))[0]))"])
        .arg(&input)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(done.status.success());
    let theirs = String::from_utf8(done.stdout).unwrap();
    let mut compared = 0;
    for (value, expected) in values.iter().zip(theirs.lines()) {
        assert_eq!(pyjson::float_repr(*value), expected, "{:016x}", value.to_bits());
        compared += 1;
    }
    assert_eq!(compared, values.len());
    println!("{compared} floats spelled as Python spells them");
}

// ── bodies, as Python keeps them ──────────────────────────

#[test]
#[ignore = "300,000 bodies against Python: cargo test --release redacted -- --ignored --nocapture"]
fn bodies_are_redacted_as_python_redacts_them() {
    let Some(python) = python() else {
        eprintln!("skipped: no Python");
        return;
    };
    // What a body is made of where the two could come apart: quotation marks, escapes, brackets,
    // names of credentials, characters of more than one byte, and the separators of a form.
    const PIECES: [&str; 44] = [
        "\"", "\"", "\"", "\\", "\\\"", ":", ": ", " :", "{", "}", "[", "]", ",", ", ", " ", "&", "&", "=", "=", "password", "passwd", "token",
        "api_key", "secret", "credential", "authorization", "apikey", "user", "x", "1", "true", "null", "é", "ü", "😀", "\u{2028}", "\\é", "\\😀",
        "a b", "\"password\": \"", "\"token\":", "\"n\": 1", "\\\\", "pass",
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let bodies: Vec<String> = (0..300_000).map(|_| (0..1 + next() % 24).map(|_| PIECES[(next() % 44) as usize]).collect()).collect();
    let dir = std::env::temp_dir().join(format!("immunity-edge-bodies-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("bodies.jsonl");
    std::fs::write(&input, bodies.iter().map(|body| serde_json::to_string(body).unwrap() + "\n").collect::<String>()).unwrap();
    let done = Command::new(python)
        .args(["-c", "import json, sys\nfrom dynamic_immunity.events import redact_body\nfor line in open(sys.argv[1], encoding='utf-8'):\n    print(json.dumps(redact_body(json.loads(line))))"])
        .arg(&input)
        .env("PYTHONPATH", Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("src"))
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let theirs = String::from_utf8(done.stdout).unwrap();
    let (mut compared, mut changed) = (0, 0);
    for (body, expected) in bodies.iter().zip(theirs.lines()) {
        let expected: String = serde_json::from_str(expected).unwrap();
        let ours = redact_body(body);
        assert_eq!(ours, expected, "{body:?}");
        compared += 1;
        changed += usize::from(ours != body.as_str());
    }
    assert_eq!(compared, bodies.len());
    println!("{compared} bodies kept as Python keeps them; {changed} of them had something to hide");
}
