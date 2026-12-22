//! Request-phase comparison. Only an approved veto can delay a DI pass.
use crate::front::Original;
use crate::py::hashlib;
use serde_json::json;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "coraza-3.8.1-crs-4.31.0/2";

struct Sample {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    http11: bool,
    body: Vec<u8>,
    intervention: Option<bool>,
    reference: String,
    reply: Option<SyncSender<bool>>,
}

#[derive(Default)]
struct Stats {
    received: AtomicU64,
    skipped: AtomicU64,
    failed: AtomicU64,
    unavailable: AtomicU64,
    oversized: AtomicU64,
    full: AtomicU64,
    write_errors: AtomicU64,
    pairs: [AtomicU64; 4],
    busy: AtomicU64,
    alive: AtomicBool,
    enforcing: bool,
    recent: Mutex<VecDeque<serde_json::Value>>,
    denied: AtomicU64,
    timeouts: AtomicU64,
    failure_denied: AtomicU64,
    di_fallback: AtomicU64,
}

pub struct Enforcement {
    timeout: Duration,
    fail_closed: bool,
}

impl Enforcement {
    /// The Python companion checks protected workflows. Bind the child to the same
    /// local approval, exact executable, origin and failure policy before listening.
    pub fn load(home: &Path, approval: &str, pin: &str, origin: &str) -> io::Result<Self> {
        let invalid = || io::Error::other("missing or stale WAF approval");
        let conn = rusqlite::Connection::open_with_flags(
            home.join("immunity.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| invalid())?;
        let raw: String = conn
            .query_row("SELECT value FROM kv WHERE key='waf:policy'", [], |row| {
                row.get(0)
            })
            .map_err(|_| invalid())?;
        let grant: serde_json::Value = serde_json::from_str(&raw)?;
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(home.join("waf/current.json"))?)?;
        let ms = grant["timeout_ms"]
            .as_u64()
            .filter(|n| (1..=3000).contains(n))
            .ok_or_else(invalid)?;
        if grant["mode"] != "enforce"
            || approval.is_empty()
            || grant["approval"] != approval
            || grant["pin"] != pin
            || grant["version"] != VERSION
            || receipt["sha256"] != pin
            || receipt["version"] != VERSION
            || grant["origin"] != hashlib::sha256(origin.as_bytes())
            || !matches!(grant["on_error"].as_str(), Some("di" | "deny"))
        {
            return Err(invalid());
        }
        Ok(Self {
            timeout: Duration::from_millis(ms),
            fail_closed: grant["on_error"] == "deny",
        })
    }
}

pub struct Observer {
    policy: Option<Enforcement>,
    stats: Arc<Stats>,
    sender: SyncSender<Sample>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Stats {
    fn publish(&self, dir: &Path, pin: &str, started: u64) -> io::Result<()> {
        let get = |n: &AtomicU64| n.load(Relaxed);
        let paired = self.pairs.each_ref().map(get);
        let snapshot = json!({
            "started":started, "updated":now(), "running":true, "worker_alive":self.alive.load(Relaxed),
            "sha256":pin,
            "mode": if self.enforcing {"enforce"} else {"observe"},
            "recent": self.recent.lock().unwrap().clone(),
            "counts":{"received":get(&self.received),"queue_full":get(&self.full),"oversized":get(&self.oversized),
                      "no_decision":get(&self.skipped),"unavailable":get(&self.unavailable),
                      "timeouts":get(&self.timeouts),"waf_denied":get(&self.denied),
                      "failure_denied":get(&self.failure_denied),"di_fallback":get(&self.di_fallback),
                      "worker_errors":get(&self.failed),"write_errors":get(&self.write_errors)},
            "pairs":{"neither":paired[0],"waf_only":paired[1],"immunity_only":paired[2],"both":paired[3],
                     "total":paired.iter().sum::<u64>()},
        });
        let tmp = dir.join(format!("shadow-{}-{started}.tmp", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        let result = f.write_all(snapshot.to_string().as_bytes());
        drop(f);
        let result = result.and_then(|()| fs::rename(&tmp, dir.join("shadow.json")));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn exchange(
    input: Receiver<Sample>,
    ready: SyncSender<()>,
    stats: Arc<Stats>,
    mut writer: impl Write,
    stdout: impl io::Read,
    epoch: Instant,
) -> io::Result<()> {
    let mut reader = BufReader::new(stdout);
    let mut text = String::new();
    reader.read_line(&mut text)?;
    if text.trim_end() != format!("\"{VERSION}\"") {
        return Err(io::Error::other("invalid observer"));
    }
    stats.alive.store(true, Relaxed);
    if ready.send(()).is_err() {
        return Ok(());
    }
    while stats.alive.load(Relaxed) {
        let first = match input.recv_timeout(Duration::from_secs(1)) {
            Ok(record) => record,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        stats.busy.store(1 + epoch.elapsed().as_secs(), Relaxed);
        // Drain only requests already waiting. No coalescing delay on a quiet site.
        let mut batch = Vec::new();
        let mut prior = Vec::new();
        for item in std::iter::once(first).chain(input.try_iter().take(7)) {
            let data = json!({"Evidence":true, "Method":item.method,"Target":item.target,"Headers":item.headers,
                            "Version":if item.http11 {"HTTP/1.1"} else {"HTTP/1.0"},
                            "Body":crate::decoy::base64(&item.body)});
            let raw = data.to_string();
            if raw.len() >= 512 * 1024 - 2 {
                stats.oversized.fetch_add(1, Relaxed);
                continue;
            }
            batch.push(raw);
            prior.push((item.intervention, item.reference, item.reply));
        }
        if !batch.is_empty() {
            writeln!(writer, "[{}]", batch.join(","))?;
            writer.flush()?;
            text.clear();
            reader.read_line(&mut text)?;
            let answers: Vec<serde_json::Value> = serde_json::from_str(&text)?;
            if answers.len() != prior.len() {
                return Err(io::Error::other("incomplete observer reply"));
            }
            // Validate the whole frame before waking anyone. Old /2 workers only return booleans.
            let mut parsed = Vec::new();
            for answer in answers {
                let denied = answer
                    .as_bool()
                    .or_else(|| answer["denied"].as_bool())
                    .ok_or_else(|| io::Error::other("invalid WAF verdict"))?;
                let rules: Vec<u32> = match answer.get("rules") {
                    Some(ids) => serde_json::from_value(ids.clone())?,
                    None => Vec::new(),
                };
                if rules.len() > 16 {
                    return Err(io::Error::other("too many rule references"));
                }
                parsed.push((denied, rules));
            }
            for ((di, reference, reply), (denied, rules)) in prior.into_iter().zip(parsed) {
                if let Some(blocked) = di {
                    stats.pairs[2 * usize::from(blocked) + usize::from(denied)]
                        .fetch_add(1, Relaxed);
                    if blocked != denied
                        && reference.len() == 32
                        && reference.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        let mut recent = stats.recent.lock().unwrap();
                        if recent.len() == 64 {
                            recent.pop_front();
                        }
                        recent.push_back(json!({"id":reference, "ts":now(), "rules":rules,
                            "side":if denied {"waf_only"} else {"immunity_only"}}));
                    }
                }
                if let Some(tx) = reply {
                    let _ = tx.try_send(denied);
                }
            }
        }
        stats.busy.store(0, Relaxed);
    }
    Ok(())
}

impl Observer {
    pub fn start(home: &Path, pin: String, policy: Option<Enforcement>) -> io::Result<Self> {
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("invalid local observer digest"));
        }
        let dir = home.join("waf");
        let executable = dir.join(format!("{pin}{}", std::env::consts::EXE_SUFFIX));
        let meta = fs::symlink_metadata(&executable)?;
        if dir.is_symlink()
            || !meta.is_file()
            || meta.len() > 128 << 20
            || hashlib::sha256(&fs::read(&executable)?) != pin
        {
            return Err(io::Error::other("unverified local observer"));
        }
        let mut cmd = Command::new(executable.canonicalize()?);
        cmd.arg("--shadow")
            .current_dir(&dir)
            .env_clear()
            .env("GOMAXPROCS", "3")
            .env("GOMEMLIMIT", "256MiB");
        for name in ["SystemRoot", "TMP", "TEMP", "TMPDIR"] {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let mut process = Process(
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let writer = process.0.stdin.take().unwrap();
        let reader = process.0.stdout.take().unwrap();
        let (sender, rx) = sync_channel(32);
        let (ready, wait) = sync_channel(1);
        let stats = Arc::new(Stats {
            enforcing: policy.is_some(),
            ..Default::default()
        });
        let pulse = Arc::clone(&stats);
        let epoch = Instant::now();
        let thread = std::thread::Builder::new()
            .name("waf-stdio".into())
            .spawn(move || {
                if exchange(rx, ready, Arc::clone(&pulse), writer, reader, epoch).is_err() {
                    pulse.failed.fetch_add(1, Relaxed);
                }
                pulse.alive.store(false, Relaxed);
            })?;
        wait.recv_timeout(Duration::from_secs(15))
            .map_err(|_| io::Error::other("could not start WAF observer"))?;
        let pulse = Arc::clone(&stats);
        std::thread::Builder::new()
            .name("waf-monitor".into())
            .spawn(move || {
                let started = now();
                loop {
                    let busy = pulse.busy.load(Relaxed);
                    if busy != 0 && epoch.elapsed().as_secs() >= busy + 3 {
                        let _ = process.0.kill();
                    }
                    if process.0.try_wait().ok().flatten().is_some() {
                        pulse.alive.store(false, Relaxed);
                    }
                    if pulse.publish(&dir, &pin, started).is_err() {
                        pulse.write_errors.fetch_add(1, Relaxed);
                    }
                    if thread.is_finished() {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                drop(process);
            })?;
        Ok(Self {
            stats,
            sender,
            policy,
        })
    }

    /// Return the HTTP veto status, if any. DI denials and decoys always take priority.
    pub fn note(
        &self,
        request: &Original,
        body: &[u8],
        version: &[u8],
        decision: Option<bool>,
        limit: usize,
        reference: &str,
    ) -> Option<u64> {
        let stats = &self.stats;
        stats.received.fetch_add(1, Relaxed);
        let wait = self.policy.as_ref().filter(|_| decision != Some(true));
        if decision.is_none() {
            stats.skipped.fetch_add(1, Relaxed);
            wait?;
        }
        if body.len() > limit.min(65536) || request.target.len() > 8192 {
            stats.oversized.fetch_add(1, Relaxed);
        } else if !stats.alive.load(Relaxed) {
            stats.unavailable.fetch_add(1, Relaxed);
        } else {
            let (reply, rx) = match wait {
                Some(_) => {
                    let (tx, rx) = sync_channel(1);
                    (Some(tx), Some(rx))
                }
                None => (None, None),
            };
            let sample = Sample {
                method: request.method.clone(),
                target: request.target.clone(),
                headers: request.headers.clone(),
                http11: version == b"HTTP/1.1",
                body: body.to_vec(),
                intervention: decision,
                reference: reference.to_owned(),
                reply,
            };
            match self.sender.try_send(sample) {
                Ok(()) => match rx?.recv_timeout(wait?.timeout) {
                    Ok(true) => {
                        stats.denied.fetch_add(1, Relaxed);
                        return Some(403);
                    }
                    Ok(false) => return None,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        stats.timeouts.fetch_add(1, Relaxed);
                    }
                    Err(_) => {
                        stats.unavailable.fetch_add(1, Relaxed);
                    }
                },
                Err(TrySendError::Full(_)) => {
                    stats.full.fetch_add(1, Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {
                    stats.unavailable.fetch_add(1, Relaxed);
                }
            }
        }
        if wait?.fail_closed {
            stats.failure_denied.fetch_add(1, Relaxed);
            Some(503)
        } else {
            stats.di_fallback.fetch_add(1, Relaxed);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample(intervention: bool) -> Sample {
        Sample {
            method: "GET".into(),
            target: "/reports".into(),
            headers: vec![],
            http11: true,
            body: vec![],
            intervention: Some(intervention),
            reference: String::new(),
            reply: None,
        }
    }

    #[test]
    fn batch_results_keep_input_order_and_never_imply_a_label() {
        let (sender, input) = sync_channel(4);
        sender.send(sample(false)).unwrap();
        sender.send(sample(true)).unwrap();
        drop(sender);
        let (ready, handshake) = sync_channel(1);
        let stats = Arc::new(Stats::default());
        let data = format!("\"{VERSION}\"\n[true,false]\n");
        exchange(
            input,
            ready,
            Arc::clone(&stats),
            io::sink(),
            Cursor::new(data),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(handshake.try_recv(), Ok(()));
        assert_eq!(
            stats.pairs.each_ref().map(|n| n.load(Relaxed)),
            [0, 1, 1, 0]
        );
    }

    #[test]
    fn a_short_reply_is_not_counted_as_permission() {
        let (sender, input) = sync_channel(2);
        sender.send(sample(true)).unwrap();
        drop(sender);
        let (ready, _handshake) = sync_channel(1);
        let stats = Arc::new(Stats::default());
        let data = format!("\"{VERSION}\"\n[]\n");
        assert!(exchange(
            input,
            ready,
            Arc::clone(&stats),
            io::sink(),
            Cursor::new(data),
            Instant::now()
        )
        .is_err());
        assert_eq!(
            stats.pairs.each_ref().map(|n| n.load(Relaxed)),
            [0, 0, 0, 0]
        );
    }

    #[test]
    fn enforcement_never_reuses_a_late_reply_or_overrides_a_di_veto() {
        let (sender, rx) = sync_channel(1);
        let stats = Arc::new(Stats::default());
        stats.alive.store(true, Relaxed);
        let mut observer = Observer {
            stats,
            sender,
            policy: Some(Enforcement {
                timeout: Duration::from_millis(1),
                fail_closed: true,
            }),
        };
        let request = Original {
            method: "GET".into(),
            target: "/calendar".into(),
            headers: vec![],
            ip: "".into(),
            rate: None,
        };
        assert_eq!(
            observer.note(&request, b"", b"HTTP/1.1", Some(false), 64, ""),
            Some(503)
        );
        assert!(rx.recv().unwrap().reply.unwrap().try_send(true).is_err());
        assert_eq!(observer.stats.timeouts.load(Relaxed), 1);
        assert_eq!(
            observer.note(&request, b"", b"HTTP/1.1", Some(true), 64, ""),
            None
        );
        assert_eq!(
            observer.note(&request, b"", b"HTTP/1.1", Some(false), 64, ""),
            Some(503)
        );
        assert!(rx.recv().unwrap().reply.is_none());
        assert_eq!(observer.stats.full.load(Relaxed), 1);
        observer.policy.as_mut().unwrap().fail_closed = false;
        observer.stats.alive.store(false, Relaxed);
        assert_eq!(
            observer.note(&request, b"", b"HTTP/1.1", Some(false), 64, ""),
            None
        );
        assert_eq!(observer.stats.di_fallback.load(Relaxed), 1);
        assert_eq!(observer.stats.failure_denied.load(Relaxed), 2);
        assert_eq!(observer.stats.denied.load(Relaxed), 0);
    }

    #[test]
    fn optional_observation_respects_the_installed_inspection_limit() {
        let (sender, rx) = sync_channel(1);
        let stats = Arc::new(Stats::default());
        stats.alive.store(true, Relaxed);
        let observer = Observer {
            stats,
            sender,
            policy: None,
        };
        let request = Original {
            method: "POST".into(),
            target: "/reports".into(),
            headers: vec![],
            ip: "".into(),
            rate: None,
        };
        observer.note(&request, b"ab", b"HTTP/1.1", Some(false), 1, "");
        observer.note(&request, b"", b"HTTP/1.1", None, 1, "");
        assert!(rx.try_recv().is_err());
        assert_eq!(observer.stats.oversized.load(Relaxed), 1);
        assert_eq!(observer.stats.skipped.load(Relaxed), 1);
    }
}
