//! Optional request-phase observer. No worker I/O, locks on worker state or policy changes on the request thread.
use crate::front::Original;
use crate::py::hashlib;
use serde_json::json;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION: &str = "coraza-3.8.1-crs-4.31.0/2";

struct Sample {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    http11: bool,
    body: Vec<u8>,
    intervention: bool,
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
}

pub struct Observer {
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
            "counts":{"received":get(&self.received),"queue_full":get(&self.full),"oversized":get(&self.oversized),
                      "no_decision":get(&self.skipped),"unavailable":get(&self.unavailable),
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
            let data = json!({"Method":item.method,"Target":item.target,"Headers":item.headers,
                            "Version":if item.http11 {"HTTP/1.1"} else {"HTTP/1.0"},
                            "Body":crate::decoy::base64(&item.body)});
            let raw = data.to_string();
            if raw.len() >= 512 * 1024 - 2 {
                stats.oversized.fetch_add(1, Relaxed);
                continue;
            }
            batch.push(raw);
            prior.push(item.intervention);
        }
        if !batch.is_empty() {
            writeln!(writer, "[{}]", batch.join(","))?;
            writer.flush()?;
            text.clear();
            reader.read_line(&mut text)?;
            let answers: Vec<bool> = serde_json::from_str(&text)?;
            if answers.len() != prior.len() {
                return Err(io::Error::other("incomplete observer reply"));
            }
            for (intervention, denied) in prior.into_iter().zip(answers) {
                stats.pairs[2 * usize::from(intervention) + usize::from(denied)]
                    .fetch_add(1, Relaxed);
            }
        }
        stats.busy.store(0, Relaxed);
    }
    Ok(())
}

impl Observer {
    pub fn start(home: &Path, pin: String) -> io::Result<Self> {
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
        let stats = Arc::new(Stats::default());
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
        Ok(Self { stats, sender })
    }

    pub fn note(
        &self,
        request: &Original,
        body: &[u8],
        version: &[u8],
        decision: Option<bool>,
        limit: usize,
    ) {
        let stats = &self.stats;
        stats.received.fetch_add(1, Relaxed);
        let Some(intervention) = decision else {
            stats.skipped.fetch_add(1, Relaxed);
            return;
        };
        if body.len() > limit.min(65536) || request.target.len() > 8192 {
            stats.oversized.fetch_add(1, Relaxed);
        } else if !stats.alive.load(Relaxed) {
            stats.unavailable.fetch_add(1, Relaxed);
        } else {
            let sample = Sample {
                method: request.method.clone(),
                target: request.target.clone(),
                headers: request.headers.clone(),
                http11: version == b"HTTP/1.1",
                body: body.to_vec(),
                intervention,
            };
            match self.sender.try_send(sample) {
                Ok(()) => (),
                Err(TrySendError::Full(_)) => {
                    stats.full.fetch_add(1, Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {
                    stats.unavailable.fetch_add(1, Relaxed);
                }
            }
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
            intervention,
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
    fn optional_observation_respects_the_installed_inspection_limit() {
        let (sender, rx) = sync_channel(1);
        let stats = Arc::new(Stats::default());
        stats.alive.store(true, Relaxed);
        let observer = Observer { stats, sender };
        let request = Original {
            method: "POST".into(),
            target: "/reports".into(),
            headers: vec![],
            ip: "".into(),
            rate: None,
        };
        observer.note(&request, b"ab", b"HTTP/1.1", Some(false), 1);
        observer.note(&request, b"", b"HTTP/1.1", None, 1);
        assert!(rx.try_recv().is_err());
        assert_eq!(observer.stats.oversized.load(Relaxed), 1);
        assert_eq!(observer.stats.skipped.load(Relaxed), 1);
    }
}
