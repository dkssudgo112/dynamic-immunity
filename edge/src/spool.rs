//! What the edge passed, written down for the engine (`passed.jsonl`, see docs/edge.md).
//!
//! The engine was not asked about these requests, so this file is all it learns of them: a count
//! for each address, and one request in so many in full, which it judges again.
//!
//! Nothing here waits for the disk on behalf of a request. A request adds one to a count in
//! memory and, if it is sampled, hands its line to a channel; one thread writes both out.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const FLUSH: Duration = Duration::from_secs(2);
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Samples waiting for the writer. More than this means the disk has stopped, and they are dropped.
const WAITING_SAMPLES: usize = 4096;
/// Addresses counted between two flushes. Beyond this, further addresses are not counted.
const MAX_ADDRESSES: usize = 200_000;

pub struct Spool {
    /// For each address: how many requests were passed since the last flush, and when the first was.
    counts: Mutex<HashMap<String, (u64, f64)>>,
    samples: SyncSender<String>,
}

pub fn json(text: &str) -> String {
    serde_json::Value::String(text.to_string()).to_string()
}

impl Spool {
    pub fn start(path: PathBuf) -> Arc<Spool> {
        let (samples, waiting) = sync_channel(WAITING_SAMPLES);
        let spool = Arc::new(Spool { counts: Mutex::new(HashMap::new()), samples });
        let writer = Arc::clone(&spool);
        let spawned = std::thread::Builder::new().name("passed".to_string()).spawn(move || writer.write(&path, waiting));
        if let Err(error) = spawned {
            eprintln!("immunity-edge: nothing will be written about passed requests: {error}");
        }
        spool
    }

    /// One request of this address was passed at `at`. `sample` is its line for the file, if it
    /// is one of those reported in full.
    pub fn passed(&self, address: &str, at: f64, sample: Option<String>) {
        {
            let mut counts = self.counts.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(count) = counts.get_mut(address) {
                count.0 += 1;
            } else if counts.len() < MAX_ADDRESSES {
                counts.insert(address.to_string(), (1, at));
            }
        }
        if let Some(line) = sample {
            let _ = self.samples.try_send(line);
        }
    }

    fn write(&self, path: &Path, waiting: Receiver<String>) {
        let mut samples = String::new();
        let mut due = Instant::now() + FLUSH;
        let mut failing = false;
        loop {
            match waiting.recv_timeout(due.saturating_duration_since(Instant::now())) {
                Ok(line) => samples.push_str(&line),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if Instant::now() < due {
                continue;
            }
            due = Instant::now() + FLUSH;
            let counts = std::mem::take(&mut *self.counts.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
            let mut lines = String::new();
            for (address, (passed, first)) in counts {
                lines.push_str(&format!("{{\"t\":{first:.3},\"ip\":{},\"n\":{passed}}}\n", json(&address)));
            }
            lines.push_str(&samples);
            samples.clear();
            if lines.is_empty() {
                continue;
            }
            // Whole lines in one write: the engine reads the file while it grows.
            let written = append(path, lines.as_bytes());
            if let (Err(error), false) = (&written, failing) {
                eprintln!("immunity-edge: {} cannot be written: {error}", path.display());
            }
            failing = written.is_err();
        }
    }
}

/// The file is opened for each write: the engine's directory may appear, or be replaced, later.
fn append(path: &Path, lines: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        // It holds what clients asked for, as the policy file next to it holds the decoy credentials.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if file.metadata()?.len() > MAX_FILE {
        // The engine reads a file that has become shorter from its start.
        file.set_len(0)?;
    }
    file.write_all(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_text() {
        assert_eq!(json("a\"b\\c\n"), r#""a\"b\\c\n""#);
    }

    #[test]
    fn appends_and_starts_again_when_large() {
        let path = std::env::temp_dir().join(format!("immunity-edge-spool-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        append(&path, b"one\n").unwrap();
        append(&path, b"two\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one\ntwo\n");
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(MAX_FILE + 1).unwrap();
        append(&path, b"three\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"three\n");
        std::fs::remove_file(&path).unwrap();
    }
}
