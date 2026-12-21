//! The edge as the front proxy sees it: the engine's authz endpoint, answering sooner.
//!
//! One thread for each connection, and for each of those one connection of its own to the engine.
//! A check request is decided here if the policy allows; every other request, and every check
//! that needs judgement, is sent to the engine as it arrived and the engine's answer is repeated.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::plain::{is_pass_through, Request};
use crate::policy::{Current, Decision, Policy, Why};
use crate::spool::{json, Spool};

pub(crate) const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_ANSWER_BODY: usize = 16 * 1024 * 1024;
pub(crate) const IDLE: Duration = Duration::from_secs(30);
pub(crate) const WRITE: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_millis(200);
const ANSWER: Duration = Duration::from_millis(6500);
/// Addresses whose recent requests are remembered for the burst count.
const MAX_ADDRESSES: usize = 200_000;
/// A policy older than this is not acted on. The engine writes one at least every ten seconds, so
/// one that stopped arriving says that the part of the engine which knows who is blocked has
/// stopped. Until it is back the engine is asked about everything, as if there were no policy.
const STALE: f64 = 30.0;
/// The methods Python's `http.server` has a handler for in `adapters/authz.py`. It answers 501 to others.
const METHODS: [&[u8]; 7] = [b"GET", b"POST", b"PUT", b"PATCH", b"DELETE", b"HEAD", b"OPTIONS"];

pub struct Options {
    pub listen: String,
    pub engine: String,
    pub dir: PathBuf,
    pub sample: u64,
    pub max_connections: usize,
}

struct Edge {
    engine: SocketAddr,
    policy: Current,
    spool: Arc<Spool>,
    /// One passed request in this many is written down in full; 0 for none.
    sample: u64,
    passed: AtomicU64,
    asked: AtomicU64,
    refused: AtomicU64,
    engine_unreachable: AtomicU64,
    /// For each address, when its requests of the last burst window arrived, in milliseconds since `started`.
    recent: Mutex<HashMap<Vec<u8>, VecDeque<u64>>>,
    started: Instant,
}

pub fn serve(options: Options) -> io::Result<()> {
    let engine = options
        .engine
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the engine address names no host"))?;
    let listener = TcpListener::bind(&options.listen)?;
    let policy_path = options.dir.join("policy.json");
    let edge = Arc::new(Edge {
        engine,
        policy: Current::default(),
        spool: Spool::start(options.dir.join("passed.jsonl")),
        sample: options.sample,
        passed: AtomicU64::new(0),
        asked: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        engine_unreachable: AtomicU64::new(0),
        recent: Mutex::new(HashMap::new()),
        started: Instant::now(),
    });
    let mut seen = None;
    edge.policy.refresh(&policy_path, &mut seen);
    eprintln!(
        "immunity-edge: listening on {}, engine at {engine}, policy {} ({})",
        listener.local_addr()?,
        policy_path.display(),
        if edge.policy.get().is_some() { "loaded" } else { "not there yet: asking the engine about everything" },
    );
    let follower = Arc::clone(&edge);
    std::thread::Builder::new().name("policy".to_string()).spawn(move || follower.policy.follow(&policy_path, seen))?;

    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            // Out of descriptors, most likely. Give the connections that are open time to end.
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        if open.load(Ordering::Relaxed) >= options.max_connections {
            continue; // closed by being dropped
        }
        let slot = Slot::take(&open);
        let edge = Arc::clone(&edge);
        // A connection that cannot get a thread is closed with the closure that owns it.
        let _ = std::thread::Builder::new().name("connection".to_string()).spawn(move || {
            let _slot = slot;
            // A fault in one connection ends that connection and nothing else.
            let _ = catch_unwind(AssertUnwindSafe(|| edge.connection(stream)));
        });
    }
    Ok(())
}

/// One of the connections that may be open at a time.
pub(crate) struct Slot(Arc<AtomicUsize>);

impl Slot {
    pub(crate) fn take(open: &Arc<AtomicUsize>) -> Slot {
        open.fetch_add(1, Ordering::Relaxed);
        Slot(Arc::clone(open))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn unix_now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
}

// ── reading a request ─────────────────────────────────────

/// Where the head in `buffer` ends: behind the first empty line after the request line.
/// Python's `http.server` reads lines up to `\n` and stops at one that is `\n` or `\r\n`.
pub(crate) fn head_end(buffer: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while let Some(offset) = buffer[at..].iter().position(|byte| *byte == b'\n') {
        at += offset + 1;
        match &buffer[at..] {
            [b'\n', ..] => return Some(at + 1),
            [b'\r', b'\n', ..] => return Some(at + 2),
            _ => {}
        }
    }
    None
}

/// Read once from the peer. False if it sent nothing more, in time.
pub(crate) fn fill(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 8192];
    match stream.read(&mut chunk) {
        Ok(0) | Err(_) => false,
        Ok(count) => {
            buffer.extend_from_slice(&chunk[..count]);
            true
        }
    }
}

/// Read until `buffer` starts with a whole request head, and return its length.
pub(crate) fn read_head(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<usize> {
    let mut searched = 0;
    loop {
        // Python closes the connection on an empty request line, without an answer.
        if buffer.starts_with(b"\n") || buffer.starts_with(b"\r\n") {
            return None;
        }
        if let Some(end) = head_end(buffer, searched) {
            return (end <= MAX_HEAD).then_some(end);
        }
        if buffer.len() > MAX_HEAD {
            return None;
        }
        // The end may lie across two reads.
        searched = buffer.len().saturating_sub(2);
        if !fill(stream, buffer) {
            return None;
        }
    }
}

pub(crate) struct Head<'a> {
    /// The three words of the request line; all empty if it is not three words of visible ASCII
    /// with one space between, which is the only request line read alike everywhere.
    pub(crate) method: &'a [u8],
    pub(crate) path: &'a [u8],
    pub(crate) version: &'a [u8],
    /// Name and value as Python's `email` parser gives them: the name is what stands before the
    /// first colon, the value what follows it without leading spaces and tabs.
    pub(crate) headers: Vec<(&'a [u8], &'a [u8])>,
    /// A line without a colon, or one that continues the line before it.
    pub(crate) irregular: bool,
}

pub(crate) fn parse_head(head: &[u8]) -> Head<'_> {
    let mut lines = head.split(|byte| *byte == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let mut words = lines.next().unwrap_or(b"").split(|byte| *byte == b' ');
    let visible = |word: &&[u8]| !word.is_empty() && word.iter().all(|byte| (0x21..=0x7e).contains(byte));
    let (method, path, version) = match (words.next(), words.next(), words.next(), words.next()) {
        (Some(method), Some(path), Some(version), None) if [method, path, version].iter().all(visible) => (method, path, version),
        _ => (&b""[..], &b""[..], &b""[..]),
    };
    let mut headers = Vec::with_capacity(16);
    let mut irregular = false;
    for line in lines.take_while(|line| !line.is_empty()) {
        match line.iter().position(|byte| *byte == b':') {
            Some(colon) if line[0] != b' ' && line[0] != b'\t' => {
                let value = &line[colon + 1..];
                let start = value.iter().position(|byte| *byte != b' ' && *byte != b'\t').unwrap_or(value.len());
                headers.push((&line[..colon], &value[start..]));
            }
            _ => irregular = true,
        }
    }
    Head { method, path, version, headers, irregular }
}

impl<'a> Head<'a> {
    pub(crate) fn header(&self, name: &str) -> Option<&'a [u8]> {
        self.headers.iter().find(|(other, _)| other.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| *value)
    }

    /// How many bytes of body follow, or None if that cannot be said.
    pub(crate) fn body_length(&self) -> Option<usize> {
        if self.header("transfer-encoding").is_some() {
            return None;
        }
        let mut lengths = self.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"content-length"));
        let Some((_, first)) = lengths.next() else { return Some(0) };
        // An empty value is what `proxy_set_header Content-Length ""` would leave if it left a line.
        let digits = first.len() <= 9 && first.iter().all(u8::is_ascii_digit);
        if !digits || lengths.next().is_some() {
            return None;
        }
        let length = first.iter().fold(0usize, |sum, digit| sum * 10 + usize::from(digit - b'0'));
        (length <= MAX_BODY).then_some(length)
    }

    /// May the connection be used for another request after this one? Not after a head that two
    /// readers could take apart differently.
    pub(crate) fn lasting(&self) -> bool {
        let connection = self.header("connection").unwrap_or(b"");
        let says = |word: &[u8]| connection.split(|byte| *byte == b',').any(|token| token.trim_ascii().eq_ignore_ascii_case(word));
        match self.version {
            b"HTTP/1.1" => !self.irregular && !says(b"close"),
            b"HTTP/1.0" => !self.irregular && says(b"keep-alive") && !says(b"close"),
            _ => false,
        }
    }

    /// What the edge's own answers say about the connection: nothing, where the caller knows.
    pub(crate) fn connection_line(&self) -> &'static str {
        match (self.lasting(), self.version) {
            (false, _) => "Connection: close\r\n",
            (true, b"HTTP/1.0") => "Connection: keep-alive\r\n",
            (true, _) => "",
        }
    }

    /// The check request this is, if it is one the edge may decide: the nginx `auth_request`
    /// header set, on a request the engine would not answer in some other way.
    fn check(&self) -> Option<Request<'a>> {
        let contains = |needle: &[u8]| self.path.windows(needle.len()).any(|window| window == needle);
        if !METHODS.contains(&self.method) || !matches!(self.version, b"HTTP/1.1" | b"HTTP/1.0") {
            return None;
        }
        // The engine serves these itself, whatever headers they carry.
        if contains(b"/immunity/health") || contains(b"/immunity/decoy") {
            return None;
        }
        // An empty value counts as none: the engine then looks for the method, the target or the
        // address somewhere else.
        let present = |name: &str| self.header(name).filter(|value| !value.is_empty());
        let (target, method, ip) = (present("x-original-uri")?, present("x-original-method")?, present("x-real-ip")?);
        // The engine takes the first of each. A second one stays among the headers, where it makes
        // the request one the edge does not pass.
        let mut taken = [false; 3];
        let mut headers = Vec::with_capacity(self.headers.len());
        for (name, value) in &self.headers {
            let which = ["x-original-uri", "x-original-method", "x-real-ip"].iter().position(|check| name.eq_ignore_ascii_case(check.as_bytes()));
            match which {
                Some(index) if !taken[index] => taken[index] = true,
                _ => headers.push((*name, *value)),
            }
        }
        Some(Request { method, target, ip, headers, irregular: self.irregular })
    }
}

// ── asking the engine ─────────────────────────────────────

/// This thread's connection to the engine.
struct Upstream {
    engine: SocketAddr,
    stream: Option<TcpStream>,
}

struct Answer {
    /// Status line, headers and body, as the engine sent them.
    bytes: Vec<u8>,
    /// The engine will take another request on the same connection, and so may the caller.
    lasting: bool,
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the engine did not answer in time")
}

fn broken(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl Upstream {
    /// Send the request and return the engine's answer, or None if there is none to be had.
    fn ask(&mut self, head: &[u8], rate: Option<u64>, body: &[u8], lasting: bool) -> Option<Answer> {
        let mut request = Vec::new();
        if rate.is_some() || !body.is_empty() {
            let line_end = head.iter().position(|byte| *byte == b'\n').map_or(head.len(), |at| at + 1);
            request.extend_from_slice(&head[..line_end]);
            if let Some(rate) = rate {
                // First among the headers: the engine takes the first, should a client send one too.
                request.extend_from_slice(format!("X-Immunity-Rate: {rate}\r\n").as_bytes());
            }
            request.extend_from_slice(&head[line_end..]);
            request.extend_from_slice(body);
        }
        let request = if request.is_empty() { head } else { &request };
        for _ in 0..2 {
            let kept = self.stream.is_some();
            if !kept {
                let stream = TcpStream::connect_timeout(&self.engine, CONNECT).ok()?;
                stream.set_nodelay(true).ok()?;
                stream.set_write_timeout(Some(ANSWER)).ok()?;
                self.stream = Some(stream);
            }
            match self.exchange(request) {
                Ok(answer) => {
                    // The engine does not read a body. What it made of one must not be taken for
                    // the answer to the next request.
                    if !(answer.lasting && lasting && body.is_empty()) {
                        self.stream = None;
                    }
                    return Some(answer);
                }
                Err(error) => {
                    self.stream = None;
                    // A connection that was kept may have been closed by the engine since, so a
                    // new one is tried once. One that was just opened, or an engine that stays
                    // silent, will not do better the second time.
                    if !kept || matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                        return None;
                    }
                }
            }
        }
        None
    }

    fn exchange(&mut self, request: &[u8]) -> io::Result<Answer> {
        let stream = self.stream.as_mut().ok_or_else(|| broken("no connection"))?;
        let deadline = Instant::now() + ANSWER;
        stream.write_all(request)?;
        let mut bytes = Vec::with_capacity(512);
        let mut more = |bytes: &mut Vec<u8>| -> io::Result<()> {
            let left = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()).ok_or_else(timed_out)?;
            stream.set_read_timeout(Some(left))?;
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk)? {
                0 => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the engine closed the connection")),
                count => {
                    bytes.extend_from_slice(&chunk[..count]);
                    Ok(())
                }
            }
        };
        // The start of the response being read: behind any `100 Continue` that came before it.
        let mut start = 0;
        loop {
            let head_len = loop {
                if let Some(end) = head_end(&bytes[start..], 0) {
                    break end;
                }
                if bytes.len() - start > MAX_HEAD {
                    return Err(broken("the engine's answer has no end"));
                }
                more(&mut bytes)?;
            };
            let head = parse_head(&bytes[start..start + head_len]);
            // In a status line the second word is the status.
            let line = bytes[start..].split(|byte| *byte == b'\n').next().unwrap_or(b"");
            let code = line.split(|byte| *byte == b' ').nth(1).unwrap_or(b"");
            let status: u16 =
                std::str::from_utf8(code).ok().and_then(|code| code.trim().parse().ok()).ok_or_else(|| broken("not a status line"))?;
            let length = match head.header("content-length") {
                None => None,
                Some(digits) => Some(
                    std::str::from_utf8(digits)
                        .ok()
                        .and_then(|digits| digits.trim().parse::<usize>().ok())
                        .filter(|length| *length <= MAX_ANSWER_BODY)
                        .ok_or_else(|| broken("the engine's answer has no usable length"))?,
                ),
            };
            let closing = head.header("connection").is_some_and(|value| value.eq_ignore_ascii_case(b"close"));
            if (100..200).contains(&status) && status != 101 {
                start += head_len;
                continue;
            }
            let end = start + head_len + length.unwrap_or(0);
            while bytes.len() < end {
                // An answer to HEAD says a length and has no body; the engine closes after its errors.
                if more(&mut bytes).is_err() {
                    return Ok(Answer { bytes, lasting: false });
                }
            }
            // Without a length there is no telling where the answer ends, and bytes after the end
            // are not an answer to anything that was asked.
            let lasting = length.is_some() && !closing && bytes.len() == end;
            bytes.truncate(end);
            return Ok(Answer { bytes, lasting });
        }
    }
}

// ── answering ─────────────────────────────────────────────

fn own_answer(status: &str, action: &str, how: &str, connection: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nX-Immunity-Action: {action}\r\nX-Immunity-Edge: {how}\r\n{connection}Content-Length: 0\r\n\r\n").into_bytes()
}

impl Edge {
    fn connection(&self, mut stream: TcpStream) {
        if stream.set_read_timeout(Some(IDLE)).is_err() || stream.set_write_timeout(Some(WRITE)).is_err() {
            return;
        }
        let _ = stream.set_nodelay(true);
        let mut upstream = Upstream { engine: self.engine, stream: None };
        let mut buffer: Vec<u8> = Vec::with_capacity(4096);
        let mut raw_head: Vec<u8> = Vec::with_capacity(2048);
        loop {
            let Some(head_len) = read_head(&mut stream, &mut buffer) else {
                if buffer.len() > MAX_HEAD {
                    let _ = stream.write_all(&own_answer("403 Forbidden", "deny", "unreadable", "Connection: close\r\n"));
                }
                return;
            };
            raw_head.clear();
            raw_head.extend(buffer.drain(..head_len));
            let head = parse_head(&raw_head);
            let Some(body_len) = head.body_length() else { return };
            while buffer.len() < body_len {
                if !fill(&mut stream, &mut buffer) {
                    return;
                }
            }
            let (answer, lasting) = self.answer(&head, &raw_head, &buffer[..body_len], &mut upstream);
            if stream.write_all(&answer).is_err() || !lasting {
                return;
            }
            buffer.drain(..body_len);
        }
    }

    /// The answer to one request, and whether the connection it came on may be used again.
    fn answer(&self, head: &Head, raw_head: &[u8], body: &[u8], upstream: &mut Upstream) -> (Vec<u8>, bool) {
        let lasting = head.lasting();
        let connection = head.connection_line();
        if head.method == b"GET" && head.path.split(|byte| *byte == b'?').next() == Some(b"/immunity/edge") {
            return (self.report(connection), lasting);
        }
        if head.header("x-original-uri").is_some() && ["x-forwarded-uri", "x-forwarded-method", "x-forwarded-host"]
            .iter().any(|name| head.header(name).is_some()) {
            return (own_answer("403 Forbidden", "deny", "mixed", connection), lasting);
        }
        let mut rate = None;
        if let Some(request) = head.check() {
            let now = unix_now();
            // Without a policy, or with one that is no longer kept current, nothing is known, not even
            // who is blocked.
            let decision = self.policy.get().filter(|policy| now - policy.generated <= STALE).map_or(Decision::Ask, |policy| {
                let sent = self.count(request.ip, &policy);
                // A fault in the edge's own reading must not decide anything: the engine is asked.
                let decided = catch_unwind(AssertUnwindSafe(|| match policy.decide(&request, now, Some(sent)) {
                    (decision, Why::Burst(sent)) => (decision, Some(sent)),
                    (decision, _) => (decision, None),
                }));
                let (decision, burst) = decided.unwrap_or((Decision::Ask, None));
                rate = burst;
                if decision == Decision::Pass {
                    self.note_passed(&request, &policy, now);
                }
                decision
            });
            match decision {
                Decision::Refuse => {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    return (own_answer("403 Forbidden", "deny", "blocked", connection), lasting);
                }
                Decision::Pass => return (own_answer("204 No Content", "allow", "passed", connection), lasting),
                Decision::Ask => {}
            }
        }
        self.asked.fetch_add(1, Ordering::Relaxed);
        match upstream.ask(raw_head, rate, body, lasting) {
            // The engine sends a body in answer to HEAD as well. A caller that expects none would
            // take it for the next answer, so that connection ends here.
            Some(answer) => (answer.bytes, lasting && answer.lasting && head.method != b"HEAD"),
            None => {
                // As the front proxy is told to do when the guard is down: keep serving.
                self.engine_unreachable.fetch_add(1, Ordering::Relaxed);
                (own_answer("204 No Content", "allow", "engine-unreachable", connection), lasting)
            }
        }
    }

    /// Note a request of this address and return how many it sent in the burst window, this one
    /// included. Above the limit the exact number no longer matters, so only as many arrival
    /// times are kept as it takes to be above it.
    fn count(&self, address: &[u8], policy: &Policy) -> u64 {
        let now = self.started.elapsed().as_millis() as u64;
        let window = (policy.burst_seconds.clamp(0.0, 86_400.0) * 1000.0) as u64;
        let kept = (policy.burst_requests.min(1 << 20) as usize + 1).max(1024);
        let mut recent = self.recent.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !recent.contains_key(address) {
            if recent.len() >= MAX_ADDRESSES {
                // Forget the addresses that have been quiet; if that is not most of them, all.
                recent.retain(|_, times| times.back().is_some_and(|last| last + window >= now));
                if recent.len() > MAX_ADDRESSES / 2 {
                    recent.clear();
                }
            }
            recent.insert(address.to_vec(), VecDeque::new());
        }
        let Some(times) = recent.get_mut(address) else { return 1 };
        times.push_back(now);
        while times.front().is_some_and(|first| first + window < now) || times.len() > kept {
            times.pop_front();
        }
        times.len() as u64
    }

    fn note_passed(&self, request: &Request, policy: &Policy, now: f64) {
        let passed = self.passed.fetch_add(1, Ordering::Relaxed) + 1;
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let address = text(request.ip);
        let sample = (self.sample > 0 && passed.is_multiple_of(self.sample)).then(|| {
            // The headers the engine would have built its view from, in the order they came.
            let headers: Vec<String> = request
                .headers
                .iter()
                .filter(|(name, _)| !is_pass_through(name))
                .map(|(name, value)| {
                    let name = text(name).to_ascii_lowercase();
                    let value = if policy.reading.is_secret_header(&name) { String::new() } else { text(value) };
                    format!("{}:{}", json(&name), json(&value))
                })
                .collect();
            format!(
                "{{\"t\":{now:.3},\"ip\":{},\"method\":{},\"target\":{},\"headers\":{{{}}}}}\n",
                json(&address),
                json(&text(request.method)),
                json(&text(request.target)),
                headers.join(","),
            )
        });
        self.spool.passed(&address, now, sample);
    }

    /// `GET /immunity/edge`: what the edge has done, and what it is working from.
    fn report(&self, connection: &str) -> Vec<u8> {
        let policy = self.policy.get();
        let count = |counter: &AtomicU64| Value::from(counter.load(Ordering::Relaxed));
        let mut report = Map::new();
        report.insert("passed".to_string(), count(&self.passed));
        report.insert("asked".to_string(), count(&self.asked));
        report.insert("refused".to_string(), count(&self.refused));
        report.insert("engine_unreachable".to_string(), count(&self.engine_unreachable));
        match &policy {
            Some(policy) => {
                report.insert("policy_generated".to_string(), Value::from(policy.generated));
                report.insert("policy_age_seconds".to_string(), Value::from(((unix_now() - policy.generated) * 1000.0).round() / 1000.0));
                report.insert("policy_stale".to_string(), Value::from(unix_now() - policy.generated > STALE));
                report.insert("rules".to_string(), Value::from(policy.rules.len()));
                report.insert("unknown_rules".to_string(), Value::from(policy.unknown_rules()));
                report.insert("refer_all".to_string(), Value::from(policy.refer_all.clone()));
            }
            None => {
                report.insert("policy_generated".to_string(), Value::Null);
                report.insert("policy_age_seconds".to_string(), Value::Null);
                report.insert("rules".to_string(), Value::from(0));
                report.insert("unknown_rules".to_string(), Value::from(Vec::<String>::new()));
                report.insert("refer_all".to_string(), Value::from(vec!["no policy has been read yet"]));
            }
        }
        report.sort_keys(); // with serde_json's "preserve_order" keys stay as inserted; this report has them sorted
        let body = Value::Object(report).to_string() + "\n";
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{connection}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_a_head_ends() {
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nrest", 0), Some(27));
        assert_eq!(head_end(b"GET / HTTP/1.1\nHost: a\n\nrest", 0), Some(24));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: a\n\r\nrest", 0), Some(26));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\n\r\n", 0), Some(18));
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: a\r\n", 0), None);
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r", 0), None);
        assert_eq!(head_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 23), Some(27));
        assert_eq!(head_end(b"", 0), None);
    }

    #[test]
    fn header_lines_as_python_reads_them() {
        let head = parse_head(b"GET /check HTTP/1.1\r\nHost: a\r\nX-A:\t  b c  \r\nX-B:\r\nX-C:d:e\nX-D : f\r\n\r\n");
        assert_eq!((head.method, head.path, head.version), (&b"GET"[..], &b"/check"[..], &b"HTTP/1.1"[..]));
        assert!(!head.irregular);
        assert_eq!(head.headers, [
            (&b"Host"[..], &b"a"[..]),
            (&b"X-A"[..], &b"b c  "[..]),
            (&b"X-B"[..], &b""[..]),
            (&b"X-C"[..], &b"d:e"[..]),
            (&b"X-D "[..], &b"f"[..]),
        ]);
        for odd in ["GET / HTTP/1.1\r\nHost a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n", "GET / HTTP/1.1\r\n\tHost: a\r\n\r\n", "GET / HTTP/1.1\r\nA: b\r\r\n\r\n\r\n"] {
            let head = parse_head(odd.as_bytes());
            assert!(head.irregular || head.headers.iter().any(|(_, value)| value.contains(&b'\r')), "{odd:?}");
        }
        for odd in ["GET  / HTTP/1.1\r\n\r\n", "GET /\tx HTTP/1.1\r\n\r\n", "GET / HTTP/1.1 x\r\n\r\n", "GET /\r\n\r\n", "\r\n", "GET /caf\u{e9} HTTP/1.1\r\n\r\n"] {
            assert!(parse_head(odd.as_bytes()).method.is_empty(), "{odd:?}");
        }
    }

    #[test]
    fn bodies_and_lasting_connections() {
        let head = |text: &str| parse_head(text.as_bytes()).body_length();
        assert_eq!(head("GET / HTTP/1.1\r\n\r\n"), Some(0));
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length: 12\r\n\r\n"), Some(12));
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length:\r\n\r\n"), Some(0));
        assert_eq!(head("GET / HTTP/1.1\r\ncontent-length: 1048576\r\n\r\n"), Some(MAX_BODY));
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n"), None);
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"), None);
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length: +1\r\n\r\n"), None);
        assert_eq!(head("GET / HTTP/1.1\r\nContent-Length: 1 \r\n\r\n"), None);
        assert_eq!(head("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), None);
        let lasting = |text: &str| parse_head(text.as_bytes()).lasting();
        assert!(lasting("GET / HTTP/1.1\r\n\r\n"));
        assert!(lasting("GET / HTTP/1.1\r\nConnection: keep-alive\r\n\r\n"));
        assert!(!lasting("GET / HTTP/1.1\r\nConnection: Close\r\n\r\n"));
        assert!(!lasting("GET / HTTP/1.1\r\nConnection: te, close\r\n\r\n"));
        assert!(!lasting("GET / HTTP/1.0\r\n\r\n"));
        assert!(lasting("GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n"));
        assert!(!lasting("GET / HTTP/1.1\r\nbroken\r\n\r\n"));
        assert!(!lasting("GET / HTTP/2.0\r\n\r\n"));
        assert!(!lasting("garbage\r\n\r\n"));
        let line = |text: &str| parse_head(text.as_bytes()).connection_line();
        assert_eq!(line("GET / HTTP/1.1\r\n\r\n"), "");
        assert_eq!(line("GET / HTTP/1.1\r\nConnection: close\r\n\r\n"), "Connection: close\r\n");
        assert_eq!(line("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"), "Connection: keep-alive\r\n");
        assert_eq!(line("GET / HTTP/1.0\r\n\r\n"), "Connection: close\r\n");
    }

    #[test]
    fn which_requests_are_check_requests() {
        let check = |text: &str| parse_head(text.as_bytes()).check().is_some();
        let three = "X-Original-URI: /a\r\nX-Original-Method: GET\r\nX-Real-IP: 203.0.113.7\r\n\r\n";
        assert!(check(&format!("GET /check HTTP/1.1\r\nHost: a\r\n{three}")));
        assert!(check(&format!("HEAD /check HTTP/1.0\r\n{}", three.to_ascii_lowercase())));
        // The engine answers these by itself, or not at all.
        assert!(!check(&format!("GET /immunity/decoy HTTP/1.1\r\n{three}")));
        assert!(!check(&format!("GET //immunity/health HTTP/1.1\r\n{three}")));
        assert!(!check(&format!("TRACE /check HTTP/1.1\r\n{three}")));
        assert!(!check(&format!("get /check HTTP/1.1\r\n{three}")));
        assert!(!check(&format!("GET /check HTTP/1.2\r\n{three}")));
        assert!(!check(&format!("GET /check  HTTP/1.1\r\n{three}")));
        // Not the nginx header set, or not all of it.
        assert!(!check("GET /check HTTP/1.1\r\nX-Forwarded-Uri: /a\r\nX-Forwarded-Method: GET\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n"));
        assert!(!check("GET /check HTTP/1.1\r\nX-Original-URI: /a\r\nX-Original-Method: GET\r\n\r\n"));
        assert!(!check("GET /check HTTP/1.1\r\nX-Original-URI: /a\r\nX-Original-Method: GET\r\nX-Real-IP:\r\n\r\n"));
        assert!(!check("GET /check HTTP/1.1\r\nX-Original-URI: /a\r\nX-Original-Method: \r\nX-Real-IP: 203.0.113.7\r\n\r\n"));

        let head = format!("GET /check HTTP/1.1\r\nHost: a\r\nX-Real-IP: 198.51.100.1\r\nAccept: b\r\n{three}");
        let head = parse_head(head.as_bytes());
        let request = head.check().unwrap();
        assert_eq!((request.method, request.target, request.ip), (&b"GET"[..], &b"/a"[..], &b"198.51.100.1"[..]));
        // The engine takes the first X-Real-IP. The second is still there, to be found by the test
        // for plain requests.
        assert_eq!(request.headers, [(&b"Host"[..], &b"a"[..]), (&b"Accept"[..], &b"b"[..]), (&b"X-Real-IP"[..], &b"203.0.113.7"[..])]);
    }

    #[test]
    fn answers_of_its_own() {
        let pass = String::from_utf8(own_answer("204 No Content", "allow", "passed", "")).unwrap();
        assert_eq!(pass, "HTTP/1.1 204 No Content\r\nX-Immunity-Action: allow\r\nX-Immunity-Edge: passed\r\nContent-Length: 0\r\n\r\n");
        let refuse = String::from_utf8(own_answer("403 Forbidden", "deny", "blocked", "Connection: close\r\n")).unwrap();
        assert_eq!(refuse, "HTTP/1.1 403 Forbidden\r\nX-Immunity-Action: deny\r\nX-Immunity-Edge: blocked\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
}
