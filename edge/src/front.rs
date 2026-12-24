//! `immunity-edge check`: the authorization endpoint, with the edge's own judgement.
//!
//! The exchange is the one `immunity authz` has with a front proxy (`adapters/authz.py`): the proxy
//! sends the method, the original address and the headers of a request, and gets back 204 (forward
//! it) or 403 (refuse it). The difference is who judges. `serve` asks the Python engine about every
//! request it cannot settle; `check` judges every request here, with the engine in `engine.rs`, on
//! the store the Python side works on.
//!
//! Understood header sets, as in the Python endpoint:
//!
//! ```text
//! nginx auth_request   X-Original-URI, X-Original-Method, X-Real-IP
//! Traefik forwardAuth  X-Forwarded-Uri, X-Forwarded-Method, X-Forwarded-For
//! Envoy ext_authz      the method and path of the check request itself
//! ```
//!
//! A check that cannot be read is refused, as there. Here that also covers what Python's `http.server`
//! reads in a way of its own: a header line without a colon, a line that continues the one before.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::decoy;
use crate::engine::{redact_body, Decision, Engine, Event};
use crate::py;
use crate::reader::{self, SECRET_HEADERS};
use crate::server::{fill, parse_head, read_head, Head, Slot, IDLE, WRITE};
use crate::world::{Real, World};

/// `authz.PASS_THROUGH`: what the proxy adds to say which request it is asking about.
const PASS_THROUGH: [&str; 10] = [
    "x-original-uri",
    "x-original-method",
    "x-real-ip",
    "x-forwarded-uri",
    "x-forwarded-method",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "content-length",
    "x-immunity-rate",
];
/// Python's `http.server` answers a head with this many header lines with an error.
const MAX_HEADERS: usize = 100;
const MAX_BODY: usize = 1024 * 1024;
const MAX_TARPITS: usize = 32;
const MAX_SHADOW: u64 = 8 * 1024 * 1024;
/// Lines written for `edge.verify` in one second, at most: the Python side reads each of them.
const SHADOW_A_SECOND: u64 = 50;

pub struct Options {
    pub listen: String,
    pub home: PathBuf,
    pub max_connections: usize,
    /// One judged request in this many is written down for the Python engine to check; 0 for none.
    pub shadow: u64,
}

struct Front {
    engine: Engine,
    world: Arc<Real>,
    tarpits: AtomicUsize,
    unreadable: AtomicU64,
    faults: AtomicU64,
    shadow: Shadow,
}

pub fn check(options: Options) -> io::Result<()> {
    let world = Arc::new(Real::new());
    for (file, how) in [
        ("immunity.db", "create the installation with: immunity init"),
        ("edge/policy.json", "write it with: immunity edge policy --write (or start the edge with: immunity authz)"),
    ] {
        if !options.home.join(file).is_file() {
            return Err(io::Error::other(format!("{} is not there; {how}", options.home.join(file).display())));
        }
    }
    let engine = Engine::open(&options.home, Arc::clone(&world) as Arc<dyn World>).map_err(io::Error::other)?;
    let listener = TcpListener::bind(&options.listen)?;
    let published = engine.published();
    eprintln!(
        "immunity-edge: checking on {}, home {}, {} rules ({} of them cannot be evaluated here)",
        listener.local_addr()?,
        options.home.display(),
        published.rules.len(),
        published.rules.iter().filter(|rule| rule.not_portable.is_some()).count(),
    );
    let front = Arc::new(Front {
        engine,
        world,
        tarpits: AtomicUsize::new(0),
        unreadable: AtomicU64::new(0),
        faults: AtomicU64::new(0),
        shadow: Shadow::new(options.home.join("edge").join("shadow.jsonl"), options.shadow),
    });
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        if open.load(Ordering::Relaxed) >= options.max_connections {
            continue; // closed by being dropped
        }
        let slot = Slot::take(&open);
        let front = Arc::clone(&front);
        let _ = std::thread::Builder::new().name("check".to_string()).stack_size(512 * 1024).spawn(move || {
            let _slot = slot;
            let _ = catch_unwind(AssertUnwindSafe(|| front.connection(stream)));
        });
    }
    Ok(())
}

/// A header's bytes as the text Python's `http.server` makes of them.
pub(crate) fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

pub(crate) fn answer(status: &str, headers: &[(&str, &str)], connection: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str(connection);
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// The request a check is about, as `AuthzHandler._original` works it out.
pub(crate) struct Original {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) ip: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) rate: Option<i64>,
}

/// `adapters.common.combined`: the headers of a request with one value a name, whatever its case
/// and however often it came. The application gets every line of a header that comes twice; a
/// reader that kept the last would be shown one media type or credential and the application
/// another. The first spelling of a name is kept, the values are joined as HTTP joins them
/// (`, `; `; ` for cookies).
pub(crate) fn combined(pairs: impl Iterator<Item = (String, String)>) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    for (name, value) in pairs {
        let key = py::text::lower(&name).into_owned();
        match keys.iter().position(|known| *known == key) {
            Some(at) => {
                out[at].1.push_str(if key == "cookie" { "; " } else { ", " });
                out[at].1.push_str(&value);
            }
            None => {
                keys.push(key);
                out.push((name, value));
            }
        }
    }
    out
}

/// `adapters.common.client_address`: whose request this is. The peer, unless a proxy stands in
/// front; then the address that proxy added to `X-Forwarded-For`, which is the last one (with
/// several proxies that each add one, that many from the end). What stands before it came with
/// the request: the client wrote it. `forwarded` is every `X-Forwarded-For` line, joined with `, `.
pub(crate) fn client_address(peer: &str, forwarded: &str, trusted: bool, hops: usize) -> String {
    if !trusted || forwarded.is_empty() {
        return peer.to_string();
    }
    let addresses: Vec<&str> = forwarded.split(',').map(py::text::strip).collect();
    let address = addresses[addresses.len().saturating_sub(hops.max(1))];
    if address.is_empty() { peer } else { address }.to_string()
}

fn original(head: &Head, peer: &str, hops: usize) -> Original {
    // `self.headers.get(name)`: the first header of that name; an empty one counts as none.
    let first = |name: &str| {
        head.headers.iter().find(|(other, _)| other.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| latin1(value))
    };
    let given = |name: &str| first(name).filter(|value| !value.is_empty());
    let method = given("x-original-method").or_else(|| given("x-forwarded-method")).unwrap_or_else(|| latin1(head.method));
    let target = given("x-original-uri").or_else(|| given("x-forwarded-uri")).unwrap_or_else(|| latin1(head.path));
    // The address the front proxy vouches for: the one it set, or the last one it added.
    let forwarded: Vec<String> = head.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"x-forwarded-for")).map(|(_, value)| latin1(value)).collect();
    let ip = given("x-real-ip")
        .or_else(|| Some(client_address("", &forwarded.join(", "), true, hops)).filter(|ip| !ip.is_empty()))
        .unwrap_or_else(|| peer.to_string());
    let passed_on = |name: &[u8]| !PASS_THROUGH.iter().any(|skipped| name.eq_ignore_ascii_case(skipped.as_bytes()));
    let mut headers = combined(head.headers.iter().filter(|(name, _)| passed_on(name)).map(|(name, value)| (latin1(name), latin1(value))));
    if let Some(host) = given("x-forwarded-host") {
        // The host the client asked for, under one name whatever spelling the check's own had.
        headers.retain(|(name, _)| py::text::lower(name) != "host");
        headers.push(("Host".to_string(), host));
    }
    // From an edge in front that passes most requests itself: how many this client sent in the
    // rate window.
    let rate = first("x-immunity-rate")
        .filter(|rate| !rate.is_empty() && rate.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|rate| rate[..rate.len().min(9)].parse().ok());
    Original { method, target, ip, headers, rate }
}

/// Validate the pinned contract before extracting anything, including address and host.
fn trusted(head: &Head, proxy: &str) -> bool {
    let count = |name: &str| head.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes())).count();
    let nginx = ["x-original-method", "x-original-uri", "x-real-ip"];
    let forwarded = ["x-forwarded-method", "x-forwarded-uri"];
    let present = |key: &&str| head.header(key).is_some_and(|v| !v.is_empty());
    if nginx.iter().chain(forwarded.iter()).any(|k| count(k) > 1) || count("x-forwarded-host") > 1 {
        return false;
    }
    match proxy {
        "nginx" => forwarded.iter().all(|k| count(k) == 0)
            && count("x-forwarded-host") == 0
            && (nginx.iter().all(present) || (head.path == b"/immunity/decoy" && present(&"x-original-uri"))),
        "traefik" => nginx.iter().all(|k| count(k) == 0) && forwarded.iter().all(present),
        "envoy" => nginx.iter().chain(forwarded.iter()).all(|k| count(k) == 0) && count("x-forwarded-host") == 0,
        _ => false,
    }
}

impl Front {
    fn connection(&self, mut stream: TcpStream) {
        if stream.set_read_timeout(Some(IDLE)).is_err() || stream.set_write_timeout(Some(WRITE)).is_err() {
            return;
        }
        let _ = stream.set_nodelay(true);
        let peer = stream.peer_addr().map_or_else(|_| "0.0.0.0".to_string(), |address| address.ip().to_string());
        let mut buffer: Vec<u8> = Vec::with_capacity(4096);
        let mut raw_head: Vec<u8> = Vec::with_capacity(2048);
        loop {
            let Some(head_len) = read_head(&mut stream, &mut buffer) else {
                // A head that is too long, or none within the time: what was sent cannot be read.
                if !buffer.is_empty() {
                    let _ = stream.write_all(&self.refuse_unreadable());
                }
                return;
            };
            raw_head.clear();
            raw_head.extend(buffer.drain(..head_len));
            let head = parse_head(&raw_head);
            let body_len = match head.body_length() {
                Some(length) if length <= MAX_BODY => length,
                _ => {
                    let _ = stream.write_all(&self.refuse_unreadable());
                    return;
                }
            };
            while buffer.len() < body_len {
                if !fill(&mut stream, &mut buffer) {
                    return;
                }
            }
            buffer.drain(..body_len); // a check carries no body the endpoint looks at
            let (bytes, lasting) = self.answer(&head, &peer);
            if stream.write_all(&bytes).is_err() || !lasting {
                return;
            }
        }
    }

    fn refuse_unreadable(&self) -> Vec<u8> {
        self.unreadable.fetch_add(1, Ordering::Relaxed);
        answer("403 Forbidden", &[("X-Immunity-Action", "deny"), ("X-Immunity-Reference", "unreadable")], "Connection: close\r\n", b"")
    }

    /// The answer to one check, and whether the connection it came on may be used again.
    fn answer(&self, head: &Head, peer: &str) -> (Vec<u8>, bool) {
        if head.method.is_empty() || !matches!(head.version, b"HTTP/1.1" | b"HTTP/1.0") || head.irregular || head.headers.len() >= MAX_HEADERS {
            return (self.refuse_unreadable(), false);
        }
        let lasting = head.lasting();
        let connection = head.connection_line();
        let published = self.engine.published();
        let proxy = published.config.authz_proxy;
        if proxy != "envoy" && head.path == b"/immunity/health" {
            return (answer("200 OK", &[("Content-Type", "text/plain")], connection, b"ok\n"), lasting);
        }
        if proxy != "envoy" && head.method == b"GET" && head.path == b"/immunity/edge" {
            return (answer("200 OK", &[("Content-Type", "application/json")], connection, self.report().as_bytes()), lasting);
        }
        let invalid = || (answer("403 Forbidden", &[("X-Immunity-Action", "deny")], connection, b""), lasting);
        if !trusted(head, proxy) {
            return invalid();
        }
        let request = original(head, peer, published.config.forwarded_hops);
        if request.target.contains('#') {
            return invalid();
        }
        if proxy != "envoy" && head.path == b"/immunity/decoy" {
            // Served by the front proxy as the error page for a refused decoy path.
            let bait = decoy::render(request.target.split('?').next().unwrap_or(""), &published.config.honeytokens);
            let status = bait.get("status").and_then(Value::as_u64).unwrap_or(200);
            let content_type = bait.pointer("/headers/Content-Type").and_then(Value::as_str).unwrap_or("text/plain; charset=utf-8");
            let body = bait.get("body").and_then(Value::as_str).unwrap_or("");
            return (answer(&format!("{status} OK"), &[("Content-Type", content_type)], connection, body.as_bytes()), lasting);
        }
        let allowed = if proxy == "envoy" { "200 OK" } else { "204 No Content" };
        let judged = catch_unwind(AssertUnwindSafe(|| self.judge(&request)));
        let Ok((decision, event)) = judged else {
            // As the Python endpoint does when the guard itself fails: the service stays up.
            self.faults.fetch_add(1, Ordering::Relaxed);
            return (answer(allowed, &[("X-Immunity-Action", "allow")], connection, b""), lasting);
        };
        if decision.enforced && decision.delay_ms > 0 && self.tarpits.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| (held < MAX_TARPITS).then_some(held + 1)).is_ok() {
            std::thread::sleep(Duration::from_millis(decision.delay_ms.clamp(0, 5000) as u64));
            self.tarpits.fetch_sub(1, Ordering::AcqRel);
        }
        if decision.blocked() {
            let reference: String = event.id.chars().take(12).collect();
            return (answer("403 Forbidden", &[("X-Immunity-Action", &decision.action), ("X-Immunity-Reference", &reference)], connection, b""), lasting);
        }
        // The response status is not visible from here, so an allowed, unflagged request is taken as normal.
        if decision.reasons.is_empty() && decision.stage == "normal" && !decision.shed {
            self.engine.feedback(&event.id, None, Some(true), None);
        }
        (answer(allowed, &[("X-Immunity-Action", "allow")], connection, b""), lasting)
    }

    fn judge(&self, request: &Original) -> (Decision, Event) {
        let read = reader::http_view(&request.method, &request.target, &request.headers, b"", &request.ip);
        let mut view = read.view;
        if let (Some(rate), Some(members)) = (request.rate, view.as_object_mut()) {
            members.insert("_rate".to_string(), json!(rate));
        }
        let mut event = Event::new(self.world.uuid_hex(), read.principals, view);
        event.respelled = read.respelled;
        let decision = self.engine.evaluate(&event);
        if !decision.shed {
            self.shadow.note(&self.engine, self.world.now(), request, &event.view);
        }
        (decision, event)
    }

    fn report(&self) -> String {
        let counters = self.engine.counters();
        let published = self.engine.published();
        json!({
            "judged": counters.judged,
            "refused": counters.refused,
            "refused_from_memory": counters.refused_from_memory,
            "not_judged": counters.not_judged,
            "not_recorded": counters.not_recorded,
            "failed": counters.failed,
            "rules": published.rules.len(),
            "rules_not_portable": published.rules.iter().filter(|rule| rule.not_portable.is_some()).count(),
            "unreadable": self.unreadable.load(Ordering::Relaxed),
            "faults": self.faults.load(Ordering::Relaxed),
            "shadow_lines": self.shadow.written.load(Ordering::Relaxed),
        })
        .to_string()
    }
}

/// `events.stored_view`: the part of a view that is kept, which is what two readers must agree on.
///
/// Without the fields that begin with an underscore, and with what `_kept` holds in the place of
/// the query, the target and the parameters: rules saw the values of parameters that are named
/// like credentials, and what is written down does not have them.
pub(crate) fn stored_view(view: &Value) -> Value {
    let mut kept = Map::new();
    let Some(members) = view.as_object() else { return Value::Object(kept) };
    for (key, value) in members.iter().filter(|(key, _)| !key.starts_with('_')) {
        kept.insert(key.clone(), value.clone());
    }
    // `kept.update(view.get("_kept") or {})`: a field the view has keeps its place.
    for (key, value) in members.get("_kept").and_then(Value::as_object).into_iter().flatten() {
        kept.insert(key.clone(), value.clone());
    }
    let request = kept.contains_key("method");
    for key in ["body", "input", "command"] {
        if let Some(Value::String(text)) = kept.get_mut(key) {
            let cut: String = text.chars().take(4096).collect();
            *text = if key == "body" && request { redact_body(&cut).into_owned() } else { cut };
        }
    }
    Value::Object(kept)
}

/// What `edge.verify` on the Python side reads: one judged request in so many, with a digest of the
/// view the edge read and the rules that matched, so that the engine can read the same request and
/// say whether it agrees.
pub(crate) struct Shadow {
    path: PathBuf,
    every: u64,
    seen: AtomicU64,
    pub(crate) written: AtomicU64,
    file: Mutex<(Option<File>, u64, u64)>, // the file, the second being counted, lines in it
}

impl Shadow {
    pub(crate) fn new(path: PathBuf, every: u64) -> Shadow {
        Shadow { path, every, seen: AtomicU64::new(0), written: AtomicU64::new(0), file: Mutex::new((None, 0, 0)) }
    }

    pub(crate) fn note(&self, engine: &Engine, now: f64, request: &Original, view: &Value) {
        if self.every == 0 || !self.seen.fetch_add(1, Ordering::Relaxed).is_multiple_of(self.every) {
            return;
        }
        // Nothing with a credential in it is written down. A request that has one among its
        // parameters is not written at all: the line would carry the target as it was sent, and the
        // view says with `_kept` that something of it is not to be kept. A header that carries one
        // goes as the digest the store keeps of it.
        if view.get("_kept").is_some() {
            return;
        }
        let secret = |name: &str| SECRET_HEADERS.iter().any(|known| name.eq_ignore_ascii_case(known));
        let headers: Vec<Value> =
            request.headers.iter().map(|(name, value)| json!([name, if secret(name) { "" } else { value.as_str() }])).collect();
        let mut digests = Map::new();
        if let Some(seen) = view.get("headers").and_then(Value::as_object) {
            for (name, value) in seen {
                if secret(name) {
                    digests.insert(name.clone(), value.clone());
                }
            }
        }
        let published = engine.published();
        let matched: Vec<&str> =
            published.rules.iter().filter(|rule| matches!(rule.matcher.matches(view), Ok(true))).map(|rule| rule.id.as_str()).collect();
        let line = json!({
            "t": now,
            "method": request.method,
            "target": request.target,
            "headers": headers,
            "digests": digests,
            "ip": request.ip,
            "rules_version": published.version.to_serde(),
            "view": py::hashlib::sha256(py::json::dumps(&stored_view(view)).as_bytes()),
            "matched": matched,
        });
        let mut held = self.file.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let second = now as u64;
        if held.1 != second {
            (held.1, held.2) = (second, 0);
        }
        if held.2 >= SHADOW_A_SECOND {
            return;
        }
        held.2 += 1;
        if held.0.is_none() {
            if let Some(directory) = self.path.parent() {
                let _ = std::fs::create_dir_all(directory);
            }
            held.0 = OpenOptions::new().create(true).append(true).open(&self.path).ok();
        }
        let Some(file) = held.0.as_mut() else { return };
        // The reader on the other side starts again when the file is shorter than where it stopped.
        if file.metadata().map(|data| data.len()).unwrap_or(0) > MAX_SHADOW {
            let _ = file.set_len(0);
        }
        let mut bytes = line.to_string().into_bytes();
        bytes.push(b'\n');
        if file.write_all(&bytes).is_ok() {
            self.written.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(lines: &[&str]) -> Original {
        asked_behind(1, lines)
    }

    /// The request a check is about, with so many proxies in front that each add an address.
    fn asked_behind(hops: usize, lines: &[&str]) -> Original {
        let raw = format!("GET /check HTTP/1.1\r\n{}\r\n\r\n", lines.join("\r\n"));
        let head = parse_head(raw.as_bytes());
        original(&head, "192.0.2.1", hops)
    }

    fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
        headers.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
    }

    #[test]
    fn the_request_a_check_is_about() {
        let nginx = asked(&["Host: shop.test", "X-Original-URI: /a?b=1", "X-Original-Method: POST", "X-Real-IP: 203.0.113.7", "User-Agent: x"]);
        assert_eq!((nginx.method.as_str(), nginx.target.as_str(), nginx.ip.as_str()), ("POST", "/a?b=1", "203.0.113.7"));
        assert_eq!(nginx.headers, vec![("Host".to_string(), "shop.test".to_string()), ("User-Agent".to_string(), "x".to_string())]);

        // The address is the last one of X-Forwarded-For: the one the proxy added. What stands before it came with the request.
        let traefik = asked(&["X-Forwarded-Method: PUT", "X-Forwarded-Uri: /t", "X-Forwarded-For:  198.51.100.4 , 10.0.0.1 ", "X-Forwarded-Host: real.test", "Host: guard"]);
        assert_eq!((traefik.method.as_str(), traefik.target.as_str(), traefik.ip.as_str()), ("PUT", "/t", "10.0.0.1"));
        assert_eq!(traefik.headers, pairs(&[("Host", "real.test")]));

        let envoy = asked(&["Host: shop.test"]);
        assert_eq!((envoy.method.as_str(), envoy.target.as_str(), envoy.ip.as_str()), ("GET", "/check", "192.0.2.1"));

        // An empty value counts as none; the first header of a name is the one that is read.
        let odd = asked(&["X-Original-Method:", "X-Forwarded-Method: DELETE", "X-Real-IP: 203.0.113.1", "X-Real-IP: 203.0.113.2"]);
        assert_eq!((odd.method.as_str(), odd.ip.as_str()), ("DELETE", "203.0.113.1"));
    }

    #[test]
    fn whose_request_it_is() {
        let from = |lines: &[&str]| asked(lines).ip;
        assert_eq!(from(&["X-Forwarded-For: 203.0.113.9"]), "203.0.113.9");
        assert_eq!(from(&["X-Forwarded-For: 198.51.100.1, 203.0.113.9"]), "203.0.113.9");
        assert_eq!(from(&["X-Forwarded-For: a, b,  203.0.113.9 "]), "203.0.113.9");
        // Every line of it, in the order they came.
        assert_eq!(from(&["X-Forwarded-For: 198.51.100.1", "User-Agent: x", "x-forwarded-for: 198.51.100.2, 203.0.113.9"]), "203.0.113.9");
        assert_eq!(from(&["X-Forwarded-For: 203.0.113.9", "X-Forwarded-For:"]), "192.0.2.1");
        // Nothing where the proxy's address should stand: the peer. And the address the proxy set comes first.
        assert_eq!(from(&["X-Forwarded-For: 203.0.113.9, "]), "192.0.2.1");
        assert_eq!(from(&["X-Forwarded-For: ,"]), "192.0.2.1");
        assert_eq!(from(&["X-Forwarded-For:"]), "192.0.2.1");
        assert_eq!(from(&["X-Forwarded-For: 198.51.100.1", "X-Real-IP: 203.0.113.7"]), "203.0.113.7");
        assert_eq!(from(&["X-Real-IP:", "X-Forwarded-For: 198.51.100.1"]), "198.51.100.1");
        // Two proxies in front that each add one: the second from the end, or the first there is.
        let behind_two = |lines: &[&str]| asked_behind(2, lines).ip;
        assert_eq!(behind_two(&["X-Forwarded-For: 198.51.100.1, 203.0.113.9, 10.0.0.2"]), "203.0.113.9");
        assert_eq!(behind_two(&["X-Forwarded-For: 203.0.113.9, 10.0.0.2"]), "203.0.113.9");
        assert_eq!(behind_two(&["X-Forwarded-For: 203.0.113.9"]), "203.0.113.9");
        assert_eq!(behind_two(&["X-Forwarded-For: , 10.0.0.2"]), "192.0.2.1");
        assert_eq!(asked_behind(usize::MAX, &["X-Forwarded-For: 198.51.100.1, 203.0.113.9"]).ip, "198.51.100.1");

        assert_eq!(client_address("10.0.0.1", "203.0.113.9", false, 1), "10.0.0.1");
        assert_eq!(client_address("10.0.0.1", "", true, 1), "10.0.0.1");
        assert_eq!(client_address("10.0.0.1", "198.51.100.1,\u{a0}203.0.113.9\u{85}", true, 0), "203.0.113.9");
    }

    #[test]
    fn a_header_that_comes_twice_is_one_value() {
        let twice = asked(&["Authorization: Bearer one", "Accept: a", "cookie: x=1", "authorization: Bearer two", "COOKIE: y=2", "Accept: b", "Accept:", "X-Real-IP: 203.0.113.7"]);
        assert_eq!(twice.headers, pairs(&[("Authorization", "Bearer one, Bearer two"), ("Accept", "a, b, "), ("cookie", "x=1; y=2")]));
        // The first spelling of a name is kept, in other letters as well.
        let other = original(&parse_head(b"GET /check HTTP/1.1\r\nX-\xc9t\xe9: 1\r\nx-\xe9T\xc9: 2\r\n\r\n"), "192.0.2.1", 1);
        assert_eq!(other.headers, pairs(&[("X-\u{c9}t\u{e9}", "1, 2")]));
        // With a host the proxy forwards, every spelling of the check's own is dropped, and it stands last.
        let hosted = asked(&["host: guard", "User-Agent: x", "HOST: other", "X-Forwarded-Host: shop.test", "X-Forwarded-Host: later.test"]);
        assert_eq!(hosted.headers, pairs(&[("User-Agent", "x"), ("Host", "shop.test")]));
        let plain = asked(&["host: guard", "User-Agent: x", "HOST: other", "X-Forwarded-Host:"]);
        assert_eq!(plain.headers, pairs(&[("host", "guard, other"), ("User-Agent", "x")]));
        assert_eq!(combined(pairs(&[("A", "1"), ("b", "2"), ("a", "3"), ("Cookie", "x"), ("COOKIE", "y")]).into_iter()), pairs(&[("A", "1, 3"), ("b", "2"), ("Cookie", "x; y")]));
    }

    #[test]
    fn the_rate_an_edge_in_front_reports() {
        assert_eq!(asked(&["X-Immunity-Rate: 17"]).rate, Some(17));
        assert_eq!(asked(&["X-Immunity-Rate: 12345678901234"]).rate, Some(123_456_789));
        assert_eq!(asked(&["X-Immunity-Rate: 1e3"]).rate, None);
        assert_eq!(asked(&["X-Immunity-Rate:"]).rate, None);
        assert!(asked(&["X-Immunity-Rate: 5"]).headers.is_empty());
    }

    #[test]
    fn what_is_kept_of_a_view() {
        let view = json!({"method": "POST", "body": "user=a&password=x&y=1", "_secrets": "s", "length": 3});
        assert_eq!(stored_view(&view), json!({"method": "POST", "body": redact_body("user=a&password=x&y=1"), "length": 3}));
        // What `_kept` holds stands in the place of what rules saw, each field where the view has it.
        let view = json!({"method": "GET", "path": "/login", "query": "user=a&token=s3", "target": "/login?user=a&token=s3", "body": "", "args": ["token=s3", "user=a"],
            "length": 0, "_secrets": "s3",
            "_kept": {"query": "user=a&token=<redacted>", "target": "/login?user=a&token=<redacted>", "args": ["token=<redacted>", "user=a"]}});
        assert_eq!(
            py::json::dumps(&stored_view(&view)),
            r#"{"method": "GET", "path": "/login", "query": "user=a&token=<redacted>", "target": "/login?user=a&token=<redacted>", "body": "", "args": ["token=<redacted>", "user=a"], "length": 0}"#
        );
        let odd = json!({"method": "POST", "body": "user=a&password=x&y=1", "args": ["a=1"], "_secrets": "s", "length": 3,
            "_kept": {"extra": 1, "_x": 2, "args": ["a=<redacted>"], "body": "q=1&token=t&z=2", "method": "PUT"}});
        assert_eq!(py::json::dumps(&stored_view(&odd)), r#"{"method": "PUT", "body": "q=1&token=<redacted>", "args": ["a=<redacted>"], "length": 3, "extra": 1, "_x": 2}"#);
        let tool = json!({"tool": "Write", "body": "password=x", "_kept": {"body": "password=y"}});
        assert_eq!(py::json::dumps(&stored_view(&tool)), r#"{"tool": "Write", "body": "password=y"}"#);
        for nothing in [json!({}), Value::Null] {
            assert_eq!(py::json::dumps(&stored_view(&json!({"method": "GET", "target": "/a", "_kept": nothing}))), r#"{"method": "GET", "target": "/a"}"#);
        }
    }
}
