//! `immunity-edge proxy`: the guard as a reverse proxy, with the edge's own judgement.
//!
//! ```text
//! client -> immunity-edge proxy -> the application
//! ```
//!
//! What `immunity proxy` does (`adapters/http_proxy.py`), judged by the engine in `engine.rs`: a
//! request is read whole, its body included, and judged before the application sees any of it. A
//! refused request never reaches the application, a decoy path is answered with bait, and the
//! status of what the application answered is reported back to the engine. `check` (`front.rs`)
//! never sees a body, because the front proxy does not send one; this mode does.
//!
//! It speaks plain HTTP/1.1 on both sides and is meant to stand behind whatever terminates TLS.
//!
//! # One reading
//!
//! A proxy that takes a request apart in one way while the server behind it takes it apart in
//! another is itself a way past the guard: what was judged is then not what arrives. So a request
//! that two readers could split differently is answered `400` and its connection is closed
//! (`one_line_end`, `vet`, `Chunks`), and nothing of a request's head reaches the application in
//! the client's bytes: the head is written anew from what was parsed, with one `Content-Length`
//! and no `Transfer-Encoding` (`upstream_request`).
//!
//! The same holds for a header that comes more than once. A reader that kept the last value
//! under a name, before a server that takes the first, or all of them, would be shown one
//! credential or media type and the server another. The lines of one name become one line with
//! every value (`fields`), and that line is what is judged and what is sent on.
//!
//! # How much, and how long
//!
//! | what                                   | limit                                         | beyond it |
//! |----------------------------------------|-----------------------------------------------|-----------|
//! | connections at a time                  | `--max-connections` (2048)                    | closed    |
//! | the head of a request                  | 64 KiB, 100 header lines                      | 431       |
//! | a body                                 | `max(server.max_inspect_bytes, 8 MiB)`        | 413       |
//! | a chunked body                         | 8 MiB of body; a size line of 1 KiB; 100 lines after the last chunk, 64 KiB each | 413, 400 |
//! | the head, first byte to empty line     | 15 s                                          | 408       |
//! | a body                                 | 30 s, and 1 s more for every 16 KiB of it that arrived (8 MiB: 542 s) | 408 |
//! | any one read from the client           | 30 s                                          | 408       |
//! | a connection on which nothing is asked | 30 s                                          | closed    |
//! | any one write to the client            | 10 s                                          | closed    |
//! | connecting to the application          | 10 s                                          | 502       |
//! | any one read from or write to the application | 60 s                                   | 502, or the answer ends there |
//! | a connection to the application, unused | 1 s, `--idle-upstream` (64) of them          | closed    |
//! | a tunnel on which nothing moves        | 300 s                                         | closed    |
//! | a tarpit                               | `delay_ms`, 5 s at most, 32 at a time         | not delayed |
//!
//! The times a client has (`TIMES`, `head_within`, `Pace`) are for a request as a whole, not for
//! one read: a client that sends a byte every few seconds is never silent for long, and would
//! otherwise hold a connection, and a body's worth of memory, for as long as it liked. A request
//! cut for time has not reached the application.
//!
//! # Beside the Python proxy
//!
//! The Python proxy reads a request by the same rules (`_read_head`, `_read_body`, `combined`,
//! `client_address`), and `tests/test_edge_proxy.py` holds the two against each other. What this
//! one does of its own: connections to the application are kept and used again
//! (`--idle-upstream`); an answer of the application is read as strictly as a request is; the
//! proxy's counters are asked for with a request target that is no path (`STATUS`), from the
//! machine it runs on. What `http.server` and `http.client` do by themselves in the Python proxy
//! is not done: no `Server` and `Date` of the proxy's own, no `Accept-Encoding: identity` for the
//! application, no list of known methods.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::engine::{Decision, Engine, Event};
use crate::front::{answer, client_address, latin1, Original, Shadow};
use crate::owners::{self, Crossing, Owners};
use crate::py;
use crate::pyjson::Json;
use crate::reader;
use crate::server::{head_end, parse_head, read_head, Head, Slot, IDLE, MAX_HEAD, WRITE};
use crate::world::{Real, World};

/// `http_proxy.HOP_BY_HOP`.
const HOP_BY_HOP: [&str; 9] = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection"];
/// `http_proxy.MAX_HEADERS`: the header lines a request may have, and the lines after its last chunk.
const MAX_HEADERS: usize = 100;
/// `http_proxy.MAX_CHUNKED`: the most a chunked body may hold, and the least a body with a length may.
const MAX_CHUNKED: usize = 8 * 1024 * 1024;
const MAX_TARPITS: usize = 32;
/// A line of chunked framing with its line end (`readline(1026)`), and a line after the last chunk
/// (`readline(MAX_HEAD + 1)`), at most.
const MAX_CHUNK_LINE: usize = 1026;
const MAX_TRAILER_LINE: usize = MAX_HEAD + 1;
const CONNECT: Duration = Duration::from_secs(10);
/// `upstream_timeout` of the Python proxy: how long the application may stay silent.
const ANSWER: Duration = Duration::from_secs(60);
/// How long a connection to the application waits for the next request before it is dropped.
/// Shorter than any server keeps one open, so that a request is not sent into a connection the
/// application is closing at that moment.
const KEPT_FOR: Duration = Duration::from_secs(1);
/// `_tunnel`: a tunnel on which nothing moved for this long is closed.
const TUNNEL_IDLE: Duration = Duration::from_secs(300);
const TUNNEL_LOOK: Duration = Duration::from_secs(15);
const AT_ONCE: usize = 64 * 1024;
/// How long a client may take. No real client meets these limits, and they do not grow with
/// patience: without them one that sends a byte every few seconds, which no wait for a single
/// read ever notices, holds a connection and up to 8 MiB of body for as long as it likes.
const TIMES: Times = Times {
    idle: IDLE,
    head: Duration::from_secs(15),
    body: Duration::from_secs(30),
    step: Duration::from_secs(1),
};
/// For every this many bytes of a body that arrived, the body may take `Times::step` longer:
/// the slowest rate a body may come at.
const BODY_STEP: usize = 16 * 1024;
/// The request target the proxy answers with its counters: `GET immunity:edge HTTP/1.1`, from a
/// client on the same machine. It is not a path, so it cannot be a path of the application
/// (`/immunity/edge` is the application's, like every path), and a front proxy that speaks HTTP
/// does not pass it on: the counters are not for whoever the application is for.
const STATUS: &[u8] = b"immunity:edge";

pub struct Options {
    pub listen: String,
    pub home: PathBuf,
    pub upstream: String,
    pub max_connections: usize,
    /// One judged request without a body in this many is written down for the Python engine to check; 0 for none.
    pub shadow: u64,
    /// Idle connections to the application that are kept for the next request; 0 opens one for every request.
    pub idle_upstream: usize,
    pub waf_pin: Option<String>,
    pub waf_approval: Option<String>,
}

// ── the application ───────────────────────────────────────

/// Where the application listens: `urlsplit(upstream)` of the Python proxy, plain HTTP only.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    /// `netloc`: what `Host` says when the client sent none.
    netloc: String,
}

impl Target {
    fn parse(url: &str) -> Result<Target, String> {
        let lowered = url.to_ascii_lowercase();
        if lowered.starts_with("https://") {
            return Err(format!(
                "--upstream {url}: immunity-edge proxy speaks plain HTTP on both sides and does not do TLS. \
                 Give it the application's plain HTTP port, and put what terminates TLS in front of the proxy"
            ));
        }
        let wrong = || format!("--upstream {url}: must look like http://host:port");
        if !lowered.starts_with("http://") {
            return Err(wrong());
        }
        let netloc = url["http://".len()..].strip_suffix('/').unwrap_or(&url["http://".len()..]);
        if netloc.is_empty() || netloc.bytes().any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@') || byte <= b' ' || byte >= 0x7f) {
            return Err(wrong());
        }
        let (host, port) = match netloc.strip_prefix('[') {
            // An IPv6 address stands in brackets.
            Some(rest) => {
                let (host, after) = rest.split_once(']').ok_or_else(wrong)?;
                (host, if after.is_empty() { None } else { Some(after.strip_prefix(':').ok_or_else(wrong)?) })
            }
            None => match netloc.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (netloc, None),
            },
        };
        let port = match port {
            Some(digits) if !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|byte| byte.is_ascii_digit()) => digits.parse::<u16>().map_err(|_| wrong())?,
            Some(_) => return Err(wrong()),
            None => 80,
        };
        if host.is_empty() || host.contains(':') != netloc.starts_with('[') {
            return Err(wrong());
        }
        Ok(Target { host: host.to_string(), port, netloc: netloc.to_string() })
    }

    /// A new connection. The name is looked up every time, as the Python proxy does: an address
    /// that changes is followed.
    fn connect(&self) -> io::Result<TcpStream> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "the upstream's name has no address");
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    stream.set_read_timeout(Some(ANSWER))?;
                    stream.set_write_timeout(Some(ANSWER))?;
                    return Ok(stream);
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

/// Connections to the application that wait for the next request, the one used last on top.
struct Kept {
    idle: Mutex<Vec<(TcpStream, Instant)>>,
    most: usize,
}

impl Kept {
    /// A connection to send the next request on, if one waits on which nothing has happened.
    ///
    /// The look at it (`quiet`) is the last thing done here, and the caller's next step is to
    /// write its request: whatever came on the connection while it waited, or ended it, is seen,
    /// and no time passes between the look and the use. What no look can settle is what an
    /// application sends unasked after that, before its answer to the request: HTTP/1.1 gives an
    /// answer nothing that says which request it is for, so such bytes are read as the answer. An
    /// application does that only if it writes more than its answers say; where that cannot be
    /// ruled out, `--idle-upstream 0` gives every request a connection of its own.
    fn take(&self) -> Option<TcpStream> {
        if self.most == 0 {
            return None;
        }
        loop {
            let stream = {
                let mut idle = self.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let (stream, since) = idle.pop()?;
                if since.elapsed() > KEPT_FOR {
                    // Everything below it has waited longer still.
                    let stale = std::mem::take(&mut *idle);
                    drop(idle);
                    drop(stale);
                    return None;
                }
                stream
            };
            if quiet(&stream) {
                return Some(stream);
            }
        }
    }

    fn give(&self, stream: TcpStream) {
        if self.most == 0 {
            return;
        }
        let dropped = {
            let mut idle = self.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let dropped = (idle.len() >= self.most).then(|| idle.remove(0));
            idle.push((stream, Instant::now()));
            dropped
        };
        drop(dropped);
    }

    /// Close the connections that have waited too long to be used again: the application need
    /// not hold anything for them.
    fn forget(&self) {
        let stale: Vec<(TcpStream, Instant)> = {
            let mut idle = self.idle.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            // They were put down one after the other: the first that is fresh has only fresh ones above it.
            let fresh = idle.iter().position(|(_, since)| since.elapsed() <= KEPT_FOR).unwrap_or(idle.len());
            idle.drain(..fresh).collect()
        };
        drop(stale);
    }
}

/// True when nothing waits to be read on a connection: neither bytes that answer no request, nor its end.
fn quiet(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    let nothing = matches!(stream.peek(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock);
    stream.set_nonblocking(false).is_ok() && nothing
}

// ── reading a request ─────────────────────────────────────

/// How the body of a request is delimited. No body is a length of nothing.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Framing {
    Length(u64),
    Chunked,
}

/// Why a request is answered without being judged.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Refusal {
    /// 400: two readers could take this request apart differently. What was wrong is for the
    /// tests and for whoever reads this; the client is not told.
    Bad(&'static str),
    /// 400: the body is not what its head says it is.
    Unreadable,
    /// 408: the request took longer than a request may take.
    Late,
    /// 431: more header lines, or a longer head, than is read.
    TooMany,
    /// 413: a body larger than is read.
    TooLarge,
}

/// A `token` of RFC 9110: what a method and a header name are made of.
fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|byte| matches!(byte, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~'))
}

/// A header value every reader takes for one line: no control character but a tab. Python's
/// `http.server` starts a new header line at a carriage return that stands alone.
fn is_one_line(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == b'\t' || (*byte >= 0x20 && *byte != 0x7f))
}

/// The values under a name, without the blanks at their end.
fn values<'h, 'a>(head: &'h Head<'a>, name: &'h str) -> impl Iterator<Item = &'a [u8]> + 'h {
    head.headers.iter().filter(move |(other, _)| other.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| value.trim_ascii_end())
}

/// Whether a request is one that every reader takes apart alike, and how its body is delimited.
fn vet(head: &Head) -> Result<Framing, Refusal> {
    use Refusal::Bad;
    if head.method.is_empty() {
        return Err(Bad("a request line that is not three words of visible ASCII"));
    }
    if !matches!(head.version, b"HTTP/1.1" | b"HTTP/1.0") {
        return Err(Bad("a version other than HTTP/1.0 and HTTP/1.1"));
    }
    if !is_token(head.method) {
        return Err(Bad("a method that is not a token"));
    }
    if head.irregular {
        return Err(Bad("a header line without a colon, or one that continues the line before"));
    }
    if head.headers.len() > MAX_HEADERS {
        return Err(Refusal::TooMany);
    }
    for (name, value) in &head.headers {
        if !is_token(name) {
            return Err(Bad("a header name that is not a token"));
        }
        if !is_one_line(value) {
            return Err(Bad("a control character in a header value"));
        }
    }
    // Which host is asked and what kind of body is sent say how everything else is read: two
    // answers to either are one too many, however they are put together.
    if values(head, "host").count() > 1 {
        return Err(Bad("more than one Host"));
    }
    if values(head, "content-type").count() > 1 {
        return Err(Bad("more than one Content-Type"));
    }
    let (mut lengths, mut codings) = (values(head, "content-length"), values(head, "transfer-encoding"));
    match (lengths.next(), codings.next()) {
        (None, None) => Ok(Framing::Length(0)),
        (Some(_), Some(_)) => Err(Bad("both Content-Length and Transfer-Encoding")),
        (Some(length), None) => {
            if lengths.next().is_some() {
                return Err(Bad("more than one Content-Length"));
            }
            if length.is_empty() || !length.iter().all(u8::is_ascii_digit) {
                return Err(Bad("a Content-Length that is not digits"));
            }
            let start = length.iter().position(|digit| *digit != b'0').unwrap_or(length.len());
            let digits = &length[start..];
            // With more digits than this it is beyond every limit, whatever it is.
            Ok(Framing::Length(if digits.len() > 18 { u64::MAX } else { digits.iter().fold(0, |sum, digit| sum * 10 + u64::from(digit - b'0')) }))
        }
        (None, Some(coding)) => {
            if codings.next().is_some() || !coding.eq_ignore_ascii_case(b"chunked") {
                return Err(Bad("a Transfer-Encoding that is not exactly chunked"));
            }
            if head.version != b"HTTP/1.1" {
                return Err(Bad("Transfer-Encoding in HTTP/1.0"));
            }
            Ok(Framing::Chunked)
        }
    }
}

/// True when every line of a head ends in CR LF. `X-A: 1\nX-B: 2` is one header to a reader that
/// takes only CR LF for the end of a line and two to one that takes LF alone, and the proxy in
/// front of this one may be the first kind.
fn one_line_end(raw_head: &[u8]) -> bool {
    raw_head.iter().enumerate().all(|(at, byte)| *byte != b'\n' || (at > 0 && raw_head[at - 1] == b'\r'))
}

/// `adapters.common.combined` of the headers as `_read_head` keeps them: a value without the
/// blanks around it, and one line for every name. A name that comes more than once keeps its
/// first place and spelling and gets every value, joined as HTTP joins them (`, `; `; ` for
/// cookies).
fn fields<'a>(head: &Head<'a>) -> Vec<(&'a [u8], Vec<u8>)> {
    let mut fields: Vec<(&'a [u8], Vec<u8>)> = Vec::with_capacity(head.headers.len());
    for (name, value) in &head.headers {
        let value = value.trim_ascii_end();
        match fields.iter_mut().find(|(known, _)| known.eq_ignore_ascii_case(name)) {
            Some((known, all)) => {
                all.extend_from_slice(if known.eq_ignore_ascii_case(b"cookie") { b"; " } else { b", " });
                all.extend_from_slice(value);
            }
            None => fields.push((name, value.to_vec())),
        }
    }
    fields
}

/// The value under a name among the headers `fields` made.
fn field<'f>(fields: &'f [(&[u8], Vec<u8>)], name: &str) -> Option<&'f [u8]> {
    fields.iter().find(|(other, _)| other.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| value.as_slice())
}

/// Whose request it is: `client_address` with every `X-Forwarded-For` line there was.
fn sender(fields: &[(&[u8], Vec<u8>)], peer: &str, trusted: bool, hops: usize) -> String {
    client_address(peer, &field(fields, "x-forwarded-for").map(latin1).unwrap_or_default(), trusted, hops)
}

/// `parse_request`: whether the connection takes another request after this one. Every
/// `Connection` line counts.
fn stays(head: &Head) -> bool {
    let says = |word: &str| values(head, "connection").any(|value| latin1(value).split(',').any(|token| py::text::strip(token).eq_ignore_ascii_case(word)));
    !says("close") && (head.version == b"HTTP/1.1" || says("keep-alive"))
}

/// What the proxy's own answers say about the connection: nothing, where the client knows.
fn connection_line(head: &Head) -> &'static str {
    match (stays(head), head.version) {
        (false, _) => "Connection: close\r\n",
        (true, b"HTTP/1.0") => "Connection: keep-alive\r\n",
        (true, _) => "",
    }
}

/// A target that names something of the application: a path, or `*` for OPTIONS. A whole URL
/// names a host as well, which a server may take in place of `Host`; the name of an authority
/// (CONNECT) is no request for the application at all.
fn forwardable(head: &Head) -> bool {
    !head.path.contains(&b'#') && (head.path.starts_with(b"/") || (head.path == b"*" && head.method == b"OPTIONS"))
}

/// How long a client may take over the parts of a request.
#[derive(Clone, Copy, Debug)]
struct Times {
    /// For the first byte of a request on a connection that is open, and for any one read after it.
    idle: Duration,
    /// For the head of a request, from its first byte to the empty line.
    head: Duration,
    /// For a body, whatever its size; and `step` more for every `BODY_STEP` bytes of it that arrived.
    body: Duration,
    step: Duration,
}

/// What one read from a client gave.
enum Came {
    Bytes,
    /// The client ended the connection, or the connection failed.
    End,
    /// Nothing within the time the read was given.
    Nothing,
}

/// How long the client's socket waits for a read, as it was last told. It is told only when
/// that changes: most requests are read at once, with the wait a connection begins with.
#[derive(Default)]
struct Waits(Option<Duration>);

/// How much of a head is read at once: most heads are a tenth of it.
const HEAD_AT_ONCE: usize = 8192;

/// Read once, `most` bytes at most, waiting `wait` at most.
fn read_within(client: &mut TcpStream, buffer: &mut Vec<u8>, most: usize, wait: Duration, waits: &mut Waits) -> Came {
    until_timeout(wait, |left| read_once(client, buffer, most, left, waits))
}

/// Socket timers can wake slightly early. Only the original monotonic deadline ends the wait.
fn until_timeout(wait: Duration, mut read: impl FnMut(Duration) -> Came) -> Came {
    let started = Instant::now();
    let mut left = wait;
    while !left.is_zero() {
        match read(left) {
            Came::Nothing => left = wait.saturating_sub(started.elapsed()),
            arrived => return arrived,
        }
    }
    Came::Nothing
}

fn read_once(client: &mut TcpStream, buffer: &mut Vec<u8>, most: usize, wait: Duration, waits: &mut Waits) -> Came {
    if waits.0 != Some(wait) {
        if client.set_read_timeout(Some(wait)).is_err() {
            return Came::End;
        }
        waits.0 = Some(wait);
    }
    let start = buffer.len();
    buffer.resize(start + most, 0);
    let read = client.read(&mut buffer[start..]);
    buffer.truncate(start + *read.as_ref().unwrap_or(&0));
    match read {
        Ok(0) => Came::End,
        Ok(_) => Came::Bytes,
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Came::Nothing,
        Err(_) => Came::End,
    }
}

/// What reading the head of the next request came to.
#[derive(Debug, PartialEq, Eq)]
enum Arrived {
    /// A whole head, this many bytes at the start of the buffer.
    Head(usize),
    /// The client sent nothing more: it closed, or stayed silent for as long as a connection is kept.
    Nobody,
    Refused(Refusal),
}

/// Read until `buffer` starts with a whole request head: `server::read_head`, within a time. The
/// first byte of a request may take as long as a connection is kept open (`times.idle`); from
/// then on the head has `times.head` in all, however its bytes are spread over that time.
fn head_within(client: &mut TcpStream, buffer: &mut Vec<u8>, times: &Times, waits: &mut Waits) -> Arrived {
    let mut began = (!buffer.is_empty()).then(Instant::now);
    let mut searched = 0;
    loop {
        if buffer.starts_with(b"\n") || buffer.starts_with(b"\r\n") {
            return Arrived::Refused(Refusal::Bad("an empty line where a request should begin"));
        }
        if let Some(end) = head_end(buffer, searched) {
            return if end <= MAX_HEAD { Arrived::Head(end) } else { Arrived::Refused(Refusal::TooMany) };
        }
        if buffer.len() > MAX_HEAD {
            return Arrived::Refused(Refusal::TooMany);
        }
        // The end may lie across two reads.
        searched = buffer.len().saturating_sub(2);
        let wait = match began {
            None => times.idle,
            Some(began) => match times.head.checked_sub(began.elapsed()) {
                Some(left) if !left.is_zero() => left.min(times.idle),
                _ => return Arrived::Refused(Refusal::Late),
            },
        };
        match read_within(client, buffer, HEAD_AT_ONCE, wait, waits) {
            Came::Bytes => {
                began.get_or_insert_with(Instant::now);
            }
            Came::End if buffer.is_empty() => return Arrived::Nobody,
            Came::End => return Arrived::Refused(Refusal::Bad("a head that is not whole")),
            Came::Nothing if buffer.is_empty() => return Arrived::Nobody,
            Came::Nothing => return Arrived::Refused(Refusal::Late),
        }
    }
}

/// How long a body may take: `times.body` from its start, and `times.step` more for every
/// `BODY_STEP` bytes of it that arrived. A body that comes at a rate no slower than that is read
/// to its end; one that comes slower, or stops, is not waited for. It is the bytes of the body
/// that count, not what frames them: the longest a body may take is what the largest one gets
/// (some nine minutes for 8 MiB), whatever a client wraps it in.
struct Pace<'t> {
    times: &'t Times,
    waits: &'t mut Waits,
    started: Instant,
}

impl Pace<'_> {
    fn new<'t>(times: &'t Times, waits: &'t mut Waits) -> Pace<'t> {
        Pace { times, waits, started: Instant::now() }
    }

    /// Read more, within the time a body has of which `arrived` bytes are there.
    fn more(&mut self, client: &mut TcpStream, buffer: &mut Vec<u8>, arrived: usize) -> Result<(), Unread> {
        let allowed = self.times.body.saturating_add(self.times.step.saturating_mul(u32::try_from(arrived / BODY_STEP).unwrap_or(u32::MAX)));
        let left = allowed.checked_sub(self.started.elapsed()).filter(|left| !left.is_zero()).ok_or(Unread::Refused(Refusal::Late))?;
        match read_within(client, buffer, AT_ONCE, left.min(self.times.idle), self.waits) {
            Came::Bytes => Ok(()),
            Came::End => Err(Unread::Closed),
            Came::Nothing => Err(Unread::Refused(Refusal::Late)),
        }
    }
}

/// Read once, up to `AT_ONCE` bytes. False if nothing more came, in time.
fn more<R: Read>(reader: &mut R, buffer: &mut Vec<u8>) -> bool {
    let start = buffer.len();
    buffer.resize(start + AT_ONCE, 0);
    let count = reader.read(&mut buffer[start..]).unwrap_or(0);
    buffer.truncate(start + count);
    count > 0
}

/// One step through a chunked body.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// This many bytes at the start of the input were framing.
    Framing(usize),
    /// This many bytes at the start of the input are the body's.
    Data(usize),
    /// Nothing can be said before more input arrives.
    More,
    /// The body is whole; this many bytes at the start of the input ended it.
    End(usize),
}

#[derive(Debug, PartialEq, Eq)]
struct Broken;

#[derive(Debug, PartialEq, Eq)]
enum Chunk {
    Size,
    Data(u64),
    DataEnd,
    Trailers(usize),
    Done,
}

/// Chunked framing, read as RFC 9112 writes it and in no other way (`_read_body`): a size of one
/// to sixteen hexadecimal digits, optionally an extension after `;`, CR LF, that many bytes, CR
/// LF; after a size of nothing, at most a hundred lines up to an empty one.
#[derive(Debug)]
struct Chunks {
    at: Chunk,
}

impl Chunks {
    fn new() -> Chunks {
        Chunks { at: Chunk::Size }
    }

    /// How much of the chunk being read is still to come.
    fn left(&self) -> u64 {
        match self.at {
            Chunk::Data(left) => left,
            _ => 0,
        }
    }

    /// A line that ends in CR LF within `limit` bytes: its length with the line end, or None while it is not whole.
    fn line(input: &[u8], limit: usize) -> Result<Option<usize>, Broken> {
        match input.iter().take(limit).position(|byte| *byte == b'\n') {
            Some(end) if end > 0 && input[end - 1] == b'\r' => Ok(Some(end + 1)),
            Some(_) => Err(Broken),
            None if input.len() >= limit => Err(Broken),
            None => Ok(None),
        }
    }

    fn size(line: &[u8]) -> Result<u64, Broken> {
        let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
        if digits == 0 || digits > 16 {
            return Err(Broken);
        }
        // An extension: `;` and what follows. It says nothing here, and has to be one line.
        let rest = &line[digits..];
        if !(rest.is_empty() || rest.starts_with(b";")) || !is_one_line(rest) {
            return Err(Broken);
        }
        Ok(line[..digits].iter().fold(0u64, |sum, digit| (sum << 4) | u64::from((*digit as char).to_digit(16).unwrap_or(0))))
    }

    fn step(&mut self, input: &[u8]) -> Result<Step, Broken> {
        match self.at {
            Chunk::Size => {
                let Some(length) = Chunks::line(input, MAX_CHUNK_LINE)? else { return Ok(Step::More) };
                let size = Chunks::size(&input[..length - 2])?;
                self.at = if size == 0 { Chunk::Trailers(0) } else { Chunk::Data(size) };
                Ok(Step::Framing(length))
            }
            Chunk::Data(left) => {
                if input.is_empty() {
                    return Ok(Step::More);
                }
                let taken = usize::try_from(left).unwrap_or(usize::MAX).min(input.len());
                self.at = if taken as u64 == left { Chunk::DataEnd } else { Chunk::Data(left - taken as u64) };
                Ok(Step::Data(taken))
            }
            Chunk::DataEnd => match input {
                [b'\r', b'\n', ..] => {
                    self.at = Chunk::Size;
                    Ok(Step::Framing(2))
                }
                [] | [b'\r'] => Ok(Step::More),
                _ => Err(Broken),
            },
            Chunk::Trailers(seen) => {
                let Some(length) = Chunks::line(input, MAX_TRAILER_LINE)? else { return Ok(Step::More) };
                if length == 2 {
                    self.at = Chunk::Done;
                    return Ok(Step::End(2));
                }
                // What a client says after its body is not passed on; it only has to be lines,
                // and no more of them than a head may have.
                if seen == MAX_HEADERS || !is_one_line(&input[..length - 2]) {
                    return Err(Broken);
                }
                self.at = Chunk::Trailers(seen + 1);
                Ok(Step::Framing(length))
            }
            Chunk::Done => Ok(Step::End(0)),
        }
    }
}

/// Why a body was not read.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
    /// The client stopped sending.
    Closed,
    Refused(Refusal),
}

/// The body of a chunked request, at most `most` bytes of it. What follows it stays in `buffer`.
/// `more` reads on, told how much of the body is there, or says why not.
fn read_chunked(mut more: impl FnMut(&mut Vec<u8>, usize) -> Result<(), Unread>, buffer: &mut Vec<u8>, most: usize) -> Result<Vec<u8>, Unread> {
    let mut chunks = Chunks::new();
    let mut body = Vec::new();
    let mut at = 0;
    loop {
        match chunks.step(&buffer[at..]).map_err(|_| Unread::Refused(Refusal::Unreadable))? {
            Step::Framing(length) => {
                at += length;
                // As Python: refused when the sizes add up to too much, before the bytes are read.
                if chunks.left() > (most - body.len()) as u64 {
                    return Err(Unread::Refused(Refusal::TooLarge));
                }
            }
            Step::Data(length) => {
                body.extend_from_slice(&buffer[at..at + length]);
                at += length;
            }
            Step::More => {
                buffer.drain(..at);
                at = 0;
                more(buffer, body.len())?;
            }
            Step::End(length) => {
                buffer.drain(..at + length);
                return Ok(body);
            }
        }
    }
}

/// True when a request asks to switch to the one protocol that is passed through: WebSocket.
/// Behind a switch to anything else (HTTP/2 in clear text, for one) come requests that nobody
/// here would read, so such a request goes on as an ordinary one, without the headers that ask.
fn switches(head: &Head) -> bool {
    let word = |value: &[u8], word: &str| latin1(value).split(',').any(|token| py::text::strip(token).eq_ignore_ascii_case(word));
    head.header("connection").is_some_and(|value| word(value, "upgrade"))
        && head.header("upgrade").is_some_and(|value| py::text::strip(&latin1(value)).eq_ignore_ascii_case("websocket"))
}

/// True when the client waits to be told to send its body.
fn waits_for_continue(head: &Head) -> bool {
    head.version == b"HTTP/1.1" && head.header("expect").is_some_and(|value| value.trim_ascii_end().eq_ignore_ascii_case(b"100-continue"))
}

// ── writing it for the application ────────────────────────

fn header_line(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// The head of the request as the application gets it: `_upstream_headers` and what `http.client`
/// makes of them, written from what was parsed. The request line as it came, `Host` kept or set,
/// the client's headers without the hop-by-hop ones, the peer added to `X-Forwarded-For`, the
/// scheme the proxy in front named if the configuration says there is one (`trusted`) and `http`
/// otherwise, and one `Content-Length` where there is a body (or where the client named a
/// length, or the method is one that carries a body, as `http.client` does it). `ends` says what
/// becomes of the connection after the answer: `Some(protocol)` asks the application to switch to
/// it, `Some(b"")` tells it that no further request will come.
fn upstream_request(head: &Head, fields: &[(&[u8], Vec<u8>)], body_length: usize, peer: &str, netloc: &str, trusted: bool, ends: Option<&[u8]>) -> Vec<u8> {
    let named = |name: &[u8], known: &str| name.eq_ignore_ascii_case(known.as_bytes());
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(head.method);
    out.push(b' ');
    out.extend_from_slice(head.path);
    out.extend_from_slice(b" HTTP/1.1\r\n");
    header_line(&mut out, b"Host", field(fields, "host").filter(|host| !host.is_empty()).unwrap_or(netloc.as_bytes()));
    for (name, value) in fields {
        let apart = ["host", "content-length", "x-forwarded-for", "x-forwarded-proto"].iter().any(|known| named(name, known));
        if !(apart || HOP_BY_HOP.iter().any(|hop| named(name, hop))) {
            header_line(&mut out, name, value);
        }
    }
    let mut forwarded = field(fields, "x-forwarded-for").filter(|prior| !prior.is_empty()).map_or_else(Vec::new, |prior| [prior, b", "].concat());
    forwarded.extend_from_slice(peer.as_bytes());
    header_line(&mut out, b"X-Forwarded-For", &forwarded);
    header_line(&mut out, b"X-Forwarded-Proto", field(fields, "x-forwarded-proto").filter(|said| trusted && !said.is_empty()).unwrap_or(b"http"));
    if body_length > 0 || field(fields, "content-length").is_some() || matches!(head.method, b"POST" | b"PUT" | b"PATCH") {
        header_line(&mut out, b"Content-Length", body_length.to_string().as_bytes());
    }
    match ends {
        None => {}
        Some(b"") => header_line(&mut out, b"Connection", b"close"),
        Some(protocol) => {
            header_line(&mut out, b"Connection", b"Upgrade");
            header_line(&mut out, b"Upgrade", protocol);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

// ── reading what the application answers ──────────────────

/// The head of an answer.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    reason: Vec<u8>,
    /// Without the hop-by-hop ones and without the length.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    length: Option<u64>,
    chunked: bool,
    /// The application takes no further request on this connection, or where its answer ends is
    /// not certain enough to send it one.
    closing: bool,
    /// The head as it came, for an answer that switches protocols.
    raw: Vec<u8>,
}

/// Read the head of an answer, or None if it is not one that can be passed on with certainty
/// about where it ends.
fn parse_answer(raw: Vec<u8>) -> Option<Answer> {
    let mut answer = read_answer(&raw)?;
    answer.raw = raw;
    Some(answer)
}

fn read_answer(raw: &[u8]) -> Option<Answer> {
    let line = raw.split(|byte| *byte == b'\n').next().unwrap_or(b"");
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let old = match line.get(..9)? {
        b"HTTP/1.1 " => false,
        b"HTTP/1.0 " => true,
        _ => return None,
    };
    let code = line.get(9..12)?;
    let reason = match line.get(12..)? {
        [] => &b""[..],
        [b' ', reason @ ..] => reason,
        _ => return None,
    };
    if !code.iter().all(u8::is_ascii_digit) || !is_one_line(reason) {
        return None;
    }
    let status = code.iter().fold(0u16, |sum, digit| sum * 10 + u16::from(digit - b'0'));
    let head = parse_head(raw);
    if status < 100 || head.irregular || head.headers.iter().any(|(name, value)| !is_token(name) || !is_one_line(value)) {
        return None;
    }
    let mut codings = values(&head, "transfer-encoding");
    let chunked = match codings.next() {
        None => false,
        // Anything else was applied to the body before it was chunked, or instead: it cannot be undone here.
        Some(coding) => {
            if codings.next().is_some() || !coding.eq_ignore_ascii_case(b"chunked") || old {
                return None;
            }
            true
        }
    };
    let mut length = None;
    for value in values(&head, "content-length") {
        if value.is_empty() || value.len() > 18 || !value.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let said = value.iter().fold(0u64, |sum, digit| sum * 10 + u64::from(digit - b'0'));
        if length.is_some_and(|other| other != said) {
            return None;
        }
        length = Some(said);
    }
    let says = |word: &[u8]| values(&head, "connection").flat_map(|value| value.split(|byte| *byte == b',')).any(|token| token.trim_ascii().eq_ignore_ascii_case(word));
    // Chunked and a length: the chunks are what is read (RFC 9112, 6.3), and nothing more is sent after it.
    let closing = says(b"close") || (old && !says(b"keep-alive")) || (chunked && length.is_some());
    let named = |name: &[u8], known: &str| name.eq_ignore_ascii_case(known.as_bytes());
    let headers = head
        .headers
        .iter()
        .filter(|(name, _)| !named(name, "content-length") && !HOP_BY_HOP.iter().any(|hop| named(name, hop)))
        .map(|(name, value)| (name.to_vec(), value.to_vec()))
        .collect();
    let reason = reason.to_vec();
    Some(Answer { status, reason, headers, length: if chunked { None } else { length }, chunked, closing, raw: Vec::new() })
}

/// Send a request and read the head of the answer to it, past any interim answer. `Err(true)`
/// when not a byte of an answer came back.
fn ask(upstream: &mut TcpStream, head: &[u8], body: &[u8], pending: &mut Vec<u8>) -> Result<Answer, bool> {
    let sent = if body.len() <= AT_ONCE {
        let mut whole = Vec::with_capacity(head.len() + body.len());
        whole.extend_from_slice(head);
        whole.extend_from_slice(body);
        upstream.write_all(&whole)
    } else {
        upstream.write_all(head).and_then(|()| upstream.write_all(body))
    };
    if sent.is_err() {
        return Err(true);
    }
    let mut silent = true;
    // `100 Continue` and its kind come before the answer, a few of them at most; `101` is one.
    for _ in 0..16 {
        let Some(length) = read_head(upstream, pending) else { return Err(silent && pending.is_empty()) };
        silent = false;
        let answer = parse_answer(pending.drain(..length).collect()).ok_or(false)?;
        if answer.status >= 200 || answer.status == 101 {
            return Ok(answer);
        }
    }
    Err(false)
}

/// How the body of an answer is delimited.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Extent {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

fn extent(answer: &Answer, head_only: bool) -> Extent {
    match (head_only || matches!(answer.status, 204 | 304) || answer.status < 200, answer.chunked, answer.length) {
        (true, _, _) => Extent::None,
        (false, true, _) => Extent::Chunked,
        (false, false, Some(length)) => Extent::Length(length),
        (false, false, None) => Extent::UntilClose,
    }
}

/// The first `most` bytes of an answer's body, taken out of its chunks. What was read stays in `pending`, to be passed on from
/// there. None if the application stopped before the end.
fn look_ahead(upstream: &mut TcpStream, pending: &mut Vec<u8>, extent: Extent, most: usize) -> Option<Vec<u8>> {
    match extent {
        Extent::None => Some(Vec::new()),
        Extent::Length(length) => {
            let wanted = usize::try_from(length).unwrap_or(usize::MAX).min(most);
            while pending.len() < wanted {
                more(upstream, pending).then_some(())?;
            }
            Some(pending[..wanted].to_vec())
        }
        Extent::UntilClose => {
            while pending.len() < most && more(upstream, pending) {}
            Some(pending[..pending.len().min(most)].to_vec())
        }
        Extent::Chunked => {
            let (mut framing, mut at, mut body) = (Chunks::new(), 0, Vec::new());
            while body.len() < most {
                match framing.step(&pending[at..]).ok()? {
                    Step::Framing(length) => at += length,
                    Step::Data(length) => {
                        body.extend_from_slice(&pending[at..at + length]);
                        at += length;
                    }
                    Step::End(_) => break,
                    Step::More => more(upstream, pending).then_some(())?,
                }
            }
            body.truncate(most);
            Some(body)
        }
    }
}

/// How passing an answer's body on ended.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Passed {
    Whole,
    /// The application stopped before the end, or what it sent could not be read.
    CutShort,
    /// The client is gone.
    Undelivered,
}

/// Append a piece of a body of unknown length: a chunk, or the bytes alone for a client that
/// knows no chunks.
fn piece(out: &mut Vec<u8>, data: &[u8], chunks: bool) {
    if chunks {
        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    } else {
        out.extend_from_slice(data);
    }
}

/// Pass on a body of `left` bytes. `out` holds what is to be sent before it.
fn pass_length(upstream: &mut TcpStream, pending: &mut Vec<u8>, client: &mut TcpStream, mut out: Vec<u8>, mut left: u64) -> Passed {
    let with_head = usize::try_from(left).unwrap_or(usize::MAX).min(pending.len());
    out.extend(pending.drain(..with_head));
    left -= with_head as u64;
    if client.write_all(&out).is_err() {
        return Passed::Undelivered;
    }
    out.clear();
    while left > 0 {
        out.resize(usize::try_from(left).unwrap_or(usize::MAX).min(AT_ONCE), 0);
        let count = upstream.read(&mut out).unwrap_or(0);
        if count == 0 {
            return Passed::CutShort;
        }
        if client.write_all(&out[..count]).is_err() {
            return Passed::Undelivered;
        }
        left -= count as u64;
    }
    Passed::Whole
}

/// Pass on a chunked body, taken out of its chunks and put into new ones (or sent as it is to
/// a client that knows no chunks): one for everything that arrived together.
fn pass_chunked(upstream: &mut TcpStream, pending: &mut Vec<u8>, client: &mut TcpStream, mut out: Vec<u8>, chunks: bool) -> Passed {
    let mut framing = Chunks::new();
    let mut at = 0;
    let mut arrived: Vec<u8> = Vec::new();
    loop {
        let step = framing.step(&pending[at..]);
        if let Ok(Step::Framing(length)) = step {
            at += length;
            continue;
        }
        if let Ok(Step::Data(length)) = step {
            arrived.extend_from_slice(&pending[at..at + length]);
            at += length;
            continue;
        }
        if !arrived.is_empty() {
            piece(&mut out, &arrived, chunks);
            arrived.clear();
        }
        let whole = matches!(step, Ok(Step::End(_)));
        if whole && chunks {
            out.extend_from_slice(b"0\r\n\r\n");
        }
        if !out.is_empty() && client.write_all(&out).is_err() {
            return Passed::Undelivered;
        }
        out.clear();
        match step {
            Ok(Step::End(length)) => {
                pending.drain(..at + length);
                return Passed::Whole;
            }
            Ok(_) => {
                pending.drain(..at);
                at = 0;
                if !more(upstream, pending) {
                    return Passed::CutShort;
                }
            }
            // The end is not said: the client sees that the answer is not whole.
            Err(Broken) => return Passed::CutShort,
        }
    }
}

/// Pass on a body that ends where the application closes the connection.
fn pass_until_close(upstream: &mut TcpStream, pending: &mut Vec<u8>, client: &mut TcpStream, mut out: Vec<u8>, chunks: bool) -> Passed {
    if !pending.is_empty() {
        piece(&mut out, pending, chunks);
        pending.clear();
    }
    let mut read = vec![0u8; AT_ONCE];
    loop {
        if !out.is_empty() && client.write_all(&out).is_err() {
            return Passed::Undelivered;
        }
        out.clear();
        match upstream.read(&mut read) {
            Ok(0) => {
                return if chunks && client.write_all(b"0\r\n\r\n").is_err() { Passed::Undelivered } else { Passed::Whole };
            }
            Ok(count) => piece(&mut out, &read[..count], chunks),
            Err(_) => return Passed::CutShort,
        }
    }
}

// ── answering ─────────────────────────────────────────────

/// `http.server`'s words for the statuses the proxy answers with by itself.
fn phrase(status: u64) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "",
    }
}

/// An answer of the proxy's own, as `GuardHandler._reply` sends it: the length of the body
/// always, the body itself unless the request was HEAD.
fn reply(status: u64, headers: &[(&str, &str)], connection: &str, body: &[u8], head_only: bool) -> Vec<u8> {
    let mut bytes = answer(&format!("{status} {}", phrase(status)), headers, connection, body);
    if head_only {
        bytes.truncate(bytes.len() - body.len());
    }
    bytes
}

const JSON: [(&str, &str); 1] = [("Content-Type", "application/json")];

/// Send a last answer and close. What the client is still sending is read and dropped for a
/// moment first: a connection closed on bytes nobody read is reset, and the answer is lost with it.
fn close_after(client: &mut TcpStream, last: &[u8]) {
    if client.write_all(last).is_err() || client.shutdown(Shutdown::Write).is_err() || client.set_read_timeout(Some(Duration::from_millis(500))).is_err() {
        return;
    }
    let until = Instant::now() + Duration::from_secs(2);
    let mut dropped = [0u8; 8192];
    let mut total = 0;
    while total < 1024 * 1024 && Instant::now() < until {
        match client.read(&mut dropped) {
            Ok(count) if count > 0 => total += count,
            _ => break,
        }
    }
}

/// Answer a request that is not read any further, and end its connection.
fn turn_away(client: &mut TcpStream, refusal: Refusal, head_only: bool) {
    let (status, body) = match refusal {
        Refusal::Bad(_) => (400, &br#"{"error": "bad request"}"#[..]),
        Refusal::Unreadable => (400, &br#"{"error": "request body unreadable"}"#[..]),
        Refusal::TooMany => (431, &br#"{"error": "request head too large"}"#[..]),
        Refusal::TooLarge => (413, &br#"{"error": "request body too large"}"#[..]),
        Refusal::Late => (408, &br#"{"error": "request timed out"}"#[..]),
    };
    close_after(client, &reply(status, &JSON, "Connection: close\r\n", body, head_only));
}

/// The body of a request, whole, at the pace a body has to come at (`Pace`). Larger than
/// `max(limit, MAX_CHUNKED)` it is refused, as in Python: more than is inspected may pass, to a
/// point. A client that waits to be told (`expected`) is told to send it, unless the length it
/// names is one that is refused: nobody is asked for a body that will not be read.
fn body_within(client: &mut TcpStream, buffer: &mut Vec<u8>, expected: bool, framing: Framing, limit: usize, (times, waits): (&Times, &mut Waits)) -> Result<Vec<u8>, Unread> {
    if let Framing::Length(length) = framing {
        if length > limit.max(MAX_CHUNKED) as u64 {
            return Err(Unread::Refused(Refusal::TooLarge));
        }
    }
    if expected {
        let _ = client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let mut pace = Pace::new(times, waits);
    match framing {
        Framing::Length(length) => {
            let length = length as usize;
            while buffer.len() < length {
                let arrived = buffer.len();
                pace.more(client, buffer, arrived)?;
            }
            let rest = buffer.split_off(length);
            Ok(std::mem::replace(buffer, rest))
        }
        Framing::Chunked => read_chunked(|buffer, arrived| pace.more(client, buffer, arrived), buffer, MAX_CHUNKED),
    }
}

/// A request that was read and judged, as it is sent on.
struct Sent<'a> {
    head: &'a Head<'a>,
    fields: &'a [(&'a [u8], Vec<u8>)],
    body: &'a [u8],
    peer: &'a str,
    /// `server.trust_forwarded_for`: a proxy stands in front, and what it says of the client is passed on.
    trusted: bool,
}

/// A request whose answer is read before it is passed on (`server.owners`).
struct Watch<'a> {
    owners: &'a Owners,
    event: &'a Event,
    /// The request was let through and nothing was found about it, so its answer teaches.
    ordinary: bool,
}

/// What became of a request that was let through.
struct Outcome {
    /// The status the application answered with, if it answered, and the length it gave its answer.
    status: Option<u16>,
    length: Option<u64>,
    /// The connection to the client may carry another request.
    lasting: bool,
    /// The application answered, and the answer was kept back.
    withheld: bool,
}

#[derive(Default)]
struct Counts {
    forwarded: AtomicU64,
    unreadable: AtomicU64,
    too_large: AtomicU64,
    timed_out: AtomicU64,
    upstream_failed: AtomicU64,
    upstream_reused: AtomicU64,
    tunnels: AtomicU64,
    faults: AtomicU64,
    withheld: AtomicU64,
}

struct Proxy {
    engine: Engine,
    world: Arc<Real>,
    target: Target,
    kept: Kept,
    tarpits: AtomicUsize,
    shadow: Shadow,
    waf: Option<crate::waf::Observer>,
    owners: Option<Owners>,
    /// When a failure of `owners` was last told, in seconds.
    failed: AtomicU64,
    counts: Counts,
    /// `TIMES`, except in tests, which cannot wait that long.
    times: Times,
}

pub fn proxy(options: Options) -> io::Result<()> {
    let target = Target::parse(&options.upstream).map_err(io::Error::other)?;
    let world = Arc::new(Real::new());
    // As `check` says it: what is missing, and how it is made.
    for (file, how) in [("immunity.db", "create the installation with: immunity init"), ("edge/policy.json", "write it with: immunity edge policy --write")] {
        if !options.home.join(file).is_file() {
            return Err(io::Error::other(format!("{} is not there; {how}", options.home.join(file).display())));
        }
    }
    let engine = Engine::open(&options.home, Arc::clone(&world) as Arc<dyn World>).map_err(io::Error::other)?;
    let listener = TcpListener::bind(&options.listen)?;
    let published = engine.published();
    let enforcement = match (&options.waf_approval, &options.waf_pin) {
        (Some(id), Some(pin)) if !published.config.observe => {
            Some(crate::waf::Enforcement::load(&options.home, id, pin, &options.upstream)?)
        }
        (Some(_), _) => return Err(io::Error::other("WAF enforcement requires a verified worker and enforcing site")),
        (None, _) => None,
    };
    let owners = match published.config.owners.as_str() {
        mode @ ("observe" | "enforce") => Some(Owners::open(&options.home, mode == "enforce", Arc::clone(&world) as Arc<dyn World>).map_err(io::Error::other)?),
        _ => None,
    };
    let waf = options.waf_pin.map(|pin| crate::waf::Observer::start(&options.home, pin, enforcement)).transpose()?;
    eprintln!(
        "immunity-edge: guarding http://{} on {}, home {}, {} rules ({} of them cannot be evaluated here)",
        target.netloc,
        listener.local_addr()?,
        options.home.display(),
        published.rules.len(),
        published.rules.iter().filter(|rule| rule.not_portable.is_some()).count(),
    );
    let proxy = Arc::new(Proxy {
        engine,
        world,
        target,
        kept: Kept { idle: Mutex::new(Vec::new()), most: options.idle_upstream },
        tarpits: AtomicUsize::new(0),
        shadow: Shadow::new(options.home.join("edge").join("shadow.jsonl"), options.shadow),
        waf,
        owners,
        failed: AtomicU64::new(0),
        counts: Counts::default(),
        times: TIMES,
    });
    if options.idle_upstream > 0 {
        let tidy = Arc::clone(&proxy);
        std::thread::Builder::new().name("kept".to_string()).spawn(move || loop {
            std::thread::sleep(KEPT_FOR);
            tidy.kept.forget();
        })?;
    }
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
        let proxy = Arc::clone(&proxy);
        let _ = std::thread::Builder::new().name("proxy".to_string()).stack_size(512 * 1024).spawn(move || {
            let _slot = slot;
            let _ = catch_unwind(AssertUnwindSafe(|| proxy.connection(stream)));
        });
    }
    Ok(())
}

impl Proxy {
    fn connection(&self, mut client: TcpStream) {
        if client.set_write_timeout(Some(WRITE)).is_err() {
            return;
        }
        let _ = client.set_nodelay(true);
        let address = client.peer_addr().map(|address| address.ip());
        let peer = address.as_ref().map_or_else(|_| "0.0.0.0".to_string(), IpAddr::to_string);
        let local = address.is_ok_and(|ip| match ip {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback()),
        });
        let mut buffer: Vec<u8> = Vec::with_capacity(8192);
        let mut raw_head: Vec<u8> = Vec::with_capacity(2048);
        let mut waits = Waits::default();
        loop {
            let head_len = match head_within(&mut client, &mut buffer, &self.times, &mut waits) {
                Arrived::Head(head_len) => head_len,
                // A connection on which nothing came, or nothing more, is just closed.
                Arrived::Nobody => return,
                // A head that is too long, or not whole within its time, or an empty line where a
                // request should begin.
                Arrived::Refused(refusal) => {
                    self.refuse(&mut client, refusal, false);
                    return;
                }
            };
            raw_head.clear();
            raw_head.extend(buffer.drain(..head_len));
            if !self.request(&mut client, &mut buffer, &mut waits, &raw_head, &peer, local) {
                return;
            }
        }
    }

    fn refuse(&self, client: &mut TcpStream, refusal: Refusal, head_only: bool) {
        let count = match refusal {
            Refusal::Bad(_) | Refusal::Unreadable | Refusal::TooMany => &self.counts.unreadable,
            Refusal::TooLarge => &self.counts.too_large,
            Refusal::Late => &self.counts.timed_out,
        };
        count.fetch_add(1, Ordering::Relaxed);
        turn_away(client, refusal, head_only);
    }

    /// One request, from its head to the end of its answer. False when the connection ends with it.
    fn request(&self, client: &mut TcpStream, buffer: &mut Vec<u8>, waits: &mut Waits, raw_head: &[u8], peer: &str, local: bool) -> bool {
        let head = parse_head(raw_head);
        let head_only = head.method == b"HEAD";
        let vetted = if one_line_end(raw_head) { vet(&head) } else { Err(Refusal::Bad("a line of the head that does not end in CR LF")) };
        let framing = match vetted {
            Ok(framing) => framing,
            Err(refusal) => {
                self.refuse(client, refusal, head_only);
                return false;
            }
        };
        let lasting = stays(&head);
        let connection = connection_line(&head);
        if local && head.method == b"GET" && head.path == STATUS && framing == Framing::Length(0) {
            return client.write_all(&reply(200, &JSON, connection, self.report().as_bytes(), false)).is_ok() && lasting;
        }
        if !forwardable(&head) {
            self.refuse(client, Refusal::Bad("a target that is neither a path nor * for OPTIONS"), head_only);
            return false;
        }
        let published = self.engine.published();
        let limit = published.config.max_inspect_bytes;
        let read = body_within(client, buffer, waits_for_continue(&head), framing, limit, (&self.times, waits));
        let body = match read {
            Ok(body) => body,
            Err(Unread::Closed) => {
                self.refuse(client, Refusal::Unreadable, head_only);
                return false;
            }
            Err(Unread::Refused(refusal)) => {
                self.refuse(client, refusal, head_only);
                return false;
            }
        };

        let fields = fields(&head);
        let trusted = published.config.trust_forwarded_for;
        let request = Original {
            method: latin1(head.method),
            target: latin1(head.path),
            ip: sender(&fields, peer, trusted, published.config.forwarded_hops),
            headers: fields.iter().map(|(name, value)| (latin1(name), latin1(value))).collect(),
            rate: None,
        };
        drop(published);
        let judged = catch_unwind(AssertUnwindSafe(|| self.judge(&request, &body[..body.len().min(limit)], body.is_empty())));
        if judged.is_err() {
            // As the Python proxy does when the guard itself fails: the request is forwarded, and
            // the failure is counted. An outage of the guard must not become one of the service.
            self.counts.faults.fetch_add(1, Ordering::Relaxed);
        }
        let judged = judged.ok();
        let reference = judged.as_ref().map(|(_, e)| e.id.as_str()).unwrap_or_default();
        let waf_status = self.waf.as_ref().and_then(|observer| {
            let verdict = judged.as_ref().filter(|(d, _)| !d.shed)
                .map(|(d, _)| matches!(d.action.as_str(), "deny" | "decoy"));
            observer.note(&request, &body, head.version, verdict, limit, reference)
        });
        if let Some((decision, event)) = judged.as_ref().filter(|(decision, _)| decision.enforced) {
            if decision.delay_ms > 0 && self.tarpits.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| (held < MAX_TARPITS).then_some(held + 1)).is_ok() {
                std::thread::sleep(Duration::from_millis(decision.delay_ms.clamp(0, 5000) as u64));
                self.tarpits.fetch_sub(1, Ordering::AcqRel);
            }
            if let Some(bait) = decision.decoy.as_ref().filter(|_| decision.action == "decoy") {
                let headers: Vec<(&str, &str)> = match bait.get("headers").and_then(Value::as_object) {
                    Some(headers) => headers.iter().filter_map(|(name, value)| Some((name.as_str(), value.as_str()?))).collect(),
                    None => Vec::new(),
                };
                let status = bait.get("status").and_then(Value::as_u64).filter(|status| (200..600).contains(status)).unwrap_or(200);
                let body = bait.get("body").and_then(Value::as_str).unwrap_or("");
                return client.write_all(&reply(status, &headers, connection, body.as_bytes(), head_only)).is_ok() && lasting;
            }
            if decision.blocked() {
                let reference: String = event.id.chars().take(12).collect();
                let body = format!(r#"{{"error": "request blocked", "reference": "{reference}"}}"#);
                return client.write_all(&reply(403, &JSON, connection, body.as_bytes(), head_only)).is_ok() && lasting;
            }
        }

        if let Some(status) = waf_status.filter(|_| !self.engine.published().config.observe) {
            self.engine.not_forwarded(reference);
            let error = if status == 403 { "request blocked" } else { "inspection unavailable" };
            let body = serde_json::json!({"error":error,"reference":reference.chars().take(12).collect::<String>()}).to_string();
            return client.write_all(&reply(status, &JSON, connection, body.as_bytes(), head_only)).is_ok() && lasting;
        }

        // An application that knows no WebSocket answers a handshake like any other request, so this is for both.
        let watch = self.owners.as_ref().zip(judged.as_ref().filter(|(decision, _)| !decision.shed)).map(|(owners, (decision, event))| Watch {
            owners,
            event,
            ordinary: decision.action == "allow" && decision.reasons.is_empty() && decision.observed.is_empty(),
        });
        // An answer in another coding, or a piece of one, could not be read.
        let plain: Vec<(&[u8], Vec<u8>)> = if watch.is_some() {
            let apart = |name: &[u8]| ["accept-encoding", "range", "if-range"].iter().any(|known| name.eq_ignore_ascii_case(known.as_bytes()));
            fields.iter().filter(|(name, _)| !apart(name)).cloned().chain([(&b"Accept-Encoding"[..], b"identity".to_vec())]).collect()
        } else {
            Vec::new()
        };
        let sent = Sent { head: &head, fields: if watch.is_some() { &plain } else { &fields }, body: &body, peer, trusted };
        let stopped = watch.as_ref().and_then(|watch| self.guarded(|| watch.owners.entry(watch.event, &|target| self.question(&sent, target))).flatten());
        let stopped = stopped.map(|why| Crossing { why, kind: "role", title: "somebody else's rights", answer: 0 });
        if let (Some(watch), Some(found)) = (watch.as_ref().filter(|watch| watch.owners.enforces), &stopped) {
            self.crossed(watch, found, false);
            self.engine.not_forwarded(&watch.event.id);
            return self.withhold(client, &head, &watch.event.id).is_ok() && lasting;
        }
        let outcome = if switches(&head) { self.tunnel(client, buffer, &sent, watch.as_ref()) } else { self.forward(client, &sent, watch.as_ref()) };
        if let (Some(watch), Some(found), Some(200..=299)) = (&watch, &stopped, outcome.status) {
            self.crossed(watch, found, true);
        }
        if outcome.withheld {
            self.engine.not_forwarded(reference);
            return outcome.lasting;
        }
        if let (Some(watch), Some(200)) = (watch.as_ref().filter(|watch| watch.ordinary), outcome.status) {
            // The client has its answer, and nobody waits for this.
            let _ = catch_unwind(AssertUnwindSafe(|| watch.owners.study(watch.event, &|target| self.question(&sent, target))));
        }
        if let (Some(status), Some((decision, event))) = (outcome.status, &judged) {
            if !decision.shed {
                self.engine.feedback(&event.id, Some(status), None, outcome.length);
            }
        }
        outcome.lasting
    }

    fn judge(&self, request: &Original, inspected: &[u8], bodiless: bool) -> (Decision, Event) {
        let read = reader::http_view(&request.method, &request.target, &request.headers, inspected, &request.ip);
        let event = Event::new(self.world.uuid_hex(), read.principals, read.view).beside(read.respelled, read.more);
        let decision = self.engine.evaluate(&event);
        // Only a request without a body is written down for the Python engine to read again
        // (`edge.verify`): a body is written nowhere but in the store.
        if bodiless && !decision.shed {
            self.shadow.note(&self.engine, self.world.now(), request, &event.view);
        }
        (decision, event)
    }

    /// Something `owners` does. When it fails the request goes on, as everywhere in the request path, and the operator is told.
    fn guarded<T>(&self, work: impl FnOnce() -> crate::store::Outcome<T>) -> Option<T> {
        let what = match catch_unwind(AssertUnwindSafe(work)) {
            Ok(Ok(done)) => return Some(done),
            Ok(Err(fault)) => fault.0,
            Err(_) => "panic".to_string(),
        };
        self.counts.faults.fetch_add(1, Ordering::Relaxed);
        let (now, last) = (self.world.now() as u64, self.failed.load(Ordering::Relaxed));
        if now >= last + 60 && self.failed.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            self.engine.alert("guard-failure", vec![("where", Json::text("owners")), ("error", Json::Str(what))]);
        }
        None
    }

    /// `Owners._report`.
    fn crossed(&self, watch: &Watch, found: &Crossing, passed: bool) {
        watch.owners.note(watch.event, found, passed);
        self.engine.alert("owner-crossing", vec![
            ("page", Json::text(watch.event.view.get("route").and_then(Value::as_str).unwrap_or(""))),
            ("why", Json::text(&found.why)),
            ("withheld", Json::Bool(watch.owners.enforces)),
            ("principal", Json::text(watch.event.principals.first().map_or("", String::as_str))),
        ]);
    }

    fn withhold(&self, client: &mut TcpStream, head: &Head, id: &str) -> io::Result<()> {
        self.counts.withheld.fetch_add(1, Ordering::Relaxed);
        let reference: String = id.chars().take(12).collect();
        let body = format!(r#"{{"error": "request blocked", "reference": "{reference}"}}"#);
        client.write_all(&reply(403, &JSON, connection_line(head), body.as_bytes(), head.method == b"HEAD"))
    }

    /// `_ask`: one question to the application in the client's name, to learn who the client is there. Nobody else sees the answer.
    fn question(&self, sent: &Sent, target: &str) -> Option<String> {
        if !owners::askable(target) {
            return None;
        }
        let head = Head { method: b"GET", path: target.as_bytes(), version: b"HTTP/1.1", headers: Vec::new(), irregular: false };
        let about_body = |name: &[u8]| name.eq_ignore_ascii_case(b"content-type") || name.eq_ignore_ascii_case(b"content-length") || name.get(..3).is_some_and(|start| start.eq_ignore_ascii_case(b"if-"));
        let fields: Vec<(&[u8], Vec<u8>)> = sent.fields.iter().filter(|(name, _)| !about_body(name)).cloned().collect();
        let request = upstream_request(&head, &fields, 0, sent.peer, &self.target.netloc, sent.trusted, Some(b""));
        let mut upstream = self.target.connect().ok()?;
        let mut pending = Vec::new();
        let answer = ask(&mut upstream, &request, b"", &mut pending).ok().filter(|answer| answer.status == 200)?;
        let body = look_ahead(&mut upstream, &mut pending, extent(&answer, false), owners::MOST)?;
        Some(String::from_utf8_lossy(&body).into_owned())
    }

    /// `_forward`: the request to the application, its answer to the client.
    fn forward(&self, client: &mut TcpStream, sent: &Sent, watch: Option<&Watch>) -> Outcome {
        let (head, body) = (sent.head, sent.body);
        // Where no connection is kept, the application is told, so that it does not keep one either.
        let request = upstream_request(head, sent.fields, body.len(), sent.peer, &self.target.netloc, sent.trusted, (self.kept.most == 0).then_some(b""));
        // A connection that was kept may have been closed by the application since. A request
        // that changes nothing is then sent again on a new one; another is not, because nobody
        // can say that it was not received.
        let repeatable = matches!(head.method, b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE");
        let mut kept = self.kept.take();
        loop {
            let reused = kept.is_some();
            let Some(mut upstream) = kept.take().or_else(|| self.target.connect().ok()) else { return self.unavailable(client, head) };
            let mut pending = Vec::new();
            match ask(&mut upstream, &request, body, &mut pending) {
                Ok(answer) => {
                    self.counts.forwarded.fetch_add(1, Ordering::Relaxed);
                    if reused {
                        self.counts.upstream_reused.fetch_add(1, Ordering::Relaxed);
                    }
                    return self.pass(client, sent, upstream, pending, answer, true, watch);
                }
                Err(true) if reused && repeatable => {}
                Err(_) => return self.unavailable(client, head),
            }
        }
    }

    fn unavailable(&self, client: &mut TcpStream, head: &Head) -> Outcome {
        self.counts.upstream_failed.fetch_add(1, Ordering::Relaxed);
        let sent = client.write_all(&reply(502, &JSON, connection_line(head), br#"{"error": "upstream unavailable"}"#, head.method == b"HEAD"));
        Outcome { status: None, length: None, lasting: sent.is_ok() && stays(head), withheld: false }
    }

    /// Pass the application's answer on to the client: the status, the headers without the
    /// hop-by-hop ones, the body by its length, or in chunks where the application gave none.
    #[allow(clippy::too_many_arguments)]
    fn pass(&self, client: &mut TcpStream, sent: &Sent, mut upstream: TcpStream, mut pending: Vec<u8>, answer: Answer, reusable: bool, watch: Option<&Watch>) -> Outcome {
        let head = sent.head;
        let chunks = head.version == b"HTTP/1.1";
        let extent = extent(&answer, head.method == b"HEAD");
        if let Some(watch) = watch {
            if matches!(answer.status, 401 | 403) && watch.ordinary {
                watch.owners.turned_away(watch.event);
            }
            let kind = answer.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case(b"content-type")).map(|(_, value)| latin1(value)).collect::<Vec<_>>().join(", ");
            if answer.status == 200 && head.method != b"HEAD" && owners::is_json(&kind) {
                // It is read before any of it is passed on, and stays in `pending` for that.
                let Some(ahead) = look_ahead(&mut upstream, &mut pending, extent, owners::MOST + 1) else { return self.unavailable(client, head) };
                let found = if ahead.len() > owners::MOST {
                    None
                } else {
                    let target = latin1(head.path);
                    self.guarded(|| watch.owners.judge(watch.event, &target, watch.ordinary, &ahead, &|target| self.question(sent, target))).flatten()
                };
                if let Some(found) = found {
                    self.crossed(watch, &found, true);
                    if watch.owners.enforces {
                        let told = self.withhold(client, head, &watch.event.id);
                        return Outcome { status: Some(403), length: None, lasting: told.is_ok() && stays(head), withheld: true };
                    }
                }
            }
        }
        // A body without a length ends, for a client that knows no chunks, where the connection does.
        let lasting = stays(head) && answer.status != 101 && (chunks || !matches!(extent, Extent::Chunked | Extent::UntilClose));
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(format!("HTTP/1.1 {} ", answer.status).as_bytes());
        out.extend_from_slice(&answer.reason);
        out.extend_from_slice(b"\r\n");
        for (name, value) in &answer.headers {
            header_line(&mut out, name, value);
        }
        match extent {
            // The length the application named, which describes what a GET would have got.
            Extent::None => {
                if let Some(length) = answer.length {
                    header_line(&mut out, b"Content-Length", length.to_string().as_bytes());
                }
            }
            Extent::Length(length) => header_line(&mut out, b"Content-Length", length.to_string().as_bytes()),
            Extent::Chunked | Extent::UntilClose => {
                if chunks {
                    header_line(&mut out, b"Transfer-Encoding", b"chunked");
                }
            }
        }
        out.extend_from_slice(match (lasting, chunks) {
            (false, _) => &b"Connection: close\r\n"[..],
            (true, false) => b"Connection: keep-alive\r\n",
            (true, true) => b"",
        });
        out.extend_from_slice(b"\r\n");
        let passed = match extent {
            Extent::None => {
                if client.write_all(&out).is_ok() {
                    Passed::Whole
                } else {
                    Passed::Undelivered
                }
            }
            Extent::Length(length) => pass_length(&mut upstream, &mut pending, client, out, length),
            Extent::Chunked => pass_chunked(&mut upstream, &mut pending, client, out, chunks),
            Extent::UntilClose => pass_until_close(&mut upstream, &mut pending, client, out, chunks),
        };
        if passed == Passed::CutShort {
            self.counts.upstream_failed.fetch_add(1, Ordering::Relaxed);
        }
        // Kept for the next request only when this answer ended where it said it would, and
        // nothing came after it.
        if reusable && passed == Passed::Whole && !answer.closing && extent != Extent::UntilClose && answer.status != 101 && pending.is_empty() {
            self.kept.give(upstream);
        }
        let length = answer.length.filter(|_| !answer.chunked);
        Outcome { status: Some(answer.status), length, lasting: lasting && passed == Passed::Whole, withheld: false }
    }

    /// `_tunnel`: a WebSocket handshake that was allowed is sent on, and once the application
    /// has switched (`101`) bytes pass both ways as they come. An application that answers
    /// anything else has not switched: that is an answer like any other, and the next request on
    /// the connection is read and judged like any other.
    fn tunnel(&self, client: &mut TcpStream, buffer: &mut Vec<u8>, sent: &Sent, watch: Option<&Watch>) -> Outcome {
        let (head, body) = (sent.head, sent.body);
        let request = upstream_request(head, sent.fields, body.len(), sent.peer, &self.target.netloc, sent.trusted, Some(b"websocket"));
        let Ok(mut upstream) = self.target.connect() else { return self.unavailable(client, head) };
        let mut pending = Vec::new();
        let Ok(answer) = ask(&mut upstream, &request, body, &mut pending) else { return self.unavailable(client, head) };
        if answer.status != 101 {
            self.counts.forwarded.fetch_add(1, Ordering::Relaxed);
            return self.pass(client, sent, upstream, pending, answer, false, watch);
        }
        self.counts.tunnels.fetch_add(1, Ordering::Relaxed);
        let mut first = answer.raw;
        first.append(&mut pending);
        // What the client sent behind its handshake belongs to the protocol it switched to.
        let through = client.write_all(&first).is_ok() && upstream.write_all(buffer).is_ok();
        buffer.clear();
        if through && client.set_write_timeout(Some(ANSWER)).is_ok() {
            splice(client, &upstream);
        }
        // No outcome is reported for a handshake, as in Python.
        Outcome { status: None, length: None, lasting: false, withheld: false }
    }

    /// The counters, for `GET immunity:edge`.
    fn report(&self) -> String {
        let counters = self.engine.counters();
        let published = self.engine.published();
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        json!({
            "judged": counters.judged,
            "refused": counters.refused,
            "refused_from_memory": counters.refused_from_memory,
            "not_judged": counters.not_judged,
            "not_recorded": counters.not_recorded,
            "failed": counters.failed,
            "rules": published.rules.len(),
            "rules_not_portable": published.rules.iter().filter(|rule| rule.not_portable.is_some()).count(),
            "unreadable": count(&self.counts.unreadable),
            "too_large": count(&self.counts.too_large),
            "timed_out": count(&self.counts.timed_out),
            "faults": count(&self.counts.faults),
            "forwarded": count(&self.counts.forwarded),
            "upstream_failed": count(&self.counts.upstream_failed),
            "upstream_reused": count(&self.counts.upstream_reused),
            "tunnels": count(&self.counts.tunnels),
            "withheld": count(&self.counts.withheld),
            "shadow_lines": self.shadow.written.load(Ordering::Relaxed),
        })
        .to_string()
    }
}

/// Bytes both ways until one side ends or nothing has moved for `TUNNEL_IDLE`.
fn splice(client: &TcpStream, upstream: &TcpStream) {
    let started = Instant::now();
    let moved = AtomicU64::new(0);
    let one_way = |from: &TcpStream, to: &TcpStream| {
        let (mut from, mut to) = (from, to);
        let mut bytes = vec![0u8; 16 * 1024];
        let _ = from.set_read_timeout(Some(TUNNEL_LOOK));
        loop {
            match from.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => {
                    if to.write_all(&bytes[..count]).is_err() {
                        break;
                    }
                    moved.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    let quiet_for = (started.elapsed().as_millis() as u64).saturating_sub(moved.load(Ordering::Relaxed));
                    if quiet_for >= TUNNEL_IDLE.as_millis() as u64 {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        // The other direction ends with this one.
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    };
    std::thread::scope(|scope| {
        let there = std::thread::Builder::new().name("tunnel".to_string()).stack_size(128 * 1024).spawn_scoped(scope, || one_way(client, upstream));
        if there.is_ok() {
            one_way(upstream, client);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_timer_wakeup_keeps_the_original_deadline() {
        let mut waits = Vec::new();
        let outcome = until_timeout(Duration::from_secs(10), |left| {
            waits.push(left);
            if waits.len() == 1 {
                std::thread::sleep(Duration::from_millis(2));
                Came::Nothing
            } else {
                Came::Bytes
            }
        });
        assert!(matches!(outcome, Came::Bytes));
        assert_eq!(waits.len(), 2);
        assert!(waits[1] < waits[0]);
        assert!(matches!(until_timeout(Duration::ZERO, |_| panic!("expired")), Came::Nothing));
    }

    fn vetted(text: &str) -> Result<Framing, Refusal> {
        vet(&parse_head(text.as_bytes()))
    }

    fn bad(text: &str) -> bool {
        matches!(vetted(text), Err(Refusal::Bad(_)))
    }

    #[test]
    fn requests_every_reader_takes_apart_alike() {
        assert_eq!(vetted("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), Ok(Framing::Length(0)));
        assert_eq!(vetted("GET / HTTP/1.0\r\n\r\n"), Ok(Framing::Length(0)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\nContent-Length: 12\r\n\r\n"), Ok(Framing::Length(12)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\ncontent-length:  0012 \t\r\n\r\n"), Ok(Framing::Length(12)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\nContent-Length: 0\r\n\r\n"), Ok(Framing::Length(0)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\nContent-Length: 99999999999999999999999999\r\n\r\n"), Ok(Framing::Length(u64::MAX)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\nContent-Length: 000000000000000000000000007\r\n\r\n"), Ok(Framing::Length(7)));
        assert_eq!(vetted("POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), Ok(Framing::Chunked));
        assert_eq!(vetted("POST /x HTTP/1.1\r\ntransfer-encoding:\tChunked \r\n\r\n"), Ok(Framing::Chunked));
        assert_eq!(vetted("PROPFIND /x HTTP/1.1\r\nHost: a\r\nX-Odd: caf\u{e9}\ttab\r\n\r\n"), Ok(Framing::Length(0)));
    }

    #[test]
    fn requests_two_readers_could_take_apart_differently() {
        // Both a length and chunks; lengths that are more than one, or not digits.
        assert_eq!(vetted("POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"), Err(Refusal::Bad("both Content-Length and Transfer-Encoding")));
        assert!(bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"));
        assert_eq!(vetted("POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n"), Err(Refusal::Bad("more than one Content-Length")));
        assert!(bad("POST / HTTP/1.1\r\nContent-Length: 4\r\ncontent-length: 5\r\n\r\n"));
        for length in ["", "+4", "-4", "4, 4", "0x4", "4 4", "4.0", "1_0", "four", "\u{665}", "4;"] {
            assert_eq!(vetted(&format!("POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n")), Err(Refusal::Bad("a Content-Length that is not digits")), "{length:?}");
        }
        // A coding that is not exactly chunked.
        for coding in ["", "gzip", "gzip, chunked", "chunked, identity", "chunked, chunked", "xchunked", "chunkedx", "chunked;q=1", "identity", "\"chunked\"", "chun ked"] {
            assert_eq!(vetted(&format!("POST / HTTP/1.1\r\nTransfer-Encoding: {coding}\r\n\r\n")), Err(Refusal::Bad("a Transfer-Encoding that is not exactly chunked")), "{coding:?}");
        }
        assert!(bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"));
        assert!(bad("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n"));
        assert_eq!(vetted("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"), Err(Refusal::Bad("Transfer-Encoding in HTTP/1.0")));
        // Header lines: no colon, a continuation, a name that is no token, a line inside a value.
        assert_eq!(vetted("GET / HTTP/1.1\r\nHost a\r\n\r\n"), Err(Refusal::Bad("a header line without a colon, or one that continues the line before")));
        assert!(bad("GET / HTTP/1.1\r\nX-A: b\r\n c\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\nX-A: b\r\n\tTransfer-Encoding: chunked\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\n Host: a\r\n\r\n"));
        assert_eq!(vetted("POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n"), Err(Refusal::Bad("a header name that is not a token")));
        assert!(bad("POST / HTTP/1.1\r\nContent-Length\t: 4\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\n: b\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\nX(A): b\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\nX\u{e9}: b\r\n\r\n"));
        assert_eq!(vetted("GET / HTTP/1.1\r\nX-A: b\rTransfer-Encoding: chunked\r\n\r\n"), Err(Refusal::Bad("a control character in a header value")));
        assert!(bad("GET / HTTP/1.1\r\nX-A: b\r\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\nX-A: b\0c\r\n\r\n"));
        assert!(bad("GET / HTTP/1.1\r\nX-A: b\u{b}c\r\n\r\n"));
        assert_eq!(vetted("GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"), Err(Refusal::Bad("more than one Host")));
        assert_eq!(vetted("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\ncontent-type: text/plain\r\n\r\n"), Err(Refusal::Bad("more than one Content-Type")));
        // The request line and the version.
        for line in ["GET /", "GET  / HTTP/1.1", "GET / HTTP/1.1 ", " GET / HTTP/1.1", "GET /a b HTTP/1.1", "GET /\tHTTP/1.1", "GET /caf\u{e9} HTTP/1.1", "GET /\u{7f} HTTP/1.1", "", "GET"] {
            assert_eq!(vetted(&format!("{line}\r\n\r\n")), Err(Refusal::Bad("a request line that is not three words of visible ASCII")), "{line:?}");
        }
        for version in ["HTTP/0.9", "HTTP/1.2", "HTTP/2.0", "HTTP/2", "http/1.1", "HTTP/1.10", "HTTP/01.1", "HTTPS/1.1", "1.1"] {
            assert_eq!(vetted(&format!("GET / {version}\r\n\r\n")), Err(Refusal::Bad("a version other than HTTP/1.0 and HTTP/1.1")), "{version:?}");
        }
        assert_eq!(vetted("G(ET / HTTP/1.1\r\n\r\n"), Err(Refusal::Bad("a method that is not a token")));
        // Too many lines is not a matter of reading.
        let many = format!("GET / HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(MAX_HEADERS + 1));
        assert_eq!(vetted(&many), Err(Refusal::TooMany));
        let few = format!("GET / HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(MAX_HEADERS));
        assert_eq!(vetted(&few), Ok(Framing::Length(0)));
    }

    #[test]
    fn lines_of_a_head_end_in_cr_lf() {
        assert!(one_line_end(b"GET / HTTP/1.1\r\nHost: a\r\nX-A: b\r\n\r\n"));
        assert!(one_line_end(b"GET / HTTP/1.1\r\n\r\n"));
        // One header to a reader that takes only CR LF for a line end, two to one that takes LF.
        for head in [&b"GET / HTTP/1.1\r\nX-A: 1\nX-B: 2\r\n\r\n"[..], b"GET / HTTP/1.1\nHost: a\n\n", b"GET / HTTP/1.1\nHost: a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\r\n\n", b"\nGET / HTTP/1.1\r\n\r\n", b"\n"] {
            assert!(!one_line_end(head), "{:?}", String::from_utf8_lossy(head));
        }
    }

    #[test]
    fn which_connections_stay() {
        let after = |lines: &str, version: &str| {
            let raw = format!("GET / {version}\r\n{lines}\r\n");
            let head = parse_head(raw.as_bytes());
            (stays(&head), connection_line(&head))
        };
        assert_eq!(after("", "HTTP/1.1"), (true, ""));
        assert_eq!(after("Connection: keep-alive\r\n", "HTTP/1.1"), (true, ""));
        assert_eq!(after("Connection: Close\r\n", "HTTP/1.1"), (false, "Connection: close\r\n"));
        assert_eq!(after("Connection: te ,\tclose \r\n", "HTTP/1.1"), (false, "Connection: close\r\n"));
        assert_eq!(after("", "HTTP/1.0"), (false, "Connection: close\r\n"));
        assert_eq!(after("Connection: Keep-Alive\r\n", "HTTP/1.0"), (true, "Connection: keep-alive\r\n"));
        // Every line of it counts, not the first alone.
        assert_eq!(after("Connection: keep-alive\r\nConnection: close\r\n", "HTTP/1.1"), (false, "Connection: close\r\n"));
        assert_eq!(after("Connection: x\r\nconnection: keep-alive\r\n", "HTTP/1.0"), (true, "Connection: keep-alive\r\n"));
        assert_eq!(after("Connection: keep-alive\r\nConnection: close\r\n", "HTTP/1.0"), (false, "Connection: close\r\n"));
    }

    #[test]
    fn targets_that_name_something_of_the_application() {
        let goes = |line: &str| forwardable(&parse_head(format!("{line}\r\n\r\n").as_bytes()));
        assert!(goes("GET / HTTP/1.1") && goes("GET //a//b?c%23d HTTP/1.1") && goes("OPTIONS * HTTP/1.1") && goes("CONNECT /x HTTP/1.1"));
        let others = ["GET //a//b?c#d HTTP/1.1", "GET * HTTP/1.1", "GET http://other.test/admin HTTP/1.1", "GET ws://x/admin HTTP/1.1", "CONNECT db:5432 HTTP/1.1", "GET admin HTTP/1.1"];
        for line in others.into_iter().chain(["GET immunity:edge HTTP/1.1", "GET ?a=1 HTTP/1.1"]) {
            assert!(!goes(line), "{line}");
        }
    }

    /// A reader that gives what it holds a few bytes at a time.
    struct Slowly<'a>(&'a [u8], usize);

    impl Read for Slowly<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            let count = self.1.min(self.0.len()).min(into.len());
            into[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }

    fn unchunked(sent: &[u8], at_a_time: usize, most: usize) -> Result<(Vec<u8>, Vec<u8>), Unread> {
        let (mut buffer, mut source) = (Vec::new(), Slowly(sent, at_a_time));
        let body = read_chunked(|buffer, _| if more(&mut source, buffer) { Ok(()) } else { Err(Unread::Closed) }, &mut buffer, most)?;
        Ok((body, buffer))
    }

    #[test]
    fn chunks_as_they_are_written() {
        let sent = b"5\r\nhello\r\n1;name=value\r\n \r\n00A; x\t=\"y\"\r\n0123456789\r\n0\r\nX-After: 1\r\n\r\nGET /next";
        for at_a_time in [1, 2, 3, 7, 1000] {
            let (body, rest) = unchunked(sent, at_a_time, 1000).unwrap();
            assert_eq!(body, b"hello 0123456789", "{at_a_time}");
            // What follows the body is the next request's: all of it that was read, and nothing of the body.
            assert!(b"GET /next".starts_with(&rest), "{at_a_time}: {rest:?}");
        }
        assert_eq!(unchunked(b"0\r\n\r\n", 1, 0).unwrap(), (Vec::new(), Vec::new()));
        assert_eq!(unchunked(b"000\r\n\r\nrest", 100, 10).unwrap(), (Vec::new(), b"rest".to_vec()));
        // Exactly as much as is let in, and one byte more.
        assert_eq!(unchunked(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 4, 5).unwrap().0, b"abcde");
        assert_eq!(unchunked(b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", 4, 5), Err(Unread::Refused(Refusal::TooLarge)));
        // Refused by the size it names, before its bytes are there.
        assert_eq!(unchunked(b"FFFFFFFFFFFFFFFF\r\n", 100, 5), Err(Unread::Refused(Refusal::TooLarge)));
        assert_eq!(unchunked(b"800001\r\n", 100, MAX_CHUNKED), Err(Unread::Refused(Refusal::TooLarge)));
        // A body that stops.
        for cut in [&b""[..], b"5", b"5\r\n", b"5\r\nhel", b"5\r\nhello", b"5\r\nhello\r", b"5\r\nhello\r\n", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r\n0\r\nX: y\r\n"] {
            assert_eq!(unchunked(cut, 2, 100), Err(Unread::Closed), "{cut:?}");
        }
    }

    #[test]
    fn chunks_written_any_other_way() {
        let broken = Err(Unread::Refused(Refusal::Unreadable));
        let cases: [&[u8]; 26] = [
            b"5\nhello\r\n0\r\n\r\n",           // a line that ends without CR
            b"5\r\nhello\n0\r\n\r\n",
            b"5\r\nhello\r\n0\n\r\n",
            b"5\r\nhello\r\n0\r\n\n",
            b"\r\n",                             // no size
            b";a\r\n\r\n",
            b"0x5\r\nhello\r\n0\r\n\r\n",       // sizes Python's int(text, 16) reads
            b"+5\r\nhello\r\n0\r\n\r\n",
            b"-0\r\n\r\n",
            b" 5\r\nhello\r\n0\r\n\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"5 ;a\r\nhello\r\n0\r\n\r\n",       // a blank before the extension
            b"5\t;a\r\nhello\r\n0\r\n\r\n",
            b"1_0\r\n0123456789abcdef\r\n0\r\n\r\n",
            b"5g\r\nhello\r\n0\r\n\r\n",
            b"5 5\r\nhello\r\n0\r\n\r\n",
            b"11111111111111111\r\n",            // more digits than a size has
            b"5\r\nhelloXX\r\n0\r\n\r\n",       // more bytes than the size says
            b"5\r\nhell\r\n0\r\n\r\n",          // fewer
            b"5\r\nhello0\r\n\r\n",
            b"5;a\rb\r\nhello\r\n0\r\n\r\n",    // a line inside a line
            b"5;\0\r\nhello\r\n0\r\n\r\n",
            b"0\r\nX: a\rb\r\n\r\n",
            b"0\r\nX: y\n\r\n",
            b"5\r\nhello\r\r\n0\r\n\r\n",
            b"5\r\r\nhello\r\n0\r\n\r\n",
        ];
        for sent in cases {
            for at_a_time in [1, 3, 1000] {
                assert_eq!(unchunked(sent, at_a_time, 1000), broken, "{:?}", String::from_utf8_lossy(sent));
            }
        }
        // A size line as long as one may be with its line end, and one byte longer.
        let sized = |extension: usize| [b"5;".to_vec(), vec![b'a'; extension], b"\r\nhello\r\n0\r\n\r\n".to_vec()].concat();
        assert_eq!(unchunked(&sized(MAX_CHUNK_LINE - 4), 50, 1000).unwrap().0, b"hello");
        assert_eq!(unchunked(&sized(MAX_CHUNK_LINE - 3), 50, 1000), broken);
        // After the last chunk: a hundred lines and no more, each as long as a line may be and no longer.
        let after = |lines: usize| [b"0\r\n".to_vec(), b"X: y\r\n".repeat(lines), b"\r\nrest".to_vec()].concat();
        assert_eq!(unchunked(&after(MAX_HEADERS), 500, 1000).unwrap(), (Vec::new(), b"rest".to_vec()));
        assert_eq!(unchunked(&after(MAX_HEADERS + 1), 500, 1000), broken);
        let after = |length: usize| [b"0\r\nX: ".to_vec(), vec![b'y'; length - 5], b"\r\n\r\n".to_vec()].concat();
        assert_eq!(unchunked(&after(MAX_TRAILER_LINE), 5000, 1000).unwrap(), (Vec::new(), Vec::new()));
        assert_eq!(unchunked(&after(MAX_TRAILER_LINE + 1), 5000, 1000), broken);
    }

    fn written(request: &str, body_length: usize, trusted: bool, ends: Option<&[u8]>) -> String {
        let head = parse_head(request.as_bytes());
        assert!(one_line_end(request.as_bytes()) && vet(&head).is_ok(), "{request}");
        String::from_utf8(upstream_request(&head, &fields(&head), body_length, "192.0.2.9", "app.internal:8000", trusted, ends)).unwrap()
    }

    #[test]
    fn the_head_the_application_gets_is_written_anew() {
        // A chunked upload arrives with a length; what only concerns this hop does not arrive; a
        // value arrives without the blanks around it.
        let sent = "POST /a//b?c=%20d HTTP/1.1\r\nhost: shop.test\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive, X-Gone\r\nKeep-Alive: 5\r\n\
                    TE: trailers\r\nTrailer: X-After\r\nProxy-Authorization: Basic eA==\r\nProxy-Connection: keep-alive\r\nUpgrade: h2c\r\nExpect: 100-Continue\r\n\
                    X-Kept: \t spaced \t \r\nCookie: a=1\r\nCookie: b=2\r\n\r\n";
        assert_eq!(
            written(sent, 11, false, None),
            "POST /a//b?c=%20d HTTP/1.1\r\nHost: shop.test\r\nTrailer: X-After\r\nExpect: 100-Continue\r\nX-Kept: spaced\r\nCookie: a=1; b=2\r\n\
             X-Forwarded-For: 192.0.2.9\r\nX-Forwarded-Proto: http\r\nContent-Length: 11\r\n\r\n"
        );
        // An HTTP/1.0 request goes on as HTTP/1.1, to the application's own name where the client
        // named no host. Every address that came with it stands before the peer's.
        let behind = "GET /x HTTP/1.0\r\nAccept: a\r\nX-Forwarded-For: 203.0.113.5\r\nx-forwarded-for: 198.51.100.1, 10.0.0.1\r\nX-Forwarded-Proto: https\r\n\r\n";
        assert_eq!(
            written(behind, 0, false, None),
            "GET /x HTTP/1.1\r\nHost: app.internal:8000\r\nAccept: a\r\nX-Forwarded-For: 203.0.113.5, 198.51.100.1, 10.0.0.1, 192.0.2.9\r\nX-Forwarded-Proto: http\r\n\r\n"
        );
        // The scheme the proxy in front names is passed on where the configuration says there is one.
        assert!(written(behind, 0, true, None).ends_with("10.0.0.1, 192.0.2.9\r\nX-Forwarded-Proto: https\r\n\r\n"));
        assert!(written("GET /x HTTP/1.1\r\nX-Forwarded-Proto:\r\n\r\n", 0, true, None).ends_with("X-Forwarded-Proto: http\r\n\r\n"));
        assert!(written("GET /x HTTP/1.1\r\nHost: a\r\n\r\n", 0, true, None).ends_with("X-Forwarded-Proto: http\r\n\r\n"));
        let twice = written("GET /x HTTP/1.1\r\nx-forwarded-proto: https\r\nX-Forwarded-Proto: http\r\n\r\n", 0, true, None);
        assert!(twice.ends_with("X-Forwarded-Proto: https, http\r\n\r\n") && twice.to_ascii_lowercase().matches("x-forwarded-proto").count() == 1, "{twice}");
        // One length, whatever the client called it; none where there is no body and none was named.
        assert!(written("PUT /x HTTP/1.1\r\ncontent-LENGTH: 5\r\n\r\n", 5, false, None).ends_with("X-Forwarded-Proto: http\r\nContent-Length: 5\r\n\r\n"));
        assert_eq!(written("PUT /x HTTP/1.1\r\ncontent-LENGTH: 5\r\n\r\n", 5, false, None).to_ascii_lowercase().matches("content-length").count(), 1);
        assert!(written("GET /x HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 0, false, None).contains("Content-Length: 0\r\n"));
        assert!(written("POST /x HTTP/1.1\r\n\r\n", 0, false, None).contains("Content-Length: 0\r\n"));
        assert!(!written("DELETE /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 0, false, None).contains("Content-Length"));
        assert!(!written("GET /x HTTP/1.1\r\nHost:\r\n\r\n", 0, false, None).contains("Host: \r\n"));
        // Where no connection to the application is kept, it is told.
        assert!(written("GET /x HTTP/1.1\r\nConnection: keep-alive\r\n\r\n", 0, false, Some(b"")).ends_with("X-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"));
        // A handshake names the protocol again.
        let handshake = written("GET /cable HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Key: k\r\n\r\n", 0, false, Some(b"websocket"));
        assert!(handshake.ends_with("Sec-WebSocket-Key: k\r\nX-Forwarded-For: 192.0.2.9\r\nX-Forwarded-Proto: http\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), "{handshake}");
    }

    #[test]
    fn a_name_that_comes_twice_is_one_line() {
        let head = parse_head(b"GET / HTTP/1.1\r\nAuthorization: Bearer one\r\nAccept: a\r\ncookie: x=1\r\nauthorization: Bearer two\r\nCookie: y=2\r\nAccept: b\r\nAccept:\r\n\r\n");
        let lines: Vec<(String, String)> = fields(&head).iter().map(|(name, value)| (latin1(name), latin1(value))).collect();
        let expected = [("Authorization", "Bearer one, Bearer two"), ("Accept", "a, b, "), ("cookie", "x=1; y=2")];
        assert_eq!(lines, expected.map(|(name, value)| (name.to_string(), value.to_string())));
        // What the application gets is what was judged: the same lines.
        let sent = String::from_utf8(upstream_request(&head, &fields(&head), 0, "192.0.2.9", "app:80", false, None)).unwrap();
        assert!(sent.contains("\r\nAuthorization: Bearer one, Bearer two\r\nAccept: a, b, \r\ncookie: x=1; y=2\r\n"), "{sent}");
        assert_eq!(sent.to_ascii_lowercase().matches("authorization").count(), 1);
    }

    #[test]
    fn which_requests_switch_protocols() {
        let asked = |lines: &str| switches(&parse_head(format!("GET /cable HTTP/1.1\r\n{lines}\r\n\r\n").as_bytes()));
        assert!(asked("Connection: Upgrade\r\nUpgrade: websocket"));
        assert!(asked("Connection: keep-alive, upgrade\r\nUpgrade: WebSocket "));
        // Not asked for on this connection (the first line of it says), or for something that is not passed through.
        assert!(!asked("Connection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket"));
        assert!(!asked("Upgrade: websocket"));
        assert!(!asked("Connection: Upgrade"));
        assert!(!asked("Connection: upgraded\r\nUpgrade: websocket"));
        assert!(!asked("Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA"));
        assert!(!asked("Connection: Upgrade\r\nUpgrade: websocket, h2c"));
        assert!(!asked("Connection: Upgrade\r\nUpgrade: h2c\r\nUpgrade: websocket"));
        assert!(!asked("Connection: Upgrade\r\nUpgrade: TLS/1.0"));
    }

    #[test]
    fn who_the_client_is() {
        let from = |lines: &str, trusted: bool, hops: usize| {
            let raw = format!("GET / HTTP/1.1\r\n{lines}\r\n\r\n");
            sender(&fields(&parse_head(raw.as_bytes())), "192.0.2.1", trusted, hops)
        };
        assert_eq!(from("X-Forwarded-For: 203.0.113.7", false, 1), "192.0.2.1");
        assert_eq!(from("Host: a", true, 1), "192.0.2.1");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7", true, 1), "203.0.113.7");
        // The last address is the one the proxy in front added. What stands before it the client wrote.
        assert_eq!(from("X-Forwarded-For:  198.51.100.1 , 203.0.113.7 ", true, 1), "203.0.113.7");
        assert_eq!(from("x-forwarded-for: 198.51.100.1\r\nAccept: a\r\nX-Forwarded-For: 198.51.100.2, 203.0.113.7", true, 1), "203.0.113.7");
        // Nothing where it should stand: the peer.
        assert_eq!(from("X-Forwarded-For:", true, 1), "192.0.2.1");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7, ", true, 1), "192.0.2.1");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7\r\nX-Forwarded-For:", true, 1), "192.0.2.1");
        // Two proxies in front that each add one.
        assert_eq!(from("X-Forwarded-For: 198.51.100.1, 203.0.113.7, 10.0.0.2", true, 2), "203.0.113.7");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7\r\nX-Forwarded-For: 10.0.0.2", true, 2), "203.0.113.7");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7", true, 2), "203.0.113.7");
        assert_eq!(from("X-Forwarded-For: 203.0.113.7, 10.0.0.2", false, 2), "192.0.2.1");
    }

    fn answered(text: &str) -> Option<Answer> {
        parse_answer(text.as_bytes().to_vec())
    }

    #[test]
    fn answers_of_the_application() {
        let plain = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n";
        let plain = answered(plain).unwrap();
        assert_eq!((plain.status, plain.reason.as_slice(), plain.length, plain.chunked, plain.closing), (200, &b"OK"[..], Some(5), false, false));
        let names: Vec<&[u8]> = plain.headers.iter().map(|(name, _)| name.as_slice()).collect();
        assert_eq!(names, [&b"Content-Type"[..], b"Set-Cookie", b"Set-Cookie"]);
        let chunked = answered("HTTP/1.1 404 Not Found At All\r\ntransfer-encoding: Chunked\r\n\r\n").unwrap();
        assert_eq!((chunked.status, chunked.reason.as_slice(), chunked.length, chunked.chunked, chunked.closing), (404, &b"Not Found At All"[..], None, true, false));
        let bare = answered("HTTP/1.1 204\r\n\r\n").unwrap();
        assert_eq!((bare.status, bare.reason.as_slice(), bare.length), (204, &b""[..], None));
        // An answer after which the connection is not used again.
        assert!(answered("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").unwrap().closing);
        assert!(answered("HTTP/1.1 200 OK\r\nConnection: x, Close\r\nContent-Length: 0\r\n\r\n").unwrap().closing);
        assert!(answered("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap().closing);
        assert!(!answered("HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: Keep-Alive\r\n\r\n").unwrap().closing);
        // Chunks and a length: the chunks count, the length is dropped, the connection is not used again.
        let both = answered("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert_eq!((both.length, both.chunked, both.closing), (None, true, true));
        assert_eq!(answered("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n").unwrap().length, Some(5));
        // Answers that cannot be passed on with certainty about where they end.
        for broken in [
            "", "\r\n", "HTTP/1.1\r\n\r\n", "HTTP/1.1 20\r\n\r\n", "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 200OK\r\n\r\n", "HTTP/1.1  200 OK\r\n\r\n", "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.2 200 OK\r\n\r\n", "http/1.1 200 OK\r\n\r\n", "ICY 200 OK\r\n\r\n", "HTTP/1.1 099 Low\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n", "HTTP/1.1 200 O\rK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: five\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n", "HTTP/1.1 200 OK\r\nX-A: b\r\n continued\r\n\r\n", "HTTP/1.1 200 OK\r\nX A: b\r\n\r\n", "HTTP/1.1 200 OK\r\nX-A: b\rSet-Cookie: c\r\n\r\n",
        ] {
            assert_eq!(answered(broken), None, "{broken:?}");
        }
    }

    #[test]
    fn where_the_application_is() {
        let at = |url: &str| Target::parse(url).map(|target| (target.host, target.port, target.netloc));
        assert_eq!(at("http://127.0.0.1:8000"), Ok(("127.0.0.1".to_string(), 8000, "127.0.0.1:8000".to_string())));
        assert_eq!(at("HTTP://App.Internal/"), Ok(("App.Internal".to_string(), 80, "App.Internal".to_string())));
        assert_eq!(at("http://[::1]:8000"), Ok(("::1".to_string(), 8000, "[::1]:8000".to_string())));
        assert_eq!(at("http://[fe80::1]"), Ok(("fe80::1".to_string(), 80, "[fe80::1]".to_string())));
        let refused = at("https://app.internal:8443").unwrap_err();
        assert!(refused.contains("does not do TLS") && refused.contains("https://app.internal:8443"), "{refused}");
        assert!(at("HTTPS://app").unwrap_err().contains("TLS"));
        for wrong in ["", "app:8000", "http://", "http:///", "http://app:8000/base", "http://app:8000?x", "http://user@app:8000", "http://app:port", "http://app:", "http://app:99999",
            "http://app:080000", "http://::1:8000", "http://[::1", "http://[::1]8000", "http://[]:80", "http://a b:80", "ftp://app", "http://app:80#x", "http://:80", "unix:/run/app.sock"] {
            let error = at(wrong).unwrap_err();
            assert!(error.contains("must look like http://host:port"), "{wrong}: {error}");
        }
    }

    #[test]
    fn connections_kept_for_the_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair = || {
            let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (ours, listener.accept().unwrap().0)
        };
        let port = |stream: &TcpStream| stream.local_addr().unwrap().port();
        let kept = Kept { idle: Mutex::new(Vec::new()), most: 2 };
        assert!(kept.take().is_none());
        let ((first, _a), (second, _b), (third, _c)) = (pair(), pair(), pair());
        let (second_port, third_port) = (port(&second), port(&third));
        // No more than two wait: the one that waited longest goes. The one used last is the next one used.
        kept.give(first);
        kept.give(second);
        kept.give(third);
        assert_eq!(kept.take().map(|stream| port(&stream)), Some(third_port));
        assert_eq!(kept.take().map(|stream| port(&stream)), Some(second_port));
        assert!(kept.take().is_none());

        // One the application closed, or on which bytes came that answer nothing, is not used again.
        let ((closed, theirs), (noisy, mut talking), (fine, _d)) = (pair(), pair(), pair());
        let fine_port = port(&fine);
        drop(theirs);
        talking.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let wide = Kept { idle: Mutex::new(Vec::new()), most: 8 };
        wide.give(fine);
        wide.give(noisy);
        wide.give(closed);
        assert_eq!(wide.take().map(|stream| port(&stream)), Some(fine_port));
        assert!(wide.take().is_none());
        // The look is taken when a connection is handed out, not when it is put down: what came
        // or ended while it waited is seen, however little of it and however late.
        let ((spoken_to, mut speaking), (ended, ending), (still, _f)) = (pair(), pair(), pair());
        let still_port = port(&still);
        wide.give(still);
        wide.give(spoken_to);
        wide.give(ended);
        speaking.write_all(b"H").unwrap();
        drop(ending);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(wide.take().map(|stream| port(&stream)), Some(still_port));
        assert!(wide.take().is_none());

        // Nor one that waited longer than connections are kept: those are closed without being asked for.
        let ((late, mut their_late), (later, _e)) = (pair(), pair());
        wide.give(late);
        std::thread::sleep(KEPT_FOR + Duration::from_millis(100));
        wide.give(later);
        wide.forget();
        assert_eq!(wide.idle.lock().unwrap().len(), 1);
        their_late.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(their_late.read(&mut [0u8; 8]).unwrap(), 0);
        std::thread::sleep(KEPT_FOR + Duration::from_millis(100));
        assert!(wide.take().is_none());
        assert!(wide.idle.lock().unwrap().is_empty());

        // Where none is kept, none is.
        let none = Kept { idle: Mutex::new(Vec::new()), most: 0 };
        none.give(pair().0);
        assert!(none.take().is_none());
    }

    #[test]
    fn a_tunnel_carries_bytes_both_ways_until_one_side_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair = || {
            let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (ours, listener.accept().unwrap().0)
        };
        let (mut browser, client) = pair();
        let (upstream, mut application) = pair();
        let tunnel = std::thread::spawn(move || splice(&client, &upstream));
        let mut bytes = [0u8; 16];
        browser.write_all(b"ping").unwrap();
        assert_eq!(application.read(&mut bytes).unwrap(), 4);
        assert_eq!(&bytes[..4], b"ping");
        application.write_all(b"pong!").unwrap();
        assert_eq!(browser.read(&mut bytes).unwrap(), 5);
        assert_eq!(&bytes[..5], b"pong!");
        // The application ends: so does the client's side, and the tunnel is over.
        drop(application);
        assert_eq!(browser.read(&mut bytes).unwrap_or(0), 0);
        tunnel.join().unwrap();
    }

    /// What a client gets of a body that the application sent as `sent` before it ended, with `head` before it.
    fn passed_on(sent: &[u8], pass: impl FnOnce(&mut TcpStream, &mut Vec<u8>, &mut TcpStream, Vec<u8>) -> Passed) -> (Passed, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair = || {
            let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (ours, listener.accept().unwrap().0)
        };
        let (mut browser, mut client) = pair();
        let (mut upstream, mut application) = pair();
        application.write_all(sent).unwrap();
        drop(application);
        let passed = pass(&mut upstream, &mut Vec::new(), &mut client, b"head|".to_vec());
        drop(client);
        let mut got = Vec::new();
        browser.read_to_end(&mut got).unwrap();
        (passed, String::from_utf8(got).unwrap())
    }

    #[test]
    fn bodies_of_answers_are_passed_on() {
        let whole = |text: &str| (Passed::Whole, text.to_string());
        let cut_short = |text: &str| (Passed::CutShort, text.to_string());
        // By its length: as many bytes as it says, and no more; fewer is an answer cut short.
        assert_eq!(passed_on(b"hello and more", |up, pending, client, out| pass_length(up, pending, client, out, 5)), whole("head|hello"));
        assert_eq!(passed_on(b"hello", |up, pending, client, out| pass_length(up, pending, client, out, 9)), cut_short("head|hello"));
        assert_eq!(passed_on(b"", |up, pending, client, out| pass_length(up, pending, client, out, 0)), whole("head|"));
        // Out of its chunks, and into new ones for a client that knows them.
        let chunked = b"5\r\nhello\r\n6;x=y\r\n world\r\n0\r\nX-After: 1\r\n\r\n";
        assert_eq!(passed_on(chunked, |up, pending, client, out| pass_chunked(up, pending, client, out, true)), whole("head|b\r\nhello world\r\n0\r\n\r\n"));
        assert_eq!(passed_on(chunked, |up, pending, client, out| pass_chunked(up, pending, client, out, false)), whole("head|hello world"));
        // Chunks that are broken or stop: what was whole is passed on, and the end is not said.
        assert_eq!(passed_on(b"5\r\nhello\r\nzz\r\n", |up, pending, client, out| pass_chunked(up, pending, client, out, true)), cut_short("head|5\r\nhello\r\n"));
        assert_eq!(passed_on(b"5\r\nhel", |up, pending, client, out| pass_chunked(up, pending, client, out, true)), cut_short("head|3\r\nhel\r\n"));
        assert_eq!(passed_on(b"5\r\nhello\r\n0\r\n", |up, pending, client, out| pass_chunked(up, pending, client, out, true)), cut_short("head|5\r\nhello\r\n"));
        // Up to the end of the connection.
        assert_eq!(passed_on(b"until the end", |up, pending, client, out| pass_until_close(up, pending, client, out, true)), whole("head|d\r\nuntil the end\r\n0\r\n\r\n"));
        assert_eq!(passed_on(b"until the end", |up, pending, client, out| pass_until_close(up, pending, client, out, false)), whole("head|until the end"));
        assert_eq!(passed_on(b"", |up, pending, client, out| pass_until_close(up, pending, client, out, true)), whole("head|0\r\n\r\n"));
    }

    #[test]
    fn asking_the_application() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pair = || {
            let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            (ours, listener.accept().unwrap().0)
        };
        // What comes before the answer is passed over, and what follows its head is left for whoever reads the body.
        let (mut upstream, mut application) = pair();
        let served = std::thread::spawn(move || {
            let mut got = [0u8; 64];
            let count = application.read(&mut got).unwrap();
            application.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok").unwrap();
            got[..count].to_vec()
        });
        let mut pending = Vec::new();
        let answer = ask(&mut upstream, b"POST /x HTTP/1.1\r\nContent-Length: 4\r\n\r\n", b"body", &mut pending).unwrap();
        assert_eq!((answer.status, answer.reason.as_slice(), answer.length), (201, &b"Created"[..], Some(2)));
        assert_eq!(answer.raw, b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(served.join().unwrap(), b"POST /x HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody");
        while pending.len() < 2 {
            assert!(more(&mut upstream, &mut pending));
        }
        assert_eq!(pending, b"ok");
        // An application that ended without a word: nothing was answered. One that says something else: something was.
        let (mut upstream, application) = pair();
        drop(application);
        assert_eq!(ask(&mut upstream, b"GET / HTTP/1.1\r\n\r\n", b"", &mut Vec::new()), Err(true));
        for said in [&b"SSH-2.0-OpenSSH_9.9\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\nContent-Le", b"HTTP/1.1 100 Continue\r\n\r\n"] {
            let (mut upstream, mut application) = pair();
            let served = std::thread::spawn(move || {
                let _ = application.read(&mut [0u8; 64]);
                application.write_all(said).unwrap();
            });
            assert_eq!(ask(&mut upstream, b"GET / HTTP/1.1\r\n\r\n", b"", &mut Vec::new()), Err(false), "{:?}", String::from_utf8_lossy(said));
            served.join().unwrap();
        }
    }

    /// Times a test can wait for, far enough apart that a machine with much else to do keeps them apart.
    const SHORT: Times = Times { idle: Duration::from_millis(1500), head: Duration::from_millis(400), body: Duration::from_millis(400), step: Duration::from_millis(200) };

    /// What the proxy does with a connection up to where a request would be judged, with times
    /// of its own: a request that was read whole is answered with the length of its body.
    fn receiving(times: Times) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(mut client) = client else { return };
                std::thread::spawn(move || {
                    let _ = client.set_write_timeout(Some(WRITE));
                    let (mut buffer, mut waits) = (Vec::new(), Waits::default());
                    loop {
                        let length = match head_within(&mut client, &mut buffer, &times, &mut waits) {
                            Arrived::Head(length) => length,
                            Arrived::Nobody => return,
                            Arrived::Refused(refusal) => return turn_away(&mut client, refusal, false),
                        };
                        let raw: Vec<u8> = buffer.drain(..length).collect();
                        let head = parse_head(&raw);
                        let read = vet(&head).map_err(Unread::Refused).and_then(|framing| body_within(&mut client, &mut buffer, waits_for_continue(&head), framing, 1 << 20, (&times, &mut waits)));
                        match read {
                            Ok(body) => {
                                let said = body.len().to_string();
                                if client.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}", said.len()).as_bytes()).is_err() {
                                    return;
                                }
                            }
                            Err(Unread::Closed) => return turn_away(&mut client, Refusal::Unreadable, false),
                            Err(Unread::Refused(refusal)) => return turn_away(&mut client, refusal, false),
                        }
                    }
                });
            }
        });
        address
    }

    /// Send pieces with a pause after each, as long as the other side takes them, and return what
    /// came back until the connection ended, with how long that took.
    fn sent_slowly(address: std::net::SocketAddr, pieces: &[&[u8]], pause: Duration) -> (String, Duration) {
        let started = Instant::now();
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        for piece in pieces {
            if client.write_all(piece).is_err() {
                break;
            }
            std::thread::sleep(pause);
        }
        let mut answer = Vec::new();
        let _ = client.read_to_end(&mut answer);
        (String::from_utf8_lossy(&answer).into_owned(), started.elapsed())
    }

    #[test]
    fn the_head_of_a_request_has_its_time_in_all() {
        let address = receiving(SHORT);
        // A line every 60 ms: no read ever waits long, and the head is not whole when its time is over.
        let lines: Vec<&[u8]> = std::iter::once(&b"GET / HTTP/1.1\r\nHost: a\r\n"[..]).chain(std::iter::repeat_n(&b"X-A: b\r\n"[..], 12)).collect();
        let (answer, took) = sent_slowly(address, &lines, Duration::from_millis(60));
        assert!(answer.starts_with("HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nConnection: close\r\n"), "{answer:?}");
        assert!(answer.ends_with("{\"error\": \"request timed out\"}"), "{answer:?}");
        assert!(took >= SHORT.head && took < Duration::from_secs(5), "{took:?}");
        // One that stops in the middle is not waited for as long as a connection is kept: its time is the head's.
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let started = Instant::now();
        client.write_all(b"GET / HTTP/1.1\r\nHost").unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer:?}");
        assert!(started.elapsed() >= SHORT.head && started.elapsed() < SHORT.idle, "{:?}", started.elapsed());
        // The same head within its time, in as many pieces.
        let (answer, _) = sent_slowly(address, &[b"GET / HT", b"TP/1.1\r\nHost: a\r\nConn", b"ection: close\r\n\r\n"], Duration::from_millis(40));
        assert_eq!(answer, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n0");
    }

    #[test]
    fn a_body_has_to_come_at_a_pace() {
        let address = receiving(SHORT);
        let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 196608\r\n\r\n";
        // One that stops is cut when the time a body has to start with is over.
        let (answer, took) = sent_slowly(address, &[head, b"0123456789"], Duration::ZERO);
        assert!(answer.starts_with("HTTP/1.1 408 Request Timeout\r\n"), "{answer:?}");
        assert!(took >= SHORT.body && took < SHORT.idle, "{took:?}");
        // One that comes a byte at a time is cut then as well, though no read waited long.
        let drops: Vec<&[u8]> = std::iter::once(&head[..]).chain(std::iter::repeat_n(&b"x"[..], 40)).collect();
        let (answer, took) = sent_slowly(address, &drops, Duration::from_millis(40));
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer:?}");
        assert!(took >= SHORT.body && took < Duration::from_secs(5), "{took:?}");
        // In chunks it is the same.
        let drops: Vec<&[u8]> = std::iter::once(&b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..]).chain(std::iter::repeat_n(&b"1\r\nx\r\n"[..], 40)).collect();
        let (answer, _) = sent_slowly(address, &drops, Duration::from_millis(40));
        assert!(answer.starts_with("HTTP/1.1 408 "), "{answer:?}");
        // One that comes no slower than a body may: 16 KiB every 100 ms, where every 16 KiB buy
        // 200 ms. It takes longer than a body has to start with, and is read to its end.
        let part = vec![b'x'; BODY_STEP];
        let mut steady: Vec<&[u8]> = vec![&head[..]];
        steady.extend(std::iter::repeat_n(&part[..], 12));
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let started = Instant::now();
        for piece in &steady {
            client.write_all(piece).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut answer = [0u8; 44];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer[..], b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n196608");
        assert!(started.elapsed() > SHORT.body * 2, "{:?}", started.elapsed());
    }

    #[test]
    fn a_connection_waits_for_the_next_request_only_so_long() {
        let address = receiving(SHORT);
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut answer = [0u8; 39];
        for _ in 0..3 {
            // Between two requests there may be more time than the head of one may take.
            client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
            client.read_exact(&mut answer).unwrap();
            assert_eq!(&answer[..], b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n0");
            std::thread::sleep(SHORT.head + Duration::from_millis(100));
        }
        // After as long as a connection is kept it is closed, without a word: nothing was asked.
        let started = Instant::now();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));
        assert!(started.elapsed() < SHORT.idle + Duration::from_secs(3), "{:?}", started.elapsed());
        // So is one on which nothing was ever sent.
        let (answer, took) = sent_slowly(address, &[], Duration::ZERO);
        assert!(answer.is_empty() && took >= SHORT.idle && took < SHORT.idle + Duration::from_secs(3), "{answer:?} {took:?}");
    }

    /// The requests an application saw, as `METHOD /path`.
    type Seen = Arc<Mutex<Vec<String>>>;

    /// The proxy on a home of its own (kept for as long as the proxy runs), its address, and what reached the application behind it.
    struct Standing {
        _home: crate::trials::Home,
        proxy: Arc<Proxy>,
        address: std::net::SocketAddr,
        seen: Seen,
    }

    /// An application that answers every request with the length of its body, and says which came.
    fn application() -> (std::net::SocketAddr, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let noted = Arc::clone(&noted);
                std::thread::spawn(move || {
                    let mut buffer = Vec::new();
                    while let Some(length) = read_head(&mut stream, &mut buffer) {
                        let raw: Vec<u8> = buffer.drain(..length).collect();
                        let head = parse_head(&raw);
                        let Ok(Framing::Length(body)) = vet(&head) else { return };
                        while buffer.len() < body as usize {
                            if !more(&mut stream, &mut buffer) {
                                return;
                            }
                        }
                        buffer.drain(..body as usize);
                        noted.lock().unwrap().push(format!("{} {}", latin1(head.method), latin1(head.path)));
                        let said = body.to_string();
                        if stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}", said.len()).as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (address, seen)
    }

    /// The proxy as `proxy()` makes it, on a home of its own in front of `application()`, with
    /// times a test can wait for. None where no Python is there to prepare the home.
    fn standing(times: Times) -> Option<Standing> {
        let home = crate::trials::Home::prepare(json!({"server": {"tarpit_ms": 0}}), json!([]))?;
        let (behind, seen) = application();
        let world = Arc::new(Real::new());
        let proxy = Arc::new(Proxy {
            engine: Engine::open(&home.dir(), Arc::clone(&world) as Arc<dyn World>).unwrap(),
            world,
            target: Target::parse(&format!("http://{behind}")).unwrap(),
            kept: Kept { idle: Mutex::new(Vec::new()), most: 4 },
            tarpits: AtomicUsize::new(0),
            shadow: Shadow::new(home.dir().join("edge").join("shadow.jsonl"), 0),
            waf: None,
            owners: None,
            failed: AtomicU64::new(0),
            counts: Counts::default(),
            times,
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let serving = Arc::clone(&proxy);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { return };
                let serving = Arc::clone(&serving);
                std::thread::spawn(move || serving.connection(client));
            }
        });
        Some(Standing { _home: home, proxy, address, seen })
    }

    #[test]
    fn the_times_a_client_has() {
        // What the documentation says they are.
        assert_eq!((TIMES.idle, TIMES.head, TIMES.body, TIMES.step, BODY_STEP), (Duration::from_secs(30), Duration::from_secs(15), Duration::from_secs(30), Duration::from_secs(1), 16 * 1024));
        // The largest body there is may take some nine minutes, and no body longer.
        let longest = TIMES.body + TIMES.step * (MAX_CHUNKED / BODY_STEP) as u32;
        assert_eq!(longest, Duration::from_secs(542));
    }

    #[test]
    fn the_proxy_lets_no_request_take_longer_than_a_request_may() {
        let Some(Standing { _home, proxy, address, seen }) = standing(SHORT) else { return };
        let late = |answer: &str| answer.starts_with("HTTP/1.1 408 Request Timeout\r\nContent-Type: application/json\r\nConnection: close\r\n") && answer.ends_with("{\"error\": \"request timed out\"}");
        // A head that comes a line at a time and is not whole when its time is over.
        let lines: Vec<&[u8]> = std::iter::once(&b"GET /slow/head HTTP/1.1\r\nHost: a\r\n"[..]).chain(std::iter::repeat_n(&b"X-A: b\r\n"[..], 12)).collect();
        let (answer, took) = sent_slowly(address, &lines, Duration::from_millis(60));
        assert!(late(&answer) && took >= SHORT.head && took < Duration::from_secs(5), "{answer:?} {took:?}");
        // A body that stops, one that comes in drops, and one in chunks that does: none is waited for.
        let (answer, took) = sent_slowly(address, &[b"POST /stalled HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n", b"0123456789"], Duration::ZERO);
        assert!(late(&answer) && took >= SHORT.body && took < SHORT.idle, "{answer:?} {took:?}");
        let drops: Vec<&[u8]> = std::iter::once(&b"POST /drops HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n"[..]).chain(std::iter::repeat_n(&b"x"[..], 40)).collect();
        let (answer, took) = sent_slowly(address, &drops, Duration::from_millis(40));
        assert!(late(&answer) && took >= SHORT.body && took < Duration::from_secs(5), "{answer:?} {took:?}");
        let drops: Vec<&[u8]> = std::iter::once(&b"POST /chunks HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..]).chain(std::iter::repeat_n(&b"1\r\nx\r\n"[..], 40)).collect();
        let (answer, _) = sent_slowly(address, &drops, Duration::from_millis(40));
        assert!(late(&answer), "{answer:?}");
        // What frames a body buys no time: a kilobyte of extension around every byte of it.
        let wrapped = [b"1;".to_vec(), vec![b'a'; 1000], b"\r\nx\r\n".to_vec()].concat();
        let padded: Vec<&[u8]> = std::iter::once(&b"POST /padded HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"[..]).chain(std::iter::repeat_n(&wrapped[..], 60)).collect();
        let (answer, took) = sent_slowly(address, &padded, Duration::from_millis(20));
        assert!(late(&answer) && took < Duration::from_secs(5), "{answer:?} {took:?}");
        // A client that was told to send its body and does not is told so.
        let (answer, _) = sent_slowly(address, &[b"POST /expected HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"], Duration::ZERO);
        assert!(answer.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 408 Request Timeout\r\n"), "{answer:?}");
        // Nothing of any of them reached the application, and each was counted for what it was.
        assert_eq!(*seen.lock().unwrap(), Vec::<String>::new());
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        assert_eq!((count(&proxy.counts.timed_out), count(&proxy.counts.unreadable), count(&proxy.counts.forwarded)), (6, 0, 0));

        // A body that comes no slower than a body may takes longer than a body has to start with, and arrives.
        let part = vec![b'x'; BODY_STEP];
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let started = Instant::now();
        client.write_all(b"POST /steady HTTP/1.1\r\nHost: a\r\nContent-Type: application/octet-stream\r\nContent-Length: 196608\r\n\r\n").unwrap();
        for _ in 0..12 {
            client.write_all(&part).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut answer = [0u8; 44];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer[..], b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n196608");
        assert!(started.elapsed() > SHORT.body * 2, "{:?}", started.elapsed());
        // The connection is kept for the next request for longer than the head of one may take, and no longer than that.
        std::thread::sleep(SHORT.head + Duration::from_millis(100));
        client.write_all(b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let mut answer = [0u8; 39];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(&answer[..], b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n0");
        let waiting = Instant::now();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty() && waiting.elapsed() >= SHORT.idle - Duration::from_millis(100) && waiting.elapsed() < SHORT.idle + Duration::from_secs(3), "{rest:?} {:?}", waiting.elapsed());
        assert_eq!(*seen.lock().unwrap(), ["POST /steady", "GET /next"]);
        assert_eq!((count(&proxy.counts.timed_out), count(&proxy.counts.forwarded)), (6, 2));
    }

    #[test]
    fn answers_of_its_own() {
        let body = r#"{"error": "request blocked", "reference": "0123456789ab"}"#;
        let refused = String::from_utf8(reply(403, &JSON, "", body.as_bytes(), false)).unwrap();
        assert_eq!(refused, format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        // To HEAD: the length of what a GET would have got, and no more.
        let head = String::from_utf8(reply(413, &JSON, "Connection: close\r\n", br#"{"error": "request body too large"}"#, true)).unwrap();
        assert_eq!(head, "HTTP/1.1 413 Content Too Large\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 35\r\n\r\n");
        let mut out = Vec::new();
        piece(&mut out, b"0123456789abcdefg", true);
        piece(&mut out, b"xyz", false);
        assert_eq!(out, b"11\r\n0123456789abcdefg\r\nxyz");
    }
}
