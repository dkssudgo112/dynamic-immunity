//! `immunity-edge proxy` between a client and a stand-in for the application, on the wire.
//!
//! The rules themselves are tested where they are written (`src/proxy.rs`). Here: that a request
//! which breaks one is answered 400 on a connection that then ends, with nothing sent on; what
//! the application gets, byte for byte; how its answers come back; when bytes pass unread.
//!
//! The proxy judges with the engine, which never creates a store, so every test starts from a
//! data directory that Python prepared (`IMMUNITY_PYTHON`, else `python3`, with the package in
//! `../src`). Without a Python that can do that the tests say so and pass.
//! `tests/test_edge_proxy.py` puts the same proxy beside the Python one.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PREPARE: &str = r#"
import json, sys
from pathlib import Path
from dynamic_immunity import config, edge
from dynamic_immunity.engine import Engine

home = Path(sys.argv[1])
config.init_home(home, json.loads(sys.argv[2]))
engine = Engine(home)
edge.write(edge.snapshot(engine), home / "edge" / "policy.json")
engine.store.close()
"#;
/// A client is who `X-Forwarded-For` says it is: every test, and every part of one, is a client of its own.
const SETTINGS: &str = r#"{"server": {"tarpit_ms": 0, "trust_forwarded_for": true}, "honeytokens": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", "Zx9-Qw_ertyUIOPasdfGHJKLzxcvbnm1234567890"]}"#;
const ATTACK: &str = "/search?q=1'+union+select+password+from+users--";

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

/// A stand-in for the application: it keeps every request as it arrived and answers by the path.
struct Application {
    port: u16,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

impl Application {
    fn start() -> Application {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (kept, counted) = (Arc::clone(&seen), Arc::clone(&connections));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let kept = Arc::clone(&kept);
                std::thread::spawn(move || Application::serve(stream, &kept));
            }
        });
        Application { port, seen, connections }
    }

    fn serve(mut stream: TcpStream, seen: &Mutex<Vec<Vec<u8>>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut buffer: Vec<u8> = Vec::new();
        let more = |buffer: &mut Vec<u8>, stream: &mut TcpStream| {
            let mut chunk = [0u8; 16384];
            match stream.read(&mut chunk) {
                Ok(count) if count > 0 => {
                    buffer.extend_from_slice(&chunk[..count]);
                    true
                }
                _ => false,
            }
        };
        loop {
            let head = loop {
                if let Some(at) = find(&buffer, b"\r\n\r\n") {
                    break at + 4;
                }
                if !more(&mut buffer, &mut stream) {
                    return;
                }
            };
            let text = String::from_utf8_lossy(&buffer[..head]).to_ascii_lowercase();
            let length: usize = text.lines().filter_map(|line| line.strip_prefix("content-length:")).map(|value| value.trim().parse::<usize>().unwrap()).sum();
            while buffer.len() < head + length {
                if !more(&mut buffer, &mut stream) {
                    return;
                }
            }
            let request: Vec<u8> = buffer.drain(..head + length).collect();
            let line = String::from_utf8_lossy(&request[..find(&request, b"\r\n").unwrap()]).into_owned();
            let path = line.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("").to_string();
            let asked_to_switch = text.contains("\r\nupgrade:");
            seen.lock().unwrap().push(request);
            let (answer, ends): (Vec<u8>, bool) = match path.as_str() {
                "/chunked" => (
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nalpha-\r\n5;x=y\r\nbeta-\r\n00005\r\ngamma\r\n0\r\nX-After: 1\r\n\r\n".to_vec(),
                    false,
                ),
                "/until-close" => (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the connection ends".to_vec(), true),
                "/empty" => (b"HTTP/1.1 204 No Content\r\nX-App: 1\r\n\r\n".to_vec(), false),
                "/missing" => (b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nKeep-Alive: timeout=5\r\nConnection: keep-alive\r\n\r\ngone\n".to_vec(), false),
                "/big" => ([b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n".to_vec(), vec![b'x'; 1024 * 1024]].concat(), false),
                "/broken-chunks" => (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\nrest\r\n0\r\n\r\n".to_vec(), true),
                "/cable" if asked_to_switch => (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec(), false),
                _ => {
                    let body = format!("seen: {line}");
                    (format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes(), false)
                }
            };
            if stream.write_all(&answer).is_err() || ends {
                return;
            }
            if path == "/cable" && asked_to_switch {
                // Another protocol from here on: what comes is sent back with a word before it.
                let mut chunk = [0u8; 4096];
                while let Ok(count) = stream.read(&mut chunk) {
                    if count == 0 || stream.write_all(&[b"echo:", &chunk[..count]].concat()).is_err() {
                        return;
                    }
                }
                return;
            }
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().map(|request| String::from_utf8_lossy(request).into_owned()).collect()
    }
}

/// The proxy, on a home of its own, in front of an application. Stopped and removed when dropped.
struct Proxy {
    child: Child,
    port: u16,
    home: PathBuf,
    application: Application,
}

impl Proxy {
    fn start() -> Option<Proxy> {
        Proxy::start_with(None, &[])
    }

    /// In front of the application, or of a port that was named instead, with further arguments.
    fn start_with(port_named: Option<u16>, further: &[&str]) -> Option<Proxy> {
        Proxy::start_in(SETTINGS, port_named, further)
    }

    /// The same on a home with other settings.
    fn start_in(settings: &str, port_named: Option<u16>, further: &[&str]) -> Option<Proxy> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let Some(python) = python() else {
            eprintln!("skipped: no Python that can prepare a data directory (set IMMUNITY_PYTHON)");
            return None;
        };
        let home = std::env::temp_dir().join(format!("immunity-edge-proxy-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&home);
        let done = Command::new(python)
            .args(["-c", PREPARE])
            .arg(&home)
            .arg(settings)
            .env("PYTHONPATH", Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("src"))
            .output()
            .expect("python runs");
        assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
        let application = Application::start();
        // A port that was free a moment ago may have been taken by the proxy of another test, which
        // run side by side: the proxy must be seen to be running, and is started elsewhere if it is not.
        for _ in 0..20 {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let mut child = Command::new(env!("CARGO_BIN_EXE_immunity-edge"))
                .args(["proxy", "--listen", &format!("127.0.0.1:{port}"), "--upstream", &format!("http://127.0.0.1:{}", port_named.unwrap_or(application.port)), "--shadow", "0", "--home"])
                .arg(&home)
                .args(further)
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let running = loop {
                if child.try_wait().unwrap().is_some() {
                    break false;
                }
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    std::thread::sleep(Duration::from_millis(30));
                    break child.try_wait().unwrap().is_none();
                }
                assert!(Instant::now() < deadline, "the proxy did not start");
                std::thread::sleep(Duration::from_millis(20));
            };
            if running {
                return Some(Proxy { child, port, home, application });
            }
        }
        panic!("the proxy did not find a port of its own");
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        stream
    }

    /// Send bytes on a connection of their own and read until the proxy ends it. A connection the
    /// proxy keeps open is read until nothing has come for a while, and that is said.
    fn send(&self, sent: &[u8]) -> String {
        let mut stream = self.connect();
        stream.write_all(sent).unwrap();
        let mut received = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => received.extend_from_slice(&chunk[..count]),
                Err(_) => {
                    received.extend_from_slice(b"<still open>");
                    break;
                }
            }
        }
        String::from_utf8_lossy(&received).into_owned()
    }

    fn counters(&self) -> serde_json::Value {
        let text = self.send(b"GET immunity:edge HTTP/1.1\r\nConnection: close\r\n\r\n");
        serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// One answer read from a connection that stays open: its head, and its body by its length.
fn answer(stream: &mut TcpStream) -> String {
    let mut received = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(head) = find(&received, b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&received[..head]).to_ascii_lowercase();
            let length: usize = text.lines().find_map(|line| line.strip_prefix("content-length:")).map_or(0, |value| value.trim().parse().unwrap());
            if received.len() >= head + 4 + length {
                break;
            }
        }
        let count = stream.read(&mut chunk).unwrap();
        assert!(count > 0, "the connection ended in the middle of an answer: {:?}", String::from_utf8_lossy(&received));
        received.extend_from_slice(&chunk[..count]);
    }
    String::from_utf8_lossy(&received).into_owned()
}

#[test]
fn a_request_two_readers_could_take_apart_differently_is_refused_and_the_connection_ends() {
    let Some(proxy) = Proxy::start() else { return };
    // After each of them: what a second reader would take for the next request.
    let behind = "GET /behind HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    let shapes = [
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: +5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: -1\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 5, 5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 0x5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length:\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: xchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.0\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nno colon here\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\r\n\tTransfer-Encoding: chunked\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length : 5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding\t: chunked\r\n\r\n0\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\rTransfer-Encoding: chunked\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\0\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nHost: admin.internal\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\nfive\r\nhello\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX\r\n0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello0\r\n\r\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-After: a\rb\r\n\r\n",
        "GET /a\r\n\r\n",
        "GET  /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "GET\t/a\tHTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "GET /a b HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "GET /a HTTP/1.1 \r\nHost: shop.test\r\n\r\n",
        "GET /a HTTP/1.2\r\nHost: shop.test\r\n\r\n",
        "GET /a HTTP/2.0\r\nHost: shop.test\r\n\r\n",
        "GET /a HTTP/0.9\r\nHost: shop.test\r\n\r\n",
        "GET /a http/1.1\r\nHost: shop.test\r\n\r\n",
        "GET http://admin.internal/a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "CONNECT admin.internal:22 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "\r\nGET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "\nGET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        // Lines that end in LF alone: one header to a reader that takes only CR LF, two to one that takes LF.
        "GET /a HTTP/1.1\nHost: shop.test\n\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\nX-A: 1\nX-B: 2\r\n\r\n",
        "GET /a HTTP/1.1\nHost: shop.test\r\n\r\n",
        "GET /a HTTP/1.1\r\nHost: shop.test\r\n\n",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5 ;a=b\r\nhello\r\n0\r\n\r\n",
    ];
    for shape in shapes {
        let answer = proxy.send(format!("{shape}{behind}").as_bytes());
        assert!(answer.starts_with("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nConnection: close\r\n"), "{shape:?}: {answer:?}");
        // One answer, and then the end of the connection: about the head, or about a body that is not what the head says.
        assert!(answer.ends_with("\r\n\r\n{\"error\": \"bad request\"}") || answer.ends_with("\r\n\r\n{\"error\": \"request body unreadable\"}"), "{shape:?}: {answer:?}");
        assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{shape:?}: {answer:?}");
    }
    // A request line with bytes beyond ASCII, which no text can carry here.
    let answer = proxy.send(b"GET /caf\xe9 HTTP/1.1\r\nHost: shop.test\r\n\r\nGET /behind HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 400 ") && answer.matches("HTTP/1.1 ").count() == 1, "{answer:?}");
    // Too much head is refused as well, with a status of its own.
    for long in [format!("GET /a HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(101)), format!("GET /a HTTP/1.1\r\nX-A: {}", "b".repeat(70_000))] {
        let answer = proxy.send(long.as_bytes());
        assert!(answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n") && answer.contains("\r\nConnection: close\r\n"), "{answer:?}");
    }
    // A request that stops in the middle is not answered by guessing.
    let stopped = [
        "GET /a HTTP/1.1\r\nHost: shop",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 10\r\n\r\nhello",
        "POST /a HTTP/1.1\r\nHost: shop.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
    ];
    for cut in stopped {
        let mut stream = proxy.connect();
        stream.write_all(cut.as_bytes()).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        assert!(answer.starts_with("HTTP/1.1 400 "), "{cut:?}: {answer:?}");
    }
    assert_eq!(proxy.application.seen(), Vec::<String>::new());
    let counters = proxy.counters();
    assert_eq!((counters["unreadable"].as_u64(), counters["judged"].as_u64()), (Some(shapes.len() as u64 + 6), Some(0)));
}

#[test]
fn what_the_application_gets_is_written_from_what_was_read() {
    let Some(proxy) = Proxy::start() else { return };
    // A coding in other letters, an extension and leading zeros in the chunk sizes, lines after
    // the last chunk, blanks around a value, and everything that concerns one hop only. The scheme
    // is the one the proxy in front named: this home says there is one.
    let answer = proxy.send(
        b"PUT /a//b?c=%20d HTTP/1.1\r\nhost: shop.test\r\nX-Forwarded-For: 203.0.113.1\r\nTransfer-Encoding:\tChunked \r\nConnection: keep-alive\r\nKeep-Alive: 5\r\n\
          TE: trailers\r\nTrailer: X-After\r\nProxy-Authorization: Basic eA==\r\nProxy-Connection: keep-alive\r\nUpgrade: h2c\r\nX-Forwarded-Proto: https\r\n\
          Accept: a\r\nX-Kept: \t as it is \t \r\nAccept: b\r\n\r\n\
          5;name=value\r\nhello\r\n00006\r\n world\r\n0\r\nX-After: 1\r\n\r\n\
          POST /second HTTP/1.0\r\nContent-Length: 3\r\nX-Forwarded-For: 203.0.113.1\r\n\r\nabc",
    );
    // No host was named in the second: the application's own. An HTTP/1.0 request goes on as HTTP/1.1.
    let second = format!("POST /second HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Forwarded-For: 203.0.113.1, 127.0.0.1\r\nX-Forwarded-Proto: http\r\nContent-Length: 3\r\n\r\nabc", proxy.application.port);
    assert_eq!(
        proxy.application.seen(),
        [
            "PUT /a//b?c=%20d HTTP/1.1\r\nHost: shop.test\r\nTrailer: X-After\r\nAccept: a, b\r\nX-Kept: as it is\r\nX-Forwarded-For: 203.0.113.1, 127.0.0.1\r\n\
             X-Forwarded-Proto: https\r\nContent-Length: 11\r\n\r\nhello world",
            second.as_str(),
        ]
    );
    assert_eq!(answer.matches("HTTP/1.1 200 OK\r\n").count(), 2, "{answer:?}");
    // The second request was HTTP/1.0 and did not ask to keep the connection: it ended.
    assert!(answer.ends_with("seen: POST /second HTTP/1.1"), "{answer:?}");

    // A client that waits to be told is told to go on, and what it expected goes on with the request.
    let mut stream = proxy.connect();
    stream.write_all(b"POST /form HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.2\r\nExpect: 100-continue\r\nContent-Length: 3\r\nConnection: close\r\n\r\n").unwrap();
    let mut told = [0u8; 25];
    stream.read_exact(&mut told).unwrap();
    assert_eq!(&told, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(b"a=1").unwrap();
    let mut rest = String::new();
    stream.read_to_string(&mut rest).unwrap();
    assert!(rest.starts_with("HTTP/1.1 200 OK\r\n") && rest.ends_with("seen: POST /form HTTP/1.1"), "{rest:?}");
    assert!(proxy.application.seen()[2].contains("\r\nExpect: 100-continue\r\n") && proxy.application.seen()[2].ends_with("Content-Length: 3\r\n\r\na=1"));
    // One whose body would be refused for its length is not asked for it.
    let refused = proxy.send(b"POST /form HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.2\r\nExpect: 100-continue\r\nContent-Length: 9000000\r\n\r\n");
    assert!(refused.starts_with("HTTP/1.1 413 "), "{refused:?}");

    // A body is sent on whole, with its length: more than is read at once, and bytes that are no text.
    let body: Vec<u8> = (0..300_000u32).map(|at| (at % 251) as u8).collect();
    let head = "POST /upload HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.2\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n";
    let mut sent = format!("{head}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    sent.extend_from_slice(&body);
    assert!(proxy.send(&sent).starts_with("HTTP/1.1 200 OK\r\n"));
    let seen = proxy.application.seen.lock().unwrap().last().cloned().unwrap();
    assert!(seen.ends_with(&body) && find(&seen, b"\r\nContent-Length: 300000\r\n\r\n").is_some());
}

#[test]
fn requests_are_judged_one_by_one_and_a_refused_one_never_arrives() {
    let Some(proxy) = Proxy::start() else { return };
    let from = "Host: shop.test\r\nX-Forwarded-For: 203.0.113.3\r\n";
    let answer = proxy.send(
        format!(
            "GET /first HTTP/1.1\r\n{from}\r\nPOST {ATTACK} HTTP/1.1\r\n{from}Content-Length: 4\r\n\r\nbodyGET /.env HTTP/1.1\r\n{from}\r\nHEAD {ATTACK} HTTP/1.1\r\n{from}\r\n\
             GET /third HTTP/1.1\r\n{from}Connection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    let statuses: Vec<&str> = answer.match_indices("HTTP/1.1 ").map(|(at, _)| &answer[at + 9..at + 12]).collect();
    // The first passes, the attack is refused, the decoy path is answered with bait, and by then the client is no longer served.
    assert_eq!(statuses, ["200", "403", "200", "403", "403"], "{answer}");
    assert!(answer.contains("DB_PASSWORD=a1b2c3d4e5f60718293a4b5c6d7e8f9012345678\n"), "{answer}");
    let refusals: Vec<&str> = answer.match_indices("{\"error\": \"request blocked\", \"reference\": \"").map(|(at, found)| &answer[at + found.len()..at + found.len() + 14]).collect();
    assert_eq!(refusals.len(), 2, "{answer}"); // to HEAD the length is said and the body is not sent
    assert!(refusals.iter().all(|reference| reference.ends_with("\"}") && reference[..12].bytes().all(|byte| byte.is_ascii_hexdigit())), "{refusals:?}");
    assert_eq!(proxy.application.seen().len(), 1);
    assert!(proxy.application.seen()[0].starts_with("GET /first HTTP/1.1\r\n"));

    // A body over the limit, by the length it names and by the chunks it comes in.
    let named = proxy.send(format!("POST /upload HTTP/1.1\r\n{from}Content-Length: 8388609\r\n\r\n").as_bytes());
    assert!(named.starts_with("HTTP/1.1 413 Content Too Large\r\n") && named.ends_with("{\"error\": \"request body too large\"}"), "{named}");
    let chunked = proxy.send(format!("POST /upload HTTP/1.1\r\n{from}Transfer-Encoding: chunked\r\n\r\n800001\r\n").as_bytes());
    assert!(chunked.starts_with("HTTP/1.1 413 ") && chunked.contains("\r\nConnection: close\r\n"), "{chunked}");
    let counters = proxy.counters();
    assert_eq!((counters["too_large"].as_u64(), counters["forwarded"].as_u64(), counters["faults"].as_u64()), (Some(2), Some(1), Some(0)));
    assert_eq!(proxy.application.seen().len(), 1);
}

#[test]
fn answers_come_back_by_their_length_or_in_chunks() {
    let Some(proxy) = Proxy::start() else { return };
    let ask = |line: &str, more: &str| proxy.send(format!("{line}\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.4\r\n{more}\r\n").as_bytes());
    let close = "Connection: close\r\n";
    // With a length: the headers without the ones of the hop, every line of a name that comes twice.
    assert_eq!(ask("GET /missing HTTP/1.1", close), "HTTP/1.1 404 Not Found\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 5\r\nConnection: close\r\n\r\ngone\n");
    assert_eq!(ask("HEAD /missing HTTP/1.1", close), "HTTP/1.1 404 Not Found\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
    assert_eq!(ask("GET /empty HTTP/1.1", close), "HTTP/1.1 204 No Content\r\nX-App: 1\r\nConnection: close\r\n\r\n");
    let (big, head) = (ask("GET /big HTTP/1.1", close), "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n");
    assert!(big.starts_with(head) && big.len() == head.len() + 1_048_576 && big[head.len()..].bytes().all(|byte| byte == b'x'), "{}", big.len());
    // Chunked: taken out of its chunks and put into new ones; what followed the last chunk is dropped.
    assert_eq!(ask("GET /chunked HTTP/1.1", close), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\nalpha-beta-gamma\r\n0\r\n\r\n");
    assert_eq!(ask("HEAD /chunked HTTP/1.1", close), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n");
    // No length: chunks for a client that knows them, and the connection stays; the end of the connection for one that does not.
    let open = ask("GET /until-close HTTP/1.1", "");
    assert_eq!(open, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n19\r\nuntil the connection ends\r\n0\r\n\r\n<still open>");
    assert_eq!(ask("GET /until-close HTTP/1.0", "Connection: keep-alive\r\n"), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nuntil the connection ends");
    assert_eq!(ask("GET /chunked HTTP/1.0", ""), "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nalpha-beta-gamma");
    let kept = "HTTP/1.1 404 Not Found\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\ngone\n<still open>";
    assert_eq!(ask("GET /missing HTTP/1.0", "Connection: keep-alive\r\n"), kept);
    // Chunks that are broken: what came before is passed on, the end is not said, the connection ends.
    assert_eq!(ask("GET /broken-chunks HTTP/1.1", ""), "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
    assert_eq!(proxy.counters()["upstream_failed"].as_u64(), Some(1));
}

#[test]
fn connections_to_the_application_are_used_again_and_one_that_ended_is_not() {
    let Some(proxy) = Proxy::start() else { return };
    let mut stream = proxy.connect();
    for index in 0..30 {
        stream.write_all(format!("POST /again/{index} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Length: 2\r\n\r\nhi").as_bytes()).unwrap();
        assert!(answer(&mut stream).ends_with(&format!("seen: POST /again/{index} HTTP/1.1")));
    }
    // One connection for all thirty, unless the machine stood still for longer than one is kept.
    let opened = proxy.application.connections.load(Ordering::SeqCst);
    assert!(opened <= 3, "{opened}");
    assert_eq!(proxy.counters()["upstream_reused"].as_u64(), Some(30 - opened as u64));
    // An answer without an end of its own ends the connection it came on: the next request gets a new one.
    stream.write_all(b"GET /until-close HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n").unwrap();
    let (mut chunked, mut rest) = (Vec::new(), [0u8; 256]);
    while !chunked.ends_with(b"0\r\n\r\n") {
        let count = stream.read(&mut rest).unwrap();
        chunked.extend_from_slice(&rest[..count]);
    }
    stream.write_all(b"POST /after HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    assert!(answer(&mut stream).ends_with("seen: POST /after HTTP/1.1"));
    assert_eq!(proxy.application.connections.load(Ordering::SeqCst), opened + 1);
    // One that waited longer than connections are kept is not used: it was closed meanwhile.
    std::thread::sleep(Duration::from_millis(2300));
    stream.write_all(b"POST /later HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    assert!(answer(&mut stream).ends_with("seen: POST /later HTTP/1.1"));
    assert_eq!(proxy.application.connections.load(Ordering::SeqCst), opened + 2);
}

/// The clients the store of a home knows, by reading it the way anybody may.
fn clients(home: &Path) -> Vec<String> {
    let done = Command::new("sqlite3").arg(home.join("immunity.db")).arg("SELECT key FROM principals WHERE key LIKE 'ip:%' ORDER BY key").output();
    match done {
        Ok(done) if done.status.success() => String::from_utf8_lossy(&done.stdout).lines().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn the_client_is_who_the_nearest_proxy_says() {
    let Some(proxy) = Proxy::start() else { return };
    let ask = |lines: &str| proxy.send(format!("GET /page HTTP/1.1\r\nHost: shop.test\r\n{lines}Connection: close\r\n\r\n").as_bytes());
    // The last address is the one the proxy in front added. What stands before it the client wrote.
    for lines in [
        "X-Forwarded-For: 203.0.113.21\r\n",
        "X-Forwarded-For: 198.51.100.1, 203.0.113.22\r\n",
        "X-Forwarded-For: 198.51.100.2\r\nx-forwarded-for:  203.0.113.23 \r\n",
        "X-Forwarded-For: 198.51.100.3, \r\n",
        "X-Forwarded-For:\r\n",
        "",
    ] {
        assert!(ask(lines).starts_with("HTTP/1.1 200 OK\r\n"), "{lines:?}");
    }
    let seen = proxy.application.seen();
    let forwarded: Vec<&str> = seen.iter().map(|request| request.lines().find(|line| line.starts_with("X-Forwarded-For: ")).unwrap()).collect();
    assert_eq!(
        forwarded,
        [
            "X-Forwarded-For: 203.0.113.21, 127.0.0.1",
            "X-Forwarded-For: 198.51.100.1, 203.0.113.22, 127.0.0.1",
            "X-Forwarded-For: 198.51.100.2, 203.0.113.23, 127.0.0.1",
            "X-Forwarded-For: 198.51.100.3,, 127.0.0.1", // as it came, without the blank at its end
            "X-Forwarded-For: 127.0.0.1",
            "X-Forwarded-For: 127.0.0.1",
        ]
    );
    let known = clients(&proxy.home);
    if !known.is_empty() {
        assert_eq!(known, ["ip:127.0.0.1", "ip:203.0.113.21", "ip:203.0.113.22", "ip:203.0.113.23"]);
    }

    // Two proxies in front that each add one: the second from the end, or the first there is.
    let settings = SETTINGS.replace(r#""trust_forwarded_for": true"#, r#""trust_forwarded_for": true, "forwarded_hops": 2"#);
    let Some(behind_two) = Proxy::start_in(&settings, None, &[]) else { return };
    for lines in ["X-Forwarded-For: 198.51.100.1, 203.0.113.31, 10.0.0.2\r\n", "X-Forwarded-For: 203.0.113.32\r\nX-Forwarded-For: 10.0.0.2\r\n", "X-Forwarded-For: 203.0.113.33\r\n"] {
        let answer = behind_two.send(format!("GET /page HTTP/1.1\r\nHost: shop.test\r\n{lines}Connection: close\r\n\r\n").as_bytes());
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{lines:?}");
    }
    let known = clients(&behind_two.home);
    if !known.is_empty() {
        assert_eq!(known, ["ip:203.0.113.31", "ip:203.0.113.32", "ip:203.0.113.33"]);
    }

    // With nobody in front the client is the peer, whatever the request says, and the scheme is the proxy's own.
    let settings = SETTINGS.replace(r#""trust_forwarded_for": true"#, r#""trust_forwarded_for": false"#);
    let Some(alone) = Proxy::start_in(&settings, None, &[]) else { return };
    let answer = alone.send(b"GET /page HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.41\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(alone.application.seen()[0].contains("\r\nX-Forwarded-For: 203.0.113.41, 127.0.0.1\r\nX-Forwarded-Proto: http\r\n"), "{}", alone.application.seen()[0]);
    let known = clients(&alone.home);
    if !known.is_empty() {
        assert_eq!(known, ["ip:127.0.0.1"]);
    }
}

#[test]
fn a_connection_for_every_request_where_none_is_kept() {
    let Some(proxy) = Proxy::start_with(None, &["--idle-upstream", "0"]) else { return };
    let mut stream = proxy.connect();
    for index in 0..5 {
        stream.write_all(format!("GET /each/{index} HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.10\r\n\r\n").as_bytes()).unwrap();
        assert!(answer(&mut stream).ends_with(&format!("seen: GET /each/{index} HTTP/1.1")));
    }
    assert_eq!(proxy.application.connections.load(Ordering::SeqCst), 5);
    assert_eq!(proxy.counters()["upstream_reused"].as_u64(), Some(0));
    // The application is told that no further request comes on the connection.
    assert!(proxy.application.seen().iter().all(|request| request.ends_with("X-Forwarded-Proto: http\r\nConnection: close\r\n\r\n")));
}

#[test]
fn bytes_pass_unread_only_after_the_application_switched() {
    let Some(proxy) = Proxy::start() else { return };
    let from = "Host: shop.test\r\nX-Forwarded-For: 203.0.113.6\r\n";
    // The application takes the handshake: a tunnel, both ways, until one side ends.
    let mut stream = proxy.connect();
    stream.write_all(format!("GET /cable HTTP/1.1\r\n{from}Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Key: k\r\n\r\n").as_bytes()).unwrap();
    let mut chunk = [0u8; 4096];
    let count = stream.read(&mut chunk).unwrap();
    assert_eq!(&chunk[..count], b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    for sent in [&b"ping"[..], b"\x81\x05hello", b"GET /not-a-request HTTP/1.1\r\n\r\n"] {
        stream.write_all(sent).unwrap();
        let count = stream.read(&mut chunk).unwrap();
        assert_eq!(&chunk[..count], [b"echo:", sent].concat());
    }
    drop(stream);
    assert!(proxy.application.seen()[0].ends_with("Sec-WebSocket-Key: k\r\nX-Forwarded-For: 203.0.113.6, 127.0.0.1\r\nX-Forwarded-Proto: http\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
    assert_eq!(proxy.counters()["tunnels"].as_u64(), Some(1));

    // The application does not take it: an answer like any other, and the next request is judged.
    let mut stream = proxy.connect();
    stream.write_all(format!("GET /plain HTTP/1.1\r\n{from}Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n").as_bytes()).unwrap();
    assert!(answer(&mut stream).starts_with("HTTP/1.1 200 OK\r\n"));
    stream.write_all(format!("GET {ATTACK} HTTP/1.1\r\n{from}\r\n").as_bytes()).unwrap();
    assert!(answer(&mut stream).starts_with("HTTP/1.1 403 Forbidden\r\n"));
    drop(stream);
    // A handshake that is refused never arrives.
    let refused = proxy.send(format!("GET /cable?q=1'+union+select+1 HTTP/1.1\r\n{from}Connection: Upgrade, close\r\nUpgrade: websocket\r\n\r\n").as_bytes());
    assert!(refused.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{refused}");
    // A switch to anything else is not asked of the application at all.
    let other = proxy.send(
        b"GET /cable HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.7\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n\
          PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    );
    assert!(other.starts_with("HTTP/1.1 200 OK\r\n") && other.contains("HTTP/1.1 400 Bad Request\r\n"), "{other}");
    let seen = proxy.application.seen();
    assert_eq!(seen.len(), 3);
    assert!(!seen[2].to_ascii_lowercase().contains("upgrade"), "{}", seen[2]);
    assert_eq!(proxy.counters()["tunnels"].as_u64(), Some(1));
}

#[test]
fn the_counters_have_a_target_that_is_no_path() {
    let Some(proxy) = Proxy::start() else { return };
    let counters = proxy.counters();
    let of_the_engine = ["judged", "refused", "refused_from_memory", "not_judged", "not_recorded", "failed", "rules", "rules_not_portable"];
    for name in of_the_engine.into_iter().chain(["unreadable", "too_large", "faults", "forwarded", "upstream_failed", "upstream_reused", "tunnels", "shadow_lines"]) {
        assert!(counters[name].is_u64(), "{name}: {counters}");
    }
    assert!(counters["rules"].as_u64() > Some(5));
    // The path of that name is the application's, and so is every other.
    let passed = proxy.send(b"GET /immunity/edge HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.8\r\nConnection: close\r\n\r\n");
    assert!(passed.ends_with("seen: GET /immunity/edge HTTP/1.1"), "{passed}");
    // Asked for in any other way it is a target that names nothing of the application.
    for asked in ["POST immunity:edge HTTP/1.1\r\nContent-Length: 0\r\n\r\n", "GET immunity:edge HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi", "GET immunity:edges HTTP/1.1\r\n\r\n"] {
        assert!(proxy.send(asked.as_bytes()).starts_with("HTTP/1.1 400 "), "{asked}");
    }
    assert_eq!(proxy.application.seen().len(), 1);
}

#[test]
fn an_application_that_cannot_be_reached_and_an_upstream_that_is_not_plain_http() {
    for (upstream, said) in [("https://127.0.0.1:8443", "does not do TLS"), ("127.0.0.1:8000", "must look like http://host:port"), ("http://127.0.0.1:8000/app", "must look like http://host:port")] {
        let done = Command::new(env!("CARGO_BIN_EXE_immunity-edge")).args(["proxy", "--listen", "127.0.0.1:0", "--home", "/nonexistent", "--upstream", upstream]).output().unwrap();
        let stderr = String::from_utf8_lossy(&done.stderr);
        assert_eq!(done.status.code(), Some(2), "{upstream}");
        assert!(stderr.contains(said) && stderr.contains(upstream), "{stderr}");
    }
    // Nothing listens where the application should be.
    let unused = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let Some(proxy) = Proxy::start_with(Some(unused), &[]) else { return };
    let mut stream = proxy.connect();
    for _ in 0..3 {
        stream.write_all(b"POST /a HTTP/1.1\r\nHost: shop.test\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Length: 2\r\n\r\nhi").unwrap();
        let answer = answer(&mut stream);
        assert!(answer.starts_with("HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\n") && answer.ends_with("{\"error\": \"upstream unavailable\"}"), "{answer}");
    }
    assert_eq!(proxy.counters()["upstream_failed"].as_u64(), Some(3));
}
