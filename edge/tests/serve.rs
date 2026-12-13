//! `immunity-edge serve` between a client and a stand-in for the engine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ENGINE_ANSWER: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nServer: stand-in\r\nX-Immunity-Action: deny\r\nX-Immunity-Reference: 0123456789ab\r\nContent-Length: 5\r\n\r\nnope\n";

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

/// A policy the engine has just written.
fn policy(blocked: &str, burst: u32) -> String {
    policy_written(blocked, burst, now())
}

fn policy_written(blocked: &str, burst: u32, generated: f64) -> String {
    format!(
        r#"{{"format": 1, "generated": {generated}, "refer_all": [], "blocked": {{"{blocked}": 4102444800.0}},
        "suspect": ["198.51.100.4"], "decoys": ["/.env"], "tokens": ["faa668b471eadea47ee3"],
        "burst": {{"requests": {burst}, "seconds": 60.0}},
        "rules": [{{"id": "sqli", "match": {{"field": "target", "op": "regex", "value": "\\bunion\\s+select\\b"}}}},
                  {{"id": "glob", "match": {{"all": [{{"field": "route", "value": "/files"}}, {{"field": "path", "op": "glob", "value": "*"}}]}}}}],
        "legacy_entities": ["amp", "lt", "gt"], "secret_headers": ["authorization", "cookie"], "secret_params": ["password"]}}"#
    )
}

/// A stand-in for the engine: it keeps the head of every request it gets and gives one answer.
struct Engine {
    port: u16,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Engine {
    fn start() -> Engine {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&heads);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    let mut buffer = Vec::new();
                    loop {
                        let end = loop {
                            if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                                break at + 4;
                            }
                            let mut chunk = [0u8; 4096];
                            match stream.read(&mut chunk) {
                                Ok(count) if count > 0 => buffer.extend_from_slice(&chunk[..count]),
                                _ => return,
                            }
                        };
                        seen.lock().unwrap().push(buffer.drain(..end).collect());
                        if stream.write_all(ENGINE_ANSWER).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Engine { port, heads }
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().iter().map(|head| String::from_utf8_lossy(head).into_owned()).collect()
    }
}

struct Edge {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Edge {
    fn start(engine_port: u16, policy_text: Option<&str>, extra: &[&str]) -> Edge {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("immunity-edge-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(text) = policy_text {
            std::fs::write(dir.join("policy.json"), text).unwrap();
        }
        // A port that was free a moment ago may have been taken by the edge of another test, which
        // run side by side. Then this edge ends at once, and what answers on the port is the other
        // one: so the edge must be seen to be running, and is started again elsewhere if it is not.
        for _ in 0..20 {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let mut child = Command::new(env!("CARGO_BIN_EXE_immunity-edge"))
                .args(["serve", "--listen", &format!("127.0.0.1:{port}"), "--engine", &format!("127.0.0.1:{engine_port}"), "--dir"])
                .arg(&dir)
                .args(extra)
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
                assert!(Instant::now() < deadline, "the edge did not start");
                std::thread::sleep(Duration::from_millis(20));
            };
            if running {
                return Edge { child, port, dir };
            }
        }
        panic!("the edge did not find a port of its own");
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    }

    /// One request on a connection of its own.
    fn ask(&self, request: &str) -> String {
        let mut stream = self.connect();
        stream.write_all(request.as_bytes()).unwrap();
        answer(&mut stream)
    }

    fn counters(&self) -> serde_json::Value {
        let text = self.ask("GET /immunity/edge HTTP/1.1\r\nHost: edge\r\n\r\n");
        serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }
}

impl Drop for Edge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Read one response: the head, and as many bytes of body as it says.
fn answer(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).unwrap(), 1, "connection closed inside a response: {:?}", String::from_utf8_lossy(&bytes));
        bytes.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    let length: usize = head.split("content-length: ").nth(1).map_or(0, |rest| rest.split("\r\n").next().unwrap().parse().unwrap());
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).unwrap();
    bytes.extend_from_slice(&body);
    String::from_utf8(bytes).unwrap()
}

fn check(target: &str, ip: &str, more: &str) -> String {
    format!("GET /check HTTP/1.1\r\nHost: immunity_authz\r\nX-Original-URI: {target}\r\nX-Original-Method: GET\r\nX-Real-IP: {ip}\r\nUser-Agent: Mozilla/5.0\r\n{more}\r\n")
}

const PASSED: &str = "HTTP/1.1 204 No Content\r\nX-Immunity-Action: allow\r\nX-Immunity-Edge: passed\r\nContent-Length: 0\r\n\r\n";
const BLOCKED: &str = "HTTP/1.1 403 Forbidden\r\nX-Immunity-Action: deny\r\nX-Immunity-Edge: blocked\r\nContent-Length: 0\r\n\r\n";
const UNREACHABLE: &str = "HTTP/1.1 204 No Content\r\nX-Immunity-Action: allow\r\nX-Immunity-Edge: engine-unreachable\r\nContent-Length: 0\r\n\r\n";

#[test]
fn passes_refuses_and_asks() {
    let engine = Engine::start();
    let edge = Edge::start(engine.port, Some(&policy("203.0.113.9", 1000)), &[]);
    let from_engine = String::from_utf8_lossy(ENGINE_ANSWER).into_owned();

    assert_eq!(edge.ask(&check("/products/42?tab=reviews", "203.0.113.7", "")), PASSED);
    assert_eq!(edge.ask(&check("/products/42?q=union+select", "203.0.113.9", "")), BLOCKED);
    assert!(engine.heads().is_empty());

    // Everything that needs judgement reaches the engine as it was sent, and its answer comes back as it was given.
    let asked = [
        check("/products/42?q=1+union+select+2", "203.0.113.7", ""),
        check("/products/%34%32", "203.0.113.7", ""),
        check("/files/", "203.0.113.7", ""),
        check("/.env", "203.0.113.7", ""),
        check("/a", "203.0.113.7", "Cookie: sid=FAA668B471EADEA47EE3\r\n"),
        check("/a", "198.51.100.4", ""),
        check("/a", "203.0.113.7", "Accept: a\r\nAccept: b\r\n"),
        check("/a", "203.0.113.7", "X-Folded: a\r\n b\r\n"),
        check("/a", "203.0.113.7", "no colon here\r\n"),
        check("/a", "203.0.113.7", "X-Immunity-Rate: 0\r\n"),
        check("/a", "203.0.113.7", "X-Trailing: space \r\n"),
        check("/a", "203.0.113.7", "X-Real-IP: 203.0.113.9\r\n"),
        "GET /immunity/health HTTP/1.1\r\nHost: a\r\n\r\n".to_string(),
        "GET /immunity/decoy HTTP/1.1\r\nX-Original-URI: /.env\r\nX-Original-Method: GET\r\nX-Real-IP: 203.0.113.9\r\n\r\n".to_string(),
        "GET /check HTTP/1.1\r\nX-Forwarded-Uri: /a\r\nX-Forwarded-Method: GET\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n".to_string(),
        "TRACE /check HTTP/1.1\r\nX-Original-URI: /a\r\nX-Original-Method: GET\r\nX-Real-IP: 203.0.113.9\r\n\r\n".to_string(),
    ];
    for request in &asked {
        assert_eq!(edge.ask(request), from_engine, "{request:?}");
    }
    assert_eq!(engine.heads(), asked);

    let counters = edge.counters();
    assert_eq!((counters["passed"].as_u64(), counters["refused"].as_u64(), counters["asked"].as_u64()), (Some(1), Some(1), Some(asked.len() as u64)));
    assert_eq!(counters["engine_unreachable"], 0);
    assert_eq!(counters["rules"], 2);
    assert_eq!(counters["unknown_rules"], serde_json::json!(["glob"]));
    assert_eq!(counters["refer_all"], serde_json::json!([]));
    assert!(counters["policy_generated"].as_f64().unwrap() > now() - 30.0);
    assert!(counters["policy_age_seconds"].as_f64().unwrap() > 0.0);
    assert_eq!(counters["policy_stale"], false);
}

#[test]
fn keeps_connections_and_counts_bursts() {
    let engine = Engine::start();
    let edge = Edge::start(engine.port, Some(&policy("203.0.113.9", 5)), &[]);
    let mut stream = edge.connect();
    // Five requests are within the burst, sent in two writes on one connection.
    let five = check("/a", "203.0.113.20", "").repeat(5);
    stream.write_all(&five.as_bytes()[..100]).unwrap();
    stream.flush().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    stream.write_all(&five.as_bytes()[100..]).unwrap();
    for _ in 0..5 {
        assert_eq!(answer(&mut stream), PASSED);
    }
    // The sixth is beyond it: the engine is asked and told how many there were, before anything
    // the client may have said about that itself.
    stream.write_all(check("/a", "203.0.113.20", "X-Immunity-Rate: 1\r\n").as_bytes()).unwrap();
    assert_eq!(answer(&mut stream).as_bytes(), ENGINE_ANSWER);
    assert_eq!(engine.heads(), [check("/a", "203.0.113.20", "X-Immunity-Rate: 1\r\n").replacen("\r\n", "\r\nX-Immunity-Rate: 6\r\n", 1)]);
    // Another address is not affected, and a blocked one is refused however much it sends.
    stream.write_all(check("/a", "203.0.113.21", "").as_bytes()).unwrap();
    assert_eq!(answer(&mut stream), PASSED);
    for _ in 0..8 {
        stream.write_all(check("/a", "203.0.113.9", "").as_bytes()).unwrap();
        assert_eq!(answer(&mut stream), BLOCKED);
    }
    // A body is read with its request and goes to the engine with it; the connection goes on.
    let with_body = "POST /immunity/other HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody";
    stream.write_all(format!("{with_body}{}", check("/b", "203.0.113.21", "")).as_bytes()).unwrap();
    assert_eq!(answer(&mut stream).as_bytes(), ENGINE_ANSWER);
    assert_eq!(answer(&mut stream), PASSED);
    // "Connection: close" is honoured.
    stream.write_all(check("/c", "203.0.113.21", "Connection: close\r\n").as_bytes()).unwrap();
    assert_eq!(answer(&mut stream), PASSED.replace("Content-Length", "Connection: close\r\nContent-Length"));
    assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
    // Requests the edge cannot frame end the connection without an answer.
    for unframed in ["POST /check HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", "POST /check HTTP/1.1\r\nContent-Length: 2000000\r\n\r\n", "\r\n"] {
        let mut stream = edge.connect();
        stream.write_all(unframed.as_bytes()).unwrap();
        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0, "{unframed:?}");
    }
}

#[test]
fn asks_about_everything_until_there_is_a_policy_and_follows_it_after() {
    let engine = Engine::start();
    let edge = Edge::start(engine.port, None, &[]);
    assert_eq!(edge.ask(&check("/a", "203.0.113.7", "")).as_bytes(), ENGINE_ANSWER);
    assert_eq!(edge.ask(&check("/a", "203.0.113.9", "")).as_bytes(), ENGINE_ANSWER);
    assert_eq!(edge.counters()["policy_generated"], serde_json::Value::Null);

    let settled = |expected: &str, ip: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while edge.ask(&check("/a", ip, "")) != expected {
            assert!(Instant::now() < deadline, "the policy was not taken up");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let replace = |text: &str| {
        std::fs::write(edge.dir.join("policy.tmp"), text).unwrap();
        std::fs::rename(edge.dir.join("policy.tmp"), edge.dir.join("policy.json")).unwrap();
    };
    replace(&policy("203.0.113.9", 1000));
    settled(BLOCKED, "203.0.113.9");
    assert_eq!(edge.ask(&check("/a", "203.0.113.7", "")), PASSED);
    // A file that cannot be understood changes nothing.
    replace("{\"format\": 1, \"generated\": ");
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(edge.ask(&check("/a", "203.0.113.9", "")), BLOCKED);
    assert_eq!(edge.ask(&check("/a", "203.0.113.7", "")), PASSED);
    replace(&policy("203.0.113.30", 1000));
    settled(PASSED, "203.0.113.9");
    assert_eq!(edge.ask(&check("/a", "203.0.113.30", "")), BLOCKED);
}

#[test]
fn a_policy_that_is_no_longer_kept_current_decides_nothing() {
    let engine = Engine::start();
    let edge = Edge::start(engine.port, Some(&policy_written("203.0.113.9", 1000, now() - 120.0)), &[]);
    // Not even who is blocked: the engine knows, and the engine is asked.
    assert_eq!(edge.ask(&check("/a", "203.0.113.9", "")).as_bytes(), ENGINE_ANSWER);
    assert_eq!(edge.ask(&check("/a", "203.0.113.7", "")).as_bytes(), ENGINE_ANSWER);
    let counters = edge.counters();
    assert_eq!(counters["policy_stale"], true);
    assert_eq!((counters["passed"].as_u64(), counters["refused"].as_u64()), (Some(0), Some(0)));
}

#[test]
fn passes_when_the_engine_is_away_but_still_refuses() {
    // Keep the port reserved throughout the test. A parallel stand-in could otherwise
    // claim the released port and turn the simulated outage into a real engine reply.
    let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unavailable.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for connection in unavailable.incoming() {
            if connection.is_err() {
                break;
            }
            drop(connection);
        }
    });
    let edge = Edge::start(port, Some(&policy("203.0.113.9", 1000)), &[]);
    assert_eq!(edge.ask(&check("/a?q=union+select", "203.0.113.7", "")), UNREACHABLE);
    assert_eq!(edge.ask("GET /immunity/health HTTP/1.1\r\n\r\n"), UNREACHABLE);
    assert_eq!(edge.ask(&check("/a?q=union+select", "203.0.113.9", "")), BLOCKED);
    assert_eq!(edge.ask(&check("/a", "203.0.113.7", "")), PASSED);
    let counters = edge.counters();
    assert_eq!((counters["engine_unreachable"].as_u64(), counters["asked"].as_u64()), (Some(2), Some(2)));
}

#[test]
fn writes_down_what_it_passed() {
    let engine = Engine::start();
    let edge = Edge::start(engine.port, Some(&policy("203.0.113.9", 1000)), &["--sample", "2"]);
    let cookie = "Cookie: sid=1\r\nX-Forwarded-For: 198.51.100.1\r\nAccept-Language: en\r\n";
    for target in ["/one", "/Two?b=1", "/three"] {
        assert_eq!(edge.ask(&check(target, "203.0.113.7", cookie)), PASSED);
    }
    assert_eq!(edge.ask(&check("/four", "203.0.113.8", "")), PASSED);
    let path = edge.dir.join("passed.jsonl");
    let deadline = Instant::now() + Duration::from_secs(8);
    let lines = loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().count() >= 4 {
            break text;
        }
        assert!(Instant::now() < deadline, "passed.jsonl was not written: {text:?}");
        std::thread::sleep(Duration::from_millis(100));
    };
    let records: Vec<serde_json::Value> = lines.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let counted = |ip: &str| records.iter().filter(|record| record["ip"] == ip).filter_map(|record| record["n"].as_u64()).sum::<u64>();
    assert_eq!((counted("203.0.113.7"), counted("203.0.113.8")), (3, 1));
    assert!(records.iter().all(|record| record["t"].as_f64().unwrap() > 1.7e9));
    // Every second passed request in full: the second and the fourth.
    let samples: Vec<&serde_json::Value> = records.iter().filter(|record| record.get("target").is_some()).collect();
    assert_eq!(samples.len(), 2);
    assert_eq!((samples[0]["target"].as_str(), samples[0]["method"].as_str(), samples[0]["ip"].as_str()), (Some("/Two?b=1"), Some("GET"), Some("203.0.113.7")));
    assert_eq!(samples[1]["target"], "/four");
    // Names in lower case and in the order they came, secrets emptied, the proxy's own headers left out.
    let sample_line = lines.lines().find(|line| line.contains("/Two?b=1")).unwrap();
    assert!(sample_line.ends_with(r#""headers":{"host":"immunity_authz","user-agent":"Mozilla/5.0","cookie":"","accept-language":"en"}}"#), "{sample_line}");
}
