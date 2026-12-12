//! Load for an authorization endpoint (`immunity authz`, `immunity-edge serve`, `immunity-edge check`).
//!
//! Each connection is one thread that sends check requests in the shape nginx's `auth_request` gives
//! them, one after another, for a number of seconds. Answers are counted by status, and the time each
//! took is kept for one request in sixteen.
//!
//!     immunity-loadgen --to 127.0.0.1:9191 --connections 64 --seconds 5
//!         [--clients N]        how many different client addresses take turns (default: 4,000,000, so nearly
//!                              every request comes from a new one); 1 is one client sending everything
//!         [--hostile PERCENT]  share of requests that carry an attack (default 0)
//!         [--target PATH]      the ordinary request (default /products/42?page=2&sort=price)
//!         [--new-connections]  a connection for every request, as a proxy without keepalive makes them
//!         [--warmup SECONDS]   send for this long before counting, for example until every client is known
//!
//! Prints one line of JSON.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HOSTILE: [&str; 6] = [
    "/search?q=1%27%20union%20select%20password%20from%20users--",
    "/download?file=..%2f..%2f..%2fetc%2fpasswd",
    "/item?id=1;cat%20/etc/passwd",
    "/page?next=http://169.254.169.254/latest/meta-data/",
    "/q?x=%3Cscript%3Ealert(1)%3C/script%3E",
    "/.env",
];

struct Options {
    to: String,
    connections: usize,
    seconds: u64,
    clients: u64,
    hostile: u64,
    target: String,
    new_connections: bool,
    warmup: u64,
}

fn options() -> Result<Options, String> {
    let mut options = Options {
        to: String::new(),
        connections: 8,
        seconds: 5,
        clients: 4_000_000,
        hostile: 0,
        target: "/products/42?page=2&sort=price".to_string(),
        new_connections: false,
        warmup: 0,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(name) = arguments.next() {
        if name == "--new-connections" {
            options.new_connections = true;
            continue;
        }
        let value = arguments.next().ok_or_else(|| format!("{name} needs a value"))?;
        let number = || value.parse::<u64>().map_err(|_| format!("{name} needs a number"));
        match name.as_str() {
            "--to" => options.to = value,
            "--connections" => options.connections = number()? as usize,
            "--seconds" => options.seconds = number()?,
            "--clients" => options.clients = number()?.max(1),
            "--hostile" => options.hostile = number()?.min(100),
            "--target" => options.target = value,
            "--warmup" => options.warmup = number()?,
            _ => return Err(format!("unknown option {name}")),
        }
    }
    if options.to.is_empty() {
        return Err("--to HOST:PORT is required".to_string());
    }
    Ok(options)
}

#[derive(Default)]
struct Tally {
    sent: u64,
    passed: u64,
    refused: u64,
    other: u64,
    failed: u64,
    micros: Vec<u32>,
}

/// Read one answer: the head, and as many bytes of body as its Content-Length says. Returns the status.
fn answer(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<u16> {
    buffer.clear();
    let mut chunk = [0u8; 4096];
    let head = loop {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..count]);
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let text = String::from_utf8_lossy(&buffer[..head]).to_ascii_lowercase();
    let length = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buffer.len() < head + length {
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..count]);
    }
    text.get(9..12)?.parse().ok()
}

fn worker(options: &Options, stop: &AtomicBool, next: &AtomicU64, counting: &AtomicBool) -> Tally {
    let mut tally = Tally::default();
    let mut buffer = Vec::with_capacity(4096);
    let mut stream: Option<TcpStream> = None;
    while !stop.load(Ordering::Relaxed) {
        let turn = next.fetch_add(1, Ordering::Relaxed);
        let client = turn % options.clients;
        // Spread over the turns, so that every connection sends its share of each kind.
        let target = if turn % 100 < options.hostile { HOSTILE[(turn / 100) as usize % HOSTILE.len()] } else { options.target.as_str() };
        let request = format!(
            "GET /check HTTP/1.1\r\nHost: immunity_authz\r\nX-Original-URI: {target}\r\nX-Original-Method: GET\r\nX-Real-IP: 10.{}.{}.{}\r\n\
             User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36\r\n\
             Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\n\
             Accept-Encoding: gzip, deflate, br\r\nCookie: sid=0123456789abcdef; theme=dark\r\nReferer: https://shop.example/products\r\n{}\r\n",
            (client >> 16) & 255,
            (client >> 8) & 255,
            client & 255,
            if options.new_connections { "Connection: close\r\n" } else { "" },
        );
        let started = Instant::now();
        if stream.is_none() {
            stream = TcpStream::connect(&options.to).ok();
            if let Some(open) = &stream {
                let _ = open.set_nodelay(true);
                let _ = open.set_read_timeout(Some(Duration::from_secs(10)));
            }
        }
        let status = match stream.as_mut() {
            Some(open) => open.write_all(request.as_bytes()).ok().and_then(|()| answer(open, &mut buffer)),
            None => None,
        };
        if !counting.load(Ordering::Relaxed) {
            if status.is_none() {
                stream = None;
            }
            if options.new_connections {
                stream = None;
            }
            continue;
        }
        tally.sent += 1;
        match status {
            Some(200..=299) => tally.passed += 1,
            Some(401 | 403) => tally.refused += 1,
            Some(_) => tally.other += 1,
            None => {
                tally.failed += 1;
                stream = None;
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if options.new_connections {
            stream = None;
        }
        if tally.sent % 16 == 1 && status.is_some() {
            tally.micros.push(started.elapsed().as_micros().min(u128::from(u32::MAX)) as u32);
        }
    }
    tally
}

fn main() {
    let options = match options() {
        Ok(options) => Arc::new(options),
        Err(problem) => {
            eprintln!("immunity-loadgen: {problem}");
            std::process::exit(2);
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let next = Arc::new(AtomicU64::new(0));
    let counting = Arc::new(AtomicBool::new(options.warmup == 0));
    let workers: Vec<_> = (0..options.connections)
        .map(|_| {
            let (options, stop, next, counting) = (Arc::clone(&options), Arc::clone(&stop), Arc::clone(&next), Arc::clone(&counting));
            std::thread::Builder::new().stack_size(256 * 1024).spawn(move || worker(&options, &stop, &next, &counting)).expect("a thread for each connection")
        })
        .collect();
    std::thread::sleep(Duration::from_secs(options.warmup));
    counting.store(true, Ordering::Relaxed);
    let started = Instant::now();
    std::thread::sleep(Duration::from_secs(options.seconds));
    stop.store(true, Ordering::Relaxed);
    let mut total = Tally::default();
    for worker in workers {
        let tally = worker.join().unwrap_or_default();
        total.sent += tally.sent;
        total.passed += tally.passed;
        total.refused += tally.refused;
        total.other += tally.other;
        total.failed += tally.failed;
        total.micros.extend(tally.micros);
    }
    let elapsed = started.elapsed().as_secs_f64();
    total.micros.sort_unstable();
    let at = |share: f64| total.micros.get(((total.micros.len() as f64 * share) as usize).min(total.micros.len().saturating_sub(1))).copied().unwrap_or(0);
    let answered = total.passed + total.refused + total.other;
    println!(
        "{{\"connections\": {}, \"seconds\": {:.2}, \"answered\": {}, \"per_second\": {:.0}, \"passed\": {}, \"refused\": {}, \"other\": {}, \
         \"failed\": {}, \"p50_us\": {}, \"p99_us\": {}, \"max_us\": {}}}",
        options.connections,
        elapsed,
        answered,
        answered as f64 / elapsed,
        total.passed,
        total.refused,
        total.other,
        total.failed,
        at(0.50),
        at(0.99),
        total.micros.last().copied().unwrap_or(0),
    );
}
