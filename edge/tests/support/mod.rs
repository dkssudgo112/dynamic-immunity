//! Learn the address from the child that actually owns the socket.
use std::fs;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub fn start(command: &mut Command, dir: &Path) -> (Child, u16) {
    // A free port probe can connect to another parallel test before our own
    // process has bound its listener. Let the OS allocate the port just once.
    let log = dir.join("startup.log");
    let mut child = command
        .args(["--listen", "127.0.0.1:0"])
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let message = fs::read_to_string(&log).unwrap_or_default();
        if let Some(status) = child.try_wait().unwrap() {
            panic!("edge exited at startup ({status}): {message}");
        }
        let port = message
            .lines()
            .filter(|line| line.starts_with("immunity-edge: "))
            .find_map(|line| {
                line.split_once(" on 127.0.0.1:")?
                    .1
                    .split_once(',')?
                    .0
                    .parse::<u16>()
                    .ok()
            });
        if let Some(port) = port.filter(|p| *p > 0) {
            return (child, port);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("edge did not report a bound loopback address: {message}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
