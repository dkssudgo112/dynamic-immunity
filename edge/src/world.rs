//! The clock and the entropy the engine works with: the real ones, or a script.
//!
//! Everything the engine takes from outside itself and the store comes through here, so that a
//! sequence of requests can be replayed and compared with the Python engine step by step.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub trait World: Send + Sync {
    /// Seconds since the epoch: Python's `time.time()` and the engine's clock.
    fn now(&self) -> f64;
    /// `uuid.uuid4().hex`.
    fn uuid_hex(&self) -> String;
    /// `random.random()`: a number in [0, 1).
    fn random(&self) -> f64;
    /// True when SQLite's `RANDOM()` is to come from `sqlite_random` on every connection.
    fn scripts_sqlite(&self) -> bool {
        false
    }
    /// The next value of SQLite's `RANDOM()`, for a world that scripts it.
    fn sqlite_random(&self) -> i64 {
        0
    }
}

/// The system clock and numbers nobody can predict from outside the process.
// Constructed by the server layer, which is the next stage; `replay` runs on a script.
#[allow(dead_code)]
pub struct Real {
    keys: RandomState,
    drawn: AtomicU64,
}

#[allow(dead_code)]
impl Real {
    pub fn new() -> Real {
        Real { keys: RandomState::new(), drawn: AtomicU64::new(0) }
    }

    /// 64 bits from a keyed hash of a counter. The keys come from the operating system.
    fn bits(&self) -> u64 {
        let mut hasher = self.keys.build_hasher();
        hasher.write_u64(self.drawn.fetch_add(1, Ordering::Relaxed));
        hasher.finish()
    }
}

impl World for Real {
    fn now(&self) -> f64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
    }

    fn uuid_hex(&self) -> String {
        // Version 4, variant 1, as `uuid.uuid4()` makes them.
        let high = (self.bits() & !0xf000) | 0x4000;
        let low = (self.bits() & !(0xc000 << 48)) | (0x8000 << 48);
        format!("{high:016x}{low:016x}")
    }

    fn random(&self) -> f64 {
        (self.bits() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// A world that says what it is told to: the time of the line being replayed, and sequences that
/// the Python side of the comparison produces as well.
pub struct Scripted {
    now: AtomicU64,
    uuids: AtomicU64,
    randoms: AtomicU64,
    sqlite: AtomicU64,
}

impl Scripted {
    pub fn new(now: f64) -> Scripted {
        Scripted { now: AtomicU64::new(now.to_bits()), uuids: AtomicU64::new(0), randoms: AtomicU64::new(0), sqlite: AtomicU64::new(0) }
    }

    pub fn set(&self, now: f64) {
        self.now.store(now.to_bits(), Ordering::SeqCst);
    }
}

impl World for Scripted {
    fn now(&self) -> f64 {
        f64::from_bits(self.now.load(Ordering::SeqCst))
    }

    fn uuid_hex(&self) -> String {
        let n = self.uuids.fetch_add(1, Ordering::SeqCst) + 1;
        format!("{:010x}{}", n, "0".repeat(22))
    }

    fn random(&self) -> f64 {
        let n = self.randoms.fetch_add(1, Ordering::SeqCst) + 1;
        (n.wrapping_mul(2654435761) % 4294967296) as f64 / 4294967296.0
    }

    fn scripts_sqlite(&self) -> bool {
        true
    }

    fn sqlite_random(&self) -> i64 {
        let n = self.sqlite.fetch_add(1, Ordering::SeqCst) + 1;
        (n.wrapping_mul(0x9E37_79B9_7F4A_7C15) % (1u64 << 63)) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script() {
        let world = Scripted::new(5.0);
        assert_eq!(world.now(), 5.0);
        world.set(7.5);
        assert_eq!(world.now(), 7.5);
        assert_eq!(world.uuid_hex(), "00000000010000000000000000000000");
        assert_eq!(world.uuid_hex(), "00000000020000000000000000000000");
        assert_eq!(world.random(), 2654435761.0 / 4294967296.0);
        assert_eq!(world.random(), ((2u64 * 2654435761) % 4294967296) as f64 / 4294967296.0);
        assert_eq!(world.sqlite_random(), (0x9E37_79B9_7F4A_7C15u64 % (1 << 63)) as i64);
        assert!(world.sqlite_random() >= 0);
    }

    #[test]
    fn the_real_one() {
        let world = Real::new();
        assert!(world.now() > 1_700_000_000.0);
        let (first, second) = (world.uuid_hex(), world.uuid_hex());
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
        assert_eq!(&first[12..13], "4");
        assert!(matches!(&first[16..17], "8" | "9" | "a" | "b"));
        for _ in 0..1000 {
            let drawn = world.random();
            assert!((0.0..1.0).contains(&drawn));
        }
        assert!(!world.scripts_sqlite());
    }
}
