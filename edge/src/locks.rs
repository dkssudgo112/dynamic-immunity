//! The locks the engine judges under.
//!
//! The Python engine takes one lock for every decision. Here a decision holds:
//!
//! * `Gate`, shared. An event whose principals are not the usual "a client, then its fingerprints"
//!   takes it alone instead, and is then judged as the Python engine would: with nothing else
//!   going on. `http_event` makes no such event.
//! * the stripe of its first principal in `Stripes`, for as long as it takes. Two requests of one
//!   client are judged one after the other, as they are in Python, and a request that cannot have
//!   the stripe within `server.max_wait_ms` is not judged.
//! * for a fingerprint whose record it rewrites, that record's lock in `Records`, from just before
//!   the write until the write is committed. See `engine.rs` for why a fingerprint is not held
//!   for the whole decision.
//!
//! A lock here is never waited for while one that comes later in this list is held, and locks of
//! one kind are taken in ascending order, so there is no cycle of waiters.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

/// A lock that was poisoned is taken all the same: the engine does not panic while holding one,
/// and if it ever did, refusing every later request would be the worse outcome.
pub fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A lock that is held for a few instructions: try again and again instead of going to sleep for
/// it. A thread that sleeps for such a lock sleeps far longer than the lock is held, and has to be
/// woken by whoever lets go of it. If the holder is not running, give it the processor.
pub fn briefly<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    let mut tries = 0u32;
    loop {
        match mutex.try_lock() {
            Ok(guard) => return guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                tries += 1;
                if tries < 200 {
                    std::hint::spin_loop();
                } else if tries < 300 {
                    std::thread::yield_now();
                } else {
                    return locked(mutex); // held for long after all, or there are more threads than processors
                }
            }
        }
    }
}

/// FNV-1a. Only used to spread keys over stripes and shards.
pub fn spread(key: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash ^ (hash >> 29)) as usize
}

thread_local! {
    static SEAT: Cell<usize> = const { Cell::new(usize::MAX) };
}
static SEATS: AtomicUsize = AtomicUsize::new(0);

/// A small number of this thread's own, different for threads that start one after the other.
pub fn seat() -> usize {
    SEAT.with(|seat| {
        if seat.get() == usize::MAX {
            seat.set(SEATS.fetch_add(1, Ordering::Relaxed));
        }
        seat.get()
    })
}

#[repr(align(128))]
struct Apart<T>(T);

// ── one lock per client, with a limit on the wait ─────────

struct Stripe {
    held: Mutex<bool>,
    freed: Condvar,
}

pub struct Stripes {
    stripes: Vec<Stripe>,
}

pub struct Held<'a> {
    stripe: &'a Stripe,
}

impl Stripes {
    pub fn new(count: usize) -> Stripes {
        Stripes { stripes: (0..count.max(1)).map(|_| Stripe { held: Mutex::new(false), freed: Condvar::new() }).collect() }
    }

    /// The stripe of `key`, or None if it is not free by `deadline`. No deadline waits as long as it takes.
    pub fn hold(&self, key: &str, deadline: Option<Instant>) -> Option<Held<'_>> {
        let stripe = &self.stripes[spread(key) % self.stripes.len()];
        // A decision that writes nothing is over in a few microseconds: look again for about that
        // long before going to sleep, which costs many times as much.
        for _ in 0..400 {
            let mut held = briefly(&stripe.held);
            if !*held {
                *held = true;
                return Some(Held { stripe });
            }
            drop(held);
            for _ in 0..16 {
                std::hint::spin_loop();
            }
        }
        let mut held = locked(&stripe.held);
        while *held {
            held = match deadline {
                None => stripe.freed.wait(held).unwrap_or_else(|poisoned| poisoned.into_inner()),
                Some(deadline) => {
                    let left = deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
                    stripe.freed.wait_timeout(held, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0
                }
            };
        }
        *held = true;
        Some(Held { stripe })
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        *locked(&self.stripe.held) = false;
        self.stripe.freed.notify_one();
    }
}

// ── shared by all, or taken alone ─────────────────────────

/// A reader/writer lock in which readers on different threads do not touch the same memory.
pub struct Gate {
    lanes: Vec<Apart<RwLock<()>>>,
}

pub enum Passage<'a> {
    Shared(#[allow(dead_code)] RwLockReadGuard<'a, ()>),
    Alone(#[allow(dead_code)] Vec<RwLockWriteGuard<'a, ()>>),
}

impl Gate {
    pub fn new(lanes: usize) -> Gate {
        Gate { lanes: (0..lanes.max(1)).map(|_| Apart(RwLock::new(()))).collect() }
    }

    pub fn shared(&self) -> Passage<'_> {
        let lane = &self.lanes[seat() % self.lanes.len()].0;
        Passage::Shared(lane.read().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// Every lane, in order: waits until the decisions in progress are done, and those that
    /// arrive meanwhile wait for this one. There is no limit on this wait; it is as long as the
    /// longest decision in progress, and it is only taken for events of an unusual shape.
    pub fn alone(&self) -> Passage<'_> {
        Passage::Alone(self.lanes.iter().map(|lane| lane.0.write().unwrap_or_else(|poisoned| poisoned.into_inner())).collect())
    }
}

// ── the records of fingerprints ───────────────────────────

/// One lock and one count of committed writes for each stripe of records.
pub struct Records {
    locks: Vec<Mutex<()>>,
    written: Vec<AtomicU64>,
}

impl Records {
    pub fn new(count: usize) -> Records {
        let count = count.max(1);
        Records { locks: (0..count).map(|_| Mutex::new(())).collect(), written: (0..count).map(|_| AtomicU64::new(0)).collect() }
    }

    pub fn stripe(&self, key: &str) -> usize {
        spread(key) % self.locks.len()
    }

    pub fn lock(&self, stripe: usize) -> MutexGuard<'_, ()> {
        locked(&self.locks[stripe])
    }

    /// How many writes to records of this stripe have been committed. Read before a record is
    /// read: if it is the same when the record's lock is held, what was read is still what is stored.
    pub fn version(&self, stripe: usize) -> u64 {
        self.written[stripe].load(Ordering::Acquire)
    }

    pub fn wrote(&self, stripe: usize) {
        self.written[stripe].fetch_add(1, Ordering::AcqRel);
    }
}

// ── a number that every thread adds to ────────────────────

/// A count that is added to on every request: each thread adds in a place of its own, so that
/// counting does not make the threads wait for each other's memory.
pub struct Count {
    lanes: Vec<Apart<AtomicU64>>,
}

impl Count {
    pub fn new() -> Count {
        Count { lanes: (0..64).map(|_| Apart(AtomicU64::new(0))).collect() }
    }

    pub fn add(&self, more: u64) {
        self.lanes[seat() % self.lanes.len()].0.fetch_add(more, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.lanes.iter().map(|lane| lane.0.load(Ordering::Relaxed)).sum()
    }
}

// ── counts that every thread adds to ──────────────────────

/// Counts by key, added to by every thread and collected now and then.
///
/// A fingerprint is counted by every request of every client that has it. So that those do not
/// meet at one lock, each thread adds in a lane of its own, and whoever wants the count of a key
/// looks through the lanes.
pub struct Tally {
    lanes: Vec<Mutex<HashMap<String, i64>>>,
    entries: AtomicUsize,
}

impl Tally {
    pub fn new(lanes: usize) -> Tally {
        Tally { lanes: (0..lanes.max(1)).map(|_| Mutex::new(HashMap::new())).collect(), entries: AtomicUsize::new(0) }
    }

    /// How many keys are counted. A key counted in two lanes is two.
    pub fn len(&self) -> usize {
        self.entries.load(Ordering::Relaxed)
    }

    pub fn add(&self, key: &str) {
        let mut lane = briefly(&self.lanes[seat() % self.lanes.len()]);
        match lane.get_mut(key) {
            Some(count) => *count += 1,
            None => {
                lane.insert(key.to_string(), 1);
                self.entries.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The count of `key`, which is then no longer counted.
    pub fn take(&self, key: &str) -> i64 {
        let mut total = 0;
        for lane in &self.lanes {
            if let Some(count) = briefly(lane).remove(key) {
                total += count;
                self.entries.fetch_sub(1, Ordering::Relaxed);
            }
        }
        total
    }

    /// Every count, leaving none.
    pub fn drain(&self) -> Vec<(String, i64)> {
        let mut all: HashMap<String, i64> = HashMap::new();
        for lane in &self.lanes {
            let mut lane = locked(lane);
            self.entries.fetch_sub(lane.len(), Ordering::Relaxed);
            for (key, count) in lane.drain() {
                *all.entry(key).or_insert(0) += count;
            }
        }
        all.into_iter().collect()
    }

    pub fn clear(&self) {
        for lane in &self.lanes {
            let mut lane = locked(lane);
            self.entries.fetch_sub(lane.len(), Ordering::Relaxed);
            lane.clear();
        }
    }
}

// ── a map in parts ────────────────────────────────────────

/// A map from keys to values kept in separately locked parts, with a count of all keys.
pub struct Shards<T> {
    parts: Vec<Mutex<HashMap<String, T>>>,
    keys: AtomicUsize,
}

impl<T> Shards<T> {
    pub fn new(parts: usize) -> Shards<T> {
        Shards { parts: (0..parts.max(1)).map(|_| Mutex::new(HashMap::new())).collect(), keys: AtomicUsize::new(0) }
    }

    pub fn len(&self) -> usize {
        self.keys.load(Ordering::Relaxed)
    }

    pub fn clear(&self) {
        for part in &self.parts {
            let mut part = locked(part);
            self.keys.fetch_sub(part.len(), Ordering::Relaxed);
            part.clear();
        }
    }

    /// Work on the value of `key`, made with `fresh` if there is none.
    pub fn with<R>(&self, key: &str, fresh: impl FnOnce() -> T, work: impl FnOnce(&mut T) -> R) -> R {
        let mut part = briefly(&self.parts[spread(key) % self.parts.len()]);
        if let Some(value) = part.get_mut(key) {
            return work(value);
        }
        self.keys.fetch_add(1, Ordering::Relaxed);
        work(part.entry(key.to_string()).or_insert_with(fresh))
    }

    /// Work on the value of `key` if there is one.
    pub fn peek<R>(&self, key: &str, work: impl FnOnce(&mut T) -> R) -> Option<R> {
        briefly(&self.parts[spread(key) % self.parts.len()]).get_mut(key).map(work)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn a_stripe_is_held_by_one_and_the_wait_has_an_end() {
        let stripes = Arc::new(Stripes::new(8));
        let first = stripes.hold("ip:203.0.113.7", None).unwrap();
        let started = Instant::now();
        assert!(stripes.hold("ip:203.0.113.7", Some(started + Duration::from_millis(30))).is_none());
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(stripes.hold("ip:203.0.113.7", Some(Instant::now())).is_none());
        let other = Arc::clone(&stripes);
        let waiter = std::thread::spawn(move || other.hold("ip:203.0.113.7", Some(Instant::now() + Duration::from_secs(5))).is_some());
        std::thread::sleep(Duration::from_millis(20));
        drop(first);
        assert!(waiter.join().unwrap());
        assert!(stripes.hold("ip:203.0.113.7", Some(Instant::now() + Duration::from_millis(1))).is_some());
    }

    #[test]
    fn the_gate_is_shared_or_taken_alone() {
        let gate = Arc::new(Gate::new(4));
        let shared = gate.shared();
        let (other, entered) = (Arc::clone(&gate), Arc::new(AtomicUsize::new(0)));
        let seen = Arc::clone(&entered);
        let waiter = std::thread::spawn(move || {
            let _alone = other.alone();
            seen.store(1, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(entered.load(Ordering::SeqCst), 0); // not while a decision is in progress
        drop(shared);
        waiter.join().unwrap();
        assert_eq!(entered.load(Ordering::SeqCst), 1);
        let _again = gate.shared();
    }

    #[test]
    fn a_map_in_parts_counts_its_keys() {
        let counts: Shards<i64> = Shards::new(4);
        for round in 0..3 {
            for key in ["a", "b", "c"] {
                assert_eq!(counts.with(key, || 0, |count| { *count += 1; *count }), round + 1);
            }
        }
        assert_eq!(counts.len(), 3);
        assert_eq!(counts.peek("a", |count| *count), Some(3));
        assert_eq!(counts.peek("zz", |count| *count), None);
        counts.clear();
        assert_eq!(counts.len(), 0);
    }

    #[test]
    fn a_tally_adds_up_over_the_threads() {
        let tally = Arc::new(Tally::new(8));
        let workers: Vec<_> = (0..6)
            .map(|_| {
                let tally = Arc::clone(&tally);
                std::thread::spawn(move || {
                    for round in 0..1000 {
                        tally.add("fp:shared");
                        tally.add(if round % 2 == 0 { "ip:even" } else { "ip:odd" });
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(tally.len() >= 3);
        assert_eq!(tally.take("ip:even"), 3000);
        assert_eq!(tally.take("ip:even"), 0);
        let mut rest = tally.drain();
        rest.sort();
        assert_eq!(rest, vec![("fp:shared".to_string(), 6000), ("ip:odd".to_string(), 3000)]);
        assert_eq!(tally.len(), 0);
        tally.add("x");
        tally.clear();
        assert_eq!((tally.len(), tally.take("x")), (0, 0));
    }
}
