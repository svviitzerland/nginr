//! Lock-free frequency estimation, ported in spirit from Pingora's `pingora-limits`.
//!
//! `Estimator` is a count-min sketch over atomics; `Rate` keeps two of them and computes a
//! sliding-window rate (previous window weighted by the remaining fraction + current window),
//! the technique Cloudflare describes for its rate limiting.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant};

/// Counts open connections per client address. An IPv6 client owns a whole /64, so those
/// are counted by prefix: one count per address would be no limit at all.
pub struct PerIp {
    shards: Box<[Mutex<std::collections::HashMap<u64, u32, ahash::RandomState>>]>,
    hasher: ahash::RandomState,
}

impl Default for PerIp {
    fn default() -> Self {
        PerIp {
            shards: (0..32).map(|_| Mutex::new(Default::default())).collect(),
            hasher: ahash::RandomState::new(),
        }
    }
}

impl PerIp {
    fn key(&self, ip: std::net::IpAddr) -> u64 {
        match ip {
            std::net::IpAddr::V4(a) => self.hasher.hash_one(a),
            std::net::IpAddr::V6(a) => self.hasher.hash_one(&a.octets()[..8]),
        }
    }
    /// Count one more connection for `ip` unless it already holds `max`.
    pub fn enter(&self, ip: std::net::IpAddr, max: usize) -> bool {
        let k = self.key(ip);
        let mut m = self.shards[(k % self.shards.len() as u64) as usize].lock();
        let n = m.entry(k).or_insert(0);
        if *n as usize >= max {
            return false;
        }
        *n += 1;
        true
    }
    pub fn leave(&self, ip: std::net::IpAddr) {
        let k = self.key(ip);
        let mut m = self.shards[(k % self.shards.len() as u64) as usize].lock();
        if let Some(n) = m.get_mut(&k) {
            *n -= 1;
            if *n == 0 {
                m.remove(&k);
            }
        }
    }
}

pub struct Estimator {
    rows: Box<[(Box<[AtomicI64]>, ahash::RandomState)]>,
}

impl Estimator {
    pub fn new(hashes: usize, slots: usize) -> Self {
        Estimator {
            rows: (0..hashes)
                .map(|_| {
                    (
                        (0..slots)
                            .map(|_| AtomicI64::new(0))
                            .collect::<Vec<_>>()
                            .into_boxed_slice(),
                        ahash::RandomState::new(),
                    )
                })
                .collect(),
        }
    }

    pub fn incr<T: Hash>(&self, key: &T, v: i64) -> i64 {
        self.rows.iter().fold(i64::MAX, |min, (slots, h)| {
            let i = (h.hash_one(key) as usize) % slots.len();
            let cur = slots[i].fetch_add(v, Ordering::Relaxed) + v;
            min.min(cur)
        })
    }

    pub fn decr<T: Hash>(&self, key: &T, v: i64) {
        for (slots, h) in self.rows.iter() {
            let i = (h.hash_one(key) as usize) % slots.len();
            slots[i].fetch_sub(v, Ordering::Relaxed);
        }
    }

    pub fn get<T: Hash>(&self, key: &T) -> i64 {
        self.rows.iter().fold(i64::MAX, |min, (slots, h)| {
            let i = (h.hash_one(key) as usize) % slots.len();
            min.min(slots[i].load(Ordering::Relaxed))
        })
    }

    pub fn reset(&self) {
        for (slots, _) in self.rows.iter() {
            for s in slots.iter() {
                s.store(0, Ordering::Relaxed);
            }
        }
    }
}

pub struct Rate {
    slots: [Estimator; 2],
    interval: Duration,
    start: Instant,
    /// epoch number of the current window
    epoch: AtomicU64,
    roll: Mutex<()>,
}

/// By name and interval. A config that is turned down in the end must not replace anything.
type Shared = HashMap<(String, Duration), Weak<Rate>>;
static SHARED: LazyLock<Mutex<Shared>> = LazyLock::new(Default::default);

impl Rate {
    /// The counts under `name`, which go on for as long as a configuration uses them.
    pub fn shared(name: String, interval: Duration) -> Arc<Rate> {
        let mut m = SHARED.lock();
        m.retain(|_, r| r.strong_count() > 0);
        let key = (name, interval);
        if let Some(r) = m.get(&key).and_then(Weak::upgrade) {
            return r;
        }
        let r = Arc::new(Rate::new(interval));
        m.insert(key, Arc::downgrade(&r));
        r
    }

    pub fn new(interval: Duration) -> Self {
        Rate {
            slots: [Estimator::new(4, 16 * 1024), Estimator::new(4, 16 * 1024)],
            interval,
            start: Instant::now(),
            epoch: AtomicU64::new(0),
            roll: Mutex::new(()),
        }
    }

    fn now_epoch(&self) -> (u64, f64) {
        let el = self.start.elapsed().as_nanos();
        let iv = self.interval.as_nanos().max(1);
        ((el / iv) as u64, (el % iv) as f64 / iv as f64)
    }

    fn roll_to(&self, e: u64) {
        let cur = self.epoch.load(Ordering::Acquire);
        if cur == e {
            return;
        }
        let _g = self.roll.lock();
        let cur = self.epoch.load(Ordering::Acquire);
        if cur == e {
            return;
        }
        if e == cur + 1 {
            // the slot for the new epoch held epoch cur-1: clear it
            self.slots[(e % 2) as usize].reset();
        } else {
            self.slots[0].reset();
            self.slots[1].reset();
        }
        self.epoch.store(e, Ordering::Release);
    }

    /// Record `n` events for `key`, returning the estimated events in the trailing window.
    pub fn observe<T: Hash>(&self, key: &T, n: i64) -> f64 {
        let (e, frac) = self.now_epoch();
        self.roll_to(e);
        let cur = self.slots[(e % 2) as usize].incr(key, n) as f64;
        let prev = self.slots[((e + 1) % 2) as usize].get(key) as f64;
        prev * (1.0 - frac) + cur
    }

    pub fn estimate<T: Hash>(&self, key: &T) -> f64 {
        let (e, frac) = self.now_epoch();
        self.roll_to(e);
        let cur = self.slots[(e % 2) as usize].get(key) as f64;
        let prev = self.slots[((e + 1) % 2) as usize].get(key) as f64;
        prev * (1.0 - frac) + cur
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimator_counts() {
        let e = Estimator::new(4, 1024);
        e.incr(&"a", 3);
        e.incr(&"b", 1);
        e.decr(&"a", 1);
        assert_eq!(e.get(&"a"), 2);
        assert_eq!(e.get(&"b"), 1);
    }

    #[test]
    fn rate_window() {
        let r = Rate::new(Duration::from_secs(60));
        for _ in 0..10 {
            r.observe(&"k", 1);
        }
        assert!(r.estimate(&"k") >= 10.0);
        assert!(r.estimate(&"other") < 1.0);
    }
}
