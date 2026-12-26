//! Limits on connections and on requests per client.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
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

const ROWS: usize = 4;
const SLOTS: usize = 16 * 1024;

/// A bucket of tokens for each key: a request takes one, and they come back at a steady
/// pace. Without a lock and without an entry per key. What is kept is the time at which the
/// bucket is full again, in a few places picked by hashes. Keys that share a place add up
/// there, and the emptiest place counts, as in a count-min sketch.
pub struct Rate {
    rows: Box<[(Box<[AtomicU64]>, ahash::RandomState)]>,
    start: Instant,
}

/// By name and interval. A config that is turned down in the end must not replace anything.
type Shared = HashMap<(String, Duration), Weak<Rate>>;
static SHARED: LazyLock<Mutex<Shared>> = LazyLock::new(Default::default);

impl Rate {
    /// The state under `name`, which goes on for as long as a configuration uses it.
    pub fn shared(name: String, interval: Duration) -> Arc<Rate> {
        let mut m = SHARED.lock();
        m.retain(|_, r| r.strong_count() > 0);
        let key = (name, interval);
        if let Some(r) = m.get(&key).and_then(Weak::upgrade) {
            return r;
        }
        let r = Arc::new(Rate::default());
        m.insert(key, Arc::downgrade(&r));
        r
    }

    /// Take a token for `key`: one comes back every `pace`, and the bucket holds `size`. If
    /// there is none, how long until there is. A request that is refused takes nothing, so
    /// a client that keeps asking still gets what it is allowed.
    pub fn take<T: Hash>(&self, key: &T, pace: Duration, size: f64) -> Result<(), Duration> {
        self.take_at(key, pace, size, self.start.elapsed())
    }

    fn take_at<T: Hash>(
        &self,
        key: &T,
        pace: Duration,
        size: f64,
        now: Duration,
    ) -> Result<(), Duration> {
        let now = now.as_nanos() as u64;
        let pace = pace.as_nanos().min(u64::MAX as u128 / 4) as u64;
        let room = (pace as f64 * size) as u64;
        let mut full = u64::MAX;
        for (slots, h) in &self.rows {
            let slot = self.slot(slots, h, key);
            let mut was = slot.load(Ordering::Relaxed);
            let then = loop {
                let then = was.max(now).saturating_add(pace);
                match slot.compare_exchange_weak(was, then, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break then,
                    Err(other) => was = other,
                }
            };
            full = full.min(then);
        }
        let over = (full - now).saturating_sub(room);
        if over == 0 {
            return Ok(());
        }
        for (slots, h) in &self.rows {
            self.slot(slots, h, key).fetch_sub(pace, Ordering::Relaxed);
        }
        Err(Duration::from_nanos(over))
    }

    fn slot<'a, T: Hash>(
        &self,
        slots: &'a [AtomicU64],
        h: &ahash::RandomState,
        key: &T,
    ) -> &'a AtomicU64 {
        &slots[h.hash_one(key) as usize % slots.len()]
    }
}

impl Default for Rate {
    fn default() -> Rate {
        let row = |_| {
            let slots: Vec<_> = (0..SLOTS).map(|_| AtomicU64::new(0)).collect();
            (slots.into_boxed_slice(), ahash::RandomState::new())
        };
        Rate {
            rows: (0..ROWS).map(row).collect(),
            start: Instant::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_asks_too_often_still_gets_what_is_allowed() {
        let r = Rate::default();
        let pace = Duration::from_millis(100);
        // 20 a second for five seconds, with 10 a second allowed and 15 at once
        let mut got = [0; 5];
        for i in 0..100u64 {
            let now = Duration::from_millis(1000 + i * 50);
            got[i as usize / 20] += r.take_at(&"a", pace, 15.0, now).is_ok() as u32;
        }
        assert_eq!(got.iter().sum::<u32>(), 64, "{got:?}");
        assert!(got[2..].iter().all(|n| (9..=11).contains(n)), "{got:?}");
        assert!(r.take_at(&"b", pace, 15.0, Duration::from_secs(6)).is_ok());
    }

    #[test]
    fn all_at_once_and_then_one_by_one() {
        let r = Rate::default();
        let (pace, now) = (Duration::from_secs(12), Duration::from_secs(100));
        for _ in 0..5 {
            assert!(r.take_at(&1, pace, 5.0, now).is_ok());
        }
        assert_eq!(r.take_at(&1, pace, 5.0, now), Err(pace));
        assert_eq!(r.take_at(&1, pace, 5.0, now), Err(pace));
        assert!(r.take_at(&1, pace, 5.0, now + pace).is_ok());
        assert!(r.take_at(&1, pace, 5.0, now + pace).is_err());
        // nothing is allowed at all
        assert!(r.take_at(&2, Duration::MAX, 0.0, now).is_err());
        assert!(r.take_at(&2, Duration::MAX, 0.0, now).is_err());
    }
}
