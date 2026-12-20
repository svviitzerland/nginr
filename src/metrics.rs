//! Process-wide counters exported in Prometheus text format (free, unlike nginx Plus).

use std::cell::Cell;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

const SHARDS: usize = 32;

#[repr(align(128))]
struct Padded(AtomicI64);

/// A striped counter: each thread writes its own cache line, readers sum. Avoids the
/// cross-core cache-line ping-pong a single atomic causes at hundreds of thousands of req/s.
pub struct Counter([Padded; SHARDS]);

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SHARD: Cell<usize> = Cell::new(NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS);
}

#[inline]
pub fn shard() -> usize {
    SHARD.with(|s| s.get())
}

impl Counter {
    pub const fn new() -> Self {
        Counter([const { Padded(AtomicI64::new(0)) }; SHARDS])
    }
    #[inline]
    pub fn add(&self, n: u64) {
        self.0[shard()].0.fetch_add(n as i64, Ordering::Relaxed);
    }
    #[inline]
    pub fn inc(&self) {
        self.add(1);
    }
    #[inline]
    pub fn dec(&self) {
        self.0[shard()].0.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0
            .iter()
            .map(|c| c.0.load(Ordering::Relaxed))
            .sum::<i64>()
            .max(0) as u64
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}

pub static REQUESTS: Counter = Counter::new();
pub static STATUS: [Counter; 6] = [
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
];
pub static CONNECTIONS_ACTIVE: Counter = Counter::new();
pub static CONNECTIONS_TOTAL: Counter = Counter::new();
pub static CONNECTIONS_SHED: Counter = Counter::new();
pub static TLS_HANDSHAKE_ERRORS: Counter = Counter::new();
pub static UPSTREAM_REQUESTS: Counter = Counter::new();
pub static UPSTREAM_ERRORS: Counter = Counter::new();
pub static CACHE_HITS: Counter = Counter::new();
pub static CACHE_MISSES: Counter = Counter::new();
pub static RATE_LIMITED: Counter = Counter::new();
pub static CONFIG_RELOADS: Counter = Counter::new();

/// Latency histogram buckets (seconds).
pub const BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0,
];
pub static LATENCY: [Counter; 13] = [
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
    Counter::new(),
];
pub static LATENCY_SUM_US: Counter = Counter::new();

pub fn observe(status: u16, secs: f64) {
    REQUESTS.inc();
    let class = (status / 100) as usize;
    STATUS[class.min(5)].inc();
    let idx = BUCKETS
        .iter()
        .position(|b| secs <= *b)
        .unwrap_or(BUCKETS.len());
    LATENCY[idx].inc();
    LATENCY_SUM_US.add((secs * 1e6) as u64);
}

pub fn render() -> String {
    let mut s = String::with_capacity(4096);
    let mut c = |name: &str, help: &str, kind: &str, v: u64| {
        let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}");
    };
    c(
        "nginr_connections_active",
        "Open client connections",
        "gauge",
        CONNECTIONS_ACTIVE.get(),
    );
    c(
        "nginr_connections_total",
        "Accepted client connections",
        "counter",
        CONNECTIONS_TOTAL.get(),
    );
    c(
        "nginr_connections_shed_total",
        "Connections refused by max_connections",
        "counter",
        CONNECTIONS_SHED.get(),
    );
    c(
        "nginr_tls_handshake_errors_total",
        "Failed TLS handshakes",
        "counter",
        TLS_HANDSHAKE_ERRORS.get(),
    );
    c(
        "nginr_upstream_requests_total",
        "Requests sent to upstreams",
        "counter",
        UPSTREAM_REQUESTS.get(),
    );
    c(
        "nginr_upstream_errors_total",
        "Upstream connection/timeout errors",
        "counter",
        UPSTREAM_ERRORS.get(),
    );
    c(
        "nginr_cache_hits_total",
        "Cache hits",
        "counter",
        CACHE_HITS.get(),
    );
    c(
        "nginr_cache_misses_total",
        "Cache misses",
        "counter",
        CACHE_MISSES.get(),
    );
    c(
        "nginr_rate_limited_total",
        "Requests rejected by rate_limit",
        "counter",
        RATE_LIMITED.get(),
    );
    c(
        "nginr_config_reloads_total",
        "Successful config reloads",
        "counter",
        CONFIG_RELOADS.get(),
    );
    let _ = writeln!(
        s,
        "# HELP nginr_requests_total Requests by status class\n# TYPE nginr_requests_total counter"
    );
    for (i, cnt) in STATUS.iter().enumerate().skip(1) {
        let _ = writeln!(s, "nginr_requests_total{{code=\"{i}xx\"}} {}", cnt.get());
    }
    let _ = writeln!(
        s,
        "# HELP nginr_request_duration_seconds Request latency\n# TYPE nginr_request_duration_seconds histogram"
    );
    let mut cum = 0;
    for (i, b) in BUCKETS.iter().enumerate() {
        cum += LATENCY[i].get();
        let _ = writeln!(
            s,
            "nginr_request_duration_seconds_bucket{{le=\"{b}\"}} {cum}"
        );
    }
    cum += LATENCY[BUCKETS.len()].get();
    let _ = writeln!(
        s,
        "nginr_request_duration_seconds_bucket{{le=\"+Inf\"}} {cum}"
    );
    let _ = writeln!(
        s,
        "nginr_request_duration_seconds_sum {}",
        LATENCY_SUM_US.get() as f64 / 1e6
    );
    let _ = writeln!(s, "nginr_request_duration_seconds_count {cum}");
    let _ = writeln!(
        s,
        "# HELP nginr_upstream_healthy Upstream health (1 = healthy)\n# TYPE nginr_upstream_healthy gauge"
    );
    for u in crate::proxy::upstream::status_all() {
        let _ = writeln!(
            s,
            "nginr_upstream_healthy{{upstream=\"{}\"}} {}",
            u.address,
            (u.healthy && !u.passive_down) as u8
        );
        let _ = writeln!(
            s,
            "nginr_upstream_inflight{{upstream=\"{}\"}} {}",
            u.address, u.num_requests
        );
    }
    s
}
