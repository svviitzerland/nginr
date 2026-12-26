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
        // nobody has written to those of threads that are not there
        let used = NEXT_SHARD.load(Ordering::Relaxed).min(SHARDS);
        self.0[..used]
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
pub static WAF_BLOCKED: Counter = Counter::new();
pub static WAF_DETECTED: Counter = Counter::new();
pub static WAF_PARTIAL: Counter = Counter::new();
pub static BANS: Counter = Counter::new();
pub static CHALLENGED: Counter = Counter::new();
pub static CROWDSEC_BLOCKED: Counter = Counter::new();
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

/// Request counts for one site. Kept by name, so a reload does not reset them.
pub struct SiteStats {
    name: String,
    status: [Counter; 6],
    micros: Counter,
}

/// More sites than this share one set of counters: the scrape stays bounded.
const MAX_SITES: usize = 2048;
static SITES: std::sync::LazyLock<parking_lot::Mutex<Vec<std::sync::Arc<SiteStats>>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

/// The counters for the site called `name`.
pub fn site(name: &str) -> std::sync::Arc<SiteStats> {
    let mut sites = SITES.lock();
    let name = if sites.len() >= MAX_SITES && !sites.iter().any(|s| s.name == name) {
        "other"
    } else {
        name
    };
    if let Some(s) = sites.iter().find(|s| s.name == name) {
        return s.clone();
    }
    let s = std::sync::Arc::new(SiteStats {
        name: name.to_string(),
        status: [const { Counter::new() }; 6],
        micros: Counter::new(),
    });
    sites.push(s.clone());
    s
}

impl SiteStats {
    /// Count one answered request, here and in the server-wide totals.
    #[inline]
    pub fn observe(&self, status: u16, secs: f64) {
        observe(status, secs);
        self.status[((status / 100) as usize).min(5)].inc();
        self.micros.add((secs * 1e6) as u64);
    }
}

/// Every site with its answers by hundreds, and how long they took together.
pub fn sites() -> Vec<serde_json::Value> {
    let all = SITES.lock();
    all.iter()
        .map(|s| {
            let n: Vec<u64> = s.status.iter().map(Counter::get).collect();
            serde_json::json!({"name": s.name, "status": n, "micros": s.micros.get()})
        })
        .collect()
}

/// A label value as the exposition format wants it.
pub(crate) fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// What is about nginr and not about its requests.
fn own() -> String {
    let mut s = String::new();
    let certs = crate::tls::STORE.lives();
    if !certs.is_empty() {
        s.push_str("# HELP nginr_certificate_expiry_timestamp_seconds When the certificate runs out, in seconds since 1970\n# TYPE nginr_certificate_expiry_timestamp_seconds gauge\n");
    }
    for (name, _, until) in certs {
        let _ = writeln!(
            s,
            "nginr_certificate_expiry_timestamp_seconds{{name=\"{}\"}} {until}",
            label(&name)
        );
    }
    let tunnels = crate::proxy::home::status();
    if !tunnels.is_empty() {
        s.push_str("# HELP nginr_tunnel_up Whether the tunnel is connected (1 = connected)\n# TYPE nginr_tunnel_up gauge\n");
    }
    for (name, is) in tunnels {
        let _ = writeln!(s, "nginr_tunnel_up{{name=\"{name}\"}} {}", is as u8);
    }
    s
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
        "nginr_waf_blocked_total",
        "Requests refused by waf",
        "counter",
        WAF_BLOCKED.get(),
    );
    c(
        "nginr_waf_detected_total",
        "Requests waf would refuse outside detect mode",
        "counter",
        WAF_DETECTED.get(),
    );
    c(
        "nginr_waf_partial_total",
        "Request bodies waf could not inspect to the end",
        "counter",
        WAF_PARTIAL.get(),
    );
    c(
        "nginr_bans_total",
        "Clients shut out by ban",
        "counter",
        BANS.get(),
    );
    c(
        "nginr_challenged_total",
        "Requests answered with a puzzle by challenge",
        "counter",
        CHALLENGED.get(),
    );
    c(
        "nginr_crowdsec_blocked_total",
        "Requests refused because CrowdSec lists the client",
        "counter",
        CROWDSEC_BLOCKED.get(),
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
        "# HELP nginr_site_requests_total Requests by site and status class\n# TYPE nginr_site_requests_total counter"
    );
    let sites = SITES.lock().clone();
    for site in &sites {
        for (i, cnt) in site.status.iter().enumerate().skip(1) {
            let n = cnt.get();
            if n > 0 {
                let _ = writeln!(
                    s,
                    "nginr_site_requests_total{{site=\"{}\",code=\"{i}xx\"}} {n}",
                    label(&site.name)
                );
            }
        }
    }
    let _ = writeln!(
        s,
        "# HELP nginr_site_request_duration_seconds Time spent answering, by site\n# TYPE nginr_site_request_duration_seconds summary"
    );
    for site in &sites {
        let _ = writeln!(
            s,
            "nginr_site_request_duration_seconds_sum{{site=\"{}\"}} {}",
            label(&site.name),
            site.micros.get() as f64 / 1e6
        );
        let all: u64 = site.status.iter().map(|c| c.get()).sum();
        let _ = writeln!(
            s,
            "nginr_site_request_duration_seconds_count{{site=\"{}\"}} {all}",
            label(&site.name)
        );
    }
    let ups = crate::proxy::upstream::status_all();
    let mut family =
        |name: &str,
         help: &str,
         kind: &str,
         value: &dyn Fn(&crate::proxy::upstream::UpstreamStatus) -> String| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for u in &ups {
                let _ = writeln!(
                    s,
                    "{name}{{upstream=\"{}\"}} {}",
                    label(&u.address),
                    value(u)
                );
            }
        };
    family(
        "nginr_upstream_healthy",
        "Upstream health (1 = healthy)",
        "gauge",
        &|u| ((u.healthy && !u.passive_down) as u8).to_string(),
    );
    family(
        "nginr_upstream_inflight",
        "Requests in flight to the upstream",
        "gauge",
        &|u| u.num_requests.to_string(),
    );
    family(
        "nginr_upstream_attempts_total",
        "Requests sent to the upstream",
        "counter",
        &|u| u.total_requests.to_string(),
    );
    family(
        "nginr_upstream_failures_total",
        "Failed attempts against the upstream",
        "counter",
        &|u| u.fails.to_string(),
    );
    family(
        "nginr_upstream_last_latency_seconds",
        "Time the upstream took to answer its latest request",
        "gauge",
        &|u| (u.last_latency_ms / 1000.0).to_string(),
    );
    crate::ai::stats::render(&mut s);
    s.push_str(&own());
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn sites_are_counted_by_name() {
        let a = super::site("example.test, \"quoted\"");
        a.observe(200, 0.5);
        a.observe(404, 0.25);
        // the same name is the same site, as after a reload
        super::site("example.test, \"quoted\"").observe(204, 0.25);
        let text = super::render();
        let line = |code: &str| {
            format!(
                "nginr_site_requests_total{{site=\"example.test, \\\"quoted\\\"\",code=\"{code}\"}}"
            )
        };
        assert!(text.contains(&format!("{} 2\n", line("2xx"))), "{text}");
        assert!(text.contains(&format!("{} 1\n", line("4xx"))), "{text}");
        assert!(!text.contains(&line("5xx")), "{text}");
        assert!(text.contains(
            "nginr_site_request_duration_seconds_sum{site=\"example.test, \\\"quoted\\\"\"} 1\n"
        ));
        // every sample line belongs to a declared family
        for l in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let name = l.split(['{', ' ']).next().unwrap();
            let family = name
                .trim_end_matches("_bucket")
                .trim_end_matches("_sum")
                .trim_end_matches("_count");
            assert!(
                text.contains(&format!("# TYPE {name} "))
                    || text.contains(&format!("# TYPE {family} ")),
                "no TYPE for {l}"
            );
        }
    }
}
