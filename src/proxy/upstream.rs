//! Upstream state (shared across reloads, like Caddy's usage pool) and load balancing.

use super::ketama::Continuum;
use super::smart::Agents;
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{Ctx, Req};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum Scheme {
    Http,
    Https,
    H2c,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http | Scheme::H2c => "http",
            Scheme::Https => "https",
        }
    }
}

/// Runtime health/load state of one upstream address. One instance per address process-wide,
/// so health status and in-flight counts survive config reloads.
pub struct UpstreamState {
    pub addr: String,
    pub inflight: crate::metrics::Counter,
    pub requests: crate::metrics::Counter,
    pub failures_total: AtomicU64,
    /// active health check verdict
    pub healthy: AtomicBool,
    /// passive health: recent failures and down-until (ms since process start)
    fails: Mutex<Vec<Instant>>,
    down_until_ms: AtomicU64,
    /// When it was first heard of, or found well again.
    up_since_ms: AtomicU64,
    /// For `lb_policy smart`.
    pub learned: super::smart::Learned,
    pub last_latency_us: AtomicU64,
    pub consecutive_ok: AtomicU32,
}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);
static REGISTRY: LazyLock<Mutex<HashMap<String, Weak<UpstreamState>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn now_ms() -> u64 {
    START.elapsed().as_millis() as u64
}

/// The upstreams that each server of this process uses now. A worker without requests keeps
/// the config it had, and with it upstreams that are gone.
static LIVE: LazyLock<Mutex<HashMap<u64, Vec<Arc<UpstreamState>>>>> =
    LazyLock::new(Default::default);

/// What a server uses from now on. Nothing when it ends.
pub fn live(server: u64, ups: Vec<Arc<UpstreamState>>) {
    match ups.is_empty() {
        true => LIVE.lock().remove(&server),
        false => LIVE.lock().insert(server, ups),
    };
}

impl UpstreamState {
    pub fn get(addr: &str) -> Arc<UpstreamState> {
        let mut reg = REGISTRY.lock();
        if let Some(s) = reg.get(addr).and_then(|w| w.upgrade()) {
            return s;
        }
        let s = Arc::new(UpstreamState {
            addr: addr.to_string(),
            inflight: crate::metrics::Counter::new(),
            requests: crate::metrics::Counter::new(),
            failures_total: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
            fails: Mutex::new(Vec::new()),
            down_until_ms: AtomicU64::new(0),
            up_since_ms: AtomicU64::new(now_ms()),
            learned: Default::default(),
            last_latency_us: AtomicU64::new(0),
            consecutive_ok: AtomicU32::new(0),
        });
        reg.retain(|_, w| w.strong_count() > 0);
        reg.insert(addr.to_string(), Arc::downgrade(&s));
        s
    }

    pub fn all() -> Vec<Arc<UpstreamState>> {
        let mut seen = std::collections::HashSet::new();
        let live = LIVE.lock();
        let all = live.values().flatten();
        all.filter(|u| seen.insert(&u.addr)).cloned().collect()
    }

    /// Count a request in flight until the returned guard is dropped. A guard, because a
    /// client that disconnects drops the whole request in the middle of any await.
    pub fn begin(self: &Arc<Self>) -> Busy {
        self.inflight.inc();
        Busy(self.clone())
    }

    pub fn passive_down(&self) -> bool {
        self.down_until_ms.load(Ordering::Relaxed) > now_ms()
    }

    pub fn available(&self) -> bool {
        self.healthy.load(Ordering::Relaxed) && !self.passive_down()
    }

    /// The verdict of a health check, and whether it is news.
    pub fn check(&self, ok: bool) -> bool {
        let news = self.healthy.swap(ok, Ordering::Relaxed) != ok;
        if news && ok {
            self.up_since_ms.store(now_ms(), Ordering::Relaxed);
        }
        news
    }

    /// For how many milliseconds it has been in use without a break.
    pub fn up_for(&self) -> u64 {
        let since = self.up_since_ms.load(Ordering::Relaxed);
        now_ms().saturating_sub(since.max(self.down_until_ms.load(Ordering::Relaxed)))
    }

    /// nginx `max_fails` / `fail_timeout` semantics.
    pub fn record_failure(&self, max_fails: u32, window: Duration) {
        self.failures_total.fetch_add(1, Ordering::Relaxed);
        if max_fails == 0 || window.is_zero() || super::dial::stuck() {
            return;
        }
        let mut f = self.fails.lock();
        let now = Instant::now();
        f.retain(|t| now.duration_since(*t) < window);
        f.push(now);
        if f.len() as u32 >= max_fails {
            self.down_until_ms
                .store(now_ms() + window.as_millis() as u64, Ordering::Relaxed);
            f.clear();
            tracing::warn!(upstream = %self.addr, "upstream marked down for {:?} after {} failure(s)", window, max_fails);
        }
    }
}

/// One request in flight on an upstream.
pub struct Busy(Arc<UpstreamState>);

impl std::ops::Deref for Busy {
    type Target = UpstreamState;
    fn deref(&self) -> &UpstreamState {
        &self.0
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.inflight.dec();
    }
}

/// The same for the fast lane, borrowed: a reference count would be one more value that
/// every worker writes on every request.
pub struct BusyRef<'a>(&'a UpstreamState);

impl<'a> BusyRef<'a> {
    pub fn new(s: &'a UpstreamState) -> Self {
        s.inflight.inc();
        BusyRef(s)
    }
}

impl Drop for BusyRef<'_> {
    fn drop(&mut self) {
        self.0.inflight.dec();
    }
}

#[derive(Serialize)]
pub struct UpstreamStatus {
    pub address: String,
    pub healthy: bool,
    pub passive_down: bool,
    pub num_requests: usize,
    pub total_requests: u64,
    pub fails: u64,
    pub last_latency_ms: f64,
    /// What `lb_policy smart` knows: the usual time to the first byte, and the share of
    /// failures lately. The rest is from `nginr agent`.
    pub answer_ms: Option<f64>,
    pub errors: f64,
    pub cpu: Option<f32>,
    pub memory: Option<f32>,
}

pub fn status_all() -> Vec<UpstreamStatus> {
    let mut v: Vec<UpstreamStatus> = UpstreamState::all()
        .iter()
        .map(|s| UpstreamStatus {
            address: s.addr.clone(),
            healthy: s.healthy.load(Ordering::Relaxed),
            passive_down: s.passive_down(),
            num_requests: s.inflight.get() as usize,
            total_requests: s.requests.get(),
            fails: s.failures_total.load(Ordering::Relaxed),
            last_latency_ms: s.last_latency_us.load(Ordering::Relaxed) as f64 / 1000.0,
            answer_ms: s.learned.usual_ms(),
            errors: s.learned.failing(),
            cpu: s.learned.load().map(|l| l.0),
            memory: s.learned.load().map(|l| l.1),
        })
        .collect();
    v.sort_by(|a, b| a.address.cmp(&b.address));
    v
}

/// What the address of an upstream on a unix socket starts with, before the path.
pub const UNIX: &str = "unix/";

#[derive(Clone)]
pub struct Upstream {
    pub scheme: Scheme,
    /// host:port as dialed, or `unix//path`, or `tunnel/name`, or `tunnel/name/app`
    pub hostport: Arc<str>,
    /// The same as it stands in a URL.
    pub authority: Arc<str>,
    pub host: String,
    pub weight: u32,
    pub max_conns: usize,
    pub state: Arc<UpstreamState>,
}

impl Upstream {
    pub fn parse(s: &str, default_https: bool) -> Result<Upstream, String> {
        let (scheme, rest) = if let Some(r) = s.strip_prefix("https://") {
            (Scheme::Https, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (Scheme::Http, r)
        } else if let Some(r) = s.strip_prefix("h2c://") {
            (Scheme::H2c, r)
        } else if s.contains("://") {
            return Err(format!("unsupported upstream scheme in '{s}'"));
        } else {
            (
                if default_https {
                    Scheme::Https
                } else {
                    Scheme::Http
                },
                s,
            )
        };
        // `unix//run/app.sock` (Caddy) or `unix:/run/app.sock` (nginx)
        if let Some(path) = rest.strip_prefix(UNIX).or(rest.strip_prefix("unix:")) {
            if !path.starts_with('/') {
                return Err(format!("the socket in upstream '{s}' needs its full path"));
            }
            if scheme == Scheme::Https {
                return Err(format!("upstream '{s}': no TLS over a unix socket"));
            }
            let hostport = format!("{UNIX}{path}");
            return Ok(Upstream {
                scheme,
                authority: super::transport::socket_name(path).into(),
                state: UpstreamState::get(&format!("{}://{hostport}", scheme.as_str())),
                hostport: hostport.into(),
                host: "localhost".into(),
                weight: 1,
                max_conns: 0,
            });
        }
        if let Some(name) = rest.strip_prefix(super::home::PREFIX) {
            if !super::home::good_route(name) {
                return Err(format!("upstream '{s}' has no good name of a tunnel"));
            }
            if scheme == Scheme::Https {
                return Err(format!(
                    "upstream '{s}': a tunnel is encrypted already, and leads to an app without TLS"
                ));
            }
            let hostport = format!("{}{name}", super::home::PREFIX);
            return Ok(Upstream {
                scheme,
                authority: super::transport::tunnel_name(name).into(),
                state: UpstreamState::get(&format!("{}://{hostport}", scheme.as_str())),
                hostport: hostport.into(),
                host: "localhost".into(),
                weight: 1,
                max_conns: 0,
            });
        }
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') {
            return Err(format!(
                "upstream '{s}' must not contain a path (use rewrite/uri to change paths)"
            ));
        }
        let rest = if rest.starts_with(':') {
            format!("localhost{rest}")
        } else {
            rest.to_string()
        };
        let has_port = if rest.starts_with('[') {
            rest.contains("]:")
        } else {
            rest.contains(':')
        };
        let hostport = if has_port {
            rest.clone()
        } else {
            format!("{rest}:{}", if scheme == Scheme::Https { 443 } else { 80 })
        };
        let host = crate::http::strip_port(&hostport)
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = hostport.rsplit(':').next().unwrap_or("");
        if !port.contains('{') && port.parse::<u16>().is_err() {
            return Err(format!("'{port}' in upstream '{s}' is not a port"));
        }
        if host.is_empty() {
            return Err(format!("invalid upstream '{s}'"));
        }
        let state = UpstreamState::get(&format!("{}://{hostport}", scheme.as_str()));
        Ok(Upstream {
            scheme,
            authority: hostport.as_str().into(),
            hostport: hostport.into(),
            host,
            weight: 1,
            max_conns: 0,
            state,
        })
    }

    /// The same app at one address of its name.
    pub fn at(&self, a: std::net::SocketAddr) -> Upstream {
        let hostport = a.to_string();
        Upstream {
            state: UpstreamState::get(&format!("{}://{hostport}", self.scheme.as_str())),
            authority: hostport.as_str().into(),
            hostport: hostport.into(),
            ..self.clone()
        }
    }

    /// What an app behind HTTPS is called, where the address does not say it.
    pub fn name_beside(&self) -> Option<String> {
        let at = crate::http::strip_port(&self.authority);
        if self.scheme != Scheme::Https
            || at == self.host
            || at.trim_matches(['[', ']']) == self.host
        {
            return None;
        }
        let port = self
            .hostport
            .rsplit(':')
            .next()
            .filter(|p| !self.is_path() && *p != "443");
        Some(match port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        })
    }

    /// A path in place of `host:port`.
    pub fn is_path(&self) -> bool {
        self.is_unix() || self.tunnel().is_some()
    }

    /// The name of the tunnel that leads to it.
    pub fn tunnel(&self) -> Option<&str> {
        self.route().map(|r| super::home::split(r).0)
    }

    /// The same with the app behind it, if that has a name.
    pub fn route(&self) -> Option<&str> {
        self.hostport.strip_prefix(super::home::PREFIX)
    }

    pub fn is_unix(&self) -> bool {
        self.hostport.starts_with(UNIX)
    }

    pub fn saturated(&self) -> bool {
        self.max_conns > 0 && self.state.inflight.get() as usize >= self.max_conns
    }

    pub fn usable(&self) -> bool {
        self.state.available() && !self.saturated()
    }
}

const RR_SHARDS: usize = 32;

/// Smooth weighted round robin weights of one worker, on its own cache line.
#[repr(align(128))]
pub struct RrState(Mutex<Vec<i64>>);

pub enum Policy {
    Random,
    /// nginx smooth weighted round robin
    /// One state per worker thread: each takes its own turns, so the choice needs no
    /// lock that all workers share, and the spread over the upstreams stays the same.
    RoundRobin(Box<[RrState]>),
    LeastConn,
    PowerOfTwo,
    First,
    /// The one that will answer soonest.
    Smart(Option<Agents>),
    /// consistent hash on a key template (ip_hash, uri_hash, header, cookie, ketama)
    Hash(Template, Continuum),
    /// By a cookie of our own that names the upstream.
    Sticky(Sticky),
}

pub struct Sticky {
    cookie: Template,
    name: String,
    /// What stands for each upstream. It does not tell its address.
    marks: Vec<String>,
    /// What comes after the value.
    end: String,
    /// `Secure`: always, never, or if the client came over TLS.
    secure: Option<bool>,
}

impl Sticky {
    /// `{ max_age 1h; path /app; domain example.com; same_site none; secure }`
    fn options(&mut self, n: &Node) -> Result<(), String> {
        let (mut path, mut same, mut more) = ("/", "Lax", String::new());
        for c in n.children() {
            let bad = || format!("{}: {} can not be '{}'", c.loc(), c.name, c.args.join(" "));
            let plain = |v: &str| {
                let odd = |b: u8| b.is_ascii_control() || b" ;,\"".contains(&b) || !b.is_ascii();
                !v.is_empty() && !v.bytes().any(odd)
            };
            match (c.name.as_str(), c.args.as_slice()) {
                ("path", [v]) if v.starts_with('/') && plain(v) => path = v,
                ("domain", [v])
                    if crate::http::valid_host(v.trim_start_matches('.').as_bytes()) =>
                {
                    more += &format!("; Domain={v}")
                }
                ("max_age", [_]) => more += &format!("; Max-Age={}", c.duration()?.as_secs()),
                ("same_site", [v]) => {
                    same = match v.to_ascii_lowercase().as_str() {
                        "lax" => "Lax",
                        "strict" => "Strict",
                        "none" => "None",
                        _ => return Err(bad()),
                    }
                }
                ("secure", []) => self.secure = Some(true),
                ("secure", [v]) if v == "on" || v == "off" => self.secure = Some(v == "on"),
                ("path" | "domain" | "max_age" | "secure", _) => return Err(bad()),
                _ => {
                    return Err(format!(
                        "{}: a cookie has path, domain, max_age, same_site and secure, no {}",
                        c.loc(),
                        c.name
                    ));
                }
            }
        }
        self.end = format!("; Path={path}; HttpOnly; SameSite={same}{more}");
        Ok(())
    }

    /// `sticky [name [secret]]`
    fn new(args: &[String], ups: &[Upstream]) -> Result<Sticky, String> {
        let (name, secret) = match args {
            [] => ("lb", ""),
            [n] => (n.as_str(), ""),
            [n, s] => (n.as_str(), s.as_str()),
            _ => return Err("usage: lb_policy sticky [cookie] [secret]".into()),
        };
        let fine = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
        if name.is_empty() || !name.bytes().all(fine) {
            return Err(format!("'{name}' can not be the name of a cookie"));
        }
        use aws_lc_rs::hmac;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let mark = |u: &Upstream| {
            let m = hmac::sign(&key, u.hostport.as_bytes());
            m.as_ref()[..12]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        Ok(Sticky {
            cookie: Template::parse(&format!("{{cookie.{name}}}")),
            name: name.into(),
            marks: ups.iter().map(mark).collect(),
            end: "; Path=/; HttpOnly; SameSite=Lax".into(),
            secure: None,
        })
    }
}

impl Policy {
    /// `lb_policy <name> <args> { the cookie of sticky }`
    pub fn of(n: Option<&Node>, ups: &[Upstream]) -> Result<Policy, String> {
        let mut p = Policy::parse(n.map_or(&[], |n| &n.args), ups)?;
        match (&mut p, n) {
            (Policy::Sticky(s), Some(n)) if !n.children().is_empty() => s.options(n)?,
            (Policy::Smart(a), Some(n)) => *a = Agents::of(n)?,
            (_, Some(n)) if !n.children().is_empty() => {
                return Err("only `lb_policy sticky` and `smart` have options in braces".into());
            }
            _ => {}
        }
        Ok(p)
    }

    pub fn parse(args: &[String], ups: &[Upstream]) -> Result<Policy, String> {
        let ring = || {
            Continuum::new(
                &ups.iter()
                    .map(|u| (u.hostport.to_string(), u.weight))
                    .collect::<Vec<_>>(),
            )
        };
        // without a word each has its turn, and with one there is nothing to choose
        let unsaid = if ups.len() > 1 {
            "round_robin"
        } else {
            "random"
        };
        Ok(match args.first().map_or(unsaid, String::as_str) {
            "random" => Policy::Random,
            "round_robin" | "weighted_round_robin" => {
                Policy::RoundRobin((0..RR_SHARDS).map(|_| RrState(Mutex::default())).collect())
            }
            "least_conn" => Policy::LeastConn,
            "random_choose" | "p2c" => Policy::PowerOfTwo,
            "first" => Policy::First,
            "smart" => Policy::Smart(None),
            "ip_hash" | "client_ip_hash" => Policy::Hash(Template::parse("{client_ip}"), ring()),
            "sticky" => Policy::Sticky(Sticky::new(&args[1..], ups)?),
            // as Caddy does it: without a name the cookie is ours
            "cookie" if args.len() == 1 => Policy::Sticky(Sticky::new(&[], ups)?),
            "uri_hash" => Policy::Hash(Template::parse("{uri}"), ring()),
            "header" => {
                let h = args.get(1).ok_or("lb_policy header needs a header name")?;
                Policy::Hash(Template::parse(&format!("{{header.{h}}}")), ring())
            }
            "cookie" => {
                let c = args.get(1).ok_or("lb_policy cookie needs a cookie name")?;
                Policy::Hash(Template::parse(&format!("{{cookie.{c}}}")), ring())
            }
            "ketama" | "hash" => {
                let k = args
                    .get(1)
                    .ok_or("lb_policy ketama needs a key, e.g. {uri}")?;
                Policy::Hash(Template::parse(k), ring())
            }
            o => return Err(format!("unknown lb_policy '{o}'")),
        })
    }

    /// Pick an upstream, skipping `exclude` (already tried). Falls back to unavailable
    /// upstreams when every one is down (nginx behaviour) so a flapping health check
    /// can't take the whole site offline.
    pub fn select(
        &self,
        ups: &[Upstream],
        req: &Req,
        ctx: &Ctx,
        exclude: &[usize],
    ) -> Option<usize> {
        self.pick(ups, exclude, |t| t.render(req, ctx))
    }

    /// Whether it needs to know the request.
    pub fn needs_request(&self) -> bool {
        matches!(self, Policy::Hash(..) | Policy::Sticky(_))
    }

    /// Whether it wants to know how each request went.
    pub fn learns(&self) -> bool {
        matches!(self, Policy::Smart(_))
    }

    /// Those to ask about the machines of the apps.
    pub fn agents(&self) -> Option<Agents> {
        match self {
            Policy::Smart(a) => a.clone(),
            _ => None,
        }
    }

    /// The cookie that keeps a client at upstream `i`, unless it has it already.
    pub fn cookie(&self, i: usize, req: &Req, ctx: &Ctx) -> Option<http::HeaderValue> {
        let Policy::Sticky(s) = self else {
            return None;
        };
        let mark = &s.marks[i];
        if s.cookie.render(req, ctx) == *mark {
            return None;
        }
        let secure = match s.secure.unwrap_or(ctx.tls) {
            true => "; Secure",
            false => "",
        };
        let v = format!("{}={mark}{}{secure}", s.name, s.end);
        http::HeaderValue::from_str(&v).ok()
    }

    /// `select` with the hash key supplied lazily, so callers without a full request
    /// (the fast lane) can use every policy that needs no key.
    pub fn pick(
        &self,
        ups: &[Upstream],
        exclude: &[usize],
        key: impl FnOnce(&Template) -> String,
    ) -> Option<usize> {
        if ups.is_empty() {
            return None;
        }
        if ups.len() == 1 && !matches!(self, Policy::RoundRobin(_)) {
            // one upstream: nothing to choose, skip the candidate list
            return (!exclude.contains(&0) && !ups[0].saturated()).then_some(0);
        }
        let ok = |i: usize| !exclude.contains(&i) && ups[i].usable();
        let any_ok = (0..ups.len()).any(ok);
        let cand = |i: usize| {
            if any_ok {
                ok(i)
            } else {
                !exclude.contains(&i) && !ups[i].saturated()
            }
        };
        match self {
            Policy::First => (0..ups.len()).find(|&i| cand(i)),
            Policy::Random => {
                let c: Vec<usize> = (0..ups.len()).filter(|&i| cand(i)).collect();
                weighted_random(&c, ups)
            }
            Policy::PowerOfTwo => {
                let c: Vec<usize> = (0..ups.len()).filter(|&i| cand(i)).collect();
                match c.len() {
                    0 => None,
                    1 => Some(c[0]),
                    n => {
                        let a = c[fastrand::usize(..n)];
                        let mut b = c[fastrand::usize(..n)];
                        if a == b {
                            b = c[(c.iter().position(|&x| x == a).unwrap() + 1) % n];
                        }
                        // one more for each, so that the weight counts when both are idle
                        let load = |i: usize| {
                            (ups[i].state.inflight.get() + 1) as f64 / ups[i].weight as f64
                        };
                        Some(if load(a) <= load(b) { a } else { b })
                    }
                }
            }
            Policy::LeastConn => {
                let mut best: Vec<usize> = Vec::new();
                let mut best_load = f64::MAX;
                for i in (0..ups.len()).filter(|&i| cand(i)) {
                    let load = ups[i].state.inflight.get() as usize as f64 / ups[i].weight as f64;
                    if load < best_load {
                        best_load = load;
                        best.clear();
                        best.push(i);
                    } else if load == best_load {
                        best.push(i);
                    }
                }
                // with little to do they are mostly equal, and the weight still counts
                let all: u64 = best.iter().map(|&i| ups[i].weight as u64).sum();
                let mut at = fastrand::u64(..all.max(1));
                best.into_iter().find(|&i| {
                    let w = ups[i].weight as u64;
                    let hit = at < w;
                    at = at.saturating_sub(w);
                    hit
                })
            }
            Policy::Smart(_) => {
                let c: Vec<usize> = (0..ups.len()).filter(|&i| cand(i)).collect();
                super::smart::pick(c, ups)
            }
            Policy::RoundRobin(cw) => {
                let shard = crate::metrics::shard() % RR_SHARDS;
                let mut cw = cw[shard].0.lock();
                if cw.len() != ups.len() {
                    *cw = vec![0; ups.len()];
                    // each worker starts at another turn, or a few requests spread over many
                    // of them would all go to the first upstream. Only those that can be
                    // picked count, a place that is empty has no turn
                    let all = (0..ups.len()).filter(|&i| cand(i));
                    let round: usize = all.map(|i| ups[i].weight as usize).sum();
                    for _ in 0..shard % round.max(1) {
                        turn(&mut cw, ups, cand);
                    }
                }
                turn(&mut cw, ups, cand)
            }
            Policy::Hash(t, ring) => {
                let key = key(t);
                if key.is_empty() {
                    // Nothing to go by, such as a first visit without the cookie. One key
                    // for all of them would send them all to the same upstream.
                    let c: Vec<usize> = (0..ups.len()).filter(|&i| cand(i)).collect();
                    return weighted_random(&c, ups);
                }
                ring.iter(key.as_bytes()).find(|&i| cand(i))
            }
            Policy::Sticky(s) => {
                let mark = key(&s.cookie);
                let known = s.marks.iter().position(|m| *m == mark);
                known.filter(|&i| cand(i)).or_else(|| {
                    let c: Vec<usize> = (0..ups.len()).filter(|&i| cand(i)).collect();
                    weighted_random(&c, ups)
                })
            }
        }
    }
}

/// Smooth weighted round robin, as in nginx: whose turn it is.
fn turn(cw: &mut [i64], ups: &[Upstream], cand: impl Fn(usize) -> bool) -> Option<usize> {
    let mut total = 0i64;
    let mut best: Option<usize> = None;
    for i in (0..ups.len()).filter(|&i| cand(i)) {
        let w = ups[i].weight as i64;
        cw[i] += w;
        total += w;
        if best.is_none_or(|b| cw[i] > cw[b]) {
            best = Some(i);
        }
    }
    if let Some(b) = best {
        cw[b] -= total;
    }
    best
}

pub(super) fn weighted_random(c: &[usize], ups: &[Upstream]) -> Option<usize> {
    if c.is_empty() {
        return None;
    }
    let total: u64 = c.iter().map(|&i| ups[i].weight as u64).sum();
    let mut r = fastrand::u64(..total.max(1));
    for &i in c {
        let w = ups[i].weight as u64;
        if r < w {
            return Some(i);
        }
        r -= w;
    }
    c.last().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ups(weights: &[u32]) -> Vec<Upstream> {
        weights
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let mut u = Upstream::parse(
                    &format!("127.0.0.{}:9{:03}", i + 1, fastrand::u16(..999)),
                    false,
                )
                .unwrap();
                u.weight = *w;
                u
            })
            .collect()
    }

    #[test]
    fn turns_are_the_default() {
        let one = |u: &[Upstream]| Policy::parse(&[], u).unwrap();
        assert!(matches!(one(&ups(&[1])), Policy::Random));
        let u = ups(&[1, 1, 1]);
        let p = one(&u);
        assert!(matches!(p, Policy::RoundRobin(_)));
        let got: Vec<_> = (0..9).map(|_| p.pick(&u, &[], |_| String::new())).collect();
        for three in got.windows(3) {
            let mut three = three.to_vec();
            three.sort();
            assert_eq!(three, [Some(0), Some(1), Some(2)], "{got:?}");
        }
    }

    /// Where all answer equally soon, the weights say who gets how much.
    #[test]
    fn smart_and_weights() {
        let u = ups(&[3, 1]);
        let p = Policy::Smart(None);
        let first = |_: &i32| p.pick(&u, &[], |_| String::new()) == Some(0);
        let n = (0..4000).filter(first).count();
        assert!((2800..=3200).contains(&n), "{n}");
    }

    /// Whatever turn a worker starts at, places that are empty change nothing.
    #[test]
    fn turns_with_empty_places() {
        for _ in 0..40 {
            std::thread::spawn(|| {
                let u = ups(&[1; 64]);
                for u in &u[2..] {
                    u.state.healthy.store(false, Ordering::Relaxed);
                }
                let p = Policy::parse(&[], &u).unwrap();
                let got: Vec<_> = (0..6).map(|_| p.pick(&u, &[], |_| String::new())).collect();
                assert!(got.windows(2).all(|w| w[0] != w[1]), "{got:?}");
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn parse_upstreams() {
        let u = Upstream::parse("https://api.example.com", false).unwrap();
        assert_eq!(&*u.hostport, "api.example.com:443");
        assert_eq!(
            Upstream::parse(":3000", false).unwrap().hostport.as_ref(),
            "localhost:3000"
        );
        assert!(Upstream::parse("http://a/b", false).is_err());
        for s in [
            "unix//run/a.sock",
            "unix:/run/a.sock",
            "http://unix:/run/a.sock",
        ] {
            let u = Upstream::parse(s, false).unwrap();
            assert_eq!(&*u.hostport, "unix//run/a.sock");
            assert!(u.is_unix());
        }
        assert!(Upstream::parse("unix/a.sock", false).is_err());
    }

    #[test]
    fn smooth_wrr() {
        let u = ups(&[5, 1, 1]);
        let p = Policy::parse(&["round_robin".into()], &u).unwrap();
        let req = http::Request::new(crate::http::empty_body());
        let ctx = Ctx::new(
            "1.1.1.1:1".parse().unwrap(),
            "0.0.0.0:0".parse().unwrap(),
            false,
            "/".parse().unwrap(),
        );
        let seq: Vec<usize> = (0..7)
            .map(|_| p.select(&u, &req, &ctx, &[]).unwrap())
            .collect();
        // nginx sequence for 5,1,1: a a b a c a a
        // each worker starts somewhere else in the same round
        let round = [0, 0, 1, 0, 2, 0, 0].repeat(2);
        assert!(round.windows(7).any(|w| w == seq), "{seq:?}");
    }
}
