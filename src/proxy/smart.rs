//! `lb_policy smart`: the copy of an app that will answer soonest.
//!
//! What a copy costs is its usual time to answer, once for each request that is open there and
//! once more for the new one. The two together say more than either alone, as Finagle ("peak
//! EWMA") and Google ("Prequal", NSDI 2024) found: a slow copy collects open requests before
//! its answers tell, and a fast one gets more. On top of that
//!
//! - failures make it dearer. They say nothing about the time, or a copy that fails at once
//!   would look like the fastest and draw everything to it
//! - what is known gets old. A copy nobody asks looks more and more like the others, so it is
//!   tried again and can show that it is well
//! - one that is new or was down starts slowly
//! - close is equal. Else a millisecond would decide who does all the work
//! - with `nginr agent` on the machine of the app, a CPU or memory near its end counts too
//!
//! All of it is compared with the other copies. If all are slow or failing, all get their part.

use super::upstream::{Upstream, now_ms};
use crate::config::parser::Node;
use aws_lc_rs::aead::{AES_256_GCM_SIV, Aad, LessSafeKey, Nonce, UnboundKey};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// In milliseconds: how fast what is known gets old, how long a slow start takes, and when a
/// report of an agent is too old.
const MEMORY: f32 = 5_000.0;
/// Milliseconds on top of each time. Else half of one would decide between two fast copies.
const NOISE: f32 = 5.0;
const START: f32 = 30_000.0;
const REPORT: u32 = 5_000;
/// So many copies are compared for a request. With more there would be little to win.
const LOOK: usize = 4;
/// Less than a quarter more is as good.
const CLOSE: f32 = 1.25;

/// What was learned about one address. Written by every worker, but at most once in a
/// millisecond, and only for this policy.
#[repr(align(128))]
#[derive(Default)]
pub struct Learned {
    /// The logarithm of the usual time to the first byte, and the share of failures, two `f32`.
    /// The logarithm, so that one slow page among many fast ones does not spoil the average.
    known: AtomicU64,
    /// When that was, or 0.
    at: AtomicU32,
    /// CPU and memory in use as its machine says, in 1/65535, and when it did.
    load: AtomicU64,
}

/// Never 0, which is for "not yet".
fn clock() -> u32 {
    (now_ms() as u32).max(1)
}

impl Learned {
    fn get(&self) -> Option<(f32, f32)> {
        let at = self.at.load(Relaxed);
        let k = self.known.load(Relaxed);
        (at != 0).then(|| (f32::from_bits((k >> 32) as u32), f32::from_bits(k as u32)))
    }

    /// An answer began, `took` after the request had left. `None` if that says nothing about
    /// the app, such as after an upload.
    #[inline(never)]
    pub fn answer(&self, status: u16, took: Option<Duration>) {
        // 429 is what a busy app says, above all one with a model in it
        self.learn(took, status >= 500 || status == 429);
    }

    pub fn failed(&self) {
        self.learn(None, true);
    }

    fn learn(&self, took: Option<Duration>, wrong: bool) {
        self.learn_at(clock(), took, wrong);
    }

    fn learn_at(&self, now: u32, took: Option<Duration>, wrong: bool) {
        // how soon it fails is not how soon it answers
        let took = took.filter(|_| !wrong);
        let ln = took.map(|t| (t.as_secs_f32() * 1000.0 + NOISE).ln());
        let bad = if wrong { 1.0 } else { 0.0 };
        let at = self.at.load(Relaxed);
        let (ln, bad) = match self.get() {
            // the first one had to connect, and an app that just started is slow once
            None => (f32::NAN, bad * 0.3),
            Some((was, bads)) => {
                let since = now.wrapping_sub(at);
                if since == 0 {
                    return;
                }
                let old = self.trust(now);
                let ln = match ln {
                    Some(l) if was.is_nan() => l,
                    Some(l) => was * old + l * (1.0 - old),
                    None => was,
                };
                // a single failure after a long time is still only one
                (ln, bads * old + bad * (1.0 - old).min(0.3))
            }
        };
        let k = (ln.to_bits() as u64) << 32 | bad.to_bits() as u64;
        self.known.store(k, Relaxed);
        self.at.store(now, Relaxed);
    }

    fn report(&self, cpu: u16, memory: u16) {
        let v = (clock() as u64) << 32 | (cpu as u64) << 16 | memory as u64;
        self.load.store(v, Relaxed);
    }

    /// CPU and memory in use, 0 to 1, if its machine said so a moment ago.
    pub fn load(&self) -> Option<(f32, f32)> {
        let v = self.load.load(Relaxed);
        let fresh = v != 0 && clock().wrapping_sub((v >> 32) as u32) < REPORT;
        let part = |v: u64| (v & 0xffff) as f32 / 65535.0;
        fresh.then(|| (part(v >> 16), part(v)))
    }

    /// The usual time to the first byte in milliseconds.
    pub fn usual_ms(&self) -> Option<f64> {
        let (ln, _) = self.get()?;
        (!ln.is_nan()).then(|| (ln.exp() - NOISE).max(0.0) as f64)
    }

    /// The share of answers that were failures lately.
    pub fn failing(&self) -> f64 {
        let trust = self.trust(clock());
        self.get().map_or(0.0, |(_, bad)| (bad * trust) as f64)
    }

    /// How much of it still holds.
    fn trust(&self, now: u32) -> f32 {
        let since = now.wrapping_sub(self.at.load(Relaxed));
        // another worker may have written a moment after the clock was read
        match since > u32::MAX / 2 {
            true => 1.0,
            false => (-(since as f32) / MEMORY).exp(),
        }
    }
}

/// How much dearer a busy machine makes it: nothing up to `from`, ten times at the end.
fn pressure((cpu, memory): (f32, f32)) -> f32 {
    let near = |v: f32, from: f32| ((v - from) / (1.0 - from)).clamp(0.0, 1.0);
    1.0 + 9.0 * near(cpu, 0.7).max(near(memory, 0.9))
}

/// What a copy is known for, to compare it with others.
struct Seen {
    ln: Option<f32>,
    bad: f32,
    trust: f32,
    /// Everything else that makes it dearer.
    more: f32,
}

fn seen(u: &Upstream, now: u32) -> Seen {
    let s = &u.state;
    let trust = s.learned.trust(now);
    let (ln, bad) = s.learned.get().unwrap_or((f32::NAN, 0.0));
    let open = s.inflight.get() as f32 / u.weight.max(1) as f32;
    let start = (s.up_for() as f32 / START).clamp(0.1, 1.0);
    let load = s.learned.load().map_or(1.0, pressure);
    Seen {
        ln: (!ln.is_nan()).then_some(ln),
        bad: bad * trust,
        trust,
        more: (open + 1.0) * load / start,
    }
}

/// Which of `c` gets the request.
pub fn pick(mut c: Vec<usize>, ups: &[Upstream]) -> Option<usize> {
    if c.len() < 2 {
        return c.first().copied();
    }
    // with a lot of copies some of them do, and their weights count there
    let all = c.len() <= LOOK;
    if !all {
        let mut some = Vec::with_capacity(LOOK);
        while some.len() < LOOK {
            let i = super::upstream::weighted_random(&c, ups)?;
            c.retain(|&x| x != i);
            some.push(i);
        }
        c = some;
    }
    let now = clock();
    let seen: Vec<Seen> = c.iter().map(|&i| seen(&ups[i], now)).collect();
    let mean = usual(&seen);
    let cost: Vec<f32> = seen.iter().map(|s| cost(s, mean)).collect();
    let least = cost.iter().copied().fold(f32::MAX, f32::min);
    let mut at = 0;
    c.retain(|_| {
        at += 1;
        cost[at - 1] <= least * CLOSE
    });
    match all {
        true => super::upstream::weighted_random(&c, ups),
        false => c.get(fastrand::usize(..c.len().max(1))).copied(),
    }
}

/// The usual time of all of them, its logarithm. What is old counts less here as well. Else a
/// copy that was slow once would be compared with its own bad time, and nobody tries it again.
fn usual(seen: &[Seen]) -> f32 {
    let (mut sum, mut all) = (0.0, 0.0);
    for (ln, s) in seen.iter().filter_map(|s| Some((s.ln?, s))) {
        let w = s.trust.max(0.001);
        sum += ln * w;
        all += w;
    }
    if all > 0.0 { sum / all } else { 0.0 }
}

fn cost(s: &Seen, mean: f32) -> f32 {
    let ln = s.ln.map_or(mean, |l| l * s.trust + mean * (1.0 - s.trust));
    // one failure in a hundred is nothing, one in ten counts ten times
    ln.exp() * s.more * (1.0 + 1000.0 * s.bad * s.bad)
}

pub const PORT: u16 = 7401;
const ASK: usize = 16;

/// The key both sides have. A question and an answer are one packet each, sealed with it. An
/// answer is tied to its question, and is shorter, so it is of no use to anybody else. Who
/// does not have the key gets no answer at all.
#[derive(Clone)]
pub struct Key(Arc<LessSafeKey>);

impl Key {
    pub fn new(secret: &str) -> Result<Key, String> {
        let secret = secret.trim();
        if secret.len() < 32 {
            return Err(
                "the key of an agent has 32 letters or more, such as from `openssl rand -hex 32`"
                    .into(),
            );
        }
        let all = format!("nginr agent 1\n{secret}");
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, all.as_bytes());
        let k = UnboundKey::new(&AES_256_GCM_SIV, d.as_ref()).map_err(|e| e.to_string())?;
        Ok(Key(Arc::new(LessSafeKey::new(k))))
    }

    fn seal(&self, about: &[u8], what: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; 12];
        aws_lc_rs::rand::fill(&mut nonce).ok()?;
        let mut b = what.to_vec();
        let n = Nonce::assume_unique_for_key(nonce);
        let tag = self
            .0
            .seal_in_place_separate_tag(n, Aad::from(about), &mut b);
        Some([&nonce, &b[..], tag.ok()?.as_ref()].concat())
    }

    fn open(&self, about: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
        let (nonce, rest) = packet.split_first_chunk::<12>()?;
        let mut b = rest.to_vec();
        let n = Nonce::assume_unique_for_key(*nonce);
        let clear = self.0.open_in_place(n, Aad::from(about), &mut b).ok()?;
        Some(clear.to_vec())
    }

    /// A question, whose first bytes stand for it.
    fn ask(&self) -> Option<Vec<u8>> {
        self.seal(b"ask", &[0; ASK])
    }

    /// The answer to a question, if it is one.
    fn tell(&self, packet: &[u8], cpu: f32, memory: f32) -> Option<Vec<u8>> {
        self.open(b"ask", packet).filter(|b| b.len() == ASK)?;
        let part = |v: f32| ((v.clamp(0.0, 1.0) * 65535.0) as u16).to_be_bytes();
        self.seal(&packet[..12], &[part(cpu), part(memory)].concat())
    }

    fn told(&self, asked: &[u8], packet: &[u8]) -> Option<(u16, u16)> {
        let b = self.open(&asked[..12], packet)?;
        let [a, b, c, d] = b[..].try_into().ok()?;
        Some((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
    }
}

/// `agent <key> [port]`
#[derive(Clone)]
pub struct Agents {
    key: Key,
    port: u16,
}

impl Agents {
    pub fn of(n: &Node) -> Result<Option<Agents>, String> {
        let mut agents = None;
        for c in n.children() {
            let e = |m: String| format!("{}: {m}", c.loc());
            let (key, port) = match (c.name.as_str(), c.args.as_slice()) {
                ("agent", [k]) => (k, PORT),
                ("agent", [k, p]) => (k, p.parse().map_err(|_| e(format!("'{p}' is not a port")))?),
                ("agent", _) => return Err(e("usage: agent <key> [port]".into())),
                _ => return Err(e(format!("lb_policy smart has no {}", c.name))),
            };
            // `{$NAME}` is filled in already
            let name = key.strip_prefix("{env.").and_then(|k| k.strip_suffix('}'));
            let key = match name {
                Some(n) => &std::env::var(n).map_err(|_| e(format!("{n} is not set")))?,
                None => key,
            };
            let key = Key::new(key).map_err(e)?;
            agents = Some(Agents { key, port });
        }
        Ok(agents)
    }

    /// Ask the machines of `ups` every second, for as long as they are in use.
    pub async fn watch(self, ups: Arc<Vec<Upstream>>) {
        let mut hosts: Vec<(&str, Vec<&Upstream>)> = Vec::new();
        for u in ups.iter().filter(|u| !u.is_path()) {
            let host = crate::http::strip_port(&u.hostport);
            match hosts.iter_mut().find(|(h, _)| *h == host) {
                Some((_, all)) => all.push(u),
                None => hosts.push((host, vec![u])),
            }
        }
        let me = &self;
        let each = hosts.iter().map(|(host, ups)| async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut silent = 0u32;
            loop {
                tick.tick().await;
                let asked = tokio::time::timeout(Duration::from_secs(1), me.ask(host));
                if let Ok(Some((cpu, memory))) = asked.await {
                    if silent >= 5 {
                        tracing::info!("the agent at {host} answers");
                    }
                    silent = 0;
                    ups.iter().for_each(|u| u.state.learned.report(cpu, memory));
                    continue;
                }
                silent = silent.saturating_add(1);
                if silent == 5 {
                    tracing::warn!(
                        "no answer from the agent at {host}:{}. Its app is used without it",
                        me.port
                    );
                }
            }
        });
        futures_util::future::join_all(each).await;
    }

    async fn ask(&self, host: &str) -> Option<(u16, u16)> {
        let to = format!("{host}:{}", self.port);
        let to = tokio::net::lookup_host(to).await.ok()?.next()?;
        let any: std::net::IpAddr = match to.is_ipv4() {
            true => std::net::Ipv4Addr::UNSPECIFIED.into(),
            false => std::net::Ipv6Addr::UNSPECIFIED.into(),
        };
        // a new port each time, and only that address can answer
        let s = tokio::net::UdpSocket::bind((any, 0)).await.ok()?;
        s.connect(to).await.ok()?;
        let q = self.key.ask()?;
        s.send(&q).await.ok()?;
        let mut b = [0; 64];
        loop {
            let n = s.recv(&mut b).await.ok()?;
            if let Some(v) = self.key.told(&q, &b[..n]) {
                return Some(v);
            }
        }
    }
}

/// `nginr agent`: tells how busy this machine is to those who have the key.
pub fn agent(listen: Option<std::net::SocketAddr>, secret: &str) -> Result<(), String> {
    let key = Key::new(secret)?;
    let bind = |a: std::net::SocketAddr| {
        std::net::UdpSocket::bind(a).map_err(|e| format!("can not listen on {a}: {e}"))
    };
    let v6 = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, PORT));
    let v4 = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, PORT));
    let s = match listen {
        Some(a) => bind(a)?,
        // one of them takes both kinds, if there is IPv6 at all
        None => bind(v6).or_else(|_| bind(v4))?,
    };
    let mut busy = Busy::default();
    busy.look();
    let now = Arc::new(parking_lot::Mutex::new((0.0, 0.0)));
    let shared = now.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            *shared.lock() = busy.look();
        }
    });
    eprintln!(
        "nginr agent answers on {}",
        s.local_addr().map_err(|e| e.to_string())?
    );
    let mut b = [0; 128];
    loop {
        // an error here is about one packet, such as one that nobody took
        let Ok((n, from)) = s.recv_from(&mut b) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let (cpu, memory) = *now.lock();
        if let Some(a) = key.tell(&b[..n], cpu, memory) {
            let _ = s.send_to(&a, from);
        }
    }
}

/// How busy the machine is, or the container if it has a limit.
#[derive(Default)]
struct Busy {
    /// Time that was used and time there was.
    was: (f64, f64),
    cpu: f32,
}

impl Busy {
    fn look(&mut self) -> (f32, f32) {
        #[cfg(target_os = "linux")]
        {
            if let Some((used, all)) = linux::cpu() {
                let (u, a) = (used - self.was.0, all - self.was.1);
                if self.was.1 > 0.0 && a > 0.0 {
                    let new = (u / a).clamp(0.0, 1.0) as f32;
                    // the last few seconds, not a single one
                    self.cpu += (new - self.cpu) * 0.4;
                }
                self.was = (used, all);
            }
            (self.cpu, linux::memory().unwrap_or(0.0))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut l = [0f64; 1];
            // SAFETY: it writes one number into an array of one
            if unsafe { libc::getloadavg(l.as_mut_ptr(), 1) } == 1 {
                let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
                self.cpu = (l[0] / cores as f64).clamp(0.0, 1.0) as f32;
                self.was = (l[0], cores as f64);
            }
            (self.cpu, 0.0)
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::read_to_string as read;
    use std::time::{SystemTime, UNIX_EPOCH};

    const GROUP: &str = "/sys/fs/cgroup";

    fn field(text: &str, name: &str) -> Option<f64> {
        let l = text.lines().find_map(|l| l.strip_prefix(name))?;
        l.split_whitespace().next()?.parse().ok()
    }

    /// Seconds that were used, and that could have been.
    pub fn cpu() -> Option<(f64, f64)> {
        // a container with a limit is busy when it is at that
        let max = read(format!("{GROUP}/cpu.max")).unwrap_or_default();
        let mut max = max.split_whitespace().map(str::parse::<f64>);
        if let (Some(Ok(quota)), Some(Ok(period))) = (max.next(), max.next()) {
            let used = field(&read(format!("{GROUP}/cpu.stat")).ok()?, "usage_usec ")? / 1e6;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
            return Some((used, now.as_secs_f64() * quota / period));
        }
        let stat = read("/proc/stat").ok()?;
        let v = stat.lines().next()?.split_whitespace().skip(1).take(8);
        let v: Vec<f64> = v.filter_map(|v| v.parse().ok()).collect();
        let all: f64 = v.iter().sum();
        // idle, and waiting for a disk
        Some((all - v.get(3)? - v.get(4)?, all))
    }

    pub fn memory() -> Option<f32> {
        let max = read(format!("{GROUP}/memory.max")).unwrap_or_default();
        if let Ok(max) = max.trim().parse::<f64>() {
            let now: f64 = read(format!("{GROUP}/memory.current"))
                .ok()?
                .trim()
                .parse()
                .ok()?;
            let stat = read(format!("{GROUP}/memory.stat")).unwrap_or_default();
            // files it can drop at any time
            let files = field(&stat, "inactive_file ").unwrap_or(0.0);
            return Some(((now - files) / max).clamp(0.0, 1.0) as f32);
        }
        let m = read("/proc/meminfo").ok()?;
        Some((1.0 - field(&m, "MemAvailable:")? / field(&m, "MemTotal:")?) as f32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_with_the_key() {
        let key = Key::new(&"k".repeat(32)).unwrap();
        let other = Key::new(&"o".repeat(32)).unwrap();
        assert!(Key::new("short").is_err());
        let q = key.ask().unwrap();
        let a = key.tell(&q, 0.5, 2.0).unwrap();
        assert_eq!(key.told(&q, &a), Some((32767, 65535)));
        assert!(a.len() < q.len());
        // another key, another question, a question that was changed, an answer as a question
        assert!(other.tell(&q, 0.5, 0.5).is_none() && other.told(&q, &a).is_none());
        assert!(key.told(&key.ask().unwrap(), &a).is_none());
        for i in 0..q.len() {
            let mut bad = q.clone();
            bad[i] ^= 1;
            assert!(key.tell(&bad, 0.5, 0.5).is_none());
        }
        assert!(key.tell(&a, 0.5, 0.5).is_none() && key.told(&q, &q).is_none());
        for n in 0..q.len() {
            assert!(key.tell(&q[..n], 0.5, 0.5).is_none());
        }
    }

    #[test]
    fn what_is_learned() {
        let l = Learned::default();
        assert!(l.usual_ms().is_none() && l.load().is_none());
        let ms = |v| Some(Duration::from_millis(v));
        let mut now = 1000;
        for _ in 0..200 {
            l.learn_at(now, ms(20), false);
            now += 50;
        }
        assert!((19.0..21.0).contains(&l.usual_ms().unwrap()));
        // one slow page does not spoil it
        l.learn_at(now, ms(20_000), false);
        assert!(l.usual_ms().unwrap() < 25.0);
        // failing fast does not make it fast
        for _ in 0..400 {
            now += 50;
            l.learn_at(now, ms(0), true);
        }
        let (ln, bad) = l.get().unwrap();
        assert!(ln.exp() > 19.0 && bad > 0.9, "{ln} {bad}");
        assert!(l.trust(now) == 1.0 && l.trust(now + 15_000) < 0.06);
        assert_eq!(l.trust(now - 1), 1.0);
    }

    /// Two copies, and one of them was slow a while ago.
    #[test]
    fn slow_once_is_not_slow_for_ever() {
        let copy = |ms: f32, since: f32| Seen {
            ln: Some((ms + NOISE).ln()),
            bad: 0.0,
            trust: (-since / MEMORY).exp(),
            more: 1.0,
        };
        let dearer = |ms, since| {
            let both = [copy(ms, since), copy(1.0, 0.0)];
            let mean = usual(&both);
            cost(&both[0], mean) / cost(&both[1], mean)
        };
        for ms in [40.0, 1000.0] {
            assert!(dearer(ms, 0.0) > 5.0);
            assert!(dearer(ms, 1000.0) > CLOSE);
            assert!(dearer(ms, 30_000.0) < CLOSE, "{}", dearer(ms, 30_000.0));
        }
        // nothing is known, or only what is very old
        assert_eq!(usual(&[]), 0.0);
        assert!(usual(&[copy(20.0, 1e9), copy(20.0, 1e9)]).is_finite());
    }

    #[test]
    fn a_busy_machine() {
        assert_eq!(pressure((0.6, 0.8)), 1.0);
        assert!(pressure((0.85, 0.1)) > 5.0 && pressure((0.1, 0.99)) > 9.0);
        assert_eq!(pressure((1.0, 0.0)), 10.0);
    }
}
