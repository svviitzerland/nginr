//! `ban`: a client that keeps getting refused is shut out for a while.
//!
//! ```text
//! ban 10 in 1m for 1h {
//!     status 401 403 429
//! }
//! ```
//!
//! What fail2ban does by reading logs, without the logs. It counts the answers of
//! everything behind it: failed logins, `waf`, `rate_limit` and the application itself.
//! Bans are shared by every site that has a `ban` and survive a reload and a restart.

use super::limits::client_key;
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use crate::proxy::watch::now_ms;
use crate::util::{IpSet, parse_duration};
use http::{HeaderValue, StatusCode, header};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
struct Slot {
    ip: IpAddr,
    since: u64,
    count: u32,
    /// Banned until then. 0: not banned.
    until: u64,
}

const SHARDS: usize = 16;
/// Clients remembered per shard. Whoever controls more addresses than this is not
/// stopped by banning addresses.
const MAX: usize = 8192;

type Shard = Mutex<HashMap<u128, Slot, ahash::RandomState>>;
static TABLE: LazyLock<Vec<Shard>> =
    LazyLock::new(|| (0..SHARDS).map(|_| Default::default()).collect());
/// Bans in force, roughly. Zero lets a request pass without a lookup.
static BANNED: AtomicUsize = AtomicUsize::new(0);

fn shard(key: u128) -> &'static Shard {
    // the low bits of an IPv4 address, the network of an IPv6 one
    &TABLE[((key ^ (key >> 64)) % SHARDS as u128) as usize]
}

fn drop_slot(s: &Slot) {
    if s.until != 0 {
        BANNED.fetch_sub(1, Ordering::Relaxed);
    }
}

static FILE: OnceLock<PathBuf> = OnceLock::new();
/// Bans that are not in the file yet, or lifted ones that still are.
static CHANGED: AtomicBool = AtomicBool::new(false);
/// Another process keeps the file now.
static HANDED_OVER: AtomicBool = AtomicBool::new(false);

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// When the file was written. The clock may be wrong for a moment after a start, but it is at
/// least this late, or a ban of an hour would become one of years.
fn written(file: &Path) -> u64 {
    let t = std::fs::metadata(file).and_then(|m| m.modified());
    let t = t.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    t.map_or(0, |d| d.as_secs())
}

/// Read the bans an earlier process left behind.
pub fn restore(storage: &Path) {
    let file = storage.join("bans.json");
    if FILE.set(file.clone()).is_err() {
        return;
    }
    let Ok(b) = std::fs::read(&file) else { return };
    let old: Vec<(IpAddr, u64)> = match serde_json::from_slice(&b) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("ignoring {}: {e}", file.display());
            return;
        }
    };
    let (now, wall) = (now_ms(), wall().max(written(&file)));
    let mut n = 0;
    for (ip, until) in old.into_iter().filter(|(_, u)| *u > wall) {
        let key = client_key(ip);
        let mut m = shard(key).lock();
        if m.len() >= MAX || m.contains_key(&key) {
            continue;
        }
        m.insert(
            key,
            Slot {
                ip,
                since: now,
                count: 0,
                until: now + (until - wall).saturating_mul(1000),
            },
        );
        BANNED.fetch_add(1, Ordering::Relaxed);
        n += 1;
    }
    if n > 0 {
        tracing::info!("{n} ban(s) still in force");
    }
}

/// Write the bans down if there is anything new.
pub fn save() {
    let Some(file) = FILE.get() else { return };
    if HANDED_OVER.load(Ordering::Acquire) || !CHANGED.swap(false, Ordering::AcqRel) {
        return;
    }
    let wall = wall();
    let all: Vec<(IpAddr, u64)> = list().into_iter().map(|(ip, s)| (ip, wall + s)).collect();
    let text = serde_json::to_string(&all).unwrap_or_default();
    if let Some(d) = file.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Err(e) = crate::tls::internal::write_private(file, &text) {
        tracing::warn!("bans will not survive a restart: {e}");
    }
}

/// An upgrade starts a new process, or it failed to.
pub fn hand_over(to_new: bool) {
    save();
    HANDED_OVER.store(to_new, Ordering::Release);
}

/// Addresses banned now, with the seconds left.
pub fn list() -> Vec<(IpAddr, u64)> {
    let now = now_ms();
    let mut v: Vec<(IpAddr, u64)> = TABLE
        .iter()
        .flat_map(|s| s.lock().values().copied().collect::<Vec<_>>())
        .filter(|s| s.until > now)
        .map(|s| (s.ip, (s.until - now).div_ceil(1000)))
        .collect();
    v.sort();
    v
}

/// Lift one ban, or all of them. Returns how many there were.
pub fn lift(ip: Option<IpAddr>) -> usize {
    let ip = ip.map(|ip| ip.to_canonical());
    let mut n = 0;
    for s in TABLE.iter() {
        s.lock().retain(|k, s| {
            let go = ip.is_none_or(|ip| client_key(ip) == *k);
            if go {
                n += (s.until > now_ms()) as usize;
                drop_slot(s);
            }
            !go
        });
    }
    CHANGED.fetch_or(n > 0, Ordering::AcqRel);
    n
}

pub struct Ban {
    after: u32,
    window: u64,
    length: u64,
    status: Vec<u16>,
    /// Never banned: a proxy in front of us would take all its clients with it.
    spare: IpSet,
}

impl Ban {
    pub fn build(n: &Node, b: &BuildCtx) -> Result<Ban, String> {
        Ban::of(n, &b.global.trusted_proxies)
    }

    /// For wrong logins outside of HTTP: 20 in ten minutes, for ten minutes. Behind one
    /// address can be a whole office where somebody has a new password.
    pub fn logins(spare: &[crate::util::Cidr]) -> Ban {
        Ban {
            after: 20,
            window: 600_000,
            length: 600_000,
            status: vec![401],
            spare: IpSet::new(spare),
        }
    }

    pub fn only(mut self, status: &[u16]) -> Ban {
        self.status = status.to_vec();
        self
    }

    pub fn of(n: &Node, spare: &[crate::util::Cidr]) -> Result<Ban, String> {
        let usage = || format!("{}: usage: ban <count> in <time> for <time>", n.loc());
        let ms = |s: &str| {
            parse_duration(s)
                .map(|d| d.as_millis() as u64)
                .filter(|m| *m > 0)
                .ok_or_else(usage)
        };
        let [after, i, window, f, length] = n.args.as_slice() else {
            return Err(usage());
        };
        if i != "in" || f != "for" {
            return Err(usage());
        }
        let mut status = vec![401, 403, 429];
        for c in n.children() {
            match c.name.as_str() {
                "status" => {
                    status = c
                        .args
                        .iter()
                        .map(|a| super::parse_status(a, c).map(|s| s.as_u16()))
                        .collect::<Result<_, _>>()?
                }
                o => return Err(format!("{}: unknown ban option '{o}'", c.loc())),
            }
        }
        Ok(Ban {
            after: after.parse().ok().filter(|n| *n > 0).ok_or_else(usage)?,
            window: ms(window)?,
            length: ms(length)?,
            status,
            spare: IpSet::new(spare),
        })
    }

    /// Seconds until `ip` may come back.
    pub fn banned(&self, ip: IpAddr) -> Option<u64> {
        if BANNED.load(Ordering::Relaxed) == 0 || self.spare.contains(ip) {
            return None;
        }
        let key = client_key(ip);
        let mut m = shard(key).lock();
        let s = m.get(&key)?;
        let now = now_ms();
        if s.until > now {
            return Some((s.until - now).div_ceil(1000));
        }
        if s.until != 0 {
            drop_slot(s);
            m.remove(&key);
        }
        None
    }

    /// Note how a request of `ip` was answered.
    pub fn count(&self, ip: IpAddr, status: u16) {
        if !self.status.contains(&status) || self.spare.contains(ip) {
            return;
        }
        let now = now_ms();
        let key = client_key(ip);
        let mut m = shard(key).lock();
        if m.len() >= MAX && !m.contains_key(&key) {
            m.retain(|_, s| {
                let keep = s.until > now;
                if !keep {
                    drop_slot(s);
                }
                keep
            });
            if m.len() >= MAX {
                return;
            }
        }
        let s = m.entry(key).or_insert(Slot {
            ip,
            since: now,
            count: 0,
            until: 0,
        });
        if s.until > now {
            return;
        }
        if now.saturating_sub(s.since) > self.window {
            s.since = now;
            s.count = 0;
        }
        s.count += 1;
        if s.count >= self.after {
            if s.until == 0 {
                BANNED.fetch_add(1, Ordering::Relaxed);
            }
            s.until = now + self.length;
            s.count = 0;
            CHANGED.store(true, Ordering::Release);
            crate::metrics::BANS.inc();
            tracing::warn!(client = %ip, "banned for {}s", self.length.div_ceil(1000));
        }
    }
}

impl Handler for Ban {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            if let Some(left) = self.banned(ctx.client) {
                let mut r = error_response(StatusCode::FORBIDDEN);
                r.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(left));
                r.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
                return Ok(r);
            }
            let client = ctx.client;
            let r = next.run(req, ctx).await?;
            self.count(client, r.status().as_u16());
            Ok(r)
        })
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Ban(self))
    }
}
