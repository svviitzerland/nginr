//! HTTP response cache, after Pingora's `pingora-cache`:
//! * TinyLFU-admitted, size-bounded memory store (moka)
//! * **cache lock**: concurrent misses for one key wait for a single upstream fetch
//!   instead of stampeding the origin
//! * **serve stale on error**: if the origin fails, a recently expired entry is served
//! * **revalidation**: an expired entry with an ETag or a date is asked for again with it,
//!   so an origin that still has the same page only says so
//! * a successful POST, PUT, PATCH or DELETE removes what is stored for its URL
//! * named zones survive config reloads (nginx `keys_zone` idea)
//!
//! ```text
//! cache [<matcher>] { ttl 5m; stale 1m; max_size 512MB; max_item_size 8MB; zone api; key {host}{uri} }
//! ```

use super::file_server::{RangeResult, parse_range};
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{Body, BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::BodyExt;
use moka::sync::Cache as Moka;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    /// The fields that `header` further in has set. One further out leaves them alone.
    decided: Vec<header::HeaderName>,
    body: Bytes,
    stored: Instant,
    stored_wall: SystemTime,
    fresh_for: Duration,
    /// How old the response already was when it came (its `Age`), in seconds.
    age: u64,
    /// How long after that it may still be served while someone else refreshes it, and
    /// when the origin fails.
    stale_busy: Duration,
    stale_error: Duration,
}

/// What a response says about being kept.
struct Policy {
    fresh_for: Duration,
    age: u64,
    stale_busy: Duration,
    stale_error: Duration,
}

/// The conditions of a client that has a copy of its own.
struct Have {
    etags: Vec<HeaderValue>,
    since: Option<SystemTime>,
    range: Option<HeaderValue>,
    if_range: Option<HeaderValue>,
}

impl Have {
    fn of(h: &HeaderMap) -> Have {
        let field = |n| h.get(n).and_then(|v| v.to_str().ok());
        Have {
            etags: h.get_all(header::IF_NONE_MATCH).iter().cloned().collect(),
            since: field(header::IF_MODIFIED_SINCE).and_then(|v| httpdate::parse_http_date(v).ok()),
            range: h.get(header::RANGE).cloned(),
            if_range: h.get(header::IF_RANGE).cloned(),
        }
    }

    fn any(&self) -> bool {
        !self.etags.is_empty() || self.since.is_some()
    }

    /// The part of a stored page that the client asks for.
    fn part(&self, e: &Entry) -> RangeResult {
        let Some(r) = self.range.as_ref().and_then(|v| v.to_str().ok()) else {
            return RangeResult::Ignore;
        };
        // the rest of an older page would not fit. A weak tag says too little for this.
        let same = |v: &HeaderValue| {
            !v.as_bytes().starts_with(b"W/")
                && [header::ETAG, header::LAST_MODIFIED]
                    .iter()
                    .any(|n| e.headers.get(n) == Some(v))
        };
        match self.if_range.as_ref().is_none_or(same) {
            true => parse_range(r, e.body.len() as u64),
            false => RangeResult::Ignore,
        }
    }

    /// Whether the client's copy is this one.
    fn same(&self, h: &HeaderMap) -> bool {
        let field = |n| h.get(n).and_then(|v| v.to_str().ok());
        if !self.etags.is_empty() {
            let ours = h.get(header::ETAG).map_or(&b""[..], |v| v.as_bytes());
            let hit = |v: &HeaderValue| crate::http::names_etag(v.as_bytes(), ours, true);
            return self.etags.iter().any(hit);
        }
        let changed = field(header::LAST_MODIFIED).and_then(|v| httpdate::parse_http_date(v).ok());
        matches!((self.since, changed), (Some(s), Some(c)) if c <= s)
    }
}

/// The members of a Cache-Control field, names in lower case. A comma inside quotes does
/// not separate.
fn directives(text: &str) -> Vec<(String, Option<String>)> {
    let mut quoted = false;
    text.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    })
    .map(str::trim)
    .filter(|d| !d.is_empty())
    .map(|d| match d.split_once('=') {
        Some((n, v)) => (n.trim().to_ascii_lowercase(), Some(v.trim().to_string())),
        None => (d.to_ascii_lowercase(), None),
    })
    .collect()
}

/// A number of seconds. One too large to hold is just very long.
fn seconds(v: &str) -> Option<u64> {
    let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| v.parse().unwrap_or(u64::MAX))
}

/// `CDN-Cache-Control` (RFC 9213) is meant for caches like this one and replaces what is
/// said to browsers. It is a structured field: one mistake and it counts as not sent.
fn for_cdn(text: &str) -> Option<Vec<(String, Option<String>)>> {
    let key = |n: &str| {
        n.starts_with(|c: char| c.is_ascii_lowercase() || c == '*')
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b))
    };
    let string = |v: &str| {
        let inner = v.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
        inner.is_some_and(|v| {
            v.bytes().all(|b| (b' '..=b'~').contains(&b)) && !v.contains(['"', '\\'])
        })
    };
    let token = |v: &str| {
        v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '*')
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&b))
    };
    let mut quoted = false;
    text.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    })
    .map(|d| {
        let d = d.trim();
        let (n, v) = d.split_once('=').map_or((d, None), |(n, v)| (n, Some(v)));
        let timed = n.ends_with("max-age") || n == "s-maxage";
        let fine = match v {
            None => !timed,
            Some(v) if timed => seconds(v).is_some(),
            Some(v) => seconds(v).is_some() || v == "?1" || token(v) || string(v),
        };
        (key(n) && fine).then(|| (n.to_string(), v.map(str::to_string)))
    })
    .collect()
}

pub struct Store {
    data: Moka<String, Arc<Entry>>,
    locks: Mutex<HashMap<String, Slot>>,
    /// Pages whose last answer was not for the cache. Nobody waits for the next one.
    pass: Moka<String, ()>,
}

const PASS: Duration = Duration::from_secs(60);

/// A key that is being filled.
struct Slot {
    lock: Arc<RwLock<bool>>,
    /// Since when its body is on the way to the client that asked first.
    passing: Option<Instant>,
}

impl Store {
    fn new(max_size: u64, max_age: Duration) -> Store {
        Store {
            data: Moka::builder()
                .weigher(|k: &String, v: &Arc<Entry>| {
                    (k.len() + v.body.len() + 256).min(u32::MAX as usize) as u32
                })
                .max_capacity(max_size)
                .time_to_live(max_age)
                .build(),
            locks: Mutex::new(HashMap::new()),
            pass: Moka::builder()
                .max_capacity(10_000)
                .time_to_live(PASS)
                .build(),
        }
    }
    pub fn clear(&self) {
        self.data.invalidate_all();
    }
    pub fn stats(&self) -> (u64, u64) {
        (self.data.entry_count(), self.data.weighted_size())
    }
}

/// Cache zones by name and limits. A reload finds the ones it still uses here, and the
/// others are gone with the last configuration that had them. A configuration that is turned
/// down in the end must not replace anything, so other limits are another entry.
type Zones = HashMap<(String, u64, Duration), Weak<Store>>;
static ZONES: LazyLock<Mutex<Zones>> = LazyLock::new(Default::default);

/// The store of a zone. Within one configuration the first one to name a zone sets its
/// limits. With other limits than before it starts empty.
fn zone_store(b: &mut BuildCtx, name: String, max_size: u64, max_age: Duration) -> Arc<Store> {
    if let Some(s) = b.zones.get(&name) {
        return s.clone();
    }
    let mut z = ZONES.lock();
    z.retain(|_, s| s.strong_count() > 0);
    let key = (name.clone(), max_size, max_age);
    let old = z.get(&key).and_then(Weak::upgrade);
    let s = old.unwrap_or_else(|| Arc::new(Store::new(max_size, max_age)));
    z.insert(key, Arc::downgrade(&s));
    b.zones.insert(name, s.clone());
    s
}

pub fn purge_all() -> usize {
    let z = ZONES.lock();
    z.values()
        .filter_map(Weak::upgrade)
        .map(|s| s.clear())
        .count()
}

/// The right to fill one key. Dropping it lets the next request try, whatever became of
/// this one: a client that disconnects drops its request in the middle of the fetch.
struct Fill {
    store: Arc<Store>,
    key: String,
    /// Holds whether an answer came.
    lock: tokio::sync::OwnedRwLockWriteGuard<bool>,
}

impl Drop for Fill {
    fn drop(&mut self) {
        // before the lock opens, so that whoever waited on it finds the key free
        let mut locks = self.store.locks.lock();
        if self.current(&locks) {
            locks.remove(&self.key);
        }
    }
}

impl Fill {
    /// False when the key was invalidated while the answer was on its way: that answer may
    /// be from before the change.
    fn current(&self, locks: &HashMap<String, Slot>) -> bool {
        locks.get(&self.key).is_some_and(|s| {
            Arc::ptr_eq(
                &s.lock,
                tokio::sync::OwnedRwLockWriteGuard::rwlock(&self.lock),
            )
        })
    }

    /// The body is slow, or has no end. Whoever asks from now on waits for `lock_timeout`
    /// from this moment, all of them together and not each on its own.
    fn passing(&self) {
        let mut locks = self.store.locks.lock();
        if self.current(&locks)
            && let Some(s) = locks.get_mut(&self.key)
        {
            s.passing = Some(Instant::now());
        }
    }

    fn store(&self, e: Arc<Entry>) {
        let locks = self.store.locks.lock();
        if self.current(&locks) {
            self.store.data.insert(self.key.clone(), e);
            self.store.pass.invalidate(&self.key);
        }
    }
}

pub struct Cache {
    store: Arc<Store>,
    /// freshness for responses without Cache-Control/Expires; None = don't cache those
    ttl: Option<Duration>,
    max_ttl: Duration,
    stale: Duration,
    max_item: usize,
    key: Template,
    /// The key is not from the config.
    ours: bool,
    names: super::headers::Names,
    lock_timeout: Duration,
}

const ENCODINGS: [(&str, char); 3] = [("zstd", 'z'), ("br", 'b'), ("gzip", 'g')];

/// Fields that describe the stored body, which a 304 does not bring.
const KEPT: [http::HeaderName; 5] = [
    header::CONTENT_LENGTH,
    header::CONTENT_ENCODING,
    header::CONTENT_RANGE,
    header::TRANSFER_ENCODING,
    header::CONNECTION,
];

const KEY: &str = "{method}|{scheme}|{hostport}|{uri}";

impl Cache {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Cache, String> {
        let mut ttl = None;
        let mut max_ttl = Duration::from_secs(86400);
        let mut stale = Duration::from_secs(60);
        let mut max_size = 256 * 1024 * 1024u64;
        let mut max_item = 8 * 1024 * 1024usize;
        let mut zone = b.name(n);
        let mut key = None;
        let mut lock_timeout = Duration::from_secs(5);
        for c in n.children() {
            match c.name.as_str() {
                "ttl" => ttl = Some(c.duration()?),
                "max_ttl" => max_ttl = c.duration()?,
                "stale" => stale = c.duration()?,
                "max_size" => max_size = c.size()?,
                "max_item_size" => max_item = c.size()? as usize,
                "zone" => {
                    zone = c
                        .args
                        .first()
                        .cloned()
                        .ok_or_else(|| format!("{}: zone needs a name", c.loc()))?
                }
                "key" => key = Some(c.args.join(" ")),
                "lock_timeout" => lock_timeout = c.duration()?,
                other => return Err(format!("{}: unknown cache option '{other}'", c.loc())),
            }
        }
        let store = zone_store(b, zone, max_size, max_ttl + stale);
        Ok(Cache {
            store,
            ttl,
            max_ttl,
            stale,
            max_item,
            ours: key.is_none(),
            names: b.names_set.clone(),
            key: Template::parse(key.as_deref().unwrap_or(KEY)),
            lock_timeout,
        })
    }

    /// The key without what the client accepts.
    fn base_key(&self, req: &Req, ctx: &Ctx) -> String {
        let mut k = self.named(req, ctx);
        // `handle_path /a/*` and `handle_path /b/*` lead to different apps, and what is left
        // of the path is the same
        if self.ours && ctx.original_uri.path() != req.uri().path() {
            k.push('|');
            k.push_str(ctx.original_uri.path());
        }
        k
    }

    fn named(&self, req: &Req, ctx: &Ctx) -> String {
        if req.method() == Method::GET {
            return self.key.render(req, ctx);
        }
        // HEAD is answered from the GET entry, and a POST removes it
        let mut r2 = crate::http::handlers::headers::snapshot(req);
        *r2.method_mut() = Method::GET;
        self.key.render(&r2, ctx)
    }

    fn cache_key(&self, req: &Req, ctx: &Ctx) -> String {
        let mut k = self.base_key(req, ctx);
        // Vary: Accept-Encoding is common enough to fold into the key.
        // All that a client accepts, so that it never gets an encoding it did not name.
        let ae: Vec<&str> = req
            .headers()
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        let ae = ae.join(",");
        k.push('|');
        for (enc, c) in ENCODINGS {
            if super::file_server::accepts(&ae, enc) {
                k.push(c);
            }
        }
        if ae.contains('*') {
            k.push('*');
        }
        k
    }

    /// Whether everyone who shares `key` can read this encoding. The client that asked may
    /// have named one that the key does not know.
    /// Whether the key has what was chosen for this visitor, such as another `root`.
    fn tells_apart(&self, ctx: &Ctx) -> bool {
        let has = |m: &u32| self.key.names().any(|n| ctx.mark(n) == Some(*m));
        !ctx.chosen_by
            && ctx.chosen.iter().all(has)
            && (ctx.chosen_vars.iter()).all(|v| self.key.names().any(|n| n == v))
            && ctx.chosen_as.iter().all(|t| self.key.has_all_of(t))
    }

    fn readable(key: &str, h: &HeaderMap) -> bool {
        let known = key.rsplit('|').next().unwrap_or("");
        h.get_all(header::CONTENT_ENCODING).iter().all(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',').map(str::trim).all(|e| {
                    e.is_empty()
                        || e.eq_ignore_ascii_case("identity")
                        || ENCODINGS
                            .iter()
                            .any(|(n, c)| e.eq_ignore_ascii_case(n) && known.contains(*c))
                })
            })
        })
    }

    /// Forget every variant of a page.
    fn invalidate(&self, base: &str) {
        let mut locks = self.store.locks.lock();
        for set in 0..16u8 {
            let mut k = format!("{base}|");
            for (i, (_, c)) in ENCODINGS.iter().enumerate() {
                if set & (1 << i) != 0 {
                    k.push(*c);
                }
            }
            if set & 8 != 0 {
                k.push('*');
            }
            // also what is being fetched right now
            locks.remove(&k);
            self.store.data.invalidate(&k);
        }
    }

    /// How long the response may be kept (RFC 9111), or None if not at all.
    /// `own` says that the page may be for this visitor only, then the app has to say that it
    /// is not.
    fn policy(&self, status: StatusCode, h: &HeaderMap, own: bool) -> Option<Policy> {
        if !matches!(
            status.as_u16(),
            200 | 203 | 204 | 300 | 301 | 308 | 404 | 410
        ) {
            return None;
        }
        if h.contains_key(header::SET_COOKIE) {
            return None;
        }
        // events are for now, and the end that a copy would wait for may never come
        if h.get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"))
        {
            return None;
        }
        // a field may come more than once, and one that is not text says nothing we can trust
        let list = |name: &str| {
            h.get_all(name)
                .iter()
                .map(|v| v.to_str().ok())
                .collect::<Option<Vec<_>>>()
                .map(|v| v.join(","))
        };
        if list("vary")?.split(',').any(|p| {
            let p = p.trim();
            !p.is_empty() && !p.eq_ignore_ascii_case("accept-encoding")
        }) {
            return None;
        }
        let cdn = list("cdn-cache-control").and_then(|t| for_cdn(&t));
        let targeted = cdn.is_some();
        let cc = match cdn {
            Some(d) => d,
            None => directives(&list("cache-control")?),
        };
        let has = |n: &str| cc.iter().any(|(k, _)| k == n);
        // `private="x"` is about one field, which is more than is worth telling apart
        if has("no-store") || has("private") || has("no-cache") {
            return None;
        }
        // a value that is not a number does not make anything fresh
        let value = |n: &str| {
            let (_, v) = cc.iter().find(|(k, _)| k == n)?;
            let v = v.as_deref().map(|v| {
                let inner = v.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
                inner.unwrap_or(v)
            });
            Some(v.and_then(seconds).unwrap_or(0))
        };
        let date = |name: &str| h.get(name)?.to_str().ok().map(httpdate::parse_http_date);
        let expires = || {
            if targeted || !h.contains_key(header::EXPIRES) {
                return None;
            }
            let Some(Ok(end)) =
                date("expires").filter(|_| h.get_all("expires").iter().count() == 1)
            else {
                return Some((0, 0));
            };
            let since = |a: SystemTime, b| a.duration_since(b).map_or(0, |d| d.as_secs());
            // by the origin's own clock, where it says what time it is, less the time the
            // response was under way
            let now = SystemTime::now();
            let sent = date("date").and_then(Result::ok).unwrap_or(now);
            Some((since(end, sent), since(now, sent)))
        };
        // another cache may have kept it for a while already
        let age = h
            .get(header::AGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| seconds(v.split(',').next().unwrap_or("").trim()))
            .unwrap_or(0);
        let (lifetime, age) = match value("s-maxage").or_else(|| value("max-age")) {
            Some(l) => (Some(l), age),
            None => expires().map_or((None, age), |(l, way)| (Some(l), age.max(way))),
        };
        let fresh_for = lifetime
            .map(Duration::from_secs)
            .or(self.ttl.filter(|_| !own && !endless(h)))?
            .checked_sub(Duration::from_secs(age))
            .filter(|d| !d.is_zero())?;
        let strict = has("must-revalidate") || has("proxy-revalidate") || has("s-maxage");
        let window = |n: &str| match value(n) {
            _ if strict => Duration::ZERO,
            Some(v) => Duration::from_secs(v).min(self.max_ttl),
            None => self.stale,
        };
        Some(Policy {
            fresh_for: fresh_for.min(self.max_ttl),
            age,
            stale_busy: window("stale-while-revalidate"),
            stale_error: window("stale-if-error"),
        })
    }

    fn respond(entry: &Entry, status_label: &'static str, head: bool, have: &Have) -> Resp {
        if entry.status == StatusCode::OK && have.same(&entry.headers) {
            let mut r = Response::new(crate::http::empty_body());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            *r.headers_mut() = entry.headers.clone();
            for n in [
                header::CONTENT_LENGTH,
                header::CONTENT_TYPE,
                header::CONTENT_ENCODING,
            ] {
                r.headers_mut().remove(n);
            }
            entry.label(&mut r, status_label);
            return r;
        }
        let part = match entry.status == StatusCode::OK && !head {
            true => have.part(entry),
            false => RangeResult::Ignore,
        };
        let size = entry.body.len();
        let (status, body, range) = match part {
            RangeResult::Ok(a, b) => (
                StatusCode::PARTIAL_CONTENT,
                entry.body.slice(a as usize..=b as usize),
                format!("bytes {a}-{b}/{size}"),
            ),
            RangeResult::Unsatisfiable => (
                StatusCode::RANGE_NOT_SATISFIABLE,
                Bytes::new(),
                format!("bytes */{size}"),
            ),
            RangeResult::Ignore => (entry.status, entry.body.clone(), String::new()),
        };
        if let Ok(v) = HeaderValue::from_str(&range)
            && !range.is_empty()
        {
            let len = body.len();
            let mut r = Response::new(crate::http::full_body(body));
            *r.status_mut() = status;
            *r.headers_mut() = entry.headers.clone();
            r.headers_mut().insert(header::CONTENT_RANGE, v);
            r.headers_mut().insert(header::CONTENT_LENGTH, len.into());
            entry.label(&mut r, status_label);
            return r;
        }
        let mut r = Response::new(if head {
            crate::http::empty_body()
        } else {
            crate::http::full_body(entry.body.clone())
        });
        *r.status_mut() = entry.status;
        *r.headers_mut() = entry.headers.clone();
        entry.label(&mut r, status_label);
        r
    }

    /// Read the body, up to `max_item` and for as long as it is quick.
    async fn buffer(&self, resp: Resp) -> Read {
        let (parts, mut body) = resp.into_parts();
        let len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if len.is_some_and(|l| l > self.max_item) {
            return Read::Pass(Response::from_parts(parts, body));
        }
        let mut buf = BytesMut::new();
        let quick = tokio::time::sleep(QUICK);
        tokio::pin!(quick);
        loop {
            let next = tokio::select! {
                biased;
                f = body.frame() => f,
                // with a length there is an end to wait for
                _ = &mut quick, if len.is_none() => return Read::Part(parts, buf, body),
            };
            match next {
                None => return Read::Whole(parts, buf.freeze()),
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        buf.extend_from_slice(&d);
                        if buf.len() > self.max_item {
                            return Read::Part(parts, buf, body);
                        }
                    }
                }
                Some(Err(_)) => {
                    return Read::Broken;
                }
            }
        }
    }
}

/// Kinds of answers that are written line by line for as long as there is something to say.
/// Without a length, and without a word from the app about how long it is good for, nobody
/// should wait for the end of one.
fn endless(h: &HeaderMap) -> bool {
    let kind = h
        .get(header::CONTENT_TYPE)
        .map_or(&b""[..], |v| v.as_bytes());
    let kind = kind
        .split(|b| *b == b';')
        .next()
        .unwrap_or(b"")
        .trim_ascii();
    !h.contains_key(header::CONTENT_LENGTH)
        && [
            &b"application/x-ndjson"[..],
            b"application/ndjson",
            b"application/jsonl",
            b"application/stream+json",
            b"application/json-seq",
            b"multipart/x-mixed-replace",
        ]
        .iter()
        .any(|k| kind.eq_ignore_ascii_case(k))
}

/// How long a client waits for a response of unknown length to be complete. After that it
/// gets what there is and the rest as it comes: it may be a stream without an end.
const QUICK: Duration = Duration::from_millis(250);

enum Read {
    Whole(http::response::Parts, Bytes),
    /// The beginning, and what is still to come.
    Part(http::response::Parts, BytesMut, Body),
    /// Not for the cache.
    Pass(Resp),
    /// The app broke off.
    Broken,
}

/// A body on its way to the client, and the copy that goes into the cache if it ends well.
struct Tee {
    first: Option<Bytes>,
    rest: Body,
    copy: Option<Saved>,
}

struct Saved {
    fill: Fill,
    status: StatusCode,
    headers: HeaderMap,
    decided: Vec<header::HeaderName>,
    policy: Policy,
    /// When the response came. How long the client takes to read it does not make it newer.
    came: (Instant, SystemTime),
    body: BytesMut,
    max: usize,
}

impl Saved {
    fn finish(self) {
        let e = Entry::whole(self.status, self.headers, self.body.freeze(), &self.policy);
        let (stored, stored_wall) = self.came;
        self.fill.store(Arc::new(Entry {
            stored,
            stored_wall,
            decided: self.decided,
            ..e
        }));
    }
}

impl http_body::Body for Tee {
    type Data = Bytes;
    type Error = crate::http::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if let Some(b) = self.first.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(b))));
        }
        let f = std::task::ready!(Pin::new(&mut self.rest).poll_frame(cx));
        match &f {
            // nothing comes after them, and not everyone asks again
            Some(Ok(f)) if f.is_trailers() => {
                if let Some(c) = self.copy.take() {
                    c.finish();
                }
            }
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref()
                    && let Some(c) = &mut self.copy
                {
                    if c.body.len() + d.len() > c.max {
                        self.copy = None;
                    } else {
                        c.body.extend_from_slice(d);
                    }
                }
            }
            Some(Err(_)) => self.copy = None,
            None => {
                if let Some(c) = self.copy.take() {
                    c.finish();
                }
            }
        }
        Poll::Ready(f)
    }
}

impl Handler for Cache {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let m = req.method().clone();
            if (m != Method::GET && m != Method::HEAD)
                || req.headers().contains_key(header::AUTHORIZATION)
                // a WebSocket can have the address of a page
                || req.headers().contains_key(header::UPGRADE)
                || (ctx.user.is_some() && !self.key.uses_user())
                || !self.tells_apart(ctx)
            {
                ctx.cache_status = Some("BYPASS");
                // methods that change something
                let changes = !matches!(
                    m,
                    Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE | Method::CONNECT
                );
                let base = changes.then(|| self.base_key(&req, ctx));
                let resp = next.run(req, ctx).await?;
                if let Some(base) = base
                    && (resp.status().is_success() || resp.status().is_redirection())
                {
                    self.invalidate(&base);
                }
                return Ok(resp);
            }
            let have = Have::of(req.headers());
            let head = m == Method::HEAD;
            // who is logged in is known to the app by a cookie
            let own = req.headers().contains_key(header::COOKIE) && !self.key.uses_cookie();
            let key = self.cache_key(&req, ctx);
            // expired, but maybe still of use
            let mut old: Option<Arc<Entry>> = None;

            // Lookup, waiting on an in-flight fill for the same key (cache lock).
            let mut waited = false;
            let start = Instant::now();
            let mut guard = loop {
                if let Some(e) = self.store.data.get(&key) {
                    let age = e.stored.elapsed();
                    if age < e.fresh_for {
                        ctx.cache_status = Some("HIT");
                        crate::metrics::CACHE_HITS.inc();
                        ctx.decided |= self.names.bits(&e.decided);
                        return Ok(Self::respond(&e, "HIT", head, &have));
                    }
                    old = Some(e);
                }
                if head {
                    break None; // don't fill from HEAD
                }
                // the app did not say that this page is for all, so leave the turn to fill it to
                // a visitor whose answer can be kept
                if own && self.store.pass.contains_key(&key) {
                    break None;
                }
                let (lock, writer, passing) = {
                    let mut locks = self.store.locks.lock();
                    match locks.get(&key) {
                        Some(s) => (s.lock.clone(), None, s.passing),
                        None => {
                            let l = Arc::new(RwLock::new(false));
                            // taken before anyone else can see it
                            let g = l.clone().try_write_owned().ok();
                            let slot = Slot {
                                lock: l.clone(),
                                passing: None,
                            };
                            locks.insert(key.clone(), slot);
                            (l, g, None)
                        }
                    }
                };
                if let Some(g) = writer {
                    break Some(Fill {
                        store: self.store.clone(),
                        key: key.clone(),
                        lock: g,
                    });
                }
                if waited || self.store.pass.contains_key(&key) {
                    break None; // writer gave up or response uncacheable: go to origin ourselves
                }
                // A stale copy can be served right away while someone else refreshes.
                if let Some(s) = &old
                    && s.stored.elapsed() < s.fresh_for + s.stale_busy
                {
                    ctx.cache_status = Some("STALE");
                    ctx.decided |= self.names.bits(&s.decided);
                    return Ok(Self::respond(s, "STALE", head, &have));
                }
                let since = passing.map_or(start, |t| t.min(start));
                let left = self.lock_timeout.saturating_sub(since.elapsed());
                // The client that asked for all may have left before there was an answer.
                // Then one of those that wait takes its place, and the others wait on.
                waited = left.is_zero()
                    || !matches!(tokio::time::timeout(left, lock.read()).await, Ok(a) if !*a);
            };

            crate::metrics::CACHE_MISSES.inc();
            // Ask with what we have, unless the client asks with its own.
            let mut req = req;
            let mut asked = false;
            if let Some(e) = old
                .as_ref()
                .filter(|e| guard.is_some() && !have.any() && e.status == StatusCode::OK)
            {
                for (from, to) in [
                    (header::ETAG, header::IF_NONE_MATCH),
                    (header::LAST_MODIFIED, header::IF_MODIFIED_SINCE),
                ] {
                    if let Some(v) = e.headers.get(from) {
                        req.headers_mut().insert(to, v.clone());
                        asked = true;
                    }
                }
            }
            // An access rule further in is not asked on a hit, so what it let through stays
            // out of the cache.
            let outer = std::mem::replace(&mut ctx.private, false);
            let mut shown = std::mem::take(ctx.shown.get_mut());
            // what the key has in it is told apart already, as long as it has this value
            let told: Vec<_> = self.key.names().filter_map(|n| ctx.mark(n)).collect();
            let before = ctx.decided;
            let resp = next.run(req, ctx).await;
            if let Some(g) = &mut guard {
                *g.lock = true;
            }
            let resp = resp?;
            // a `cache` around this one has a key of its own
            let seen = std::mem::take(ctx.shown.get_mut());
            let private =
                ctx.private || seen.iter().any(|m| !told.contains(m)) || !self.tells_apart(ctx);
            shown.extend(seen);
            *ctx.shown.get_mut() = shown;
            ctx.private |= outer;
            // an error page is made for each request, by `handle_errors`
            let keep = !private
                && resp
                    .extensions()
                    .get::<crate::http::ErrorMarker>()
                    .is_none();
            if resp.status().is_server_error() {
                if let Some(s) = old
                    && s.stored.elapsed() < s.fresh_for + s.stale_error
                {
                    ctx.cache_status = Some("STALE");
                    ctx.decided = before | self.names.bits(&s.decided);
                    return Ok(Self::respond(&s, "STALE", head, &have));
                }
                return Ok(resp);
            }
            if asked
                && resp.status() == StatusCode::NOT_MODIFIED
                && let Some(e) = &old
            {
                // still the same page, with news about its fields
                let mut headers = e.headers.clone();
                for n in resp.headers().keys() {
                    if KEPT.contains(n) {
                        continue;
                    }
                    headers.remove(n);
                    for v in resp.headers().get_all(n) {
                        headers.append(n.clone(), v.clone());
                    }
                }
                if !resp.headers().contains_key(header::AGE) {
                    headers.remove(header::AGE);
                }
                let policy = self.policy(e.status, &headers, false).filter(|_| keep);
                ctx.decided |= self.names.bits(&e.decided);
                let mut entry = Entry::new(e.status, headers, e.body.clone(), policy.as_ref());
                entry.decided = self.names.of(ctx.decided);
                let entry = Arc::new(entry);
                if let Some(g) = &guard {
                    match policy {
                        Some(_) => g.store(entry.clone()),
                        None => self.store.data.invalidate(&key),
                    }
                }
                ctx.cache_status = Some("REVALIDATED");
                return Ok(Self::respond(&entry, "REVALIDATED", head, &have));
            }
            let keep = keep && Self::readable(&key, resp.headers());
            let Some(policy) = (if guard.is_some() && keep {
                self.policy(resp.status(), resp.headers(), own)
            } else {
                None
            }) else {
                if guard.is_some() {
                    if old.is_some() && resp.status().is_success() {
                        self.store.data.invalidate(&key);
                    }
                    self.store.pass.insert(key, ());
                }
                ctx.cache_status = Some("MISS");
                let mut resp = resp;
                resp.headers_mut()
                    .insert("x-cache", HeaderValue::from_static("MISS"));
                return Ok(resp);
            };
            let came = (Instant::now(), SystemTime::now());
            let out = match self.buffer(resp).await {
                Read::Whole(parts, body) => {
                    let mut entry = Entry::whole(parts.status, parts.headers, body, &policy);
                    entry.decided = self.names.of(ctx.decided);
                    let entry = Arc::new(entry);
                    if let Some(g) = &guard {
                        g.store(entry.clone());
                    }
                    let mut r = Self::respond(&entry, "MISS", head, &have);
                    if policy.age == 0 {
                        r.headers_mut().remove(header::AGE);
                    }
                    r
                }
                Read::Part(mut parts, body, rest) => {
                    if let Some(g) = &guard {
                        g.passing();
                    }
                    let first = body.clone().freeze();
                    let copy = guard
                        .filter(|_| body.len() <= self.max_item)
                        .map(|fill| Saved {
                            fill,
                            status: parts.status,
                            headers: parts.headers.clone(),
                            decided: self.names.of(ctx.decided),
                            policy,
                            came,
                            body,
                            max: self.max_item,
                        });
                    let miss = HeaderValue::from_static("MISS");
                    parts.headers.insert("x-cache", miss);
                    let tee = Tee {
                        first: Some(first).filter(|b| !b.is_empty()),
                        rest,
                        copy,
                    };
                    Response::from_parts(parts, tee.boxed_unsync())
                }
                Read::Pass(r) => {
                    self.store.pass.insert(key, ());
                    r
                }
                Read::Broken => match old {
                    Some(s) if s.stored.elapsed() < s.fresh_for + s.stale_error => {
                        ctx.cache_status = Some("STALE");
                        ctx.decided = before | self.names.bits(&s.decided);
                        return Ok(Self::respond(&s, "STALE", head, &have));
                    }
                    _ => crate::http::error_response(StatusCode::BAD_GATEWAY),
                },
            };
            ctx.cache_status = Some("MISS");
            Ok(out)
        })
    }
}

impl Entry {
    fn new(status: StatusCode, headers: HeaderMap, body: Bytes, p: Option<&Policy>) -> Entry {
        Entry {
            status,
            headers,
            decided: Vec::new(),
            body,
            stored: Instant::now(),
            stored_wall: SystemTime::now(),
            fresh_for: p.map_or(Duration::ZERO, |p| p.fresh_for),
            age: p.map_or(0, |p| p.age),
            stale_busy: p.map_or(Duration::ZERO, |p| p.stale_busy),
            stale_error: p.map_or(Duration::ZERO, |p| p.stale_error),
        }
    }

    /// An entry for a body that is complete.
    fn whole(status: StatusCode, mut headers: HeaderMap, body: Bytes, p: &Policy) -> Entry {
        headers.remove(header::CONNECTION);
        headers.remove(header::TRANSFER_ENCODING);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        Entry::new(status, headers, body, Some(p))
    }

    fn label(&self, r: &mut Resp, status_label: &'static str) {
        let age = self.age.saturating_add(self.stored.elapsed().as_secs());
        r.headers_mut().insert(header::AGE, HeaderValue::from(age));
        r.headers_mut()
            .insert("x-cache", HeaderValue::from_static(status_label));
    }

    pub fn stored_at(&self) -> SystemTime {
        self.stored_wall
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cdn_field_with_a_mistake_does_not_count() {
        for good in [
            "max-age=60",
            "max-age=60, public",
            "no-store",
            "private=\"a, b\", max-age=1",
            "x=y/z",
        ] {
            assert!(for_cdn(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "max-age=60, =oops",
            "max-age=60,",
            "max-age=60,,public",
            "max-age=\"60\"",
            "max-age",
            "max-age =60",
            "1a=2, max-age=60",
            "max-age=60, x=\"open",
            "max-age=60, &&&",
        ] {
            assert!(for_cdn(bad).is_none(), "{bad}");
        }
    }
}
