//! HTTP response cache, after Pingora's `pingora-cache`:
//! * TinyLFU-admitted, size-bounded memory store (moka)
//! * **cache lock**: concurrent misses for one key wait for a single upstream fetch
//!   instead of stampeding the origin
//! * **serve stale on error**: if the origin fails, a recently expired entry is served
//! * named zones survive config reloads (nginx `keys_zone` idea)
//!
//! ```text
//! cache [<matcher>] { ttl 5m; stale 1m; max_size 512MB; max_item_size 8MB; zone api; key {host}{uri} }
//! ```

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::BodyExt;
use moka::sync::Cache as Moka;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    stored: Instant,
    stored_wall: SystemTime,
    fresh_for: Duration,
}

pub struct Store {
    data: Moka<String, Arc<Entry>>,
    locks: Mutex<HashMap<String, Arc<RwLock<()>>>>,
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
        }
    }
    pub fn clear(&self) {
        self.data.invalidate_all();
    }
    pub fn stats(&self) -> (u64, u64) {
        (self.data.entry_count(), self.data.weighted_size())
    }
}

/// Cache zones by name — kept across reloads.
pub static ZONES: LazyLock<Mutex<HashMap<String, Arc<Store>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn purge_all() -> usize {
    let z = ZONES.lock();
    for s in z.values() {
        s.clear();
    }
    z.len()
}

/// The right to fill one key. Dropping it lets the next request try, whatever became of
/// this one: a client that disconnects drops its request in the middle of the fetch.
struct Fill {
    store: Arc<Store>,
    key: String,
    _lock: tokio::sync::OwnedRwLockWriteGuard<()>,
}

impl Drop for Fill {
    fn drop(&mut self) {
        // before the lock opens, so that whoever waited on it finds the key free
        self.store.locks.lock().remove(&self.key);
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
    lock_timeout: Duration,
}

impl Cache {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Cache, String> {
        let mut ttl = None;
        let mut max_ttl = Duration::from_secs(86400);
        let mut stale = Duration::from_secs(60);
        let mut max_size = 256 * 1024 * 1024u64;
        let mut max_item = 8 * 1024 * 1024usize;
        // a snippet has one location in every site that imports it
        let mut zone = format!("{} {}", n.loc(), b.site);
        let mut key = "{method}|{scheme}|{hostport}|{uri}".to_string();
        let mut lock_timeout = Duration::from_secs(5);
        let dur = |c: &Node| {
            c.args
                .first()
                .and_then(|v| crate::util::parse_duration(v))
                .ok_or_else(|| format!("{}: {} needs a duration", c.loc(), c.name))
        };
        let size = |c: &Node| {
            c.args
                .first()
                .and_then(|v| crate::util::parse_size(v))
                .ok_or_else(|| format!("{}: {} needs a size", c.loc(), c.name))
        };
        for c in n.children() {
            match c.name.as_str() {
                "ttl" => ttl = Some(dur(c)?),
                "max_ttl" => max_ttl = dur(c)?,
                "stale" => stale = dur(c)?,
                "max_size" => max_size = size(c)?,
                "max_item_size" => max_item = size(c)? as usize,
                "zone" => {
                    zone = c
                        .args
                        .first()
                        .cloned()
                        .ok_or_else(|| format!("{}: zone needs a name", c.loc()))?
                }
                "key" => key = c.args.join(" "),
                "lock_timeout" => lock_timeout = dur(c)?,
                other => return Err(format!("{}: unknown cache option '{other}'", c.loc())),
            }
        }
        let store = ZONES
            .lock()
            .entry(zone)
            .or_insert_with(|| Arc::new(Store::new(max_size, max_ttl + stale)))
            .clone();
        Ok(Cache {
            store,
            ttl,
            max_ttl,
            stale,
            max_item,
            key: Template::parse(&key),
            lock_timeout,
        })
    }

    fn cache_key(&self, req: &Req, ctx: &Ctx) -> String {
        let mut k = if req.method() == Method::HEAD {
            // HEAD is answered from the GET entry
            let mut r2 = crate::http::handlers::headers::snapshot(req);
            *r2.method_mut() = Method::GET;
            self.key.render(&r2, ctx)
        } else {
            self.key.render(req, ctx)
        };
        // Vary: Accept-Encoding is common enough to fold into the key.
        // All that a client accepts, so that it never gets an encoding it did not name.
        let ae = req
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        k.push('|');
        for (enc, c) in [("zstd", 'z'), ("br", 'b'), ("gzip", 'g')] {
            if super::file_server::accepts(ae, enc) {
                k.push(c);
            }
        }
        if ae.contains('*') {
            k.push('*');
        }
        k
    }

    /// Freshness lifetime from response headers, or None if not storable.
    fn freshness(&self, resp: &Resp) -> Option<Duration> {
        let st = resp.status().as_u16();
        if !matches!(st, 200 | 203 | 204 | 300 | 301 | 308 | 404 | 410) {
            return None;
        }
        let h = resp.headers();
        if h.contains_key(header::SET_COOKIE) {
            return None;
        }
        // both may come as several fields, and one that is not text says nothing we can trust
        let list = |name| {
            h.get_all(name)
                .iter()
                .map(|v| v.to_str().ok())
                .collect::<Option<Vec<_>>>()
                .map(|v| v.join(","))
        };
        if list(header::VARY)?.split(',').any(|p| {
            let p = p.trim();
            !p.is_empty() && !p.eq_ignore_ascii_case("accept-encoding")
        }) {
            return None;
        }
        let cc = list(header::CACHE_CONTROL)?.to_ascii_lowercase();
        let mut max_age = None;
        let mut s_maxage = None;
        for d in cc.split(',').map(str::trim) {
            // `private="x"` is about one field, which is more than is worth telling apart
            match d.split('=').next().unwrap_or("").trim_end() {
                "no-store" | "private" | "no-cache" => return None,
                _ => {
                    if let Some(v) = d.strip_prefix("s-maxage=") {
                        s_maxage = v.parse::<u64>().ok();
                    } else if let Some(v) = d.strip_prefix("max-age=") {
                        max_age = v.parse::<u64>().ok();
                    }
                }
            }
        }
        let secs = s_maxage.or(max_age);
        let d = match secs {
            Some(0) => return None,
            Some(s) => Duration::from_secs(s),
            None => {
                let expires = h
                    .get(header::EXPIRES)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| httpdate::parse_http_date(v).ok())
                    .and_then(|t| t.duration_since(SystemTime::now()).ok());
                match expires.or(self.ttl) {
                    Some(d) if !d.is_zero() => d,
                    _ => return None,
                }
            }
        };
        Some(d.min(self.max_ttl))
    }

    fn respond(entry: &Entry, status_label: &'static str, head: bool) -> Resp {
        let mut r = Response::new(if head {
            crate::http::empty_body()
        } else {
            crate::http::full_body(entry.body.clone())
        });
        *r.status_mut() = entry.status;
        *r.headers_mut() = entry.headers.clone();
        let age = entry.stored.elapsed().as_secs();
        if let Ok(v) = HeaderValue::from_str(&age.to_string()) {
            r.headers_mut().insert(header::AGE, v);
        }
        r.headers_mut()
            .insert("x-cache", HeaderValue::from_static(status_label));
        r
    }

    /// Buffer the body up to `max_item`. Returns either the full body, or a response
    /// that streams the already-read prefix followed by the rest.
    async fn buffer(&self, resp: Resp) -> Result<(http::response::Parts, Bytes), Resp> {
        let (parts, mut body) = resp.into_parts();
        if let Some(len) = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            && len > self.max_item
        {
            return Err(Response::from_parts(parts, body));
        }
        let mut buf = BytesMut::new();
        loop {
            match body.frame().await {
                None => break,
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        buf.extend_from_slice(&d);
                        if buf.len() > self.max_item {
                            // too big: stitch prefix + remainder
                            let prefix = buf.freeze();
                            let rest = body;
                            let chained = crate::http::full_body(prefix)
                                .map_frame(|f| f)
                                .boxed_unsync();
                            let s = futures_util::stream::unfold(
                                (Some(chained), rest),
                                |(first, mut rest)| async move {
                                    if let Some(mut f) = first
                                        && let Some(fr) = f.frame().await
                                    {
                                        return Some((fr, (None, rest)));
                                    }
                                    rest.frame().await.map(|fr| (fr, (None, rest)))
                                },
                            );
                            return Err(Response::from_parts(
                                parts,
                                http_body_util::StreamBody::new(s).boxed_unsync(),
                            ));
                        }
                    }
                }
                Some(Err(_)) => {
                    return Err(crate::http::error_response(StatusCode::BAD_GATEWAY));
                }
            }
        }
        Ok((parts, buf.freeze()))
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
                || (ctx.user.is_some() && !self.key.uses_user())
            {
                ctx.cache_status = Some("BYPASS");
                return next.run(req, ctx).await;
            }
            let head = m == Method::HEAD;
            let key = self.cache_key(&req, ctx);
            let mut stale: Option<Arc<Entry>> = None;

            // Lookup, waiting on an in-flight fill for the same key (cache lock).
            let mut waited = false;
            let guard = loop {
                if let Some(e) = self.store.data.get(&key) {
                    let age = e.stored.elapsed();
                    if age < e.fresh_for {
                        ctx.cache_status = Some("HIT");
                        crate::metrics::CACHE_HITS.inc();
                        return Ok(Self::respond(&e, "HIT", head));
                    }
                    if age < e.fresh_for + self.stale {
                        stale = Some(e);
                    }
                }
                if head {
                    break None; // don't fill from HEAD
                }
                let (lock, writer) = {
                    let mut locks = self.store.locks.lock();
                    match locks.get(&key) {
                        Some(l) => (l.clone(), None),
                        None => {
                            let l = Arc::new(RwLock::new(()));
                            // taken before anyone else can see it
                            let g = l.clone().try_write_owned().ok();
                            locks.insert(key.clone(), l.clone());
                            (l, g)
                        }
                    }
                };
                if let Some(g) = writer {
                    break Some(Fill {
                        store: self.store.clone(),
                        key: key.clone(),
                        _lock: g,
                    });
                }
                if waited {
                    break None; // writer gave up or response uncacheable: go to origin ourselves
                }
                // A stale copy can be served right away while someone else refreshes.
                if let Some(s) = &stale {
                    ctx.cache_status = Some("STALE");
                    return Ok(Self::respond(s, "STALE", head));
                }
                let _ = tokio::time::timeout(self.lock_timeout, lock.read()).await;
                waited = true;
            };

            crate::metrics::CACHE_MISSES.inc();
            // An access rule further in is not asked on a hit, so what it let through stays
            // out of the cache.
            let outer = std::mem::replace(&mut ctx.private, false);
            let resp = next.run(req, ctx).await?;
            let private = std::mem::replace(&mut ctx.private, outer) || ctx.private;
            ctx.private |= private;
            // an error page is made for each request, by `handle_errors`
            let keep = !private
                && resp
                    .extensions()
                    .get::<crate::http::ErrorMarker>()
                    .is_none();
            if resp.status().is_server_error() {
                if let Some(s) = stale {
                    ctx.cache_status = Some("STALE");
                    return Ok(Self::respond(&s, "STALE", head));
                }
                return Ok(resp);
            }
            let Some(fresh_for) = (if guard.is_some() && keep {
                self.freshness(&resp)
            } else {
                None
            }) else {
                ctx.cache_status = Some("MISS");
                let mut resp = resp;
                resp.headers_mut()
                    .insert("x-cache", HeaderValue::from_static("MISS"));
                return Ok(resp);
            };
            let out = match self.buffer(resp).await {
                Ok((parts, body)) => {
                    let mut headers = parts.headers.clone();
                    headers.remove(header::CONNECTION);
                    headers.remove(header::TRANSFER_ENCODING);
                    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
                    let entry = Arc::new(Entry {
                        status: parts.status,
                        headers,
                        body,
                        stored: Instant::now(),
                        stored_wall: SystemTime::now(),
                        fresh_for,
                    });
                    self.store.data.insert(key.clone(), entry.clone());
                    let mut r = Self::respond(&entry, "MISS", head);
                    r.headers_mut().remove(header::AGE);
                    r
                }
                Err(r) => r,
            };
            drop(guard);
            ctx.cache_status = Some("MISS");
            Ok(out)
        })
    }
}

impl Entry {
    pub fn stored_at(&self) -> SystemTime {
        self.stored_wall
    }
}
