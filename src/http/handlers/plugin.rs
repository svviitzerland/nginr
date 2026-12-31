//! `plugin <name> <arguments> { <options> }`: let a plugin look at requests before they go on.
//!
//! It sees everything but the body, and lets the request pass, changes its headers or
//! answers it. If it fails nobody gets through.
//!
//! One with the function `after` hears of a request once there is an answer to it, as a
//! service that counts visitors does. Nobody waits for that, and nothing it does changes
//! what the client gets.

use super::forward_auth::remove_alike;
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::matcher::PathPattern;
use crate::http::{
    BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, SharedHandler, error_response,
};
use crate::plugins::Pool;
use crate::util::Cidr;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Semaphore;

pub struct PluginH {
    pool: Arc<Pool>,
    trusted: Vec<Cidr>,
    before: bool,
    after: Option<Behind>,
    /// When an error was last logged, a client could cause many.
    told: Arc<AtomicU64>,
}

/// What still has to be told to `after`. More than that is dropped: with a service that
/// hangs, the memory and the threads of nginr stay free for the clients.
struct Behind {
    queue: Arc<Semaphore>,
    turns: Arc<Semaphore>,
}

const QUEUE: usize = 1000;
/// Fewer than a pool runs at once, so that `request` of the same plugin has room.
const TURNS: usize = 24;

/// Fields that say how a message is sent and not what it means.
fn framing(k: &HeaderName) -> bool {
    [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::CONNECTION,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::EXPECT,
    ]
    .contains(k)
}

impl PluginH {
    pub fn build(n: &Node, b: &BuildCtx) -> Result<PluginH, String> {
        let e = |m: String| format!("{}: {m}", n.loc());
        let [name, args @ ..] = n.args.as_slice() else {
            return Err(e("usage: plugin <name> <its arguments>".into()));
        };
        let p = crate::plugins::need_any(name, &["request", "after"]).map_err(e)?;
        if args.len() != p.about.args.len() {
            return Err(e(format!("usage: plugin {}", p.about.usage())));
        }
        if args.iter().any(String::is_empty) {
            return Err(e(
                "plugin got an empty value. Is the environment variable set?".into(),
            ));
        }
        let mut options = Map::new();
        let mut api = None;
        for c in n.children() {
            if c.name == "api" {
                api = c.args.first().cloned();
                continue;
            }
            if !p.about.options.contains(&c.name) {
                let known = match p.about.options.is_empty() {
                    true => "It has none".to_string(),
                    false => format!("It has {}", p.about.options.join(", ")),
                };
                return Err(format!(
                    "{}: {name} has no option '{}'. {known}",
                    c.loc(),
                    c.name
                ));
            }
            let all = options.entry(&c.name).or_insert_with(|| json!([]));
            if let Value::Array(a) = all {
                a.extend(c.args.iter().map(|a| json!(a)));
            }
        }
        let before = p.has("request");
        let after = p.has("after").then(|| Behind {
            queue: Arc::new(Semaphore::new(QUEUE)),
            turns: Arc::new(Semaphore::new(TURNS)),
        });
        let pool = Pool::new(p, args.to_vec(), Value::Object(options), api);
        let pool = pool.map_err(|m| e(format!("{name}: {m}")))?;
        Ok(PluginH {
            pool: Arc::new(pool),
            trusted: b.global.trusted_proxies.clone(),
            before,
            after,
            told: Default::default(),
        })
    }

    fn odd(&self, e: &str) -> Resp {
        self.failed(&format!("{}: {e}", self.pool.plugin.about.name))
    }

    fn failed(&self, e: &str) -> Resp {
        tell(&self.told, e);
        error_response(StatusCode::BAD_GATEWAY)
    }

    /// Tell `after` about an answer, behind the back of the client.
    fn report(&self, b: &Behind, mut input: Value, r: &Resp) {
        let Ok(place) = b.queue.clone().try_acquire_owned() else {
            let name = &self.pool.plugin.about.name;
            return tell(
                &self.told,
                &format!("{name}: it is too slow, some requests are left out"),
            );
        };
        input["status"] = json!(r.status().as_u16());
        input["response"] = Value::Object(listed(r.headers()));
        let (pool, turns, told) = (self.pool.clone(), b.turns.clone(), self.told.clone());
        tokio::spawn(async move {
            let _place = place;
            let _turn = turns.acquire_owned().await;
            if let Err(e) = pool.ask("after", input).await {
                tell(&told, &e);
            }
        });
    }
}

fn tell(told: &AtomicU64, e: &str) {
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    if now >= told.load(Ordering::Relaxed) + 10 {
        told.store(now, Ordering::Relaxed);
        tracing::error!("plugin {e}");
    }
}

/// Each header once, with all its values.
fn listed(from: &HeaderMap) -> Map<String, Value> {
    let mut headers = Map::new();
    for k in from.keys() {
        let all = from.get_all(k).iter();
        let all: Vec<_> = all
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect();
        let with = if k == header::COOKIE { "; " } else { ", " };
        headers.insert(k.to_string(), json!(all.join(with)));
    }
    headers
}

fn describe(req: &Req, ctx: &Ctx, trusted: &[Cidr]) -> Value {
    let headers = listed(req.headers());
    // a proxy in front may have taken the TLS off
    let before = req.headers().get("x-forwarded-proto");
    let before = before.and_then(|p| p.to_str().ok()?.split(',').next());
    let scheme = match before.map(str::trim) {
        Some("https") if trusted.iter().any(|t| t.contains(ctx.remote.ip())) => "https",
        _ => ctx.scheme(),
    };
    let mut random = [0u8; 32];
    // without randomness it gets none, and has to give up if it needs some
    let random: String = match aws_lc_rs::rand::fill(&mut random) {
        Ok(()) => random.iter().map(|b| format!("{b:02x}")).collect(),
        Err(_) => String::new(),
    };
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok());
    let host = req.uri().authority().map(|a| a.as_str()).or(host);
    json!({
        "method": req.method().as_str(),
        "scheme": scheme,
        "host": host.unwrap_or(""),
        // what the browser asked for, also after `try_files`
        "path": ctx.original_uri.path(),
        "query": ctx.original_uri.query().unwrap_or(""),
        "client": ctx.client.to_string(),
        "headers": headers,
        "now": std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs()),
        "random": random,
    })
}

/// The fields of an object, each with one value or a list of them.
fn fields(v: &Value) -> Result<Vec<(HeaderName, Vec<HeaderValue>)>, String> {
    let mut out = Vec::new();
    for (k, v) in v.as_object().into_iter().flatten() {
        let bad = || format!("it set a header that is not valid: {k}");
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad())?;
        if framing(&name) {
            return Err(bad());
        }
        let one = |v: &Value| HeaderValue::from_str(v.as_str()?).ok();
        let all = match v {
            Value::Array(a) => a.iter().map(one).collect::<Option<Vec<_>>>(),
            v => one(v).map(|v| vec![v]),
        };
        out.push((name, all.ok_or_else(bad)?));
    }
    Ok(out)
}

fn answer(v: &Value) -> Result<Resp, String> {
    let status = v["status"].as_u64().and_then(|s| u16::try_from(s).ok());
    let status = status
        .filter(|s| (200..600).contains(s))
        .and_then(|s| StatusCode::from_u16(s).ok())
        .ok_or("its status is not valid")?;
    let body = v["body"].as_str().unwrap_or("").to_string();
    let mut r = crate::http::text_response(status, body);
    for (k, all) in fields(&v["headers"])? {
        r.headers_mut().remove(&k);
        for one in all {
            r.headers_mut().append(k.clone(), one);
        }
    }
    Ok(r)
}

fn change(req: &mut Req, ctx: &mut Ctx, v: &Value) -> Result<(), String> {
    for k in v["remove"].as_array().into_iter().flatten() {
        let k = k.as_str().unwrap_or("").to_ascii_lowercase();
        remove_alike(req.headers_mut(), &k);
        ctx.choose_field(&k);
    }
    for (k, all) in fields(&v["set"])? {
        remove_alike(req.headers_mut(), k.as_str());
        ctx.choose_field(k.as_str());
        for one in all {
            req.headers_mut().append(k.clone(), one);
        }
    }
    Ok(())
}

impl Handler for PluginH {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        // one that only looks on leaves the answer the same for everybody
        ctx.private |= self.before;
        let input = describe(&req, ctx, &self.trusted);
        Box::pin(async move {
            let seen = self.after.as_ref().map(|b| (b, input.clone()));
            let own = match self.before {
                false => None,
                true => match self.pool.ask("request", input).await {
                    Err(e) => Some(self.failed(&e)),
                    Ok(v) if v.get("status").is_some() => {
                        Some(answer(&v).unwrap_or_else(|e| self.odd(&e)))
                    }
                    Ok(v) => change(&mut req, ctx, &v).err().map(|e| self.odd(&e)),
                },
            };
            let r = match own {
                Some(r) => r,
                None => next.run(req, ctx).await?,
            };
            if let Some((b, input)) = seen {
                self.report(b, input, &r);
            }
            Ok(r)
        })
    }
}

/// The paths of a plugin that a matcher sends only other ones.
pub struct Own {
    paths: Vec<PathPattern>,
    plugin: SharedHandler,
}

impl Own {
    pub fn new(paths: &[String], plugin: &SharedHandler) -> Own {
        Own {
            paths: paths.iter().map(|p| PathPattern::parse(p)).collect(),
            plugin: plugin.clone(),
        }
    }
}

impl Handler for Own {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let asked = ctx.original_uri.path();
        match self.paths.iter().any(|p| p.matches(asked)) {
            true => self.plugin.handle(req, ctx, next),
            false => next.run(req, ctx),
        }
    }
}
