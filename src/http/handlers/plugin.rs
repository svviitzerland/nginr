//! `plugin <name> <arguments> { <options> }`: let a plugin look at requests before they go on.
//!
//! It sees everything but the body, and lets the request pass, changes its headers or
//! answers it. If it fails nobody gets through.

use super::forward_auth::remove_alike;
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::matcher::PathPattern;
use crate::http::{
    BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, SharedHandler, error_response,
};
use crate::plugins::Pool;
use crate::util::Cidr;
use http::{HeaderName, HeaderValue, StatusCode, header};
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct PluginH {
    pool: Arc<Pool>,
    trusted: Vec<Cidr>,
    /// When an error was last logged, a client could cause many.
    told: AtomicU64,
}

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
        let p = crate::plugins::need(name, "request").map_err(e)?;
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
        let pool = Pool::new(p, args.to_vec(), Value::Object(options), api);
        let pool = pool.map_err(|m| e(format!("{name}: {m}")))?;
        Ok(PluginH {
            pool: Arc::new(pool),
            trusted: b.global.trusted_proxies.clone(),
            told: AtomicU64::new(0),
        })
    }

    fn odd(&self, e: &str) -> Resp {
        self.failed(&format!("{}: {e}", self.pool.plugin.about.name))
    }

    fn failed(&self, e: &str) -> Resp {
        let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        let last = self.told.load(Ordering::Relaxed);
        if now >= last + 10 {
            self.told.store(now, Ordering::Relaxed);
            tracing::error!("plugin {e}");
        }
        error_response(StatusCode::BAD_GATEWAY)
    }
}

fn describe(req: &Req, ctx: &Ctx, trusted: &[Cidr]) -> Value {
    let mut headers = Map::new();
    for k in req.headers().keys() {
        let all = req.headers().get_all(k).iter();
        let all: Vec<_> = all
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect();
        let with = if k == header::COOKIE { "; " } else { ", " };
        headers.insert(k.to_string(), json!(all.join(with)));
    }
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

fn change(req: &mut Req, v: &Value) -> Result<(), String> {
    for k in v["remove"].as_array().into_iter().flatten() {
        remove_alike(
            req.headers_mut(),
            &k.as_str().unwrap_or("").to_ascii_lowercase(),
        );
    }
    for (k, all) in fields(&v["set"])? {
        remove_alike(req.headers_mut(), k.as_str());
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
        ctx.private = true;
        let input = describe(&req, ctx, &self.trusted);
        Box::pin(async move {
            let v = match self.pool.ask(input).await {
                Ok(v) => v,
                Err(e) => return Ok(self.failed(&e)),
            };
            if v.get("status").is_some() {
                return Ok(answer(&v).unwrap_or_else(|e| self.odd(&e)));
            }
            if let Err(e) = change(&mut req, &v) {
                return Ok(self.odd(&e));
            }
            next.run(req, ctx).await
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
