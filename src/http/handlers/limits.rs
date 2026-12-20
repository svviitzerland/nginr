//! `allow`/`deny` (nginx access module), `request_body`, `rate_limit`.

use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use crate::limits::Rate;
use crate::util::Cidr;
use http::{HeaderValue, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use std::time::Duration;

const ACCESS_FLAG: &str = "__access_allowed";

/// nginx semantics: rules are checked in order and the first match wins.
/// `allow 10.0.0.0/8` + `deny all` admits only 10/8.
pub struct Access {
    allow: bool,
    nets: Vec<Cidr>,
    all: bool,
}

impl Access {
    pub fn build(n: &Node) -> Result<Access, String> {
        if n.args.is_empty() {
            return Err(format!(
                "{}: {} needs an address, CIDR or 'all'",
                n.loc(),
                n.name
            ));
        }
        let mut nets = Vec::new();
        let mut all = false;
        for a in &n.args {
            match a.as_str() {
                "all" => all = true,
                "private_ranges" => nets.extend(Cidr::private_ranges()),
                _ => nets.push(
                    Cidr::parse(a).ok_or_else(|| format!("{}: invalid address '{a}'", n.loc()))?,
                ),
            }
        }
        Ok(Access {
            allow: n.name == "allow",
            nets,
            all,
        })
    }
}

impl Handler for Access {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        if ctx.vars.contains_key(ACCESS_FLAG) {
            return next.run(req, ctx);
        }
        let hit = self.all || self.nets.iter().any(|c| c.contains(ctx.remote.ip()));
        if hit {
            if self.allow {
                ctx.vars.insert(ACCESS_FLAG.into(), "1".into());
            } else {
                return Box::pin(async { Ok(error_response(StatusCode::FORBIDDEN)) });
            }
        }
        next.run(req, ctx)
    }
}

/// `request_body { max_size 10MB }` or `request_body 10MB`.
pub struct RequestBody {
    max: u64,
}

impl RequestBody {
    pub fn build(n: &Node) -> Result<RequestBody, String> {
        let mut max = None;
        if let Some(a) = n.args.first() {
            max = crate::util::parse_size(a);
        }
        for c in n.children() {
            if c.name == "max_size" {
                max = c.args.first().and_then(|v| crate::util::parse_size(v));
            } else {
                return Err(format!(
                    "{}: unknown request_body option '{}'",
                    c.loc(),
                    c.name
                ));
            }
        }
        Ok(RequestBody {
            max: max.ok_or_else(|| format!("{}: request_body needs max_size", n.loc()))?,
        })
    }
}

impl Handler for RequestBody {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        if let Some(len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > self.max
        {
            return Box::pin(async { Ok(error_response(StatusCode::PAYLOAD_TOO_LARGE)) });
        }
        let (parts, body) = req.into_parts();
        let body = Limited::new(body, self.max as usize).boxed_unsync();
        next.run(http::Request::from_parts(parts, body), ctx)
    }
}

/// `rate_limit [<matcher>] <N>r/<s|m|h> [burst <B>] { key <template> }`
/// Sliding-window per key (default key: client IP). Responds 429 with Retry-After.
pub struct RateLimit {
    rate: Rate,
    limit: f64,
    key: Template,
    window: Duration,
}

pub fn parse_rate(s: &str) -> Option<(f64, Duration)> {
    let (n, per) = s.split_once('/')?;
    let n: f64 = n.trim_end_matches('r').parse().ok()?;
    let window = match per {
        "s" | "sec" | "second" => Duration::from_secs(1),
        "m" | "min" | "minute" => Duration::from_secs(60),
        "h" | "hour" => Duration::from_secs(3600),
        "d" | "day" => Duration::from_secs(86400),
        other => crate::util::parse_duration(other)?,
    };
    Some((n, window))
}

impl RateLimit {
    pub fn build(n: &Node) -> Result<RateLimit, String> {
        let mut spec = n.args.first().cloned();
        let mut burst = 0.0;
        let mut key = "{remote_host}".to_string();
        let mut i = 1;
        while i < n.args.len() {
            if n.args[i] == "burst" {
                burst = n
                    .args
                    .get(i + 1)
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| format!("{}: burst needs a number", n.loc()))?;
                i += 2;
            } else {
                return Err(format!(
                    "{}: unexpected rate_limit argument '{}'",
                    n.loc(),
                    n.args[i]
                ));
            }
        }
        for c in n.children() {
            match c.name.as_str() {
                "key" => key = c.args.join(" "),
                "rate" => spec = c.args.first().cloned(),
                "burst" => burst = c.args.first().and_then(|v| v.parse().ok()).unwrap_or(0.0),
                other => return Err(format!("{}: unknown rate_limit option '{other}'", c.loc())),
            }
        }
        let spec =
            spec.ok_or_else(|| format!("{}: rate_limit needs a rate like 100r/s", n.loc()))?;
        let (limit, window) = parse_rate(&spec).ok_or_else(|| {
            format!(
                "{}: invalid rate '{spec}' (expected e.g. 100r/s, 20r/m)",
                n.loc()
            )
        })?;
        Ok(RateLimit {
            rate: Rate::new(window),
            limit: limit + burst,
            key: Template::parse(&key),
            window,
        })
    }
}

impl Handler for RateLimit {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let key = self.key.render(&req, ctx);
        let est = self.rate.observe(&key, 1);
        if est > self.limit {
            crate::metrics::RATE_LIMITED.inc();
            let mut r = error_response(StatusCode::TOO_MANY_REQUESTS);
            let secs = self.window.as_secs().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return Box::pin(async move { Ok(r) });
        }
        next.run(req, ctx)
    }
}
