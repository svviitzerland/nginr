//! `allow`/`deny` (nginx access module), `request_body`, `rate_limit`.

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::geoip::{Countries, Geo, Place};
use crate::http::matcher::MatcherSet;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use crate::limits::Rate;
use crate::util::{Cidr, IpSet};
use http::{HeaderValue, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// One `allow` or `deny` line.
struct Rule {
    matcher: Option<Arc<MatcherSet>>,
    allow: bool,
    nets: IpSet,
    countries: Countries,
    all: bool,
    /// An `allow` that no `deny` stands beside, so it is meant for those it lets in.
    only: bool,
}

/// The `allow` and `deny` lines of one block, with nginx semantics: rules are checked in
/// the order they are written and the first match wins. `allow 10.0.0.0/8` + `deny all`
/// admits only 10/8, `deny 10.0.0.5` + `allow 10.0.0.0/8` + `deny all` admits the rest of
/// it. A nested block adds its own rules to those around it, it never lifts them.
pub struct Access {
    rules: Vec<Rule>,
    by_country: bool,
}

impl Access {
    /// `only` says for each rule, by its place, whether no `deny` stands beside it.
    pub fn build(
        nodes: &[(Option<Arc<MatcherSet>>, Node)],
        only: impl Fn(usize) -> bool,
    ) -> Result<Access, String> {
        let mut rules = Vec::new();
        for (i, (matcher, n)) in nodes.iter().enumerate() {
            let usage = || {
                format!(
                    "{}: {} needs an address, CIDR, 'all', 'file <path>' or 'country <codes>'",
                    n.loc(),
                    n.name
                )
            };
            let mut nets = Vec::new();
            let mut countries = Countries::default();
            let mut all = false;
            let mut args = n.args.iter();
            if n.args.is_empty() {
                return Err(usage());
            }
            while let Some(a) = args.next() {
                match a.as_str() {
                    "all" => all = true,
                    "private_ranges" => nets.extend(Cidr::private_ranges()),
                    // everything after it is a country
                    "country" => {
                        countries = Countries::parse(args.as_slice(), n)?;
                        break;
                    }
                    "file" => {
                        let p = args.next().ok_or_else(usage)?;
                        nets.extend(read_list(p).map_err(|e| format!("{}: {e}", n.loc()))?);
                    }
                    _ => nets.extend(n.network(a)?),
                }
            }
            rules.push(Rule {
                matcher: matcher.clone(),
                allow: n.name == "allow",
                nets: IpSet::new(&nets),
                countries,
                all,
                only: n.name == "allow" && only(i),
            });
        }
        let by_country = rules.iter().any(|r| r.countries.asks());
        Ok(Access { rules, by_country })
    }

    /// Whether the rules let `ip` in. `asked` says if a rule's matcher fits.
    pub fn admits(
        &self,
        ip: IpAddr,
        geo: Option<&Geo>,
        mut asked: impl FnMut(&MatcherSet) -> bool,
    ) -> bool {
        let mut meant = false;
        // looked up once, and only if a rule needs it
        let mut place = None;
        for r in &self.rules {
            let hit = r.all
                || r.nets.contains(ip)
                || r.countries.asks() && {
                    let at = || geo.map_or(Place::Nowhere, |g| g.place(ip));
                    r.countries.contain(*place.get_or_insert_with(at))
                };
            if (hit || r.only) && r.matcher.as_deref().is_none_or(&mut asked) {
                if hit {
                    return r.allow;
                }
                meant = true;
            }
        }
        !meant
    }
}

/// An address list as blocklist publishers ship them: one address or CIDR per line, with
/// `#` or `;` starting a comment.
fn read_list(path: &str) -> Result<Vec<Cidr>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let entry = line.split(['#', ';']).next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        out.push(
            Cidr::parse(entry).ok_or_else(|| format!("{path}:{}: bad address '{entry}'", i + 1))?,
        );
    }
    Ok(out)
}

impl Handler for Access {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        let geo = self.by_country.then(|| ctx.geo.clone()).flatten();
        let ip = ctx.client;
        if !self.admits(ip, geo.as_deref(), |m| m.matches(&req, ctx)) {
            return Box::pin(async { Ok(error_response(StatusCode::FORBIDDEN)) });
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
        if !n.args.is_empty() {
            let own = Node {
                block: None,
                ..n.clone()
            };
            max = Some(own.size()?);
        }
        for c in n.children() {
            if c.name == "max_size" {
                max = Some(c.size()?);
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
/// Per key (default key: client IP). `N + B` requests may come at once, and the room for them
/// comes back at the rate. Responds 429 with Retry-After.
pub struct RateLimit {
    rate: Arc<Rate>,
    /// How long until there is room for one more.
    pace: Duration,
    /// How many may come at once.
    size: f64,
    /// None: the client address, IPv6 by /64.
    key: Option<Template>,
}

/// What one client is counted by. An IPv6 customer owns a whole /64 and can change
/// address for every request.
pub fn client_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a) >> 64 << 64,
    }
}

pub fn parse_rate(s: &str) -> Option<(f64, Duration)> {
    let (n, per) = s.split_once('/')?;
    let n: f64 = n.trim_end_matches('r').parse().ok()?;
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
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
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<RateLimit, String> {
        let mut spec = n.args.first().cloned();
        let mut burst = 0.0;
        let mut key = None;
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
                "key" => key = Some(Template::parse(&c.args.join(" "))),
                "rate" => spec = c.args.first().cloned(),
                "burst" => burst = c.number()?,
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
            rate: Rate::shared(b.name(n), window),
            pace: Duration::try_from_secs_f64(window.as_secs_f64() / limit)
                .unwrap_or(Duration::MAX),
            size: limit + burst,
            key,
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
        let r = match &self.key {
            Some(k) => (self.rate).take(&k.render(&req, ctx), self.pace, self.size),
            None => (self.rate).take(&client_key(ctx.client), self.pace, self.size),
        };
        if let Err(wait) = r {
            crate::metrics::RATE_LIMITED.inc();
            let mut r = error_response(StatusCode::TOO_MANY_REQUESTS);
            let secs = wait.as_secs() + 1;
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            return Box::pin(async move { Ok(r) });
        }
        next.run(req, ctx)
    }
}

/// `limit_conn [<matcher>] <N>`: a client has at most N requests under way at once, WebSockets
/// included. More get 429.
pub struct LimitConn {
    open: Arc<crate::limits::PerIp>,
    most: usize,
}

/// One request under way, until its answer has been sent.
struct Under(Arc<crate::limits::PerIp>, IpAddr);

impl Drop for Under {
    fn drop(&mut self) {
        self.0.leave(self.1);
    }
}

impl LimitConn {
    pub fn build(n: &Node) -> Result<LimitConn, String> {
        n.no_block()?;
        let most: usize = n.number()?;
        if most == 0 {
            return Err(format!(
                "{}: limit_conn 0 lets nobody in, use deny all",
                n.loc()
            ));
        }
        Ok(LimitConn {
            open: Arc::default(),
            most,
        })
    }
}

/// The body of an answer that counts until it is sent. Its length stays known.
struct Counted {
    inner: crate::http::Body,
    _place: Arc<Under>,
}

impl http_body::Body for Counted {
    type Data = bytes::Bytes;
    type Error = crate::http::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Handler for LimitConn {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        if !self.open.enter(ctx.client, self.most) {
            crate::metrics::RATE_LIMITED.inc();
            return Box::pin(async { Ok(error_response(StatusCode::TOO_MANY_REQUESTS)) });
        }
        let place = Arc::new(Under(self.open.clone(), ctx.client));
        // a tunnel goes on after the answer, and keeps what is in here
        req.extensions_mut()
            .get_or_insert_default::<crate::http::Held>()
            .0
            .push(place.clone());
        Box::pin(async move {
            let r = next.run(req, ctx).await?;
            let (parts, body) = r.into_parts();
            let body = Counted {
                inner: body,
                _place: place,
            };
            Ok(http::Response::from_parts(parts, body.boxed_unsync()))
        })
    }
}
