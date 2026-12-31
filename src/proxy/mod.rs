//! `reverse_proxy` — HTTP/1.1, HTTP/2, h2c and WebSocket proxying with load balancing,
//! active + passive health checks and retries. Plain HTTP/1.1 backends use nginr's own
//! per-worker connection pool (see h1pool), the rest go through hyper's client.

pub mod dial;
pub mod egress;
pub mod fast;
pub mod fastcgi;
pub mod gateway;
pub mod h1pool;
mod h2pool;
pub mod home;
pub mod ketama;
pub mod mail;
pub mod names;
pub mod smart;
pub mod stream;
pub mod transport;
pub mod tunnel;
pub mod udp;
pub mod upstream;
pub mod watch;

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::handlers::headers::{Op, apply, parse_op};
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use crate::util::Cidr;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Version, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use transport::{Client, TransportCfg};
use upstream::{Policy, Scheme, Upstream};

static XFF: HeaderName = HeaderName::from_static("x-forwarded-for");
static XFP: HeaderName = HeaderName::from_static("x-forwarded-proto");
static XFH: HeaderName = HeaderName::from_static("x-forwarded-host");

pub struct HealthCfg {
    pub uri: Option<String>,
    pub interval: Duration,
    pub timeout: Duration,
    /// Any of these is fine. Empty: every 2xx.
    pub status: Vec<String>,
    pub port: Option<u16>,
    pub body_contains: Option<String>,
}

pub struct ReverseProxy {
    ups: Arc<Vec<Upstream>>,
    policy: Policy,
    retries: usize,
    try_duration: Duration,
    try_interval: Duration,
    max_fails: u32,
    fail_duration: Duration,
    unhealthy_status: Vec<String>,
    /// Answers with one of these are not good enough if there is a try left.
    retry_on: Vec<String>,
    /// The wait before the second try. It doubles with each one after it.
    backoff: Duration,
    /// How long all tries together may take until there is an answer.
    total: Option<Duration>,
    /// How much of a request body is read before an upstream is asked.
    hold: usize,
    /// How long nothing of a request body may move.
    write_idle: Option<Duration>,
    header_up: Vec<Op>,
    header_down: Vec<Op>,
    trusted: Vec<Cidr>,
    tcfg: TransportCfg,
    resp_header_timeout: Option<Duration>,
    /// How long an upstream may send nothing while a response is awaited or in flight.
    pub(crate) read_idle: Duration,
    h2c: bool,
    needs_request: bool,
    /// The policy wants to know how each request went.
    learns: bool,
}

/// hop-by-hop headers (RFC 9110 §7.6.1)
const HOP: [&str; 9] = [
    "connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
    "proxy-connection",
    "http2-settings",
];

pub(crate) fn strip_hop(h: &mut HeaderMap, keep_upgrade: bool) {
    // Mostly there are none, or only `Connection: keep-alive`. One look at the names is
    // cheaper than asking the map for each of them.
    let mut there = [false; HOP.len()];
    let mut any = false;
    for n in h.keys() {
        if let Some(i) = HOP.iter().position(|x| n.as_str() == *x) {
            there[i] = true;
            any = true;
        }
    }
    if !any {
        return;
    }
    let stays = |n: &str| keep_upgrade && n == "upgrade";
    let listed: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|n| {
            !["keep-alive", "close"]
                .iter()
                .any(|k| n.eq_ignore_ascii_case(k))
        })
        .filter_map(|n| HeaderName::from_bytes(n.as_bytes()).ok())
        .collect();
    for n in listed {
        if !stays(n.as_str()) {
            h.remove(n);
        }
    }
    for (n, _) in HOP.iter().zip(there).filter(|(_, there)| *there) {
        if stays(n) || (keep_upgrade && *n == "connection") {
            continue;
        }
        // "TE: trailers" must survive for gRPC over h2
        if *n == "te"
            && h.get(header::TE)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"))
        {
            continue;
        }
        h.remove(*n);
    }
}

fn is_upgrade(req: &Req) -> bool {
    // A tunnel to HTTP/2 would carry requests that no rule here gets to see.
    let h2 = |v: &HeaderValue| {
        v.as_bytes().split(|b| *b == b',').any(|t| {
            t.trim_ascii()
                .get(..2)
                .is_some_and(|t| t.eq_ignore_ascii_case(b"h2"))
        })
    };
    let to = req.headers().get_all(header::UPGRADE);
    to.iter().next().is_some()
        && !to.iter().any(h2)
        && req
            .headers()
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
}

/// Whether a request logs in with NTLM or Kerberos. An upstream ties such a login to the
/// connection it came on: everything sent later on that connection counts as the same user.
/// So the connection may not be used for anybody else.
pub(crate) fn binds_connection(authorization: &[u8]) -> bool {
    let scheme = authorization
        .trim_ascii_start()
        .split(|b| b.is_ascii_whitespace())
        .next()
        .unwrap_or_default();
    [&b"ntlm"[..], b"negotiate", b"nego2", b"kerberos"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
}

/// What `status_matches` understands. A typo would match nothing, and every check would fail.
fn status_pattern(c: &Node) -> Result<Vec<String>, String> {
    let fine = |p: &String| {
        let b = p.as_bytes();
        b.len() == 3
            && (b'1'..=b'5').contains(&b[0])
            && (p.ends_with("xx") || b.iter().all(u8::is_ascii_digit))
    };
    match !c.args.is_empty() && c.args.iter().all(fine) {
        true => Ok(c.args.clone()),
        false => Err(format!(
            "{}: {} takes codes such as 200 or 5xx",
            c.loc(),
            c.name
        )),
    }
}

fn status_matches(pat: &str, s: StatusCode) -> bool {
    let code = s.as_u16().to_string();
    if pat.len() == 3 && pat.ends_with("xx") {
        return code.starts_with(&pat[..1]);
    }
    pat == code
}

/// The upstreams in one argument. The path of a socket may have spaces in it.
fn several(s: &str) -> Vec<&str> {
    let more = |w: &str| w.starts_with("unix/") || w.contains([':', '=']);
    if s.starts_with("unix/") && !s.split_whitespace().skip(1).any(more) {
        return vec![s];
    }
    s.split_whitespace().collect()
}

impl ReverseProxy {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<ReverseProxy, String> {
        let loc = n.loc();
        let e = |m: String| format!("{loc}: {m}");
        let mut specs: Vec<String> = n.args.clone();
        let mut policy: Option<&Node> = None;
        let mut retry_on = vec![];
        let mut backoff = Duration::ZERO;
        let mut total = None;
        let mut hold = 0;
        let mut write_idle = None;
        let mut retries: Option<usize> = None;
        let mut try_duration = Duration::ZERO;
        let mut upstream_tls = transport::UpstreamTls::default();
        let mut try_interval = Duration::from_millis(250);
        let mut max_fails = 1u32;
        let mut fail_duration = Duration::from_secs(10);
        let mut unhealthy_status = vec![];
        let mut header_up = vec![];
        let mut header_down = vec![];
        let mut trusted = b.global.trusted_proxies.clone();
        let mut health = HealthCfg {
            uri: None,
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(5),
            status: vec![],
            port: None,
            body_contains: None,
        };
        let mut tcfg = TransportCfg::default();
        let mut resp_header_timeout = None;
        let mut read_idle = Duration::from_secs(300);
        let mut tls_upstream = false;
        let mut resolve = None;
        for c in n.children() {
            match c.name.as_str() {
                "to" => specs.extend(c.args.iter().cloned()),
                "lb_policy" => policy = Some(c),
                "resolve" => {
                    c.at_most(1)?;
                    let every = match c.args.is_empty() {
                        true => Duration::from_secs(5),
                        false => c.duration()?.max(Duration::from_secs(1)),
                    };
                    resolve = Some(every);
                }
                "lb_retry_on" => retry_on = status_pattern(c)?,
                "request_timeout" => total = Some(c.duration()?).filter(|d| !d.is_zero()),
                "lb_backoff" => backoff = c.duration()?,
                "lb_retries" => retries = Some(c.number()?),
                "lb_try_duration" => try_duration = c.duration()?,
                "lb_try_interval" => {
                    // never without a break
                    try_interval = c.duration()?.max(Duration::from_millis(10))
                }
                "health_uri" | "health_path" => {
                    let bad = || format!("{}: {} needs a path, as /health", c.loc(), c.name);
                    let mut uri = c.args.first().cloned().ok_or_else(bad)?;
                    if !uri.starts_with('/') {
                        uri.insert(0, '/');
                    }
                    uri.parse::<http::uri::PathAndQuery>().map_err(|_| bad())?;
                    health.uri = Some(uri);
                }
                "health_interval" => {
                    health.interval = c.duration()?;
                    if health.interval.is_zero() {
                        return Err(format!("{}: health_interval must be above 0", c.loc()));
                    }
                }
                "health_timeout" => health.timeout = c.duration()?,
                "health_status" => health.status = status_pattern(c)?,
                "health_port" => health.port = Some(c.number()?),
                "health_body" => {
                    health.body_contains = match c.args.as_slice() {
                        [text] => Some(text.clone()),
                        _ => {
                            return Err(format!(
                                "{}: health_body needs one text, in quotes if it has spaces",
                                c.loc()
                            ));
                        }
                    }
                }
                "max_fails" => max_fails = c.number()?,
                "fail_duration" | "fail_timeout" => fail_duration = c.duration()?,
                "unhealthy_status" => unhealthy_status = status_pattern(c)?,
                "header_up" => header_up.push(parse_op(
                    c.args
                        .first()
                        .ok_or_else(|| format!("{}: header_up needs a field", c.loc()))?,
                    &c.args[1..],
                    c,
                )?),
                "header_down" => header_down.push(parse_op(
                    c.args
                        .first()
                        .ok_or_else(|| format!("{}: header_down needs a field", c.loc()))?,
                    &c.args[1..],
                    c,
                )?),
                "trusted_proxies" => trusted.extend(c.networks()?),
                "buffer_requests" => {
                    hold = match c.args.is_empty() {
                        true => 1 << 20,
                        false => c.size()?.min(1 << 30) as usize,
                    }
                }
                "flush_interval" | "buffer_responses" => {} // always streaming
                "transport" => {
                    if c.args.first().map(String::as_str) != Some("http") {
                        return Err(format!("{}: only 'transport http' is supported", c.loc()));
                    }
                    for t in c.children() {
                        match t.name.as_str() {
                            "dial_timeout" => tcfg.dial_timeout = t.duration()?,
                            "response_header_timeout" | "read_timeout" => {
                                resp_header_timeout = Some(t.duration()?)
                            }
                            "write_timeout" => {
                                write_idle = Some(t.duration()?).filter(|d| !d.is_zero())
                            }
                            "read_idle_timeout" => {
                                read_idle = t.duration()?;
                                if read_idle.is_zero() {
                                    // off
                                    read_idle = Duration::from_secs(u32::MAX as u64);
                                }
                            }
                            "keepalive" => {
                                if t.args.first().map(String::as_str) == Some("off") {
                                    tcfg.max_idle_per_host = 0;
                                } else {
                                    tcfg.idle_timeout = t.duration()?;
                                }
                            }
                            "keepalive_idle_conns" | "keepalive_idle_conns_per_host" => {
                                tcfg.max_idle_per_host = t.number()?
                            }
                            "tls" => tls_upstream = true,
                            "tls_insecure_skip_verify" => {
                                tls_upstream = true;
                                tcfg.insecure = true;
                            }
                            "tls_client_auth"
                            | "tls_server_name"
                            | "tls_verify_names"
                            | "tls_protocols"
                            | "tls_trust_pool"
                            | "tls_trusted_ca_certs" => {
                                tls_upstream = true;
                                upstream_tls.option(t)?;
                            }
                            "versions" => {
                                let known = |v: &String| ["1.1", "2", "h2c"].contains(&&**v);
                                if t.args.is_empty() || !t.args.iter().all(known) {
                                    return Err(format!(
                                        "{}: versions takes 1.1, 2 and h2c",
                                        t.loc()
                                    ));
                                }
                                let has = |n: &str| t.args.iter().any(|v| v == n);
                                tcfg.h2c = has("h2c");
                                tcfg.h1_only = !has("2") && !has("h2c");
                            }
                            other => {
                                return Err(format!(
                                    "{}: unknown transport option '{other}'",
                                    t.loc()
                                ));
                            }
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "{}: unknown reverse_proxy option '{other}'",
                        c.loc()
                    ));
                }
            }
        }
        // Upstream list; `weight=N` / `max_conns=N` modify the preceding upstream (nginx style).
        let mut ups: Vec<Upstream> = Vec::new();
        // an environment variable may hold several
        for s in specs.iter().flat_map(|s| several(s)) {
            if let Some((k, v)) = s.split_once('=') {
                let last = ups
                    .last_mut()
                    .ok_or_else(|| e(format!("'{s}' must follow an upstream")))?;
                let v: u32 = v.parse().map_err(|_| e(format!("bad value in '{s}'")))?;
                match k {
                    "weight" => last.weight = v.max(1),
                    "max_conns" => last.max_conns = v as usize,
                    _ => return Err(e(format!("unknown upstream parameter '{k}'"))),
                }
                continue;
            }
            let s = crate::config::lexer::expand_env(s);
            ups.push(Upstream::parse(&s, tls_upstream).map_err(e)?);
        }
        for u in &ups {
            let Some(name) = u.tunnel() else { continue };
            if !b.global.tunnels.iter().any(|t| t.name == name) {
                return Err(e(format!(
                    "there is no tunnel {name}. The global options need `tunnel {name} <key>`"
                )));
            }
            if health.port.is_some() {
                return Err(e(
                    "health_port does not work with a tunnel, which leads to one port".into(),
                ));
            }
        }
        if ups.is_empty() {
            return Err(e("reverse_proxy needs at least one upstream".into()));
        }
        if let Some(every) = resolve {
            // a certificate is for the name and not for an address
            if let Some(u) = ups.iter().find(|u| u.scheme == Scheme::Https) {
                if ups.iter().any(|o| o.host != u.host) {
                    return Err(e("resolve with https takes one name".into()));
                }
                upstream_tls.for_name(&u.host).map_err(e)?;
            }
            ups = names::all(ups, every, &mut b.resolve);
        }
        let h2c = tcfg.h2c || ups.iter().any(|u| u.scheme == Scheme::H2c);
        tcfg.h2c = h2c;
        tcfg.tls = upstream_tls.done();
        transport::tls_client_config(&tcfg).map_err(|m| e(m.to_string()))?;
        let policy = Policy::of(policy, &ups).map_err(e)?;
        let ups = Arc::new(ups);
        b.ups.extend(ups.iter().map(|u| u.state.clone()));
        if let Some(a) = policy.agents() {
            b.spawn(a.watch(ups.clone()));
        }
        if health.uri.is_some() {
            let ups2 = ups.clone();
            // a connection of its own for each check: a pooled one may be closed by the app at
            // the very moment it is used, and that says nothing about the app
            let client2 = transport::client(&TransportCfg {
                max_idle_per_host: 0,
                // with HTTP/2 the address would be the name
                h1_only: tcfg.h1_only || ups.iter().any(|u| u.name_beside().is_some()),
                ..tcfg.clone()
            });
            b.spawn(async move { active_health(ups2, client2, health).await });
        } else {
            // a verdict of a check that an earlier config had would never be lifted
            let ups = ups.clone();
            b.spawn(async move {
                for u in ups.iter() {
                    u.state.healthy.store(true, Ordering::Relaxed);
                }
            });
        }
        // Retry on connect failure by default when there is somewhere else to go.
        let retries = retries.unwrap_or(if ups.len() > 1 { 1 } else { 0 });
        let needs_request =
            policy.needs_request() || !header_up.is_empty() || !header_down.is_empty();
        Ok(ReverseProxy {
            needs_request,
            learns: policy.learns(),
            ups,
            policy,
            retries,
            try_duration,
            try_interval,
            max_fails,
            fail_duration,
            unhealthy_status,
            retry_on,
            backoff,
            total,
            hold,
            write_idle,
            header_up,
            header_down,
            trusted,
            tcfg: tcfg.clone(),
            resp_header_timeout,
            read_idle,
            h2c,
        })
    }

    /// Before every try after the first.
    async fn wait(&self, tries: usize, started: Instant) {
        if !self.backoff.is_zero() {
            let much = self
                .backoff
                .saturating_mul(1 << tries.saturating_sub(1).min(16));
            let mut much = much.min(self.backoff.max(Duration::from_secs(10)));
            if tries > self.retries {
                much = much.min(self.try_duration.saturating_sub(started.elapsed()));
            }
            tokio::time::sleep(much).await;
        }
    }

    /// How long to wait before the next round of tries. What `lb_try_duration` allows does
    /// not go on after it.
    fn pause(&self, attempt: usize, started: Instant) -> Duration {
        let p = self.try_interval;
        if attempt <= self.retries {
            return p;
        }
        p.min(self.try_duration.saturating_sub(started.elapsed()))
    }

    /// Turn client request parts into upstream request parts. Takes ownership so the common
    /// (no-retry) path moves the header map instead of cloning it.
    fn prepare(
        &self,
        parts: http::request::Parts,
        up: &Upstream,
        ctx: &Ctx,
        upgrade: bool,
        orig: &Req,
        origin_form: bool,
    ) -> Result<http::request::Parts, StatusCode> {
        let mut p = parts;
        let parts = &mut p;
        let new_uri: http::Uri = if origin_form {
            let mut up_parts = http::uri::Parts::default();
            up_parts.path_and_query = Some(
                parts
                    .uri
                    .path_and_query()
                    .cloned()
                    .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/")),
            );
            http::Uri::from_parts(up_parts).map_err(|_| StatusCode::BAD_REQUEST)?
        } else {
            let pq = parts
                .uri
                .path_and_query()
                .map(|x| x.as_str())
                .unwrap_or("/");
            let to = match up.scheme {
                // as a browser would write it
                Scheme::Https => up.authority.strip_suffix(":443").unwrap_or(&up.authority),
                _ => &up.authority,
            };
            format!("{}://{}{}", up.scheme.as_str(), to, pq)
                .parse()
                .map_err(|_| StatusCode::BAD_REQUEST)?
        };
        let orig_host = parts.headers.get(header::HOST).cloned().or_else(|| {
            parts
                .uri
                .authority()
                .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
        });
        // X-Forwarded-*: only trust incoming values from trusted proxies.
        let trusted = self.trusted.iter().any(|c| c.contains(ctx.remote.ip()));
        // a proxy may add a field of its own instead of extending the one it got
        let incoming_xff = trusted
            .then(|| {
                let all = parts.headers.get_all(&XFF).iter();
                let all: Vec<_> = all.filter_map(|v| v.to_str().ok()).collect();
                all.join(", ")
            })
            .filter(|v| !v.is_empty());
        let incoming_xfp = parts.headers.get(&XFP).filter(|_| trusted).cloned();
        let incoming_xfh = parts.headers.get(&XFH).filter(|_| trusted).cloned();
        let p = parts;
        p.uri = new_uri;
        p.version = if self.h2c && !upgrade {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        strip_hop(&mut p.headers, upgrade);
        if upgrade {
            p.headers
                .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        }
        // Host: keep the client's for plain HTTP backends (virtual hosting behind the proxy);
        // use the upstream's own name for HTTPS backends, where SNI/certs require it.
        match (&orig_host, up.scheme) {
            (_, Scheme::Https) => {
                let name = up.name_beside();
                if let Ok(v) = HeaderValue::from_str(name.as_ref().unwrap_or(&up.host)) {
                    p.headers.insert(header::HOST, v);
                }
            }
            (Some(h), _) => {
                p.headers.insert(header::HOST, h.clone());
            }
            (None, _) => {
                let name = if up.is_path() {
                    &*up.host
                } else {
                    &*up.hostport
                };
                if origin_form && let Ok(v) = HeaderValue::from_str(name) {
                    p.headers.insert(header::HOST, v);
                }
            }
        }
        let mut xff = String::with_capacity(48);
        {
            use std::fmt::Write;
            if let Some(before) = incoming_xff {
                xff = before + ", ";
            }
            let _ = write!(xff, "{}", ctx.remote.ip());
        }
        if let Ok(v) = HeaderValue::from_str(&xff) {
            p.headers.insert(XFF.clone(), v);
        }
        let proto = incoming_xfp.unwrap_or(HeaderValue::from_static(ctx.scheme()));
        p.headers.insert(XFP.clone(), proto);
        if let Some(h) = orig_host {
            let fh = if trusted {
                incoming_xfh.unwrap_or(h)
            } else {
                h
            };
            p.headers.insert(XFH.clone(), fh);
        }
        if !self.header_up.is_empty() {
            apply(&self.header_up, &mut p.headers, orig, ctx);
        }
        Ok(std::mem::replace(p, Request::new(()).into_parts().0))
    }
}

trait CloneParts {
    fn clone_without_extensions(&self) -> http::request::Parts;
}

impl CloneParts for http::request::Parts {
    fn clone_without_extensions(&self) -> http::request::Parts {
        let mut r = Request::new(());
        *r.method_mut() = self.method.clone();
        *r.uri_mut() = self.uri.clone();
        *r.version_mut() = self.version;
        *r.headers_mut() = self.headers.clone();
        r.into_parts().0
    }
}

/// Asks the body itself: `request_header` may have removed the fields that describe it.
fn body_is_empty(req: &Req) -> bool {
    req.body().is_end_stream() || req.body().size_hint().exact() == Some(0)
}

impl Handler for ReverseProxy {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let Some(most) = self.total else {
            return self.answer(req, ctx, None);
        };
        Box::pin(async move {
            let asked = parking_lot::Mutex::new(None);
            let late = {
                let mut answer = self.answer(req, ctx, Some(&asked));
                match tokio::time::timeout(most, &mut answer).await {
                    Ok(r) => return r,
                    // it has the whole request and is silent. A slow client is not its fault
                    Err(_) => asked.lock().take().filter(|(_, sent, bodyless)| {
                        *bodyless || Arc::<Sent>::as_ref(sent).done.load(Ordering::Acquire)
                    }),
                }
            };
            if let Some((i, ..)) = late {
                let up: &Upstream = &self.ups[i];
                up.state.record_failure(self.max_fails, self.fail_duration);
                crate::metrics::UPSTREAM_ERRORS.inc();
            }
            ctx.error_status = Some(StatusCode::GATEWAY_TIMEOUT);
            Ok(error_response(StatusCode::GATEWAY_TIMEOUT))
        })
    }
    fn is_terminal(&self) -> bool {
        true
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Proxy(self))
    }
}

impl ReverseProxy {
    /// `asked` learns which upstream has the request now.
    fn answer<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        asked: Option<&'a Asked>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let upgrade = is_upgrade(&req);
            // the connection's place in the limits, held for as long as a tunnel is open
            let slot = req
                .extensions()
                .get::<Arc<crate::server::ConnSlot>>()
                .cloned();
            let held = req.extensions().get::<crate::http::Held>().cloned();
            let server_upgrade = if upgrade {
                Some(hyper::upgrade::on(&mut req))
            } else {
                None
            };
            // all of a body that is small enough to be sent again
            let mut kept: Option<Bytes> = None;
            if self.hold > 0 && !upgrade && !body_is_empty(&req) {
                let (p, b) = req.into_parts();
                let (b, whole) = match hold(b, self.hold, self.read_idle).await {
                    Ok(b) => b,
                    Err(e) => {
                        let status = if e.is::<http_body_util::LengthLimitError>() {
                            StatusCode::PAYLOAD_TOO_LARGE
                        } else if e.is::<tokio::time::error::Elapsed>() {
                            StatusCode::REQUEST_TIMEOUT
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        ctx.error_status = Some(status);
                        return Ok(error_response(status));
                    }
                };
                kept = whole;
                req = Request::from_parts(p, b);
            }
            let bodyless = body_is_empty(&req);
            let replayable = bodyless || kept.is_some();
            // A request copy is only needed for hash policies and placeholder header edits.
            let snapshot = if self.needs_request {
                crate::http::handlers::headers::snapshot(&req)
            } else {
                Request::new(crate::http::empty_body())
            };
            // a request that may be sent twice without harm (RFC 9110 section 9.2.2)
            let idempotent = matches!(
                *req.method(),
                http::Method::GET
                    | http::Method::HEAD
                    | http::Method::OPTIONS
                    | http::Method::PUT
                    | http::Method::DELETE
                    | http::Method::TRACE
            );
            let may_retry = self.retries > 0 || !self.try_duration.is_zero();
            let again_on = !self.retry_on.is_empty() && replayable && idempotent && !upgrade;
            let (parts, body) = req.into_parts();
            let mut parts = Some(parts);
            let mut body = Some(body);
            let started = Instant::now();
            let mut tried: Vec<usize> = Vec::new();
            let mut attempt = 0usize;
            // sent once more to the same upstream, over a new connection
            let mut again: Option<usize> = None;
            loop {
                let next = match again {
                    Some(i) if !tried.contains(&i) => Some(i),
                    _ => self.policy.select(&self.ups, &snapshot, ctx, &tried),
                };
                let Some(idx) = next else {
                    ctx.error_status = Some(StatusCode::SERVICE_UNAVAILABLE);
                    return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
                };
                let up = &self.ups[idx];
                ctx.upstream = Some(up.hostport.clone());
                let pooled = up.scheme == Scheme::Http && !self.h2c && !upgrade;
                let this_parts = if may_retry || (!pooled && again.is_none()) {
                    parts.as_ref().map(|p| p.clone_without_extensions())
                } else {
                    parts.take()
                };
                let Some(this_parts) = this_parts else {
                    return Ok(error_response(StatusCode::BAD_GATEWAY));
                };
                let p = match self.prepare(this_parts, up, ctx, upgrade, &snapshot, pooled) {
                    Ok(p) => p,
                    Err(s) => return Ok(error_response(s)),
                };
                let bound = p
                    .headers
                    .get_all(header::AUTHORIZATION)
                    .iter()
                    .any(|v| binds_connection(v.as_bytes()));
                let max_idle = if bound {
                    0
                } else {
                    self.tcfg.max_idle_per_host
                };
                let b = match (body.take(), &kept) {
                    (_, Some(all)) => crate::http::full_body(all.clone()),
                    (Some(b), _) => b,
                    (None, _) => crate::http::empty_body(),
                };
                let t0_body = Instant::now();
                // The upstream may be silent while the request body is still on its way
                // to it, but not after: the body reports its progress to the wait below.
                let progress = Arc::new(std::sync::atomic::AtomicU64::new(watch::now_ms()));
                let moved = progress.clone();
                let sent = Arc::new(Sent::default());
                if let Some(a) = asked {
                    *a.lock() = Some((idx, sent.clone(), bodyless));
                }
                let b = Tracked {
                    inner: Some(b),
                    untouched: true,
                    at: progress.clone(),
                    sent: sent.clone(),
                }
                .boxed_unsync();
                let mut out_req = Request::from_parts(p, b);
                // hyper sends no body with these unless it is told how long it is
                if pooled
                    && matches!(*out_req.method(), http::Method::GET | http::Method::HEAD)
                    && !out_req.body().is_end_stream()
                    && !out_req.headers().contains_key(header::CONTENT_LENGTH)
                {
                    out_req.headers_mut().insert(
                        header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    );
                }
                let st = up.state.begin();
                st.requests.inc();
                crate::metrics::UPSTREAM_REQUESTS.inc();
                let t0 = Instant::now();
                let mut pooled_sender = None;
                let res: Result<http::Response<hyper::body::Incoming>, Option<UpErr>> = if pooled {
                    let in_use = h1pool::InUse::new(None);
                    let fut = h1pool::send(
                        &up.hostport,
                        out_req,
                        self.tcfg.dial_timeout,
                        self.tcfg.idle_timeout,
                        idempotent,
                        &in_use,
                    );
                    let wait = HeadWait {
                        hard: self.resp_header_timeout,
                        idle: self.read_idle,
                        write: self.write_idle,
                        dial: self.tcfg.dial_timeout,
                        progress,
                        sent: sent.clone(),
                        bodyless,
                        t0: t0_body,
                        probe: || match in_use.lock().as_ref() {
                            None => Probe::Dialing,
                            Some(m) => Probe::Conn(Some(m.get())),
                        },
                    };
                    let r = match wait.run(fut).await {
                        Some(r) => r.map_err(|e| Some(UpErr::Pool(e))),
                        None => Err(None),
                    };
                    r.map(|(resp, s, mark)| {
                        pooled_sender = Some((s, mark));
                        resp
                    })
                } else {
                    // On the heap: it is large, and every request would carry it along, also
                    // the many that go through the pool above.
                    let other = Box::pin(async {
                        // the client picks the connection, and reports it here once it has one
                        let picked =
                            hyper_util::client::legacy::connect::capture_connection(&mut out_req);
                        let h2c = self.h2c && !upgrade;
                        // `header_up Host` asks for a name that is not the one in the address
                        let renamed = !upgrade
                            && up.scheme == Scheme::Https
                            && match out_req.headers().get(header::HOST) {
                                Some(h)
                                    if h.as_bytes() == up.host.as_bytes()
                                        && up.name_beside().is_none() =>
                                {
                                    // the client says the same, with the port
                                    out_req.headers_mut().remove(header::HOST);
                                    false
                                }
                                h => h.is_some(),
                            };
                        let grpc = out_req
                            .headers()
                            .get(header::CONTENT_TYPE)
                            .and_then(|v| v.as_bytes().strip_prefix(b"application/grpc"))
                            // `application/grpc-web` runs over HTTP/1.1 too
                            .is_some_and(|more| !more.starts_with(b"-"));
                        // calls that stay open fill a connection, and only this pool makes another
                        let own = h2c || grpc && !upgrade && !self.tcfg.h1_only;
                        let h1_only = upgrade || renamed && !own;
                        let special = (bound || h1_only).then(|| TransportCfg {
                            // no pool, and so no connection that others use
                            max_idle_per_host: max_idle,
                            // an upgrade does not exist in HTTP/2
                            h1_only: h1_only || self.tcfg.h1_only,
                            h2c,
                            ..self.tcfg.clone()
                        });
                        let tcfg = special.as_ref().unwrap_or(&self.tcfg);
                        let dialed = std::sync::atomic::AtomicBool::new(false);
                        let fut = async {
                            if own {
                                let r = h2pool::send(out_req, tcfg, &dialed).await;
                                return r.map_err(UpErr::H2);
                            }
                            let r = transport::client(tcfg).request(out_req).await;
                            r.map_err(UpErr::Client)
                        };
                        let wait = HeadWait {
                            hard: self.resp_header_timeout,
                            idle: self.read_idle,
                            write: self.write_idle,
                            dial: self.tcfg.dial_timeout,
                            progress,
                            sent: sent.clone(),
                            bodyless,
                            t0: t0_body,
                            probe: || match &*picked.connection_metadata() {
                                _ if own && dialed.load(Ordering::Relaxed) => Probe::Conn(None),
                                None => Probe::Dialing,
                                // other streams share an HTTP/2 connection: its reads say
                                // nothing about this request
                                Some(c) if c.is_negotiated_h2() => Probe::Conn(None),
                                Some(c) => {
                                    let mut e = http::Extensions::new();
                                    c.get_extras(&mut e);
                                    Probe::Conn(e.get::<watch::Mark>().map(|m| m.get()))
                                }
                            },
                        };
                        match wait.run(fut).await {
                            Some(r) => r.map_err(Some),
                            None => Err(None),
                        }
                    });
                    other.await
                };
                match res {
                    Ok(mut resp) => {
                        let stay = self.policy.cookie(idx, &snapshot, ctx);
                        let took = t0.elapsed();
                        st.last_latency_us
                            .store(took.as_micros() as u64, Ordering::Relaxed);
                        if self.learns {
                            // how long a client takes to send a body is not up to the app
                            let quiet =
                                watch::now_ms().saturating_sub(moved.load(Ordering::Relaxed));
                            let took = match bodyless {
                                true => took,
                                false => took.min(Duration::from_millis(quiet)),
                            };
                            st.learned.answer(resp.status().as_u16(), Some(took));
                        }
                        if self
                            .unhealthy_status
                            .iter()
                            .any(|p| status_matches(p, resp.status()))
                        {
                            st.record_failure(self.max_fails, self.fail_duration);
                        }
                        let left = attempt < self.retries
                            || !self.try_duration.is_zero()
                                && started.elapsed() < self.try_duration;
                        if again_on
                            && left
                            && self
                                .retry_on
                                .iter()
                                .any(|p| status_matches(p, resp.status()))
                        {
                            tracing::debug!(upstream = %up.hostport, status = %resp.status(), "one more try");
                            // the rest of this answer is of no use, and nor is its connection
                            drop((resp, pooled_sender, st));
                            tried.push(idx);
                            attempt += 1;
                            again = None;
                            self.wait(attempt, started).await;
                            if tried.len() >= self.ups.len() {
                                tried.clear();
                                tokio::time::sleep(self.pause(attempt, started)).await;
                            }
                            continue;
                        }
                        if upgrade && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                            let up_upgrade = hyper::upgrade::on(&mut resp);
                            let (mut rparts, _) = resp.into_parts();
                            if let Some(c) = stay {
                                rparts.headers.append(header::SET_COOKIE, c);
                            }
                            if let Some(su) = server_upgrade {
                                let (slot, held) = (slot.clone(), held.clone());
                                let stall = self.read_idle;
                                tokio::spawn(async move {
                                    let _slot = (slot, held);
                                    let _busy = st;
                                    match tokio::try_join!(su, up_upgrade) {
                                        Ok((a, b)) => {
                                            let a = hyper_util::rt::TokioIo::new(a);
                                            let b = hyper_util::rt::TokioIo::new(b);
                                            let _ = tunnel::run(a, b, 8 * 1024, Some(stall)).await;
                                        }
                                        Err(e) => tracing::debug!("upgrade failed: {e}"),
                                    }
                                });
                            }
                            return Ok(http::Response::from_parts(
                                rparts,
                                crate::http::empty_body(),
                            ));
                        }
                        if let Some(what) = misframed(&resp) {
                            tracing::warn!(upstream = %up.hostport, "proxy error: {what}");
                            st.record_failure(self.max_fails, self.fail_duration);
                            crate::metrics::UPSTREAM_ERRORS.inc();
                            ctx.error_status = Some(StatusCode::BAD_GATEWAY);
                            return Ok(error_response(StatusCode::BAD_GATEWAY));
                        }
                        let (mut rparts, rbody) = resp.into_parts();
                        let keep = h1pool::usable_for(
                            self.tcfg.idle_timeout,
                            announced_idle(&rparts.headers),
                        );
                        strip_hop(&mut rparts.headers, false);
                        if let Some(c) = stay {
                            rparts.headers.append(header::SET_COOKIE, c);
                        }
                        if !self.header_down.is_empty() {
                            apply(&self.header_down, &mut rparts.headers, &snapshot, ctx);
                        }
                        let pool = pooled_sender.map(|(s, mark)| {
                            let key = up.hostport.clone();
                            (s, mark, key, max_idle, keep, sent)
                        });
                        let guarded = GuardedBody {
                            _place: rparts.extensions.remove(),
                            inner: rbody,
                            state: Some(st),
                            pool,
                            idle: None,
                            limit: self.read_idle,
                            fails: (self.max_fails, self.fail_duration),
                        };
                        return Ok(http::Response::from_parts(rparts, guarded.boxed_unsync()));
                    }
                    Err(_) if sent.client_failed.load(Ordering::Acquire) => {
                        // the client broke off or sent nonsense: no fault of the upstream
                        let status = if sent.too_large.load(Ordering::Acquire) {
                            StatusCode::PAYLOAD_TOO_LARGE
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        ctx.error_status = Some(status);
                        return Ok(error_response(status));
                    }
                    // The connection was closed just as it was used, or the upstream has not
                    // looked at the request. `h1pool` does the same for plain HTTP/1.1.
                    Err(Some(e))
                        if again.is_none()
                            && !upgrade
                            && (replayable || sent.unread.lock().is_some())
                            && e.source().is_some_and(|e| {
                                transport::untouched(e)
                                    || idempotent
                                        && replayable
                                        && t0.elapsed() < STALE
                                        && transport::hung_up(e)
                            }) =>
                    {
                        again = Some(idx);
                        body = sent.unread.lock().take();
                    }
                    Err(err) => {
                        st.record_failure(self.max_fails, self.fail_duration);
                        if self.learns {
                            st.learned.failed();
                        }
                        // the slot is free while this request waits for its next try
                        drop(st);
                        crate::metrics::UPSTREAM_ERRORS.inc();
                        let (status, connect) = match &err {
                            None => (StatusCode::GATEWAY_TIMEOUT, false),
                            Some(UpErr::Client(e)) if e.is_connect() => {
                                (StatusCode::BAD_GATEWAY, true)
                            }
                            Some(UpErr::H2(h2pool::Error::Connect(_)))
                            | Some(UpErr::Pool(h1pool::PoolError::Connect(_))) => {
                                (StatusCode::BAD_GATEWAY, true)
                            }
                            Some(UpErr::Pool(h1pool::PoolError::Timeout)) => {
                                (StatusCode::BAD_GATEWAY, true)
                            }
                            Some(_) => (StatusCode::BAD_GATEWAY, false),
                        };
                        let msg = match err {
                            Some(UpErr::Client(e)) => format!("{e:?}"),
                            Some(UpErr::H2(e)) => e.to_string(),
                            Some(UpErr::Pool(e)) => e.to_string(),
                            None => "response header timeout".into(),
                        };
                        tracing::warn!(upstream = %up.hostport, "proxy error: {msg}");
                        // only failures are remembered, so a successful request never allocates
                        tried.push(idx);
                        attempt += 1;
                        // not reached, or gone without a word: another one may answer
                        let lost = replayable && idempotent && status == StatusCode::BAD_GATEWAY;
                        // a body nobody has read from yet can still go to another one
                        body = sent.unread.lock().take();
                        let can_retry = (connect && (replayable || body.is_some())
                            || lost && !upgrade)
                            && (attempt <= self.retries
                                || (!self.try_duration.is_zero()
                                    && started.elapsed() < self.try_duration));
                        if can_retry {
                            self.wait(attempt, started).await;
                            if tried.len() >= self.ups.len() {
                                tried.clear(); // allow cycling during try_duration
                                tokio::time::sleep(self.pause(attempt, started)).await;
                            }
                            continue;
                        }
                        ctx.error_status = Some(status);
                        return Ok(error_response(status));
                    }
                }
            }
        })
    }
}

enum UpErr {
    H2(h2pool::Error),
    Client(hyper_util::client::legacy::Error),
    Pool(h1pool::PoolError),
}

impl UpErr {
    /// Unless it is from `h1pool`, which tries again by itself.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpErr::Client(e) => Some(e),
            UpErr::H2(h2pool::Error::Upstream(e)) => Some(e),
            _ => None,
        }
    }
}

/// Read up to `most` of a body. The body as it can be sent now, and all of it if that was
/// everything.
async fn hold(
    mut b: crate::http::Body,
    most: usize,
    idle: Duration,
) -> Result<(crate::http::Body, Option<Bytes>), crate::http::BoxError> {
    let mut had = bytes::BytesMut::new();
    loop {
        let next = tokio::time::timeout(idle, b.frame()).await?;
        let Some(f) = next else {
            let all = had.freeze();
            return Ok((crate::http::full_body(all.clone()), Some(all)));
        };
        let f = match f?.into_data() {
            Ok(d) => {
                had.extend_from_slice(&d);
                if had.len() <= most {
                    continue;
                }
                None
            }
            // trailers, which only a streamed body can carry
            Err(f) => Some(f),
        };
        let first = Some(Frame::data(had.freeze())).into_iter().chain(f);
        let first = futures_util::stream::iter(first.map(Ok));
        let rest = http_body_util::BodyStream::new(b);
        let all = http_body_util::StreamBody::new(futures_util::StreamExt::chain(first, rest));
        return Ok((all.boxed_unsync(), None));
    }
}

/// A request body that notes when it last moved.
struct Tracked {
    /// Some until it is dropped.
    inner: Option<crate::http::Body>,
    /// Nothing has been read from it.
    untouched: bool,
    /// When the body last moved, on the clock of [`watch::now_ms`].
    at: Arc<std::sync::atomic::AtomicU64>,
    sent: Arc<Sent>,
}

/// An upstream that has a request, by its number: what became of the body, and whether there
/// was none.
type Asked = parking_lot::Mutex<Option<(usize, Arc<Sent>, bool)>>;

/// What became of a request body.
#[derive(Default)]
struct Sent {
    /// The connection is done with it. Only then may another request use the connection:
    /// an upstream can answer long before a client has sent everything.
    done: std::sync::atomic::AtomicBool,
    /// Reading it from the client failed.
    client_failed: std::sync::atomic::AtomicBool,
    /// It failed because it is larger than `request_body` allows.
    too_large: std::sync::atomic::AtomicBool,
    /// The body itself, when the connection gave it up without reading any of it.
    unread: parking_lot::Mutex<Option<crate::http::Body>>,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if self.untouched {
            *self.sent.unread.lock() = self.inner.take();
        }
        self.sent.done.store(true, Ordering::Release);
    }
}

impl HttpBody for Tracked {
    type Data = Bytes;
    type Error = crate::http::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.untouched = false;
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(None);
        };
        let r = Pin::new(inner).poll_frame(cx);
        if r.is_ready() {
            self.at.store(watch::now_ms(), Ordering::Relaxed);
        }
        if let Poll::Ready(Some(Err(e))) = &r {
            if e.is::<http_body_util::LengthLimitError>() {
                self.sent.too_large.store(true, Ordering::Release);
            }
            self.sent.client_failed.store(true, Ordering::Release);
        }
        r
    }
    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().is_none_or(|b| b.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        self.inner
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), |b| b.size_hint())
    }
}

/// What the connection a request went out on is doing.
enum Probe {
    /// Still being set up.
    Dialing,
    /// In use. When it last delivered bytes, where that can be told for this request.
    Conn(Option<u64>),
}

/// Waits for an upstream's response head: at most `hard` in total when configured, and
/// never longer than `idle` with nothing moving. The request body moving counts, and so
/// do bytes arriving from the upstream, so a head that comes in pieces is not silence.
/// Setting up the connection is not silence either: it has its own limit, `dial`.
struct HeadWait<P> {
    hard: Option<Duration>,
    idle: Duration,
    /// In place of `idle` while the request body is on its way.
    write: Option<Duration>,
    dial: Duration,
    /// When the request body last moved, on the clock of [`watch::now_ms`].
    progress: Arc<std::sync::atomic::AtomicU64>,
    sent: Arc<Sent>,
    /// The request has no body.
    bodyless: bool,
    t0: Instant,
    probe: P,
}

impl<P: Fn() -> Probe> HeadWait<P> {
    /// When the wait gives up unless something moves first, and whether the connection is
    /// still being set up.
    fn due(&self) -> (u64, bool) {
        let ms = |d: Duration| d.as_millis().min(u64::MAX as u128) as u64;
        let moved = self.progress.load(Ordering::Relaxed);
        let (last, dialing) = match (self.probe)() {
            Probe::Dialing => (moved.saturating_add(ms(self.dial)), true),
            Probe::Conn(seen) => (moved.max(seen.unwrap_or(0)), false),
        };
        let sending = !self.bodyless && !self.sent.done.load(Ordering::Acquire);
        let idle = self.write.filter(|_| sending).unwrap_or(self.idle);
        (last.saturating_add(ms(idle)), dialing)
    }

    /// When `hard` is over. It starts when the last of a request body has left, because how
    /// long a client takes to send that is not up to the upstream. Until then only `idle`
    /// counts.
    fn end(&self) -> Option<Instant> {
        let hard = self.hard?;
        if self.bodyless {
            return Some(self.t0 + hard);
        }
        let moved = watch::at(self.progress.load(Ordering::Relaxed));
        let done = self.sent.done.load(Ordering::Acquire);
        done.then(|| self.t0.max(moved) + hard)
    }

    async fn run<F: Future>(&self, fut: F) -> Option<F::Output> {
        /// How often to look whether a connection being set up is ready, so the idle
        /// limit starts from that moment.
        const LOOK: Duration = Duration::from_millis(50);
        let mut fut = std::pin::pin!(fut);
        // start the request first: a pooled connection is picked right away
        if let Poll::Ready(r) = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
        {
            return Some(r);
        }
        loop {
            let (due, dialing) = self.due();
            let mut until = watch::at(due);
            if dialing {
                until = until.min(Instant::now() + LOOK);
            }
            if let Some(h) = self.hard {
                // while the body is on its way, look again before the limit could be over
                until = until.min(self.end().unwrap_or_else(|| Instant::now() + h));
            }
            match tokio::time::timeout_at(until.into(), fut.as_mut()).await {
                Ok(r) => return Some(r),
                Err(_) => {
                    if self.end().is_some_and(|e| Instant::now() >= e)
                        || watch::now_ms() >= self.due().0
                    {
                        return None;
                    }
                }
            }
        }
    }
}

/// What an upstream says in `Keep-Alive: timeout=`.
fn announced_idle(h: &http::HeaderMap) -> Option<Duration> {
    // looked for by hand, because most answers do not have it
    let (_, v) = h.iter().find(|(n, _)| n.as_str() == "keep-alive")?;
    let v = v.to_str().ok()?;
    let t = v
        .split(',')
        .find_map(|p| p.trim().strip_prefix("timeout="))?;
    t.trim().parse().ok().map(Duration::from_secs)
}

/// A pooled connection in use, and what it takes to give it back: the pool's name and size,
/// how long the connection may be idle, and whether the request was sent completely.
type Lent = (
    hyper::client::conn::http1::SendRequest<crate::http::Body>,
    watch::Mark,
    Arc<str>,
    usize,
    Duration,
    Arc<Sent>,
);

/// Response body that releases the upstream's in-flight slot when the transfer ends, and
/// hands a pooled connection back to its worker's idle list once the body is complete.
struct GuardedBody {
    inner: hyper::body::Incoming,
    state: Option<upstream::Busy>,
    pool: Option<Lent>,
    /// On a shared HTTP/2 connection.
    _place: Option<h2pool::Place>,
    /// Runs while the upstream is silent in the middle of a response.
    idle: Option<Pin<Box<tokio::time::Sleep>>>,
    limit: Duration,
    /// `max_fails` and `fail_duration`, for a response that stops arriving.
    fails: (u32, Duration),
}

impl Drop for GuardedBody {
    fn drop(&mut self) {
        self.state = None;
        // an empty body (204, 304, HEAD) is never polled, but its connection is reusable
        if self.inner.is_end_stream()
            && let Some((sender, mark, key, max, keep, sent)) = self.pool.take()
            && sent.done.load(Ordering::Acquire)
        {
            h1pool::put_idle(&key, sender, mark, max, keep);
        }
    }
}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = crate::http::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        match &r {
            Poll::Pending => {
                let limit = self.limit;
                let idle = self
                    .idle
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
                if idle.as_mut().poll(cx).is_ready() {
                    self.idle = None;
                    // the response is lost, and the upstream is the one that failed
                    if let Some(s) = &self.state {
                        s.record_failure(self.fails.0, self.fails.1);
                    }
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    return Poll::Ready(Some(Err("upstream sent nothing for too long".into())));
                }
            }
            Poll::Ready(_) => self.idle = None,
        }
        match r {
            Poll::Ready(None) => {
                self.state = None;
                if let Some((sender, mark, key, max, keep, sent)) = self.pool.take()
                    && sent.done.load(Ordering::Acquire)
                {
                    h1pool::put_idle(&key, sender, mark, max, keep);
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e)))),
            Poll::Ready(Some(Ok(mut f))) => {
                if let Some(t) = f.trailers_mut() {
                    // what is about the connection or the framing makes a response over
                    // HTTP/2 and HTTP/3 invalid as a whole
                    strip_hop(t, false);
                    t.remove(header::CONTENT_LENGTH);
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What makes the end of an answer unclear, or the answer one to another question. The fast
/// lane turns the same down.
fn misframed<B>(r: &http::Response<B>) -> Option<&'static str> {
    if r.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Some("it switched protocols without being asked");
    }
    let h = r.headers();
    let mut te = h.get_all(header::TRANSFER_ENCODING).iter();
    if te.any(|v| !v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"chunked")) {
        return Some("it sent a transfer coding other than chunked");
    }
    let mut len = h.get_all(header::CONTENT_LENGTH).iter();
    let first = len.next()?.as_bytes();
    let number = !first.is_empty() && first.iter().all(u8::is_ascii_digit);
    (!number || len.next().is_some()).then_some("its Content-Length is not one number")
}

/// A pooled connection that the upstream had closed shows at once.
const STALE: Duration = Duration::from_secs(1);

async fn active_health(ups: Arc<Vec<Upstream>>, client: Client, cfg: HealthCfg) {
    let uri = cfg.uri.clone().unwrap_or_else(|| "/".into());
    let mut tick = tokio::time::interval(cfg.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // side by side: one that is silent must not delay the news about the others
        let checks = ups.iter().map(|up| async {
            let hostport = match cfg.port {
                Some(p) => format!("{}:{p}", crate::http::strip_port(&up.hostport)),
                None => up.authority.to_string(),
            };
            let target = format!("{}://{}{}", up.scheme.as_str(), hostport, uri);
            let mut req = Request::get(&target);
            // with HTTP/2 the name is in the address
            if let Some(name) = up.name_beside() {
                req = req.header(header::HOST, name);
            } else if up.scheme == Scheme::Http || up.is_path() {
                req = req.header(header::HOST, up.host.as_str());
            }
            let req = match req
                .header(header::USER_AGENT, "nginr-health")
                .body(crate::http::empty_body())
            {
                Ok(r) => r,
                Err(_) => return,
            };
            let res = tokio::time::timeout(cfg.timeout, async {
                let resp = client.request(req).await.map_err(|e| e.to_string())?;
                let status = resp.status();
                let body = if cfg.body_contains.is_some() {
                    // an answer without an end must not fill the memory
                    let b = http_body_util::Limited::new(resp.into_body(), 16 << 20)
                        .collect()
                        .await
                        .map_err(|e| e.to_string())?
                        .to_bytes();
                    Some(String::from_utf8_lossy(&b).to_string())
                } else {
                    None
                };
                Ok::<_, String>((status, body))
            })
            .await;
            let ok = match res {
                Ok(Ok((status, body))) => {
                    let status_ok = match cfg.status.as_slice() {
                        [] => status.is_success(),
                        all => all.iter().any(|p| status_matches(p, status)),
                    };
                    let body_ok = match (&cfg.body_contains, body) {
                        (Some(want), Some(b)) => b.contains(want.as_str()),
                        _ => true,
                    };
                    status_ok && body_ok
                }
                _ => false,
            };
            if up.state.check(ok) {
                if ok {
                    tracing::info!(upstream = %up.hostport, "health check passed: upstream is healthy");
                } else {
                    tracing::warn!(upstream = %up.hostport, "health check failed: upstream is unhealthy");
                }
            }
        });
        futures_util::future::join_all(checks).await;
    }
}
