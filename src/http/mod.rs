//! Request pipeline: a Caddy-style chain of matcher-guarded handlers.
//!
//! Every handler receives the request, a per-request context and `Next`, the rest of the
//! chain. Middleware calls `next.run(req, ctx)` and post-processes the response; terminal
//! handlers (reverse_proxy, file_server, respond) produce the response themselves.

pub mod handlers;
pub mod matcher;
pub mod placeholder;
pub mod route;

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::{Body as _, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, BoxError>;
pub type Req = Request<Body>;
pub type Resp = Response<Body>;
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Returned by handlers that want the connection dropped without a response (`abort`).
#[derive(Debug, thiserror::Error)]
#[error("request aborted")]
pub struct Abort;

pub type HandlerResult = Result<Resp, Abort>;

pub trait Handler: Send + Sync {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult>;
    /// Terminal handlers never call `next`; used for config warnings.
    fn is_terminal(&self) -> bool {
        false
    }
    /// How the fast lane can stand in for this handler, if it can.
    fn fast(&self) -> Option<FastKind<'_>> {
        None
    }
    /// It did not run, and that says something about who asks: `@guest not remote_ip …`. What
    /// it would have done has to count as chosen for them all the same.
    fn skipped(&self, _ctx: &mut Ctx) {}
}

/// The handlers the fast lane knows how to replace.
pub enum FastKind<'a> {
    Root(&'a std::path::Path),
    Encode(&'a handlers::encode::Encode),
    Files(&'a handlers::file_server::FileServer),
    Proxy(&'a crate::proxy::ReverseProxy),
    Header(&'a handlers::headers::Header),
    Waf(&'a handlers::waf::Waf),
    Ban(&'a handlers::ban::Ban),
}

/// A response produced by an error path; `handle_errors` routes react to it.
#[derive(Clone, Copy, Debug)]
pub struct ErrorMarker(pub StatusCode);

pub struct Ctx {
    /// The peer of the TCP connection.
    pub remote: SocketAddr,
    /// The client behind it: the peer itself, or the address a trusted proxy reported.
    pub client: IpAddr,
    pub local: SocketAddr,
    pub tls: bool,
    pub start: Instant,
    pub root: Option<PathBuf>,
    pub vars: HashMap<String, String>,
    /// URI as received, before rewrites.
    pub original_uri: http::Uri,
    pub request_id: u64,
    pub error_status: Option<StatusCode>,
    pub upstream: Option<std::sync::Arc<str>>,
    pub cache_status: Option<&'static str>,
    pub user: Option<String>,
    /// The certificate of the client, if the site asks for one.
    pub peer: Option<std::sync::Arc<crate::tls::client_auth::Peer>>,
    /// The answer depends on who asks: a `cache` around the handler that said so must not
    /// keep it.
    pub private: bool,
    /// What is known about choices for who asks. Most requests need none of it.
    pub about: Option<Box<About>>,
    /// Whether the matcher of the directive at hand has looked at who asks, and how many
    /// marks there were before it.
    fits: (bool, u32),
    /// It is left out of the access log.
    pub quiet: bool,
    /// The `location` the request is in.
    pub location: Option<(std::sync::Arc<route::Selector>, usize)>,
    /// The request, on its way to another `location`.
    pub moved: Option<Box<Req>>,
    /// What the answer has from `header` directives already, see [`handlers::headers::Names`].
    pub decided: u64,
    /// Where to look up countries.
    pub geo: Option<std::sync::Arc<crate::geoip::Geo>>,
}

/// Variables that say something about who asks have a mark, and each value has another one.
#[derive(Default)]
pub struct About {
    marks: HashMap<String, u32>,
    last_mark: u32,
    /// The marks that counted for the answer. A `cache` that has them in its key can keep it.
    shown: parking_lot::Mutex<Vec<u32>>,
    /// The marks of what decided about the folder or went into the request, and whether
    /// something without a mark did. A `cache` further in has to know, it sees neither.
    pub chosen: Vec<u32>,
    pub chosen_by: bool,
    /// Variables that have another value for others, or none.
    pub chosen_vars: Vec<String>,
    /// Paths with a part about who asks that comes straight from the request.
    pub chosen_as: Vec<Arc<placeholder::Template>>,
    /// The block and the place of the `root` that counts so far, if they are not together.
    pub root_at: Option<(u32, u32)>,
}

impl Ctx {
    pub fn new(remote: SocketAddr, local: SocketAddr, tls: bool, uri: http::Uri) -> Self {
        Ctx {
            remote,
            client: remote.ip(),
            local,
            tls,
            start: Instant::now(),
            root: None,
            vars: HashMap::new(),
            original_uri: uri,
            request_id: fastrand::u64(..),
            error_status: None,
            upstream: None,
            cache_status: None,
            user: None,
            peer: None,
            private: false,
            about: None,
            fits: (false, 0),
            quiet: false,
            location: None,
            moved: None,
            decided: 0,
            geo: None,
        }
    }
    /// Where the client is.
    pub fn place(&self) -> crate::geoip::Place {
        match &self.geo {
            Some(g) => g.place(self.client),
            None => crate::geoip::Place::Nowhere,
        }
    }
    /// `own`: it says something about who asks.
    pub fn set_var(&mut self, name: &str, value: String, own: bool) {
        self.vars.insert(name.to_string(), value);
        self.set_mark(name, own);
    }
    pub fn about(&mut self) -> &mut About {
        self.about.get_or_insert_default()
    }
    /// How many marks have counted so far.
    pub fn shown(&mut self) -> usize {
        let about = self.about.as_mut();
        about.map_or(0, |a| a.shown.get_mut().len())
    }
    /// The marks that counted after the first `n`.
    pub fn shown_since(&mut self, n: usize) -> &[u32] {
        let shown = self.about.as_mut().and_then(|a| a.shown.get_mut().get(n..));
        shown.unwrap_or_default()
    }
    /// The value of this variable goes into a text.
    fn show(&self, name: &str) {
        if let Some(a) = &self.about
            && let Some(m) = a.marks.get(name)
        {
            a.shown.lock().push(*m);
        }
    }
    /// Somebody who was asked about the visitor has put this field into the request.
    pub fn choose_field(&mut self, name: &str) {
        let t = placeholder::Template::parse(&format!("{{header.{name}}}"));
        self.about().chosen_as.push(Arc::new(t));
    }
    /// The matcher of the directive at hand has decided about this variable.
    pub fn choose_var(&mut self, name: &str) {
        self.set_mark(name, true);
        self.about().chosen_vars.push(name.to_string());
    }
    fn set_mark(&mut self, name: &str, own: bool) {
        if own {
            let a = self.about();
            a.last_mark += 1;
            a.marks.insert(name.to_string(), a.last_mark);
        } else if let Some(a) = &mut self.about {
            a.marks.remove(name);
        }
    }
    /// The mark of a variable that says something about who asks. Each value has another one.
    pub fn mark(&self, name: &str) -> Option<u32> {
        self.about.as_ref()?.marks.get(name).copied()
    }
    pub fn is_own(&self, name: &str) -> bool {
        self.mark(name).is_some()
    }
    /// Whether `m` fits, for the directive at hand.
    pub fn asks(&mut self, m: Option<&Arc<matcher::MatcherSet>>, req: &Req) -> bool {
        self.fits = (false, self.shown() as u32);
        let Some(m) = m else { return true };
        let before = std::mem::replace(&mut self.private, false);
        let fits = m.matches(req, self);
        self.fits.0 = self.private;
        self.private |= before;
        fits
    }
    /// Whether the directive at hand runs, or not, because of who asks.
    pub fn by_visitor(&mut self) -> bool {
        self.fits.0 || self.shown() > self.fits.1 as usize
    }
    /// The directive at hand has changed the request, or would have for others.
    pub fn choose(&mut self) {
        if !self.by_visitor() {
            return;
        }
        let (by, n) = self.fits;
        let a = self.about();
        a.chosen_by |= by;
        let new = a.shown.get_mut().get(n as usize..);
        a.chosen.extend(new.into_iter().flatten());
    }
    /// A variable that decides what the answer is.
    pub fn var(&mut self, name: &str) -> Option<String> {
        self.show(name);
        self.vars.get(name).cloned()
    }
    pub fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }
}

/// The remainder of a handler chain. Cheap to copy.
#[derive(Clone, Copy)]
pub struct Next<'a> {
    pub(crate) chain: &'a [route::Entry],
    pub(crate) parent: Option<&'a Next<'a>>,
    /// The chain is a block that not everybody gets into.
    pub(crate) by: bool,
}

impl<'a> Next<'a> {
    pub fn empty() -> Next<'static> {
        Next {
            chain: &[],
            parent: None,
            by: false,
        }
    }

    pub fn run<'b>(self, req: Req, ctx: &'b mut Ctx) -> BoxFut<'b, HandlerResult>
    where
        'a: 'b,
    {
        Box::pin(async move {
            let mut idx = 0;
            while idx < self.chain.len() {
                let e = &self.chain[idx];
                idx += 1;
                if ctx.asks(e.matcher.as_ref(), &req) {
                    let next = Next {
                        chain: &self.chain[idx..],
                        parent: self.parent,
                        by: self.by,
                    };
                    return e.handler.handle(req, ctx, next).await;
                }
                if ctx.by_visitor() {
                    e.handler.skipped(ctx);
                }
            }
            // others do not come from this block
            if self.by {
                ctx.about().chosen_by = true;
            }
            match self.parent {
                Some(p) => (*p).run(req, ctx).await,
                None => Ok(not_found()),
            }
        })
    }
}

/// What has to stay for as long as a request goes on, also as a tunnel.
#[derive(Clone, Default)]
pub struct Held(pub Vec<std::sync::Arc<dyn std::any::Any + Send + Sync>>);

/// A request body with the `read_body` timeout: a client that stops sending in the middle
/// of a body fails the request instead of holding it open. The timer is created the first
/// time the body has to wait.
pub struct IdleBody {
    inner: Body,
    limit: std::time::Duration,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    waiting: bool,
}

impl IdleBody {
    pub fn new(inner: Body, limit: std::time::Duration) -> Self {
        IdleBody {
            inner,
            limit,
            sleep: None,
            waiting: false,
        }
    }
}

impl http_body::Body for IdleBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        use std::future::Future;
        use std::task::Poll;
        let me = &mut *self;
        let r = std::pin::Pin::new(&mut me.inner).poll_frame(cx);
        if r.is_ready() {
            me.waiting = false;
            return r;
        }
        if !me.waiting {
            me.waiting = true;
            let at = tokio::time::Instant::now() + me.limit;
            match &mut me.sleep {
                Some(s) => s.as_mut().reset(at),
                None => me.sleep = Some(Box::pin(tokio::time::sleep_until(at))),
            }
        }
        match me.sleep.as_mut().map(|s| s.as_mut().poll(cx)) {
            Some(Poll::Ready(())) => Poll::Ready(Some(Err("request body timed out".into()))),
            _ => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pub fn empty_body() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn full_body(b: impl Into<Bytes>) -> Body {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// A body of several pieces that are sent as they are, one after the other.
pub fn pieces_body(mut pieces: VecDeque<Bytes>) -> Body {
    if pieces.len() < 2 {
        return full_body(pieces.pop_front().unwrap_or_default());
    }
    Pieces(pieces).boxed_unsync()
}

struct Pieces(VecDeque<Bytes>);

impl http_body::Body for Pieces {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.iter().map(|b| b.len() as u64).sum())
    }
}

/// Collect a body. None: it is longer than `max`.
pub async fn read_body(mut body: Body, max: usize) -> Result<Option<Bytes>, BoxError> {
    // The length comes from the other side, so only so much is believed before it is here.
    const BELIEVED: usize = 4 << 20;
    let mut first = Bytes::new();
    let mut out = bytes::BytesMut::new();
    while let Some(f) = body.frame().await {
        let Ok(d) = f?.into_data() else { continue };
        let have = first.len() + out.len();
        if d.len() > max - have {
            return Ok(None);
        }
        if have == 0 {
            // most are here at once and need no copy
            first = d;
            continue;
        }
        if out.is_empty() {
            let left = usize::try_from(body.size_hint().lower()).unwrap_or(max);
            out.reserve(have + d.len() + left.min(max - have).min(BELIEVED));
            out.extend_from_slice(&std::mem::take(&mut first));
        }
        out.extend_from_slice(&d);
    }
    Ok(Some(if out.is_empty() { first } else { out.freeze() }))
}

pub fn text_response(status: StatusCode, body: impl Into<Bytes>) -> Resp {
    let mut r = Response::new(full_body(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

pub fn error_response(status: StatusCode) -> Resp {
    let mut r = Response::new(empty_body());
    *r.status_mut() = status;
    r.extensions_mut().insert(ErrorMarker(status));
    r
}

pub fn not_found() -> Resp {
    error_response(StatusCode::NOT_FOUND)
}

/// Host of the request, lowercased, without port.
pub fn request_host(req: &Req) -> String {
    let raw = req.headers().get(http::header::HOST);
    let raw = raw.and_then(|h| h.to_str().ok());
    let raw = raw.or_else(|| req.uri().authority().map(|a| a.as_str()));
    whole_name(strip_port(raw.unwrap_or_default()))
}

/// `example.com.` is the same name written in full.
fn whole_name(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// The name in a `Host` field, if it is a valid one.
pub fn host_name(field: &str) -> Option<String> {
    let host = strip_port(field);
    valid_host(host.as_bytes()).then(|| whole_name(host))
}

/// Whether a host name (without port) is one a client may send. It ends up in file paths,
/// cache keys and redirects through `{host}`, so nothing but names and addresses passes.
pub fn valid_host(host: &[u8]) -> bool {
    if let Some(v6) = host.strip_prefix(b"[") {
        return v6
            .strip_suffix(b"]")
            .and_then(|a| std::str::from_utf8(a).ok())
            .is_some_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok());
    }
    let mut prev = b'.';
    for &b in host {
        let ok = match b {
            b'.' => prev != b'.',
            b'-' | b'_' => true,
            _ => b.is_ascii_alphanumeric(),
        };
        if !ok {
            return false;
        }
        prev = b;
    }
    true
}

/// Whether two addresses name the same host. The port says nothing about which site is meant,
/// and proxies in front may leave it out of one of them.
pub fn same_host(a: &[u8], b: &[u8]) -> bool {
    fn bare(h: &[u8]) -> &[u8] {
        std::str::from_utf8(h).map_or(h, |h| strip_port(h).as_bytes())
    }
    bare(a).eq_ignore_ascii_case(bare(b))
}

/// Whether one line of `If-Match` or, with `weak`, of `If-None-Match` names this entity
/// tag. A comma or a `*` inside quotes is part of a tag.
pub fn names_etag(line: &[u8], etag: &[u8], weak: bool) -> bool {
    fn bare(t: &[u8]) -> &[u8] {
        t.strip_prefix(b"W/").unwrap_or(t)
    }
    let mut quoted = false;
    line.split(|b| {
        quoted ^= *b == b'"';
        *b == b',' && !quoted
    })
    .map(<[u8]>::trim_ascii)
    .any(|t| {
        t == b"*"
            || match weak {
                true => bare(t) == bare(etag),
                false => t == etag && !t.starts_with(b"W/"),
            }
    })
}

pub fn strip_port(hostport: &str) -> &str {
    if hostport.starts_with('[') {
        // [v6]:port
        return match hostport.find(']') {
            Some(i) => &hostport[..=i],
            None => hostport,
        };
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => h,
        _ => hostport,
    }
}

/// The path as access rules and routing must see it: percent-decoded once, repeated
/// slashes merged, `.` and `..` resolved. The file server and most backends resolve these
/// themselves, so a rule for `/admin/*` that only saw the raw text would miss
/// `/%61dmin/x`, `//admin/x` and `/x/../admin/x`. A path with nothing to resolve is
/// returned as it is.
pub fn canonical_path(raw: &str) -> Cow<'_, str> {
    let b = raw.as_bytes();
    let dirty = b.contains(&b'%')
        || b.windows(2)
            .any(|w| w[0] == b'/' && matches!(w[1], b'/' | b'.'));
    if !dirty {
        return Cow::Borrowed(raw);
    }
    let decoded = percent_encoding::percent_decode_str(raw).decode_utf8_lossy();
    let mut parts: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let dir = matches!(decoded.rsplit('/').next(), Some("" | "." | ".."));
    let mut out = String::with_capacity(decoded.len() + 1);
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if dir || out.is_empty() {
        out.push('/');
    }
    Cow::Owned(out)
}

/// Whether a path has a dot segment with parameters, as in `/public/..;/admin`. Tomcat and
/// other Java servers read that as `..`, everyone else as a name. So there is no path that
/// access rules could judge which is right for every backend, and nothing honest sends it.
pub fn hidden_dots(raw: &str) -> bool {
    if !raw.contains(';') && !raw.contains("%3") {
        return false;
    }
    let decoded = percent_encoding::percent_decode_str(raw).decode_utf8_lossy();
    decoded.split('/').any(|seg| {
        seg.split_once(';')
            .is_some_and(|(name, _)| matches!(name, "." | ".."))
    })
}

/// Encode a decoded path so it can go back into a URI.
pub fn encode_path(path: &str) -> String {
    use percent_encoding::{AsciiSet, CONTROLS};
    const SET: &AsciiSet = &CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'#')
        .add(b'%')
        .add(b'<')
        .add(b'>')
        .add(b'?')
        .add(b'`')
        .add(b'{')
        .add(b'}')
        .add(b'\\')
        .add(b'^')
        .add(b'|');
    percent_encoding::utf8_percent_encode(path, SET).to_string()
}

/// Replace the path (keeping the query) of a request URI.
pub fn set_path(req: &mut Req, new_path: &str, new_query: Option<&str>) {
    let pq = match new_query {
        Some("") => new_path.to_string(),
        Some(q) => format!("{new_path}?{q}"),
        // as it came, also a `?` with nothing after it
        None => match req.uri().query() {
            Some(q) => format!("{new_path}?{q}"),
            None => new_path.to_string(),
        },
    };
    let mut parts = req.uri().clone().into_parts();
    let p = pq.parse().or_else(|_| {
        // Placeholders can bring in characters a URI may not have. Leaving the old path in
        // place would skip the rewrite, so they are encoded.
        use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
        const BAD: &AsciiSet = &CONTROLS.add(b' ').add(b'"').add(b'#').add(b'<').add(b'>');
        utf8_percent_encode(&pq, BAD).to_string().parse()
    });
    if let Ok(p) = p {
        parts.path_and_query = Some(p);
        if let Ok(u) = http::Uri::from_parts(parts) {
            *req.uri_mut() = u;
        }
    }
}

pub type SharedHandler = Arc<dyn Handler>;
