//! The fast lane: nginr's own HTTP/1.1 engine for the requests that make up almost all
//! traffic (cached static files and plain reverse proxying).
//!
//! It parses requests in place, builds each response in one buffer and writes it with one
//! syscall, with no per-request allocation, header map or task hop. It only accepts a
//! strict subset of HTTP/1.1: anything unusual (chunked request bodies, upgrades, ranges,
//! odd paths, sites with middleware) is handed to the full pipeline, together with the
//! bytes already read, and that connection stays there. Strictness is the security model:
//! the fast lane never guesses at ambiguous framing, it declines.

pub mod fields;
pub mod files;
pub mod h2;
pub mod h3;
pub mod hpack;
pub mod qpack;

use crate::config::build::{ListenerKind, Runtime};
use crate::http::route::Entry;
use crate::http::{FastKind, SharedHandler};
use crate::server::Server;
use bytes::{Buf, Bytes, BytesMut};
use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Largest request head the fast lane reads before letting the full pipeline judge it.
const MAX_HEAD: usize = 32 * 1024;
const MAX_HEADERS: usize = 64;
/// Bodies up to this size are copied next to their head so the response is one write.
const INLINE_BODY: usize = 32 * 1024;
/// Pipelined responses are flushed once this much output is pending.
const FLUSH_AT: usize = 64 * 1024;
const READ_CHUNK: usize = 4096;

/// What a site compiles to when the fast lane can serve it.
pub struct Plan {
    pub gate: Gate,
    pub serve: Serve,
}

/// The checks a request has to pass before the fast lane answers it. The fast lane never
/// refuses anything itself: what does not pass goes to the full pipeline.
#[derive(Default)]
pub struct Gate {
    waf: Option<SharedHandler>,
    ban: Option<SharedHandler>,
}

impl Gate {
    #[inline]
    pub(crate) fn passes<'h>(
        &self,
        target: &str,
        user_agent: &[u8],
        client: IpAddr,
        body: bool,
        headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    ) -> bool {
        if crate::crowdsec::blocks(client) {
            return false;
        }
        if target.bytes().any(|b| b == b';' || b == b'%')
            && crate::http::hidden_dots(target.split('?').next().unwrap_or(""))
        {
            return false;
        }
        if let Some(h) = &self.ban
            && let Some(FastKind::Ban(b)) = h.fast()
            && b.banned(client).is_some()
        {
            return false;
        }
        if let Some(h) = &self.waf
            && let Some(FastKind::Waf(w)) = h.fast()
        {
            return !body && w.clean_head(target, user_agent, headers);
        }
        true
    }

    /// Tell `ban` how a request was answered.
    #[inline]
    pub(crate) fn count(&self, client: IpAddr, status: u16) {
        if let Some(h) = &self.ban
            && let Some(FastKind::Ban(b)) = h.fast()
        {
            b.count(client, status);
        }
    }
}

/// The client behind the connection, from the X-Forwarded-For fields among `headers`.
pub(crate) fn client_of<'h>(
    rt: &Runtime,
    peer: IpAddr,
    headers: impl DoubleEndedIterator<Item = (&'h [u8], &'h [u8])>,
) -> IpAddr {
    let trusted = &rt.global.trusted_proxies;
    if trusted.is_empty() {
        return peer;
    }
    crate::util::client_ip(
        trusted,
        peer,
        headers
            .filter(|(n, _)| n.eq_ignore_ascii_case(b"x-forwarded-for"))
            .map(|(_, v)| v),
    )
}

pub enum Serve {
    Files(files::FilesPlan),
    Proxy(SharedHandler, Extra),
}

/// Fixed response fields from `header` directives, serialized once at config time.
#[derive(Default)]
pub struct Extra {
    /// HTTP/1 lines, each CRLF-terminated.
    pub h1: Box<[u8]>,
    /// The same fields as an HPACK fragment.
    pub h2: Box<[u8]>,
    /// And as a QPACK fragment.
    pub h3: Box<[u8]>,
    /// Fields of a proxied response that these replace (lowercase).
    pub strip: Box<[Box<str>]>,
}

/// Fields the engines write themselves. A `header` that touches one needs the full chain.
const OWN_FIELDS: [&str; 16] = [
    "accept-ranges",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "date",
    "etag",
    "keep-alive",
    "last-modified",
    "proxy-connection",
    "server",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "vary",
];

fn extra(kinds: &[FastKind], proxied: bool) -> Option<Extra> {
    use crate::http::handlers::headers::FixedMode;
    let mut seen: Vec<&str> = Vec::new();
    let mut e = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for k in kinds {
        let FastKind::Header(h) = k else { continue };
        for (name, value, mode) in h.fixed_fields()? {
            // one directive overriding another: the chain knows the order, we do not
            if seen.contains(&name) || OWN_FIELDS.contains(&name) {
                return None;
            }
            seen.push(name);
            if proxied {
                match mode {
                    // depends on what the upstream sent
                    FixedMode::Default => return None,
                    FixedMode::Set => e.2.push(name.into()),
                    FixedMode::Add => {}
                }
            }
            e.0.extend_from_slice(name.as_bytes());
            e.0.extend_from_slice(b": ");
            e.0.extend_from_slice(value.as_bytes());
            e.0.extend_from_slice(b"\r\n");
            hpack::put_field(&mut e.1, name, value.as_bytes());
            qpack::put_field(&mut e.3, name, value.as_bytes());
        }
    }
    Some(Extra {
        h1: e.0.into(),
        h2: e.1.into(),
        strip: e.2.into(),
        h3: e.3.into(),
    })
}

/// Decide at config time whether a site is simple enough for the fast lane: a static file
/// tree (optionally compressed) or a plain reverse proxy, with nothing else in the chain.
pub fn plan(entries: &[Entry], has_errors: bool) -> Option<Plan> {
    if has_errors || entries.iter().any(|e| e.matcher.is_some()) {
        return None;
    }
    let kinds: Option<Vec<FastKind>> = entries.iter().map(|e| e.handler.fast()).collect();
    let mut kinds = kinds?;
    let mut gate = Gate::default();
    for (k, e) in kinds.iter().zip(entries) {
        let slot = match k {
            FastKind::Waf(_) => &mut gate.waf,
            FastKind::Ban(_) => &mut gate.ban,
            _ => continue,
        };
        if slot.replace(e.handler.clone()).is_some() {
            return None;
        }
    }
    kinds.retain(|k| !matches!(k, FastKind::Waf(_) | FastKind::Ban(_)));
    let serve = match kinds.as_slice() {
        [rest @ .., FastKind::Proxy(p)] if p.fast_ok() => {
            if !rest.iter().all(|k| matches!(k, FastKind::Header(_))) {
                return None;
            }
            let handler = entries[entries.len() - 1].handler.clone();
            Serve::Proxy(handler, extra(rest, true)?)
        }
        [rest @ .., FastKind::Files(fs)] => {
            let mut root = None;
            let mut enc = None;
            for k in rest {
                match k {
                    FastKind::Root(r) if root.is_none() => root = Some(r.to_path_buf()),
                    FastKind::Encode(e) if enc.is_none() => enc = Some(e.fast_plan()),
                    FastKind::Header(_) => {}
                    _ => return None,
                }
            }
            let extra = extra(rest, false)?;
            Serve::Files(fs.fast_plan(root, enc)?.with_extra(extra))
        }
        _ => return None,
    };
    Some(Plan { gate, serve })
}

/// One parsed request head. Everything borrows the read buffer.
pub struct Head<'b> {
    pub method: &'b str,
    pub target: &'b str,
    pub headers: &'b [httparse::Header<'b>],
    pub len: usize,
    pub host: &'b [u8],
    pub close: bool,
    pub body: u64,
    pub if_none_match: Option<&'b [u8]>,
    pub if_modified_since: Option<&'b [u8]>,
    pub accept_encoding: Option<&'b [u8]>,
    /// Asks for a part of a file or names a condition only the full pipeline checks.
    pub range: bool,
    pub user_agent: &'b [u8],
    pub referer: &'b [u8],
}

enum Parsed<'b> {
    Partial,
    /// Not something the fast lane handles: the full pipeline takes the connection.
    Decline,
    Head(Head<'b>),
}

fn parse<'b>(buf: &'b [u8], slots: &'b mut [MaybeUninit<httparse::Header<'b>>]) -> Parsed<'b> {
    let mut req = httparse::Request::new(&mut []);
    let len = match req.parse_with_uninit_headers(buf, slots) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Parsed::Partial,
        Err(_) => return Parsed::Decline,
    };
    let (Some(method), Some(target), Some(1)) = (req.method, req.path, req.version) else {
        return Parsed::Decline;
    };
    if !target.starts_with('/') {
        return Parsed::Decline;
    }
    let mut h = Head {
        method,
        target,
        headers: &[],
        len,
        host: b"",
        close: false,
        body: 0,
        if_none_match: None,
        if_modified_since: None,
        accept_encoding: None,
        range: false,
        user_agent: b"",
        referer: b"",
    };
    let mut seen_host = false;
    let mut seen_len = false;
    let headers: &'b [httparse::Header<'b>] = req.headers;
    for hd in headers {
        let n = hd.name.as_bytes();
        let v = hd.value;
        // dispatch on length first: most headers are rejected with one compare
        match n.len() {
            4 if n.eq_ignore_ascii_case(b"host") => {
                if seen_host {
                    return Parsed::Decline;
                }
                seen_host = true;
                h.host = v;
            }
            5 if n.eq_ignore_ascii_case(b"range") => h.range = true,
            6 if n.eq_ignore_ascii_case(b"expect") => return Parsed::Decline,
            7 if n.eq_ignore_ascii_case(b"upgrade") || n.eq_ignore_ascii_case(b"trailer") => {
                return Parsed::Decline;
            }
            7 if n.eq_ignore_ascii_case(b"referer") => h.referer = v,
            10 if n.eq_ignore_ascii_case(b"user-agent") => h.user_agent = v,
            8 if n.eq_ignore_ascii_case(b"if-range") || n.eq_ignore_ascii_case(b"if-match") => {
                h.range = true
            }
            19 if n.eq_ignore_ascii_case(b"if-unmodified-since") => h.range = true,
            10 if n.eq_ignore_ascii_case(b"connection") => {
                for tok in v.split(|b| *b == b',') {
                    let tok = tok.trim_ascii();
                    if tok.eq_ignore_ascii_case(b"close") {
                        h.close = true;
                    } else if !tok.eq_ignore_ascii_case(b"keep-alive") && !tok.is_empty() {
                        return Parsed::Decline;
                    }
                }
            }
            13 if n.eq_ignore_ascii_case(b"if-none-match") => {
                // a list over more than one line is for the full handler
                h.range |= h.if_none_match.replace(v).is_some();
            }
            14 if n.eq_ignore_ascii_case(b"content-length") => {
                if seen_len || v.is_empty() || v.len() > 18 {
                    return Parsed::Decline;
                }
                seen_len = true;
                let mut n = 0u64;
                for b in v {
                    if !b.is_ascii_digit() {
                        return Parsed::Decline;
                    }
                    n = n * 10 + (b - b'0') as u64;
                }
                h.body = n;
            }
            15 if n.eq_ignore_ascii_case(b"accept-encoding") => h.accept_encoding = Some(v),
            17 if n.eq_ignore_ascii_case(b"transfer-encoding") => return Parsed::Decline,
            17 if n.eq_ignore_ascii_case(b"if-modified-since") => h.if_modified_since = Some(v),
            _ => {}
        }
    }
    if !seen_host || h.host.is_empty() {
        return Parsed::Decline;
    }
    h.headers = headers;
    Parsed::Head(h)
}

/// Per-connection state shared between the connection future and its guard.
pub struct ConnState {
    /// Nanoseconds after `base()` at which the connection is dropped. Moved forward as the
    /// request makes progress, so the timer itself is touched about once per timeout.
    deadline: AtomicU64,
    closing: AtomicBool,
}

fn base() -> Instant {
    static BASE: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    *BASE
}

impl ConnState {
    pub fn new(first: Duration) -> ConnState {
        let s = ConnState {
            deadline: AtomicU64::new(0),
            closing: AtomicBool::new(false),
        };
        s.set(Instant::now() + first);
        s
    }
    #[inline]
    pub fn set(&self, at: Instant) {
        let ns = at.saturating_duration_since(base()).as_nanos() as u64;
        self.deadline.store(ns, Ordering::Relaxed);
    }
    /// No deadline (while an upstream is producing a response).
    #[inline]
    pub fn park(&self) {
        self.deadline.store(u64::MAX, Ordering::Relaxed);
    }
    fn get(&self) -> Option<Instant> {
        match self.deadline.load(Ordering::Relaxed) {
            u64::MAX => None,
            ns => Some(base() + Duration::from_nanos(ns)),
        }
    }
    #[inline]
    pub fn closing(&self) -> bool {
        self.closing.load(Ordering::Relaxed)
    }
}

/// Drives a fast-lane connection with a lazy deadline and graceful shutdown. Resolves to
/// None when the deadline passes.
pub struct Guard<'a, F> {
    pub fut: Pin<&'a mut F>,
    pub st: &'a ConnState,
    /// Knows when shutdown starts. Its token only wakes the task: asking the token itself
    /// takes a lock every worker shares, so every poll reads a plain flag.
    server: &'a crate::server::Server,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    wait: Option<Pin<Box<tokio_util::sync::WaitForCancellationFuture<'a>>>>,
    draining: bool,
    /// The end of the shutdown grace period. Kept here so nothing the connection does to
    /// its own deadline can extend it.
    drain_until: Option<Instant>,
}

impl<F> Guard<'_, F> {
    /// The deadline in force: the connection's own, capped by the shutdown grace period.
    fn deadline(&self) -> Option<Instant> {
        match (self.st.get(), self.drain_until) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

impl<'a, F> Guard<'a, F> {
    pub fn new(fut: Pin<&'a mut F>, st: &'a ConnState, server: &'a crate::server::Server) -> Self {
        Guard {
            fut,
            st,
            server,
            sleep: None,
            wait: None,
            draining: false,
            drain_until: None,
        }
    }
}

impl<F: Future> Future for Guard<'_, F> {
    type Output = Option<F::Output>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = &mut *self;
        if let Poll::Ready(o) = me.fut.as_mut().poll(cx) {
            return Poll::Ready(Some(o));
        }
        if !me.draining {
            let cancelled = match &mut me.wait {
                Some(_) => me.server.is_stopping(),
                None => {
                    let mut w = Box::pin(me.server.shutdown_token().cancelled());
                    let ready = w.as_mut().poll(cx).is_ready();
                    me.wait = Some(w);
                    ready || me.server.is_stopping()
                }
            };
            if cancelled {
                // finish what is in flight, then let go
                me.draining = true;
                me.st.closing.store(true, Ordering::Relaxed);
                me.drain_until = Some(Instant::now() + me.server.grace());
                if let Poll::Ready(o) = me.fut.as_mut().poll(cx) {
                    return Poll::Ready(Some(o));
                }
            }
        }
        loop {
            let Some(dl) = me.deadline() else {
                // Parked: look again later. Whatever the timer is set to will do for
                // that, so it is left alone until it has fired.
                let later = || tokio::time::Instant::now() + Duration::from_secs(30);
                let s = match &mut me.sleep {
                    Some(s) => s,
                    None => me.sleep.insert(Box::pin(tokio::time::sleep_until(later()))),
                };
                if s.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                s.as_mut().reset(later());
                if s.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                continue;
            };
            let at = tokio::time::Instant::from_std(dl);
            match &mut me.sleep {
                // A later deadline is picked up when the timer fires. An earlier one
                // must move the timer, or it would be enforced late.
                Some(s) if s.deadline() > at => s.as_mut().reset(at),
                Some(_) => {}
                None => me.sleep = Some(Box::pin(tokio::time::sleep_until(at))),
            }
            if me.sleep.as_mut().unwrap().as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            match me.deadline() {
                Some(now_dl) if Instant::now() >= now_dl => return Poll::Ready(None),
                Some(now_dl) => me.sleep.as_mut().unwrap().as_mut().reset(now_dl.into()),
                None => continue,
            }
        }
    }
}

/// A stream the fast lane can serve. `poll_idle` lets an idle keep-alive connection wait
/// for its next request without holding a read buffer.
///
/// `fresh` says nothing was read from the socket yet. A new socket is assumed readable
/// until a read proves otherwise, so only a look at it tells whether bytes are there: a
/// connection that was opened and then sends nothing must not be given buffers.
pub trait FastIo: AsyncRead + AsyncWrite + Unpin + Send {
    fn poll_idle(&mut self, _cx: &mut Context<'_>, _fresh: bool) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn poll_arrived(
    tcp: &tokio::net::TcpStream,
    cx: &mut Context<'_>,
    fresh: bool,
) -> Poll<io::Result<()>> {
    if !fresh {
        return tcp.poll_read_ready(cx);
    }
    let mut one = [0u8; 1];
    let mut buf = tokio::io::ReadBuf::new(&mut one);
    // bytes, a close or an error: the read that follows reports which
    tcp.poll_peek(cx, &mut buf).map(|_| Ok(()))
}

impl FastIo for tokio::net::TcpStream {
    fn poll_idle(&mut self, cx: &mut Context<'_>, fresh: bool) -> Poll<io::Result<()>> {
        poll_arrived(self, cx, fresh)
    }
}

impl FastIo for tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    fn poll_idle(&mut self, cx: &mut Context<'_>, fresh: bool) -> Poll<io::Result<()>> {
        use std::io::BufRead;
        let (tcp, tls) = self.get_mut();
        // decrypted bytes may already be waiting inside the TLS session
        match tls.reader().fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => poll_arrived(tcp, cx, fresh),
            // data, a clean close or an error: the next read reports which
            _ => Poll::Ready(Ok(())),
        }
    }
}

thread_local! {
    /// Read and write buffers are borrowed per burst of requests and returned when the
    /// connection goes idle, so ten thousand idle connections hold no buffers at all.
    static RBUFS: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
    static WBUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static DATE: RefCell<(Option<Instant>, [u8; 29])> = const { RefCell::new((None, [0; 29])) };
}

fn take_rbuf() -> BytesMut {
    RBUFS
        .with(|p| p.borrow_mut().pop())
        .unwrap_or_else(|| BytesMut::with_capacity(READ_CHUNK * 2))
}

fn give_rbuf(mut b: BytesMut) {
    b.clear();
    if b.capacity() >= READ_CHUNK && b.capacity() <= 64 * 1024 {
        RBUFS.with(|p| {
            let mut p = p.borrow_mut();
            if p.len() < 64 {
                p.push(b);
            }
        });
    }
}

fn take_wbuf() -> Vec<u8> {
    WBUFS.with(|p| p.borrow_mut().pop()).unwrap_or_default()
}

fn give_wbuf(mut b: Vec<u8>) {
    b.clear();
    if b.capacity() <= 256 * 1024 {
        WBUFS.with(|p| {
            let mut p = p.borrow_mut();
            if p.len() < 64 {
                p.push(b);
            }
        });
    }
}

/// The HTTP date at `now`, a reading of the monotonic clock the caller already has.
/// Formatted once per second per thread: the wall clock is only read when the cached
/// text has run out, and the text records until when it holds.
pub fn date_at(now: Instant) -> [u8; 29] {
    DATE.with(|d| {
        let mut d = d.borrow_mut();
        if d.0.is_none_or(|until| now >= until) {
            let wall = SystemTime::now();
            let s = httpdate::fmt_http_date(wall);
            if s.len() == 29 {
                d.1.copy_from_slice(s.as_bytes());
                let into = wall
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|t| t.subsec_nanos())
                    .unwrap_or(0);
                d.0 = Some(now + Duration::from_nanos(1_000_000_000 - into as u64));
            }
        }
        d.1
    })
}

/// What a response task has produced and the client has not taken yet, for back-pressure and
/// cancellation. Shared between the task and its connection (HTTP/2 and HTTP/3).
pub(crate) struct Queue {
    queued: AtomicUsize,
    /// The same for all streams of the connection together.
    all: Arc<AtomicUsize>,
    closed: AtomicBool,
    notify: tokio::sync::Notify,
}

/// A response task pauses while this much of its stream is waiting for the client.
const STREAM_BUFFER: usize = 256 * 1024;
/// Once this much waits on one connection, every stream gets by with `STREAM_LEAST`. A
/// client may ask for a hundred answers at once and then read none of them.
const CONN_BUFFER: usize = 2 << 20;
const STREAM_LEAST: usize = 16 * 1024;

impl Queue {
    pub fn new(all: &Arc<AtomicUsize>) -> Arc<Queue> {
        Arc::new(Queue {
            queued: AtomicUsize::new(0),
            all: all.clone(),
            closed: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }
    pub fn add(&self, n: usize) {
        self.queued.fetch_add(n, Ordering::Relaxed);
        self.all.fetch_add(n, Ordering::Relaxed);
    }
    /// The client took `n` bytes.
    pub fn sub(&self, n: usize) {
        self.queued.fetch_sub(n, Ordering::Relaxed);
        self.all.fetch_sub(n, Ordering::Relaxed);
        if !self.full() {
            self.notify.notify_one();
        }
    }
    fn full(&self) -> bool {
        let most = match self.all.load(Ordering::Relaxed) < CONN_BUFFER {
            true => STREAM_BUFFER,
            false => STREAM_LEAST,
        };
        self.queued.load(Ordering::Relaxed) >= most
    }
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.notify.notify_one();
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    /// Wait while the client is slower than the handler. Whoever waits has bytes of its own
    /// in the queue, and is woken when those leave.
    pub async fn room(&self) {
        while self.full() && !self.is_closed() {
            self.notify.notified().await;
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // what was never sent
        self.all
            .fetch_sub(*self.queued.get_mut(), Ordering::Relaxed);
    }
}

/// The first piece of a response body if it is there, or one turn of the scheduler away: the
/// task that reads from an upstream passes it on when it is asked. None: not yet.
pub(crate) async fn at_hand(
    body: &mut crate::http::Body,
) -> Option<Option<Result<http_body::Frame<Bytes>, crate::http::BoxError>>> {
    let mut asked = false;
    std::future::poll_fn(|cx| {
        if let Poll::Ready(f) = http_body::Body::poll_frame(Pin::new(&mut *body), cx) {
            return Poll::Ready(Some(f));
        }
        if std::mem::replace(&mut asked, true) {
            return Poll::Ready(None);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

/// The current HTTP date.
pub fn date_bytes() -> [u8; 29] {
    date_at(Instant::now())
}

/// Append `Date: <now>\r\n`.
pub fn push_date(out: &mut Vec<u8>) {
    push_date_at(out, Instant::now());
}

/// Like [`push_date`], for a caller that has just read the clock.
pub fn push_date_at(out: &mut Vec<u8>, now: Instant) {
    out.extend_from_slice(b"Date: ");
    out.extend_from_slice(&date_at(now));
    out.extend_from_slice(b"\r\n");
}

pub fn status_line(status: u16) -> &'static [u8] {
    match status {
        200 => b"HTTP/1.1 200 OK\r\n",
        304 => b"HTTP/1.1 304 Not Modified\r\n",
        502 => b"HTTP/1.1 502 Bad Gateway\r\n",
        503 => b"HTTP/1.1 503 Service Unavailable\r\n",
        504 => b"HTTP/1.1 504 Gateway Timeout\r\n",
        _ => b"HTTP/1.1 500 Internal Server Error\r\n",
    }
}

/// A bodyless error response (upstream failures).
pub fn push_error(out: &mut Vec<u8>, status: u16, server_header: bool, close: bool, extra: &[u8]) {
    out.extend_from_slice(status_line(status));
    if server_header {
        out.extend_from_slice(b"Server: nginr\r\n");
    }
    push_date(out);
    out.extend_from_slice(extra);
    if close {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"Content-Length: 0\r\n\r\n");
}

/// Connection facts the fast lane needs for every request.
pub struct ConnCx<'a> {
    pub server: &'a Arc<Server>,
    pub key: SocketAddr,
    pub remote: SocketAddr,
    pub tls: bool,
    /// The certificate of the client, if a site asked for one.
    pub peer: Option<Arc<crate::tls::client_auth::Peer>>,
    pub w: Wr<'a>,
    pub st: &'a ConnState,
}

pub enum Outcome {
    Closed,
    /// The full pipeline must take over. Carries the bytes read but not yet served.
    Handoff(Bytes),
}

/// What to do with the request at the front of the read buffer.
enum Action<'r> {
    Partial,
    Decline,
    /// Response is in the write buffer.
    Done {
        consumed: usize,
        close: bool,
    },
    /// Head is in the write buffer, the body is too large to copy and follows it.
    Big {
        consumed: usize,
        close: bool,
        body: Bytes,
    },
    Proxy {
        rp: &'r crate::proxy::ReverseProxy,
        client: IpAddr,
        gate: &'r Gate,
        job: crate::proxy::fast::Job<'r>,
        log: Option<&'r crate::logging::AccessLog>,
    },
}

/// The host to route on: port stripped, lowercased (in `buf`, only when needed).
pub(crate) fn route_host<'a>(raw: &'a [u8], buf: &'a mut [u8; 255]) -> Option<&'a str> {
    let host = crate::http::strip_port(std::str::from_utf8(raw).ok()?);
    if host.ends_with('.') || !crate::http::valid_host(host.as_bytes()) {
        return None;
    }
    if !host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(host);
    }
    let l = buf.get_mut(..host.len())?;
    l.copy_from_slice(host.as_bytes());
    l.make_ascii_lowercase();
    std::str::from_utf8(l).ok()
}

struct Scratch<'a> {
    wbuf: &'a mut Vec<u8>,
    ureq: &'a mut Vec<u8>,
    ip: &'a mut String,
    /// Request facts kept for the access log of a proxied request.
    kept: &'a mut Kept,
    /// The clock as last read while answering, for whoever needs the time next.
    now: &'a mut Option<Instant>,
}

/// What the access log says about a request, copied out of the read buffer because the
/// buffer moves on while the upstream answers.
#[derive(Default)]
pub(crate) struct Kept {
    /// method, host, target, user agent and referer, one after the other
    text: Vec<u8>,
    ends: [u32; 5],
}

impl Kept {
    pub fn set(&mut self, parts: [&[u8]; 5]) {
        self.text.clear();
        for (end, part) in self.ends.iter_mut().zip(parts) {
            self.text.extend_from_slice(part);
            *end = self.text.len() as u32;
        }
    }
    pub fn get(&self, i: usize) -> &[u8] {
        let from = if i == 0 { 0 } else { self.ends[i - 1] as usize };
        &self.text[from..self.ends[i] as usize]
    }
    pub fn text(&self, i: usize) -> &str {
        std::str::from_utf8(self.get(i)).unwrap_or("")
    }
}

/// One access log line from the fast lane.
pub(crate) struct Line<'a> {
    pub remote: IpAddr,
    pub client: IpAddr,
    pub method: &'a str,
    pub host: &'a str,
    pub uri: &'a str,
    pub proto: &'static str,
    pub status: u16,
    pub size: Option<u64>,
    pub started: Instant,
    pub user_agent: &'a [u8],
    pub referer: &'a [u8],
    pub upstream: Option<&'a str>,
}

pub(crate) fn log(log: &crate::logging::AccessLog, l: Line) {
    // a field value with bytes outside visible ASCII is logged as empty
    fn text(v: &[u8]) -> &str {
        if v.iter().all(|b| (0x20..0x7f).contains(b) || *b == b'\t') {
            std::str::from_utf8(v).unwrap_or("")
        } else {
            ""
        }
    }
    log.write(&crate::logging::Record {
        ts: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0),
        remote_ip: l.remote,
        client_ip: (l.client != l.remote).then_some(l.client),
        method: l.method,
        host: l.host,
        uri: l.uri,
        proto: l.proto,
        status: l.status,
        size: l.size,
        duration_ms: l.started.elapsed().as_secs_f64() * 1000.0,
        user_agent: text(l.user_agent),
        referer: text(l.referer),
        upstream: l.upstream,
        cache: None,
        user: None,
        request_id: crate::logging::RequestId(fastrand::u64(..)),
        trace_id: None,
    });
}

fn step<'r>(buf: &[u8], rt: &'r Runtime, cx: &ConnCx<'_>, s: &mut Scratch<'_>) -> Action<'r> {
    let mut slots = [MaybeUninit::<httparse::Header>::uninit(); MAX_HEADERS];
    let mut head = match parse(buf, &mut slots) {
        Parsed::Head(h) => h,
        Parsed::Partial => return Action::Partial,
        Parsed::Decline => return Action::Decline,
    };
    head.close |= cx.st.closing();
    if !cx.tls && head.target.starts_with("/.well-known/acme-challenge/") {
        return Action::Decline;
    }
    let Some(ListenerKind::Http(router)) = rt.listeners.get(&cx.key).map(|l| &l.kind) else {
        return Action::Decline;
    };
    let mut lower = [0u8; 255];
    let Some(host) = route_host(head.host, &mut lower) else {
        return Action::Decline;
    };
    let Some(site) = router.route(host) else {
        return Action::Decline;
    };
    let Some(plan) = &site.fast else {
        return Action::Decline;
    };
    let fields = || head.headers.iter().map(|h| (h.name.as_bytes(), h.value));
    let client = client_of(rt, cx.remote.ip(), fields());
    if !plan.gate.passes(
        head.target,
        head.user_agent,
        client,
        head.body > 0,
        fields(),
    ) {
        return Action::Decline;
    }
    match &plan.serve {
        Serve::Files(p) => {
            let start = Instant::now();
            match files::serve(p, &head, s.wbuf, rt.global.server_header, start) {
                Some(files::Served { status, size, big }) => {
                    let end = Instant::now();
                    *s.now = Some(end);
                    site.stats
                        .observe(status, end.duration_since(start).as_secs_f64());
                    plan.gate.count(client, status);
                    if let Some(l) = &site.log {
                        log(
                            l,
                            Line {
                                remote: cx.remote.ip(),
                                client,
                                method: head.method,
                                host,
                                uri: head.target,
                                proto: "HTTP/1.1",
                                status,
                                size,
                                started: start,
                                user_agent: head.user_agent,
                                referer: head.referer,
                                upstream: None,
                            },
                        );
                    }
                    match big {
                        Some(body) => Action::Big {
                            consumed: head.len,
                            close: head.close,
                            body,
                        },
                        None => Action::Done {
                            consumed: head.len,
                            close: head.close,
                        },
                    }
                }
                None => Action::Decline,
            }
        }
        Serve::Proxy(h, extra) => {
            let Some(FastKind::Proxy(rp)) = h.fast() else {
                return Action::Decline;
            };
            if s.ip.is_empty() {
                use std::fmt::Write;
                let _ = write!(s.ip, "{}", cx.remote.ip());
            }
            s.ureq.clear();
            if !rp.fast_build(&head, s.ureq, cx.remote.ip(), s.ip, cx.tls) {
                return Action::Decline;
            }
            if site.log.is_some() {
                s.kept.set([
                    head.method.as_bytes(),
                    host.as_bytes(),
                    head.target.as_bytes(),
                    head.user_agent,
                    head.referer,
                ]);
            }
            Action::Proxy {
                rp,
                client,
                gate: &plan.gate,
                log: site.log.as_deref(),
                job: crate::proxy::fast::Job {
                    started: Instant::now(),
                    stats: &site.stats,
                    extra,
                    server_header: rt.global.server_header,
                    head_len: head.len,
                    body: head.body,
                    close: head.close,
                    head_only: head.method == "HEAD",
                    idempotent: matches!(
                        head.method,
                        "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE" | "TRACE"
                    ),
                },
            }
        }
    }
}

struct ReadMore<'a, S> {
    io: &'a mut S,
    buf: &'a mut BytesMut,
}

impl<S: FastIo> Future for ReadMore<'_, S> {
    type Output = io::Result<usize>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let me = &mut *self;
        if me.buf.capacity() - me.buf.len() < READ_CHUNK / 2 {
            me.buf.reserve(READ_CHUNK);
        }
        tokio_util::io::poll_read_buf(Pin::new(&mut *me.io), cx, me.buf)
    }
}

/// How long a connection stays open once the server is draining, for a request that was
/// already on its way. Its answer says `Connection: close`. Closing at once would lose it.
pub const LINGER: Duration = Duration::from_secs(1);

/// Waits for the next request on an idle connection.
struct Idle<'a, S> {
    io: &'a mut S,
    st: &'a ConnState,
    fresh: bool,
    lingering: bool,
}

impl<S: FastIo> Future for Idle<'_, S> {
    type Output = io::Result<()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.st.closing() && !self.lingering {
            self.lingering = true;
            self.st.set(Instant::now() + LINGER);
        }
        let fresh = self.fresh;
        self.io.poll_idle(cx, fresh)
    }
}

/// The one timer a connection uses for its write and upstream-read limits. It is armed
/// only when a step has to wait, and then left in place: later waits find it already
/// registered, so a busy connection touches the timer wheel about once per timeout.
#[derive(Default)]
pub struct Pace {
    sleep: parking_lot::Mutex<Option<std::pin::Pin<Box<tokio::time::Sleep>>>>,
    /// Whether any step had to wait since this was last asked.
    waited: AtomicBool,
}

impl Pace {
    /// A step is waiting for the peer. False while it may keep waiting (the timer will
    /// wake the task), true once it has waited for `limit`. `until` belongs to the step:
    /// None when the wait begins.
    pub(crate) fn expired(
        &self,
        cx: &mut Context<'_>,
        until: &mut Option<tokio::time::Instant>,
        limit: Duration,
    ) -> bool {
        let at = *until.get_or_insert_with(|| {
            self.waited.store(true, Ordering::Relaxed);
            tokio::time::Instant::now() + limit
        });
        let mut slot = self.sleep.lock();
        let s = slot.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if s.deadline() > at {
            s.as_mut().reset(at);
        }
        loop {
            if s.as_mut().poll(cx).is_pending() {
                return false;
            }
            if tokio::time::Instant::now() >= at {
                return true;
            }
            // it fired for an earlier wait
            s.as_mut().reset(at);
        }
    }

    /// Whether a step has waited for the peer and nobody has asked since.
    pub(crate) fn waited(&self) -> bool {
        self.waited.load(Ordering::Relaxed)
    }

    /// True when a step waited for the peer since the last call: time has passed that
    /// nobody measured.
    pub(crate) fn take_waited(&self) -> bool {
        self.waited.load(Ordering::Relaxed) && self.waited.swap(false, Ordering::Relaxed)
    }

    /// Run one step. It may wait for the peer for as long as `limit` allows. A step that
    /// completes at once reads no clock and touches no timer.
    pub(crate) async fn run<T>(
        &self,
        limit: Duration,
        f: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let mut f = std::pin::pin!(f);
        let mut until = None;
        std::future::poll_fn(|cx| {
            if let Poll::Ready(r) = f.as_mut().poll(cx) {
                return Poll::Ready(r);
            }
            if self.expired(cx, &mut until, limit) {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            Poll::Pending
        })
        .await
    }
}

/// How writes to one client behave: whether TLS needs a flush, and the `timeouts` that
/// bound a client that stops reading or stops sending its body. A client that stops
/// reading does not hold the connection (and whatever upstream is behind it) forever.
#[derive(Clone, Copy)]
pub struct Wr<'a> {
    pub tls: bool,
    pub stall: Duration,
    pub body_idle: Duration,
    pub pace: &'a Pace,
}

impl<'a> Wr<'a> {
    pub fn new(tls: bool, g: &crate::config::build::GlobalOptions, pace: &'a Pace) -> Wr<'a> {
        Wr {
            tls,
            stall: g.write_timeout,
            body_idle: g.read_body_timeout,
            pace,
        }
    }
}

/// Write `data`, flushing TLS.
pub fn write_all<'a, S: FastIo>(io: &'a mut S, w: Wr<'a>, data: &'a [u8]) -> Write<'a, S> {
    write_pair(io, w, data, &[])
}

/// Write a response head and its body with one system call where the transport allows it.
pub fn write_pair<'a, S: FastIo>(
    io: &'a mut S,
    w: Wr<'a>,
    head: &'a [u8],
    body: &'a [u8],
) -> Write<'a, S> {
    // TLS copies into records anyway
    let vectored = !w.tls && io.is_write_vectored();
    Write {
        io,
        w,
        head,
        body,
        done: 0,
        vectored,
        until: None,
    }
}

/// A write of up to two slices, bounded by the write timeout. Written by hand rather than
/// as an async fn: it is part of every connection's task, and this form is a fraction of
/// the size.
pub struct Write<'a, S> {
    io: &'a mut S,
    w: Wr<'a>,
    head: &'a [u8],
    body: &'a [u8],
    done: usize,
    vectored: bool,
    /// When the step that is waiting gives up.
    until: Option<tokio::time::Instant>,
}

impl<S: FastIo> Future for Write<'_, S> {
    type Output = io::Result<()>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let total = me.head.len() + me.body.len();
        while me.done < total {
            let r = if me.done < me.head.len() {
                if me.vectored && !me.body.is_empty() {
                    let bufs = [
                        io::IoSlice::new(&me.head[me.done..]),
                        io::IoSlice::new(me.body),
                    ];
                    Pin::new(&mut *me.io).poll_write_vectored(cx, &bufs)
                } else {
                    Pin::new(&mut *me.io).poll_write(cx, &me.head[me.done..])
                }
            } else {
                Pin::new(&mut *me.io).poll_write(cx, &me.body[me.done - me.head.len()..])
            };
            match r {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    me.done += n;
                    me.until = None;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return me.wait(cx),
            }
        }
        if me.w.tls {
            match Pin::new(&mut *me.io).poll_flush(cx) {
                Poll::Ready(r) => return Poll::Ready(r),
                Poll::Pending => return me.wait(cx),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> Write<'_, S> {
    /// How many bytes have been handed to the transport so far.
    pub(crate) fn written(&self) -> usize {
        self.done
    }

    /// When the wait in progress gives up, if the write is waiting.
    pub(crate) fn deadline(&self) -> Option<tokio::time::Instant> {
        self.until
    }

    /// Carry on a wait that an earlier write of the same bytes began, so that splitting a
    /// write in two does not give a stalled peer more time.
    pub(crate) fn resume(mut self, until: Option<tokio::time::Instant>) -> Self {
        self.until = until;
        self
    }

    fn wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.w.pace.expired(cx, &mut self.until, self.w.stall) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Poll::Pending
    }
}

/// Whether a client waits for a word before it sends the body.
fn expects(h: &http::HeaderMap) -> bool {
    h.get(http::header::EXPECT)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

/// After an answer that came before the whole request did, read on for a while. Closing with
/// bytes unread makes the system throw away what the client has not read yet, the answer.
const UNREAD: Duration = Duration::from_secs(30);
/// The same for a client that sends nothing more and does not close either.
const UNREAD_IDLE: Duration = Duration::from_secs(5);

async fn read_out<S: FastIo>(io: &mut S) {
    use tokio::time::{Instant, timeout_at};
    let mut buf = vec![0; 16 * 1024];
    let end = Instant::now() + UNREAD;
    loop {
        let until = end.min(Instant::now() + UNREAD_IDLE);
        let r = timeout_at(until, tokio::io::AsyncReadExt::read(io, &mut buf)).await;
        if !matches!(r, Ok(Ok(1..))) || Instant::now() >= end {
            return;
        }
    }
}

/// Close the write side. A TLS close has a record to send, so it gets the same limit as
/// any other write: a client that stopped reading cannot hold the connection here.
pub async fn finish<S: FastIo>(io: &mut S, w: Wr<'_>) {
    let _ = w.pace.run(w.stall, io.shutdown()).await;
}

/// Serve requests until the connection ends or needs the full pipeline.
///
/// A connection spends most of its life waiting for the next request, and ten thousand of
/// them may be waiting at once. So what stays in the task while it waits is kept small:
/// the buffers belong to a burst, which takes them when bytes arrive and gives them back
/// when the connection has no more to do, and the proxy machinery is allocated per
/// request.
pub async fn serve<S: FastIo>(io: &mut S, cx: &ConnCx<'_>) -> Outcome {
    let mut ip = String::new();
    let mut first = true;
    loop {
        let idle = Idle {
            io,
            st: cx.st,
            fresh: first,
            lingering: false,
        };
        if idle.await.is_err() {
            return Outcome::Closed;
        }
        match burst(io, cx, &mut ip, first).await {
            // the burst set the idle deadline on its way out
            None => first = false,
            Some(out) => return out,
        }
    }
}

/// The buffers of one burst. They go back to the worker's pool when the burst ends,
/// however it ends.
struct Bufs {
    rbuf: BytesMut,
    wbuf: Vec<u8>,
    ureq: Vec<u8>,
    kept: Kept,
}

impl Drop for Bufs {
    fn drop(&mut self) {
        give_rbuf(std::mem::take(&mut self.rbuf));
        give_wbuf(std::mem::take(&mut self.wbuf));
        give_wbuf(std::mem::take(&mut self.ureq));
        give_wbuf(std::mem::take(&mut self.kept.text));
    }
}

/// Requests from the moment bytes arrive until the connection is idle again (None) or is
/// finished with the fast lane.
async fn burst<S: FastIo>(
    io: &mut S,
    cx: &ConnCx<'_>,
    ip: &mut String,
    first: bool,
) -> Option<Outcome> {
    let mut bufs = Bufs {
        rbuf: take_rbuf(),
        wbuf: take_wbuf(),
        ureq: take_wbuf(),
        kept: Kept::default(),
    };
    let Bufs {
        rbuf,
        wbuf,
        ureq,
        kept,
    } = &mut bufs;
    let mut partial = false;
    // whether the header deadline of the request being read is set: the first request's
    // was set when the connection was accepted
    let mut armed = first;
    // the write limits of the configuration the current request arrived under
    let mut w = cx.w;
    // nothing was read yet: the bytes that woke this burst are still in the socket
    let mut fresh = true;
    // for the idle deadline set when the burst ends
    let mut idle = Duration::ZERO;
    let mut now: Option<Instant> = None;
    loop {
        if rbuf.is_empty() || partial {
            if !wbuf.is_empty() {
                // a write is bounded by the write timeout alone, not by the deadline of
                // the request that was read before it
                cx.st.park();
                if write_all(io, w, wbuf).await.is_err() {
                    return Some(Outcome::Closed);
                }
                wbuf.clear();
                if partial {
                    // the request being read gets its header deadline back
                    let rt = cx.server.local_runtime();
                    cx.st.set(Instant::now() + rt.global.read_header_timeout);
                }
            }
            if rbuf.is_empty() && !fresh {
                // Idle between requests: give everything back and wait. The clock was
                // read a moment ago unless something had to wait in between.
                let now = match now {
                    Some(t) if !w.pace.take_waited() => t,
                    _ => Instant::now(),
                };
                cx.st.set(now + idle);
                return None;
            }
            fresh = false;
            match (ReadMore { io, buf: rbuf }).await {
                Ok(n) if n > 0 => {}
                _ => return Some(Outcome::Closed),
            }
            partial = false;
        }
        // The header deadline is set when a request turns out to be incomplete (below):
        // one that is whole when it arrives never needs it.
        let rt = cx.server.local_runtime();
        w.stall = rt.global.write_timeout;
        w.body_idle = rt.global.read_body_timeout;
        idle = rt.global.idle_timeout;
        now = None;
        let action = step(
            rbuf,
            &rt,
            cx,
            &mut Scratch {
                wbuf: &mut *wbuf,
                ureq: &mut *ureq,
                ip: &mut *ip,
                kept: &mut *kept,
                now: &mut now,
            },
        );
        match action {
            Action::Partial => {
                if rbuf.len() > MAX_HEAD {
                    // too long for this engine: the full pipeline decides
                    break;
                }
                if !armed {
                    // its first bytes came in with the request before it
                    cx.st.set(Instant::now() + rt.global.read_header_timeout);
                    armed = true;
                }
                partial = true;
            }
            Action::Decline => break,
            Action::Done { consumed, close } => {
                armed = false;
                rbuf.advance(consumed);
                if close {
                    cx.st.park();
                    if write_all(io, w, wbuf).await.is_ok() {
                        finish(io, w).await;
                    }
                    return Some(Outcome::Closed);
                }
                if wbuf.len() >= FLUSH_AT {
                    cx.st.park();
                    if write_all(io, w, wbuf).await.is_err() {
                        return Some(Outcome::Closed);
                    }
                    wbuf.clear();
                }
            }
            Action::Big {
                consumed,
                close,
                body,
            } => {
                armed = false;
                rbuf.advance(consumed);
                cx.st.park();
                let ok = write_pair(io, w, wbuf, &body).await.is_ok();
                wbuf.clear();
                if !ok {
                    return Some(Outcome::Closed);
                }
                if close {
                    finish(io, w).await;
                    return Some(Outcome::Closed);
                }
            }
            Action::Proxy {
                rp,
                client,
                gate,
                job,
                log: logger,
            } => {
                armed = false;
                rbuf.advance(job.head_len);
                cx.st.park();
                if !wbuf.is_empty() {
                    if write_all(io, w, wbuf).await.is_err() {
                        return Some(Outcome::Closed);
                    }
                    wbuf.clear();
                }
                let close = job.close;
                let with_body = job.body > 0;
                let started = job.started;
                let mut seen = crate::proxy::fast::Seen::default();
                // The proxy's state machine is several times the size of everything else
                // here. It gets its own allocation for the length of the request, so a
                // connection that is not being proxied right now does not carry it.
                let r = Box::pin(rp.fast_run(io, w, rbuf, ureq, wbuf, job, &mut seen)).await;
                gate.count(client, seen.status);
                if let Some(l) = logger
                    && seen.status != 0
                {
                    log(
                        l,
                        Line {
                            remote: cx.remote.ip(),
                            client,
                            method: kept.text(0),
                            host: kept.text(1),
                            uri: kept.text(2),
                            proto: "HTTP/1.1",
                            status: seen.status,
                            size: seen.size,
                            started,
                            user_agent: kept.get(3),
                            referer: kept.get(4),
                            upstream: seen.upstream.map(|i| rp.fast_upstream(i)),
                        },
                    );
                }
                match r {
                    // when the drain began meanwhile the client was not told, so it may
                    // send one more request
                    Ok(true) if !close => {}
                    Ok(_) => {
                        finish(io, w).await;
                        if with_body {
                            read_out(io).await;
                        }
                        return Some(Outcome::Closed);
                    }
                    // the client is gone or stopped reading: nothing more to send it
                    Err(()) => return Some(Outcome::Closed),
                }
                // The deadline stays parked: going idle sets the idle timeout, and a
                // request already in the buffer sets its own.
            }
        }
    }
    // The full pipeline takes over: it gets the bytes read so far, after the responses
    // already built have gone out.
    if !wbuf.is_empty() {
        cx.st.park();
        if write_all(io, w, wbuf).await.is_err() {
            return Some(Outcome::Closed);
        }
        wbuf.clear();
    }
    Some(Outcome::Handoff(std::mem::take(rbuf).freeze()))
}

/// Replays bytes the fast lane already read, then continues with the stream.
///
/// It also carries the write timeout onto the full pipeline: a write, flush or close that
/// makes no progress for `stall` fails, so a client that stopped reading is let go there
/// too. The timer is created the first time a write has to wait and then reused.
pub struct Rewind<S> {
    pre: Bytes,
    io: S,
    /// Where the write timeout in force is read from, so a reload reaches this connection.
    server: std::sync::Arc<crate::server::Server>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    waiting: bool,
    quiet: std::sync::Arc<crate::server::quiet::Quiet>,
    turn: Turn,
    /// How much of `PRI ` came so far, which HTTP/2 begins with. None: something else came.
    pri: Option<usize>,
    /// Requests that were answered when `turn` was set.
    seen: usize,
    turn_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// Our side is closed, and until when the rest is read, see [`UNREAD`].
    closed: Option<tokio::time::Instant>,
}

/// What an HTTP/1.1 connection of the full pipeline waits for while no request runs. hyper
/// has one limit for both and ends the wait for the next request with it.
#[derive(Clone, Copy)]
enum Turn {
    /// The first byte of the next request.
    Next,
    /// The rest of a head, since then. The clock is only read if there is a wait.
    Head(Option<Instant>),
    /// HTTP/2 has limits of its own.
    Free,
}

impl<S> Rewind<S> {
    pub fn new(
        pre: Bytes,
        io: S,
        server: std::sync::Arc<crate::server::Server>,
        quiet: std::sync::Arc<crate::server::quiet::Quiet>,
    ) -> Self {
        Rewind {
            pre,
            io,
            server,
            sleep: None,
            waiting: false,
            quiet,
            turn: Turn::Head(Some(Instant::now())),
            pri: Some(0),
            seen: 0,
            turn_sleep: None,
            closed: None,
        }
    }

    /// Something was read.
    fn got(&mut self, b: &[u8]) {
        if let Some(n) = self.pri {
            let left = &b"PRI "[n..];
            let some = left.len().min(b.len());
            self.pri = (left[..some] == b[..some]).then_some(n + some);
            if self.pri == Some(4) {
                self.pri = None;
                self.turn = Turn::Free;
                return;
            }
        }
        if let Turn::Next = self.turn {
            self.turn = Turn::Head(None);
        }
    }

    /// Nothing to read: whether a head has been incomplete for too long.
    fn late(&mut self, cx: &mut Context<'_>) -> bool {
        let Turn::Head(since) = self.turn else {
            return false;
        };
        let Some(n) = self.quiet.between() else {
            return false;
        };
        if n != self.seen {
            self.seen = n;
            self.turn = Turn::Next;
            return false;
        }
        let since = since.unwrap_or_else(Instant::now);
        self.turn = Turn::Head(Some(since));
        let limit = self.server.current.load().global.read_header_timeout;
        let due = tokio::time::Instant::from_std(since + limit);
        let s = self
            .turn_sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
        if s.deadline() != due {
            s.as_mut().reset(due);
        }
        s.as_mut().poll(cx).is_ready()
    }

    /// Account for the outcome of one write step: Pending past the limit becomes an error.
    fn bound<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if r.is_ready() {
            self.waiting = false;
            return r;
        }
        if !self.waiting {
            self.waiting = true;
            // the limit of the configuration current when the wait begins
            let stall = self.server.current.load().global.write_timeout;
            let at = tokio::time::Instant::now() + stall;
            match &mut self.sleep {
                Some(s) => s.as_mut().reset(at),
                None => self.sleep = Some(Box::pin(tokio::time::sleep_until(at))),
            }
        }
        match self.sleep.as_mut().map(|s| s.as_mut().poll(cx)) {
            Some(Poll::Ready(())) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            _ => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pre.is_empty() {
            let n = self.pre.len().min(buf.remaining());
            buf.put_slice(&self.pre[..n]);
            let b = self.pre.split_to(n);
            self.got(&b);
            return Poll::Ready(Ok(()));
        }
        let had = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        match &r {
            Poll::Ready(Ok(())) => self.got(&buf.filled()[had..]),
            Poll::Pending if self.late(cx) => {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            _ => {}
        }
        r
    }
}

impl<S: AsyncRead + Unpin> Rewind<S> {
    /// [`read_out`] for the full pipeline.
    fn poll_out(&mut self, cx: &mut Context<'_>, end: tokio::time::Instant) -> Poll<()> {
        use tokio::time::{Instant, sleep_until};
        let mut buf = [MaybeUninit::uninit(); 8 * 1024];
        let mut read = self.turn_sleep.is_none();
        loop {
            let mut b = tokio::io::ReadBuf::uninit(&mut buf);
            match Pin::new(&mut self.io).poll_read(cx, &mut b) {
                Poll::Ready(Ok(())) if !b.filled().is_empty() => read = true,
                Poll::Ready(_) => return Poll::Ready(()),
                Poll::Pending => break,
            }
        }
        let due = end.min(Instant::now() + UNREAD_IDLE);
        let s = self
            .turn_sleep
            .get_or_insert_with(|| Box::pin(sleep_until(due)));
        if read {
            s.as_mut().reset(due);
        }
        s.as_mut().poll(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        self.bound(cx, r)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.io).poll_flush(cx);
        self.bound(cx, r)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let end = match self.closed {
            Some(end) => end,
            None => {
                let r = Pin::new(&mut self.io).poll_shutdown(cx);
                std::task::ready!(self.bound(cx, r))?;
                if !self.quiet.had_body() {
                    return Poll::Ready(Ok(()));
                }
                self.turn_sleep = None;
                *self.closed.insert(tokio::time::Instant::now() + UNREAD)
            }
        };
        self.poll_out(cx, end).map(Ok)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.bound(cx, r)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

#[cfg(fuzzing)]
impl FastIo for tokio::io::DuplexStream {}

/// What the fast lane takes for a request must be framed the one way every parser agrees on.
#[cfg(fuzzing)]
pub fn fuzz_head(data: &[u8]) {
    let mut slots = [MaybeUninit::<httparse::Header>::uninit(); MAX_HEADERS];
    let Parsed::Head(h) = parse(data, &mut slots) else {
        return;
    };
    assert!(h.len <= data.len() && h.target.starts_with('/'));
    let count = |n: &str| {
        let same = |x: &&httparse::Header| x.name.eq_ignore_ascii_case(n);
        h.headers.iter().filter(same).count()
    };
    assert_eq!(count("host"), 1);
    assert_eq!(count("transfer-encoding"), 0);
    assert!(count("content-length") <= 1);
    assert!(count("content-length") == 1 || h.body == 0);
    for x in h.headers {
        assert!(!x.value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
    }
    // a request cut short is never taken for a whole one
    for cut in [h.len - 1, h.len / 2] {
        let mut slots = [MaybeUninit::<httparse::Header>::uninit(); MAX_HEADERS];
        assert!(!matches!(parse(&data[..cut], &mut slots), Parsed::Head(_)));
    }
}

/// Send `data` over one connection in pieces of `piece` bytes and collect the answer. None
/// when the engine did not let go of the connection.
#[cfg(fuzzing)]
pub async fn fuzz_conn(
    server: &Arc<Server>,
    key: SocketAddr,
    data: &[u8],
    piece: usize,
    h2: bool,
) -> Option<(Vec<u8>, Option<Bytes>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client, mut io) = tokio::io::duplex(1 << 16);
    let rt = server.local_runtime();
    let st = ConnState::new(Duration::from_secs(60));
    let pace = Pace::default();
    let cx = ConnCx {
        server,
        key,
        remote: SocketAddr::from(([127, 0, 0, 1], 9)),
        tls: h2,
        peer: None,
        w: Wr::new(h2, &rt.global, &pace),
        st: &st,
    };
    let engine = async move {
        if h2 {
            h2::serve(&mut io, cx, key).await;
            None
        } else {
            match serve(&mut io, &cx).await {
                Outcome::Handoff(b) => {
                    // with what the full pipeline would read next
                    let mut all = b.to_vec();
                    let _ = io.read_to_end(&mut all).await;
                    Some(all.into())
                }
                Outcome::Closed => None,
            }
        }
    };
    let (mut r, mut w) = tokio::io::split(client);
    let send = async {
        for p in data.chunks(piece.max(1)) {
            if w.write_all(p).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = w.shutdown().await;
    };
    let mut got = Vec::new();
    let all = async { tokio::join!(engine, send, r.read_to_end(&mut got)).0 };
    let left = tokio::time::timeout(Duration::from_secs(8), all)
        .await
        .ok()?;
    Some((got, left))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(buf: &[u8]) -> Option<(String, String, u64, bool)> {
        let mut slots = [MaybeUninit::<httparse::Header>::uninit(); MAX_HEADERS];
        match parse(buf, &mut slots) {
            Parsed::Head(h) => Some((h.method.into(), h.target.into(), h.body, h.close)),
            _ => None,
        }
    }

    #[test]
    fn accepts_plain_requests() {
        let h = head(b"GET /a?b=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        assert_eq!(h, ("GET".into(), "/a?b=1".into(), 0, true));
        let h = head(b"POST / HTTP/1.1\r\nhost: x\r\nContent-Length: 12\r\n\r\n").unwrap();
        assert_eq!(h.2, 12);
    }

    #[test]
    fn declines_ambiguous_framing() {
        for bad in [
            &b"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1, 1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.0\r\nHost: x\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: x-secret\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ] {
            assert!(head(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    /// Damage `seed` in a few random places: flip, insert, drop, repeat or cut.
    fn mutate(rng: &mut fastrand::Rng, seed: &[u8]) -> Vec<u8> {
        let mut b = seed.to_vec();
        for _ in 0..rng.usize(1..6) {
            if b.is_empty() {
                b.push(rng.u8(..));
                continue;
            }
            let at = rng.usize(..b.len());
            match rng.u8(..6) {
                0 => b[at] = rng.u8(..),
                1 => b.insert(at, *rng.choice(b"\r\n :,;\0\t0aZ\xff").unwrap()),
                2 => {
                    b.remove(at);
                }
                3 => {
                    let end = (at + rng.usize(1..12)).min(b.len());
                    let part = b[at..end].to_vec();
                    b.splice(at..at, part);
                }
                4 => b.truncate(at),
                _ => b[at] ^= 1 << rng.u8(..8),
            }
        }
        b
    }

    /// Damaged and random requests never panic the parser, and whatever it accepts is
    /// consistent: the head ends inside the buffer, and a request the fast lane takes has
    /// exactly one way to be framed.
    #[test]
    fn fuzz_request_parser() {
        let seeds: [&[u8]; 5] = [
            b"GET /a/b?c=d HTTP/1.1\r\nHost: example.test\r\nUser-Agent: x\r\nAccept-Encoding: gzip, br\r\nIf-None-Match: \"abc\"\r\n\r\n",
            b"POST /api HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello world",
            b"HEAD / HTTP/1.1\r\nhost: h:8080\r\nconnection: close\r\nrange: bytes=0-1\r\n\r\n",
            b"PUT /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
        ];
        let mut rng = fastrand::Rng::with_seed(0x6e67696e72);
        for round in 0..60_000 {
            let buf = if round % 10 == 0 {
                (0..rng.usize(..200)).map(|_| rng.u8(..)).collect()
            } else {
                mutate(&mut rng, seeds[round % seeds.len()])
            };
            let mut slots = [MaybeUninit::<httparse::Header>::uninit(); MAX_HEADERS];
            if let Parsed::Head(h) = parse(&buf, &mut slots) {
                assert!(h.len <= buf.len());
                assert!(h.target.starts_with('/'));
                let lower = String::from_utf8_lossy(&buf[..h.len]).to_ascii_lowercase();
                assert!(!lower.contains("\ntransfer-encoding:"), "{lower:?}");
                assert!(lower.matches("\ncontent-length:").count() <= 1, "{lower:?}");
                assert!(lower.matches("\nhost:").count() <= 1, "{lower:?}");
                assert!(!h.target.bytes().any(|b| b <= b' ' || b == 0x7f));
            }
        }
    }
}
