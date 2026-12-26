//! Reverse proxying on the fast lane. The upstream request is serialized into one buffer
//! straight from the parsed client head, the upstream response head is parsed in place and
//! re-emitted, and bodies are relayed through one reusable buffer per connection. Upstream
//! connections are raw sockets kept per worker.
//!
//! Framing is never guessed: one Content-Length or `chunked`, nothing else. Anything
//! ambiguous from the upstream is answered with 502 instead of being forwarded.

use super::upstream::Upstream;
use super::{ReverseProxy, status_matches};
use crate::fast::{FastIo, Head, Pace, push_date, push_error, write_all};
use bytes::{Buf, BytesMut};
use http::StatusCode;
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) mod relay;

const MAX_RESP_HEAD: usize = 64 * 1024;
const MAX_RESP_HEADERS: usize = 256;
const RELAY_CHUNK: usize = 64 * 1024;

/// The request being proxied, reduced to what the relay needs.
pub struct Job<'a> {
    /// When the request was taken up. Read once and used for everything that needs to
    /// know the time at the start.
    pub started: Instant,
    pub stats: &'a crate::metrics::SiteStats,
    /// Fixed response fields from `header` directives.
    pub extra: &'a crate::fast::Extra,
    pub server_header: bool,
    pub head_len: usize,
    pub body: u64,
    pub close: bool,
    pub head_only: bool,
    /// Safe to send again when it is unclear whether the upstream acted on it.
    pub idempotent: bool,
}

/// What the access log needs to know about a proxied request. Status 0: nothing was sent.
#[derive(Default)]
pub struct Seen {
    pub status: u16,
    pub size: Option<u64>,
    /// Index of the upstream that answered.
    pub upstream: Option<usize>,
}

/// The upstreams that a request did not get an answer from.
#[derive(Default)]
struct Tried {
    now: Vec<usize>,
    count: usize,
}

/// Interim (1xx) responses forwarded for one request.
const MAX_INTERIM: usize = 8;

/// Run `f` up to an optional deadline. None when the deadline passed.
async fn within<F: Future>(deadline: Option<tokio::time::Instant>, f: F) -> Option<F::Output> {
    match deadline {
        Some(at) => tokio::time::timeout_at(at, f).await.ok(),
        None => Some(f.await),
    }
}

const TIMED_OUT: Fail = Fail::Upstream {
    connect: false,
    status: 504,
};

struct UpConn {
    stream: TcpStream,
    buf: BytesMut,
    /// When it went idle, and for how long it may be used from then on.
    since: Instant,
    keep_for: Duration,
    /// For requests that come over HTTP/2 and HTTP/3: every one is a task of its own, and
    /// would otherwise set up a timer of its own.
    pace: Pace,
    /// Whether it is with the worker it should be with, see `better_place`.
    #[cfg(target_os = "linux")]
    placed: bool,
}

impl UpConn {
    fn usable(&self, now: Instant) -> bool {
        // An idle upstream has nothing to say. Readable means it closed (or sent junk).
        // The runtime tracks readiness, so this costs a syscall only in that case.
        now.duration_since(self.since) < self.keep_for
            && matches!(self.stream.try_read(&mut [0u8; 1]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }
}

struct HostPool {
    host: Arc<str>,
    idle: Vec<UpConn>,
}

thread_local! {
    static POOL: RefCell<Vec<HostPool>> = const { RefCell::new(Vec::new()) };
}

/// `now` is the caller's reading of the clock: one per request is enough.
/// The pool is shared: `idle_timeout` is that of the proxy that asks.
fn pool_take(host: &Arc<str>, now: Instant, idle_timeout: Duration) -> Option<UpConn> {
    POOL.with(|p| {
        let mut p = p.borrow_mut();
        let hp = p
            .iter_mut()
            .find(|h| Arc::ptr_eq(&h.host, host) || h.host == *host)?;
        while let Some(c) = hp.idle.pop() {
            if now.duration_since(c.since) < idle_timeout && c.usable(now) {
                return Some(c);
            }
        }
        None
    })
}

/// Close what nobody will use again. True if nothing is left.
pub(super) fn sweep(now: Instant) -> bool {
    POOL.with(|p| {
        let mut p = p.borrow_mut();
        p.retain_mut(|h| {
            h.idle.retain(|c| c.usable(now));
            !h.idle.is_empty()
        });
        p.is_empty()
    })
}

/// Connections that stay with the worker that opened them, wherever their packets arrive.
/// A site with little traffic keeps its few connections in place this way.
#[cfg(target_os = "linux")]
const SETTLED: usize = 4;

/// How many more connections a worker may give away than it got. If the network card
/// delivers everything to one CPU, the others would open connections only to lose them.
#[cfg(target_os = "linux")]
const GIVEN: i64 = 32;

#[cfg(target_os = "linux")]
thread_local! {
    /// Connections given to other workers, less those that came from them.
    static BALANCE: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// After its first response: the worker that a connection had better belong to, because its
/// packets arrive on that worker's CPU. Then a request wakes up one CPU less.
#[cfg(target_os = "linux")]
fn better_place(host: &Arc<str>, c: &mut UpConn) -> Option<&'static tokio::runtime::Handle> {
    let idle = POOL.with(|p| {
        let p = p.borrow();
        let h = p.iter().find(|h| h.host == *host);
        h.map_or(0, |h| h.idle.len())
    });
    if idle < SETTLED || BALANCE.get() >= GIVEN {
        return None;
    }
    c.placed = true;
    // on this machine packets arrive wherever the app happens to run
    if c.stream.peer_addr().ok()?.ip().to_canonical()
        == c.stream.local_addr().ok()?.ip().to_canonical()
    {
        return None;
    }
    crate::server::workers::receiving(&c.stream)
}

#[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
fn pool_put(host: &Arc<str>, mut c: UpConn, max_idle: usize) {
    if max_idle == 0 || c.keep_for.is_zero() {
        return;
    }
    #[cfg(target_os = "linux")]
    if !c.placed
        && let Some(w) = better_place(host, &mut c)
    {
        BALANCE.set(BALANCE.get() + 1);
        let host = host.clone();
        w.spawn(async move {
            BALANCE.set(BALANCE.get() - 1);
            // a socket and a timer are registered with the event loop of one worker
            if let Ok(s) = c.stream.into_std()
                && let Ok(stream) = TcpStream::from_std(s)
            {
                let pace = Pace::default();
                pool_put(&host, UpConn { stream, pace, ..c }, max_idle);
            }
        });
        return;
    }
    super::h1pool::keep_swept();
    POOL.with(|p| {
        let mut p = p.borrow_mut();
        let i = match p
            .iter()
            .position(|h| Arc::ptr_eq(&h.host, host) || h.host == *host)
        {
            Some(i) => i,
            None => {
                p.push(HostPool {
                    host: host.clone(),
                    idle: Vec::new(),
                });
                p.len() - 1
            }
        };
        if p[i].idle.len() < max_idle {
            p[i].idle.push(c);
        }
    });
}

enum Fail {
    /// The client side broke or already received part of a response: close it.
    Client,
    /// Nothing was sent to the client yet.
    Upstream { connect: bool, status: u16 },
    /// The upstream failed in the middle of a response the client already has the start
    /// of. The client is closed, and the failure counts against the upstream.
    Late,
}

const fn upstream_err() -> Fail {
    Fail::Upstream {
        connect: false,
        status: 502,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Framing {
    None,
    Len(u64),
    Chunked,
    UntilClose,
}

struct RespHead {
    len: usize,
    status: u16,
    framing: Framing,
    keep: bool,
    /// The Content-Length sent to the client, if one was.
    length: Option<u64>,
    /// Seconds from the upstream's `Keep-Alive: timeout=`.
    keep_for: Option<u32>,
}

enum RespParse {
    Partial,
    Bad,
    Head(RespHead),
}

fn eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Hop-by-hop fields a proxy must not forward (RFC 9110 section 7.6.1).
fn hop(name: &str) -> bool {
    match name.len() {
        2 => eq(name, "te"),
        7 => eq(name, "upgrade"),
        10 => eq(name, "connection") || eq(name, "keep-alive"),
        16 => eq(name, "proxy-connection"),
        17 => eq(name, "transfer-encoding"),
        18 => eq(name, "proxy-authenticate"),
        19 => eq(name, "proxy-authorization"),
        _ => false,
    }
}

/// Whether `buf` holds nothing but interim (1xx) responses, the last one perhaps in part.
fn only_interim(mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        if buf.len() > MAX_RESP_HEAD {
            return false;
        }
        let mut slots = [httparse::EMPTY_HEADER; MAX_RESP_HEADERS];
        let mut r = httparse::Response::new(&mut slots);
        match r.parse(buf) {
            Ok(httparse::Status::Complete(n)) if r.code.is_some_and(|c| c < 200) => {
                buf = &buf[n..];
            }
            Ok(httparse::Status::Partial) => return r.code.is_none_or(|c| c < 200),
            _ => return false,
        }
    }
    true
}

/// How much a client may send ahead while its request is being answered.
const AHEAD: usize = 64 * 1024;

#[derive(Debug)]
struct ClientGone;

impl std::fmt::Display for ClientGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client left")
    }
}

impl std::error::Error for ClientGone {}

fn client_gone(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<ClientGone>())
}

/// Read from the upstream while watching the client. Without that, a request nobody waits
/// for any more would hold its connections until the upstream answers or times out. What
/// the client sends meanwhile is its next request and stays in `ahead`.
async fn upstream_read<S: FastIo>(
    io: &mut S,
    ahead: &mut BytesMut,
    up: &mut TcpStream,
    buf: &mut BytesMut,
) -> std::io::Result<usize> {
    loop {
        tokio::select! {
            biased;
            r = up.read_buf(buf) => return r,
            r = async {
                ahead.reserve(1024);
                io.read_buf(ahead).await
            }, if ahead.len() < AHEAD => {
                if !matches!(r, Ok(n) if n > 0) {
                    return Err(std::io::Error::other(ClientGone));
                }
            }
        }
    }
}

/// Write some of a request body, unless the upstream answers first: None.
async fn push(conn: &mut UpConn, data: &[u8]) -> std::io::Result<Option<usize>> {
    use std::io::ErrorKind::{UnexpectedEof, WouldBlock, WriteZero};
    loop {
        match conn.stream.try_write(data) {
            Ok(0) => return Err(WriteZero.into()),
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == WouldBlock => {}
            Err(e) => return Err(e),
        }
        let either = tokio::io::Interest::READABLE | tokio::io::Interest::WRITABLE;
        if !conn.stream.ready(either).await?.is_readable() {
            continue;
        }
        match conn.stream.try_read_buf(&mut conn.buf) {
            Ok(0) => return Err(UnexpectedEof.into()),
            Ok(_) if only_interim(&conn.buf) => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

fn push_int(out: &mut Vec<u8>, mut n: u64) {
    let mut b = [0u8; 20];
    let mut at = b.len();
    loop {
        at -= 1;
        b[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&b[at..]);
}

/// How a response head is written for one version of HTTP.
pub(crate) trait Form {
    fn status(out: &mut Vec<u8>, status: u16, reason: &str);
    fn field(out: &mut Vec<u8>, name: &str, value: &[u8]);
    fn length(out: &mut Vec<u8>, n: u64);
    fn server(out: &mut Vec<u8>);
    fn date(out: &mut Vec<u8>);
    fn extra(out: &mut Vec<u8>, extra: &crate::fast::Extra);
    /// What only HTTP/1 has a field for.
    fn chunked(_: &mut Vec<u8>) {}
    fn close(_: &mut Vec<u8>) {}
    fn end(_: &mut Vec<u8>) {}
}

struct H1;

impl Form for H1 {
    fn status(out: &mut Vec<u8>, status: u16, reason: &str) {
        out.extend_from_slice(b"HTTP/1.1 ");
        let mut code = [0u8; 3];
        code[0] = b'0' + (status / 100) as u8;
        code[1] = b'0' + (status / 10 % 10) as u8;
        code[2] = b'0' + (status % 10) as u8;
        out.extend_from_slice(&code);
        out.push(b' ');
        out.extend_from_slice(reason.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    fn length(out: &mut Vec<u8>, n: u64) {
        out.extend_from_slice(b"Content-Length: ");
        push_int(out, n);
        out.extend_from_slice(b"\r\n");
    }
    fn server(out: &mut Vec<u8>) {
        out.extend_from_slice(b"Server: nginr\r\n");
    }
    fn date(out: &mut Vec<u8>) {
        push_date(out);
    }
    fn extra(out: &mut Vec<u8>, extra: &crate::fast::Extra) {
        out.extend_from_slice(&extra.h1);
    }
    fn chunked(out: &mut Vec<u8>) {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    fn close(out: &mut Vec<u8>) {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    fn end(out: &mut Vec<u8>) {
        out.extend_from_slice(b"\r\n");
    }
}

/// Parse an upstream response head and write the client's version of it into `out`.
fn response_head<F: Form>(
    buf: &[u8],
    out: &mut Vec<u8>,
    head_only: bool,
    server_header: bool,
    client_close: bool,
    extra: &crate::fast::Extra,
) -> RespParse {
    let mut slots = [std::mem::MaybeUninit::<httparse::Header>::uninit(); MAX_RESP_HEADERS];
    let mut resp = httparse::Response::new(&mut []);
    let parser = httparse::ParserConfig::default();
    let len = match parser.parse_response_with_uninit_headers(&mut resp, buf, &mut slots) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return RespParse::Partial,
        Err(_) => return RespParse::Bad,
    };
    let (Some(status), Some(version)) = (resp.code, resp.version) else {
        return RespParse::Bad;
    };
    if !(100..=999).contains(&status) || status == 101 {
        return RespParse::Bad;
    }
    // Fields the response's Connection header names are hop-by-hop too.
    let mut nominated: [&[u8]; 8] = [b""; 8];
    let mut nn = 0;
    for h in resp.headers.iter().filter(|h| eq(h.name, "connection")) {
        for tok in h.value.split(|b| *b == b',') {
            let tok = tok.trim_ascii();
            if tok.is_empty()
                || tok.eq_ignore_ascii_case(b"close")
                || tok.eq_ignore_ascii_case(b"keep-alive")
            {
                continue;
            }
            // dropping a framing field on the upstream's say-so is never safe
            if tok.eq_ignore_ascii_case(b"content-length")
                || tok.eq_ignore_ascii_case(b"transfer-encoding")
                || nn == nominated.len()
            {
                return RespParse::Bad;
            }
            nominated[nn] = tok;
            nn += 1;
        }
    }
    let nominated = &nominated[..nn];
    let start = out.len();
    F::status(out, status, resp.reason.unwrap_or(""));

    let mut keep = version == 1;
    let mut chunked = false;
    let mut length: Option<u64> = None;
    let mut seen_server = false;
    let mut seen_date = false;
    let mut keep_for: Option<u32> = None;
    for h in resp.headers.iter() {
        let n = h.name;
        if hop(n) {
            if eq(n, "connection") {
                for tok in h.value.split(|b| *b == b',') {
                    let tok = tok.trim_ascii();
                    if tok.eq_ignore_ascii_case(b"close") {
                        keep = false;
                    } else if tok.eq_ignore_ascii_case(b"keep-alive") {
                        keep = true;
                    }
                }
            } else if eq(n, "keep-alive") {
                keep_for = h
                    .value
                    .split(|b| *b == b',')
                    .filter_map(|p| p.trim_ascii().strip_prefix(b"timeout="))
                    .find_map(|v| std::str::from_utf8(v).ok()?.trim().parse().ok());
            } else if eq(n, "transfer-encoding") {
                if chunked || !h.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                    out.truncate(start);
                    return RespParse::Bad;
                }
                chunked = true;
            }
            continue;
        }
        if nominated
            .iter()
            .any(|t| t.eq_ignore_ascii_case(n.as_bytes()))
        {
            continue;
        }
        // a `header` directive that sets this field replaces the upstream's
        if extra.strip.iter().any(|s| eq(n, s)) {
            continue;
        }
        if eq(n, "content-length") {
            let v = h.value.trim_ascii();
            if v.is_empty() || v.len() > 18 || !v.iter().all(u8::is_ascii_digit) {
                out.truncate(start);
                return RespParse::Bad;
            }
            let n = v.iter().fold(0u64, |a, b| a * 10 + (b - b'0') as u64);
            if length.is_some_and(|l| l != n) {
                out.truncate(start);
                return RespParse::Bad;
            }
            length = Some(n);
            continue;
        }
        match n.len() {
            4 if eq(n, "date") => seen_date = true,
            6 if eq(n, "server") => seen_server = true,
            _ => {}
        }
        F::field(out, n, h.value);
    }
    if status < 200 {
        // interim response: forwarded as is, the real one follows
        F::end(out);
        return RespParse::Head(RespHead {
            len,
            status,
            framing: Framing::None,
            keep: true,
            length: None,
            keep_for: None,
        });
    }
    let bodyless = head_only || status == 204 || status == 304;
    let framing = if chunked {
        // Transfer-Encoding wins and a Content-Length next to it is dropped (RFC 9112 6.3)
        if status != 204 {
            F::chunked(out);
        }
        if bodyless {
            Framing::None
        } else {
            Framing::Chunked
        }
    } else if let Some(n) = length {
        if status != 204 {
            F::length(out, n);
        }
        if bodyless {
            Framing::None
        } else {
            Framing::Len(n)
        }
    } else if bodyless {
        Framing::None
    } else {
        Framing::UntilClose
    };
    if server_header && !seen_server {
        F::server(out);
    }
    if !seen_date {
        F::date(out);
    }
    F::extra(out, extra);
    if client_close || framing == Framing::UntilClose {
        F::close(out);
    }
    F::end(out);
    RespParse::Head(RespHead {
        len,
        status,
        framing,
        keep: keep && framing != Framing::UntilClose,
        length: if chunked { None } else { length },
        keep_for,
    })
}

/// Follows a chunked body without decoding it, to know where it ends.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Chunk {
    Size,
    Ext,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    Trailer,
    TrailerLine,
    TrailerLf,
    EndLf,
    Done,
}

struct Chunked {
    st: Chunk,
    size: u64,
    digits: u8,
}

impl Chunked {
    fn new() -> Self {
        Chunked {
            st: Chunk::Size,
            size: 0,
            digits: 0,
        }
    }

    /// Consume bytes of the body. Returns how many belong to it. Err on bad framing.
    fn feed(&mut self, b: &[u8]) -> Result<usize, ()> {
        self.walk(b, |_, _| {})
    }

    /// Like `feed`. `f` gets every piece of the content, and with `true` the trailers.
    #[inline(always)]
    fn walk(&mut self, b: &[u8], mut f: impl FnMut(bool, &[u8])) -> Result<usize, ()> {
        let mut i = 0;
        while i < b.len() && self.st != Chunk::Done {
            let c = b[i];
            match self.st {
                Chunk::Size => match c {
                    b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                        if self.digits >= 15 {
                            return Err(());
                        }
                        self.digits += 1;
                        self.size = self.size * 16 + (c as char).to_digit(16).unwrap_or(0) as u64;
                    }
                    b';' | b' ' | b'\t' if self.digits > 0 => self.st = Chunk::Ext,
                    b'\r' if self.digits > 0 => self.st = Chunk::SizeLf,
                    _ => return Err(()),
                },
                Chunk::Ext => match c {
                    b'\r' => self.st = Chunk::SizeLf,
                    b'\n' => return Err(()),
                    _ => {}
                },
                Chunk::SizeLf => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = if self.size == 0 {
                        Chunk::Trailer
                    } else {
                        Chunk::Data
                    };
                }
                Chunk::Data => {
                    let take = (self.size).min((b.len() - i) as u64);
                    f(false, &b[i..i + take as usize]);
                    self.size -= take;
                    i += take as usize;
                    if self.size == 0 {
                        self.st = Chunk::DataCr;
                    }
                    continue;
                }
                Chunk::DataCr => {
                    if c != b'\r' {
                        return Err(());
                    }
                    self.st = Chunk::DataLf;
                }
                Chunk::DataLf => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = Chunk::Size;
                    self.digits = 0;
                }
                Chunk::Trailer => {
                    self.st = match c {
                        b'\r' => Chunk::EndLf,
                        // a bare LF ends the trailers for some parsers and not for others
                        b'\n' => return Err(()),
                        _ => {
                            f(true, &b[i..=i]);
                            Chunk::TrailerLine
                        }
                    };
                }
                Chunk::TrailerLine => match c {
                    b'\r' => self.st = Chunk::TrailerLf,
                    b'\n' => return Err(()),
                    _ => f(true, &b[i..=i]),
                },
                Chunk::TrailerLf => {
                    if c != b'\n' {
                        return Err(());
                    }
                    f(true, b"\r\n");
                    self.st = Chunk::Trailer;
                }
                Chunk::EndLf => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = Chunk::Done;
                }
                Chunk::Done => {}
            }
            i += 1;
        }
        Ok(i)
    }

    fn done(&self) -> bool {
        self.st == Chunk::Done
    }
}

impl ReverseProxy {
    /// Whether this proxy's configuration needs nothing the fast lane lacks.
    /// The address of upstream `i`, as the access log names it.
    pub fn fast_upstream(&self, i: usize) -> &str {
        &self.ups[i].hostport
    }

    pub fn fast_ok(&self) -> bool {
        self.header_up.is_empty()
            && self.header_down.is_empty()
            && !self.needs_request
            && self.retry_on.is_empty()
            && self.backoff.is_zero()
            && self.hold == 0
            && self.total.is_none()
            && self.write_idle.is_none()
            && !self.h2c
            && !self.ups.is_empty()
            && self
                .ups
                .iter()
                .all(|u| u.scheme == super::Scheme::Http && !u.is_unix())
    }

    /// Serialize the upstream request head for `h` into `out`. False: decline.
    pub fn fast_build(
        &self,
        h: &Head,
        out: &mut Vec<u8>,
        remote: IpAddr,
        remote_str: &str,
        tls: bool,
    ) -> bool {
        let fields = h.headers.iter().map(|h| (h.name, h.value));
        self.request_head(
            (h.method, h.target, h.host),
            fields,
            out,
            remote,
            remote_str,
            tls,
        )
    }

    /// The same for a request that is a method, a target, a host and a list of fields.
    #[inline(always)]
    pub(crate) fn request_head<'h>(
        &self,
        (method, target, host): (&str, &str, &[u8]),
        fields: impl Iterator<Item = (&'h str, &'h [u8])>,
        out: &mut Vec<u8>,
        remote: IpAddr,
        remote_str: &str,
        tls: bool,
    ) -> bool {
        out.extend_from_slice(method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(target.as_bytes());
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let mut xff: Option<&[u8]> = None;
        let mut xfp: Option<&[u8]> = None;
        let mut xfh: Option<&[u8]> = None;
        for (n, value) in fields {
            if hop(n) {
                if eq(n, "te") && value.eq_ignore_ascii_case(b"trailers") {
                    out.extend_from_slice(b"TE: trailers\r\n");
                }
                continue;
            }
            // its connection must not be shared afterwards: the full pipeline sees to that
            if eq(n, "authorization") && super::binds_connection(value) {
                return false;
            }
            if n.len() >= 15 && n.as_bytes()[..12].eq_ignore_ascii_case(b"x-forwarded-") {
                if eq(n, "x-forwarded-for") {
                    if xff.is_some() {
                        return false;
                    }
                    xff = Some(value);
                    continue;
                } else if eq(n, "x-forwarded-proto") {
                    xfp = Some(value);
                    continue;
                } else if eq(n, "x-forwarded-host") {
                    xfh = Some(value);
                    continue;
                }
            }
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        // X-Forwarded-*: incoming values count only when they come from a trusted proxy
        let trusted = !self.trusted.is_empty() && self.trusted.iter().any(|c| c.contains(remote));
        out.extend_from_slice(b"X-Forwarded-For: ");
        if trusted && let Some(prev) = xff {
            out.extend_from_slice(prev);
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(remote_str.as_bytes());
        out.extend_from_slice(b"\r\nX-Forwarded-Proto: ");
        match (trusted, xfp) {
            (true, Some(p)) => out.extend_from_slice(p),
            _ => out.extend_from_slice(if tls { b"https" } else { b"http" }),
        }
        out.extend_from_slice(b"\r\nX-Forwarded-Host: ");
        match (trusted, xfh) {
            (true, Some(fh)) => out.extend_from_slice(fh),
            _ => out.extend_from_slice(host),
        }
        out.extend_from_slice(b"\r\n\r\n");
        true
    }

    /// Proxy one request. `rbuf` starts at the request body, `ureq` holds the serialized
    /// upstream head. Ok(keep_alive) once a response went out, Err to drop the client.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fast_run<S: FastIo>(
        &self,
        io: &mut S,
        w: crate::fast::Wr<'_>,
        rbuf: &mut BytesMut,
        ureq: &mut Vec<u8>,
        wbuf: &mut Vec<u8>,
        job: Job<'_>,
        seen: &mut Seen,
    ) -> Result<bool, ()> {
        let started = job.started;
        // a body that is already here travels with the head, in the same write
        let inline = (job.body.min(rbuf.len() as u64)) as usize;
        if inline > 0 {
            ureq.extend_from_slice(&rbuf[..inline]);
            rbuf.advance(inline);
        }
        let rest = job.body - inline as u64;
        let replayable = rest == 0;
        let mut tried = Tried::default();
        loop {
            let Some(idx) = self.policy.pick(&self.ups, &tried.now, |_| String::new()) else {
                return self.fast_fail(io, w, wbuf, 503, &job, seen, started).await;
            };
            let up = &self.ups[idx];
            let st = &up.state;
            let busy = super::upstream::BusyRef::new(st);
            st.requests.inc();
            crate::metrics::UPSTREAM_REQUESTS.inc();
            let r = self
                .attempt(
                    io,
                    w,
                    rbuf,
                    ureq,
                    wbuf,
                    &job,
                    rest,
                    up,
                    seen,
                    tried.count == 0,
                )
                .await;
            drop(busy);
            if self.learns && matches!(r, Err(Fail::Late | Fail::Upstream { .. })) {
                st.learned.failed();
            }
            match r {
                Ok((keep, status, done)) => {
                    seen.upstream = Some(idx);
                    let took = done.duration_since(started);
                    // shown by the admin API only: a sample is enough, and writing a
                    // shared value on every request costs every worker a cache miss
                    if fastrand::u8(..) < 4 {
                        st.last_latency_us
                            .store(took.as_micros() as u64, Ordering::Relaxed);
                    }
                    if !self.unhealthy_status.is_empty()
                        && let Ok(s) = StatusCode::from_u16(status)
                        && self.unhealthy_status.iter().any(|p| status_matches(p, s))
                    {
                        st.record_failure(self.max_fails, self.fail_duration);
                    }
                    job.stats.observe(status, took.as_secs_f64());
                    return Ok(keep);
                }
                Err(Fail::Client) => {
                    // a response that had started is still counted and logged
                    if seen.status != 0 {
                        seen.upstream = Some(idx);
                        job.stats
                            .observe(seen.status, started.elapsed().as_secs_f64());
                    }
                    return Err(());
                }
                Err(Fail::Late) => {
                    seen.upstream = Some(idx);
                    st.record_failure(self.max_fails, self.fail_duration);
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    tracing::warn!(upstream = %up.hostport, "upstream failed mid response");
                    job.stats
                        .observe(seen.status, started.elapsed().as_secs_f64());
                    return Err(());
                }
                Err(Fail::Upstream { connect, status }) => {
                    seen.upstream = Some(idx);
                    let again = connect || replayable && job.idempotent && status == 502;
                    if self.try_next(idx, status, again, &mut tried, started).await {
                        continue;
                    }
                    return self
                        .fast_fail(io, w, wbuf, status, &job, seen, started)
                        .await;
                }
            }
        }
    }

    /// Upstream `idx` failed with `status`. True if another one should be tried: `again` says
    /// whether that is safe, and the time to wait for it has passed.
    async fn try_next(
        &self,
        idx: usize,
        status: u16,
        again: bool,
        tried: &mut Tried,
        started: Instant,
    ) -> bool {
        let up = &self.ups[idx];
        up.state.record_failure(self.max_fails, self.fail_duration);
        crate::metrics::UPSTREAM_ERRORS.inc();
        tracing::warn!(upstream = %up.hostport, "proxy error ({status})");
        tried.now.push(idx);
        tried.count += 1;
        // not reached, or gone without a word: another one may answer
        // (nothing of the body is read from the client before there is a connection)
        let retry = again
            && (tried.count <= self.retries
                || (!self.try_duration.is_zero() && started.elapsed() < self.try_duration));
        if retry && tried.now.len() >= self.ups.len() {
            tried.now.clear();
            tokio::time::sleep(self.pause(tried.count, started)).await;
        }
        retry
    }

    #[allow(clippy::too_many_arguments)]
    async fn fast_fail<S: FastIo>(
        &self,
        io: &mut S,
        w: crate::fast::Wr<'_>,
        wbuf: &mut Vec<u8>,
        status: u16,
        job: &Job<'_>,
        seen: &mut Seen,
        started: Instant,
    ) -> Result<bool, ()> {
        wbuf.clear();
        // an unread request body would be taken for the next request: close instead
        let close = job.close || job.body > 0;
        push_error(wbuf, status, job.server_header, close, &job.extra.h1);
        let r = write_all(io, w, wbuf).await;
        if r.is_ok() {
            seen.status = status;
            seen.size = Some(0);
        }
        wbuf.clear();
        job.stats.observe(status, started.elapsed().as_secs_f64());
        match r {
            Ok(()) => Ok(!close),
            Err(_) => Err(()),
        }
    }

    async fn dial(&self, up: &Upstream) -> Result<UpConn, Fail> {
        match super::dial::tcp(&up.hostport, self.tcfg.dial_timeout).await {
            Ok(stream) => Ok(UpConn {
                stream,
                buf: BytesMut::with_capacity(8 * 1024),
                since: Instant::now(),
                keep_for: Duration::ZERO,
                pace: Pace::default(),
                #[cfg(target_os = "linux")]
                placed: false,
            }),
            _ => Err(Fail::Upstream {
                connect: true,
                status: 502,
            }),
        }
    }

    /// One try against one upstream. Ok((keep client alive, status)).
    #[allow(clippy::too_many_arguments)]
    async fn attempt<S: FastIo>(
        &self,
        io: &mut S,
        w: crate::fast::Wr<'_>,
        rbuf: &mut BytesMut,
        ureq: &[u8],
        wbuf: &mut Vec<u8>,
        job: &Job<'_>,
        rest: u64,
        up: &Upstream,
        seen: &mut Seen,
        first: bool,
    ) -> Result<(bool, u16, Instant), Fail> {
        // One deadline covers connecting, sending the request and reading the response
        // head, as it does on the full pipeline. It starts again when the last of a request
        // body has left: how long a client takes to send that is not up to the upstream.
        let mut deadline = self
            .resp_header_timeout
            .map(|t| tokio::time::Instant::now() + t);
        // How old an idle connection is must be judged now. The reading taken when the
        // request arrived will do unless something has waited since (an earlier try, a
        // write to a slow client).
        let checkout = if first && !w.pace.waited() {
            job.started
        } else {
            Instant::now()
        };
        let (mut conn, mut reused) = match pool_take(&up.hostport, checkout, self.tcfg.idle_timeout)
        {
            Some(c) => (c, true),
            None => (
                within(deadline, self.dial(up)).await.ok_or(TIMED_OUT)??,
                false,
            ),
        };
        // the client stopped sending its body because the upstream answered early
        let mut early = false;
        // An idle connection may have been closed by the upstream a moment ago. If the
        // request could not be written, or nothing at all came back, try once more on a
        // fresh connection. The body not yet read from the client is still intact then.
        // A request that is not idempotent is only sent again when none of it left.
        let head = loop {
            conn.buf.clear();
            // interim responses of an earlier try were never sent
            wbuf.clear();
            let mut sent = 0;
            // an upstream that stops reading the request is as silent as one that stops
            // answering: the same idle limit applies
            let mut stalled = false;
            let wrote = within(deadline, async {
                while sent < ureq.len() {
                    let step = conn.stream.write(&ureq[sent..]);
                    match w.pace.run(self.read_idle, step).await {
                        Ok(n) if n > 0 => sent += n,
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            stalled = true;
                            return false;
                        }
                        _ => return false,
                    }
                }
                true
            })
            .await
            .ok_or(TIMED_OUT)?;
            if stalled {
                return Err(TIMED_OUT);
            }
            if !wrote {
                if !reused || (sent > 0 && !job.idempotent) {
                    return Err(upstream_err());
                }
                conn = within(deadline, self.dial(up)).await.ok_or(TIMED_OUT)??;
                reused = false;
                continue;
            }
            // Relay the rest of the request body, watching for an early answer.
            let mut left = rest;
            'body: while left > 0 {
                if rbuf.is_empty() {
                    rbuf.reserve(RELAY_CHUNK.min(left as usize));
                    loop {
                        tokio::select! {
                            biased;
                            r = conn.stream.readable() => {
                                if r.is_err() {
                                    return Err(upstream_err());
                                }
                                match conn.stream.try_read_buf(&mut conn.buf) {
                                    Ok(0) => return Err(upstream_err()),
                                    // `100 Continue` and its like: the upstream still
                                    // wants the body. `read_head` passes them on.
                                    Ok(_) if only_interim(&conn.buf) => {}
                                    Ok(_) => {
                                        early = true;
                                        break 'body;
                                    }
                                    // not really readable: wait again
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                    Err(_) => return Err(upstream_err()),
                                }
                            }
                            r = tokio::time::timeout(w.body_idle, io.read_buf(rbuf)) => {
                                match r {
                                    Ok(Ok(n)) if n > 0 => break,
                                    _ => return Err(Fail::Client),
                                }
                            }
                        }
                    }
                }
                let take = (left.min(rbuf.len() as u64)) as usize;
                let mut done = 0;
                while done < take {
                    // `read_idle` bounds every step of it
                    let step = push(&mut conn, &rbuf[done..take]);
                    match w.pace.run(self.read_idle, step).await {
                        Ok(Some(n)) => done += n,
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            return Err(TIMED_OUT);
                        }
                        // Answered already, or it takes no more. An upstream that says no
                        // to an upload and closes has its answer on the way: `read_head`
                        // finds it, or that there is none.
                        Ok(None) | Err(_) => {
                            early = true;
                            break 'body;
                        }
                    }
                }
                rbuf.advance(take);
                left -= take as u64;
            }
            if rest > 0 {
                deadline = self
                    .resp_header_timeout
                    .map(|t| tokio::time::Instant::now() + t);
            }
            let r = within(deadline, self.read_head(io, rbuf, &mut conn, wbuf, job, w))
                .await
                .ok_or(TIMED_OUT)?;
            match r {
                Ok(h) => break h,
                // a stale pooled connection, not an upstream that took too long
                Err(Fail::Upstream { status: 502, .. })
                    if reused && rest == 0 && job.idempotent && conn.buf.is_empty() =>
                {
                    conn = within(deadline, self.dial(up)).await.ok_or(TIMED_OUT)??;
                    reused = false;
                }
                Err(e) => return Err(e),
            }
        };
        conn.buf.advance(head.len);
        if self.learns {
            // how long a client takes to send a body is not up to the app
            let took = (rest == 0).then(|| checkout.elapsed());
            up.state.learned.answer(head.status, took);
        }
        // from here on the response is committed: it is counted and logged even if the
        // rest of it fails
        seen.status = head.status;
        seen.size = head.length;

        // Body: whatever arrived with the head leaves in the same write as the head.
        let mut clean = true;
        match head.framing {
            Framing::None => {
                write_all(io, w, wbuf).await.map_err(|_| Fail::Client)?;
            }
            Framing::Len(n) => {
                let mut left = n;
                loop {
                    let take = (left.min(conn.buf.len() as u64)) as usize;
                    left -= take as u64;
                    if wbuf.is_empty() {
                        write_all(io, w, &conn.buf[..take]).await
                    } else {
                        wbuf.extend_from_slice(&conn.buf[..take]);
                        write_all(io, w, wbuf).await
                    }
                    .map_err(|_| Fail::Client)?;
                    wbuf.clear();
                    conn.buf.advance(take);
                    if left == 0 {
                        break;
                    }
                    conn.buf.clear();
                    conn.buf.reserve(RELAY_CHUNK.min(left as usize));
                    match w
                        .pace
                        .run(
                            self.read_idle,
                            upstream_read(io, rbuf, &mut conn.stream, &mut conn.buf),
                        )
                        .await
                    {
                        Ok(r) if r > 0 => {}
                        Err(e) if client_gone(&e) => return Err(Fail::Client),
                        _ => return Err(Fail::Late),
                    }
                }
            }
            Framing::Chunked => {
                let mut ck = Chunked::new();
                loop {
                    let take = ck.feed(&conn.buf).map_err(|_| Fail::Late)?;
                    if wbuf.is_empty() {
                        write_all(io, w, &conn.buf[..take]).await
                    } else {
                        wbuf.extend_from_slice(&conn.buf[..take]);
                        write_all(io, w, wbuf).await
                    }
                    .map_err(|_| Fail::Client)?;
                    wbuf.clear();
                    conn.buf.advance(take);
                    if ck.done() {
                        break;
                    }
                    conn.buf.clear();
                    conn.buf.reserve(RELAY_CHUNK);
                    match w
                        .pace
                        .run(
                            self.read_idle,
                            upstream_read(io, rbuf, &mut conn.stream, &mut conn.buf),
                        )
                        .await
                    {
                        Ok(r) if r > 0 => {}
                        Err(e) if client_gone(&e) => return Err(Fail::Client),
                        _ => return Err(Fail::Late),
                    }
                }
            }
            Framing::UntilClose => {
                clean = false;
                loop {
                    if wbuf.is_empty() {
                        write_all(io, w, &conn.buf).await
                    } else {
                        wbuf.extend_from_slice(&conn.buf);
                        write_all(io, w, wbuf).await
                    }
                    .map_err(|_| Fail::Client)?;
                    wbuf.clear();
                    conn.buf.clear();
                    conn.buf.reserve(RELAY_CHUNK);
                    match w
                        .pace
                        .run(
                            self.read_idle,
                            upstream_read(io, rbuf, &mut conn.stream, &mut conn.buf),
                        )
                        .await
                    {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if client_gone(&e) => return Err(Fail::Client),
                        Err(_) => return Err(Fail::Late),
                    }
                }
            }
        }
        wbuf.clear();
        // the one reading of the clock at the end: latency, and when the connection went idle
        let done = Instant::now();
        // anything left over is not part of this response: do not reuse the connection
        if clean && !early && head.keep && conn.buf.is_empty() {
            if conn.buf.capacity() > 2 * RELAY_CHUNK {
                conn.buf = BytesMut::with_capacity(8 * 1024);
            }
            let announced = head.keep_for.map(|s| Duration::from_secs(s as u64));
            conn.keep_for = super::h1pool::usable_for(self.tcfg.idle_timeout, announced);
            conn.since = done;
            pool_put(&up.hostport, conn, self.tcfg.max_idle_per_host);
        }
        // after an early answer part of the request body is still unread: close
        Ok((
            !job.close && !early && head.framing != Framing::UntilClose,
            head.status,
            done,
        ))
    }

    /// Read until a final response head is parsed. Its client form ends up in `wbuf`
    /// (after any interim 1xx responses).
    async fn read_head<S: FastIo>(
        &self,
        io: &mut S,
        rbuf: &mut BytesMut,
        conn: &mut UpConn,
        wbuf: &mut Vec<u8>,
        job: &Job<'_>,
        w: crate::fast::Wr<'_>,
    ) -> Result<RespHead, Fail> {
        let mut interim = 0;
        loop {
            if !conn.buf.is_empty() {
                let start = wbuf.len();
                match response_head::<H1>(
                    &conn.buf,
                    wbuf,
                    job.head_only,
                    job.server_header,
                    job.close,
                    job.extra,
                ) {
                    RespParse::Head(h) if h.status < 200 => {
                        interim += 1;
                        // an app that works on something for long may send `102` all the time
                        if interim > MAX_INTERIM {
                            wbuf.truncate(start);
                        }
                        conn.buf.advance(h.len);
                        continue;
                    }
                    RespParse::Head(h) => return Ok(h),
                    // Interim responses wait in `wbuf` for the final head and have not
                    // been sent, so a failure here can still be answered properly.
                    RespParse::Bad => {
                        wbuf.clear();
                        return Err(upstream_err());
                    }
                    RespParse::Partial if conn.buf.len() > MAX_RESP_HEAD => {
                        wbuf.clear();
                        return Err(upstream_err());
                    }
                    RespParse::Partial => {}
                }
            }
            if conn.buf.capacity() - conn.buf.len() < 1024 {
                conn.buf.reserve(8 * 1024);
            }
            match w
                .pace
                .run(
                    self.read_idle,
                    upstream_read(io, rbuf, &mut conn.stream, &mut conn.buf),
                )
                .await
            {
                Ok(n) if n > 0 => {}
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    wbuf.clear();
                    return Err(TIMED_OUT);
                }
                Err(e) if client_gone(&e) => return Err(Fail::Client),
                _ => {
                    wbuf.clear();
                    return Err(upstream_err());
                }
            }
        }
    }
}

/// The head written for the client must be whole, and framed as the relay thinks it is.
#[cfg(fuzzing)]
pub fn fuzz_response(data: &[u8]) {
    let Some((&flags, data)) = data.split_first() else {
        return;
    };
    only_interim(data);
    let extra = crate::fast::Extra::default();
    let mut out = Vec::new();
    let RespParse::Head(h) = response_head::<H1>(
        data,
        &mut out,
        flags & 1 != 0,
        flags & 2 != 0,
        flags & 4 != 0,
        &extra,
    ) else {
        assert!(out.is_empty(), "a refused head left bytes behind");
        return;
    };
    assert!(h.len <= data.len());
    let mut slots = [httparse::EMPTY_HEADER; MAX_RESP_HEADERS + 8];
    let mut r = httparse::Response::new(&mut slots);
    assert_eq!(r.parse(&out), Ok(httparse::Status::Complete(out.len())));
    assert_eq!(r.code, Some(h.status));
    let all = |n: &str| -> Vec<&[u8]> {
        let same = r.headers.iter().filter(|x| eq(x.name, n));
        same.map(|x| x.value).collect()
    };
    let (te, cl) = (all("transfer-encoding"), all("content-length"));
    assert!(te.len() + cl.len() <= 1, "two framings");
    match h.framing {
        Framing::Chunked => assert_eq!(te, [b"chunked"]),
        Framing::Len(n) => assert_eq!(cl, [n.to_string().as_bytes()]),
        Framing::UntilClose => {
            assert!(te.is_empty() && cl.is_empty() && !h.keep);
            assert_eq!(all("connection"), [b"close"]);
        }
        Framing::None => {}
    }
}

/// Where a chunked body ends must not depend on how it was cut up on the way.
#[cfg(fuzzing)]
pub fn fuzz_chunked(data: &[u8]) {
    let mut whole = Chunked::new();
    let a = whole.feed(data);
    let mut parts = Chunked::new();
    let mut b = Ok(0);
    for x in data.chunks(1) {
        match (b, parts.feed(x)) {
            (Ok(n), Ok(m)) => b = Ok(n + m),
            _ => {
                b = Err(());
                break;
            }
        }
    }
    assert_eq!(a, b);
    if let Ok(n) = a {
        assert_eq!(whole.done(), parts.done());
        assert!(whole.done() || n == data.len());
        assert!(!whole.done() || data[..n].ends_with(b"\r\n\r\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(raw: &[u8]) -> Option<(String, Framing, bool)> {
        let mut out = Vec::new();
        match response_head::<H1>(raw, &mut out, false, false, false, &Default::default()) {
            RespParse::Head(h) => Some((String::from_utf8(out).unwrap(), h.framing, h.keep)),
            _ => None,
        }
    }

    #[test]
    fn response_framing() {
        let (out, f, keep) =
            head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nKeep-Alive: x\r\nDate: d\r\n\r\n")
                .unwrap();
        assert!(f == Framing::Len(5) && keep);
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nDate: d\r\nContent-Length: 5\r\n\r\n"
        );
        let (out, f, _) =
            head(b"HTTP/1.1 200 OK\r\nDate: d\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")
                .unwrap();
        assert!(f == Framing::Chunked && !out.contains("Content-Length"));
        let (out, f, keep) = head(b"HTTP/1.0 200 OK\r\nDate: d\r\n\r\n").unwrap();
        assert!(f == Framing::UntilClose && !keep && out.contains("Connection: close"));
        let (_, f, keep) =
            head(b"HTTP/1.1 204 No Content\r\nDate: d\r\nConnection: close\r\n\r\n").unwrap();
        assert!(f == Framing::None && !keep);
    }

    #[test]
    fn ambiguous_responses_are_refused() {
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: content-length\r\n\r\n",
        ] {
            assert!(head(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn connection_nominated_fields_are_dropped() {
        let (out, framing, keep) = head(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: X-Internal, keep-alive\r\nX-Internal: v\r\nX-Keep: 1\r\n\r\n",
        )
        .unwrap();
        assert!(!out.contains("X-Internal"), "{out}");
        assert!(out.contains("X-Keep: 1"), "{out}");
        assert_eq!(framing, Framing::Len(2));
        assert!(keep);
    }

    #[test]
    fn chunked_boundaries() {
        let body = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        // any split of the input finds the same end
        for cut in 0..body.len() {
            let mut ck = Chunked::new();
            let a = ck.feed(&body[..cut]).unwrap();
            assert_eq!(a, cut.min(body.len() - 4));
            let b = if ck.done() {
                0
            } else {
                ck.feed(&body[cut..]).unwrap()
            };
            assert!(ck.done());
            assert_eq!(a + b, body.len() - 4);
        }
        for bad in [
            &b"zz\r\n"[..],
            b"4\r\nWikiXX",
            b"4\nWiki\r\n",
            b"\r\n",
            b"0\r\nX-T: 1\n\r\n",
            b"0\r\n\n",
            b"0\r\nX-T: 1\rY\r\n\r\n",
        ] {
            assert!(Chunked::new().feed(bad).is_err());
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

    /// Damaged and random upstream responses never panic the parser. What it accepts has
    /// one framing: a head sent to the client never carries both a length and chunking,
    /// never two lengths, and never a field the upstream marked hop-by-hop.
    #[test]
    fn fuzz_response_parser() {
        let seeds: [&[u8]; 5] = [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nServer: up\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.0 404 Not Found\r\nDate: x\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];
        let mut rng = fastrand::Rng::with_seed(0x70726f7879);
        for round in 0..60_000 {
            let buf = if round % 10 == 0 {
                (0..rng.usize(..200)).map(|_| rng.u8(..)).collect()
            } else {
                mutate(&mut rng, seeds[round % seeds.len()])
            };
            let mut out = Vec::new();
            let head_only = rng.bool();
            let extra = Default::default();
            match response_head::<H1>(&buf, &mut out, head_only, rng.bool(), rng.bool(), &extra) {
                RespParse::Head(h) => {
                    assert!(h.len <= buf.len());
                    assert!(out.ends_with(b"\r\n\r\n"));
                    let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
                    let lengths = text.matches("\ncontent-length:").count();
                    let chunked = text.matches("\ntransfer-encoding:").count();
                    assert!(lengths + chunked <= 1, "{text:?}");
                    assert_eq!(
                        h.framing == Framing::Chunked,
                        chunked == 1
                            && !head_only
                            && h.status >= 200
                            && h.status != 204
                            && h.status != 304,
                        "{text:?}"
                    );
                    if let Framing::Len(_) = h.framing {
                        assert_eq!(lengths, 1, "{text:?}");
                    }
                    assert!(!text.contains("\nkeep-alive:"), "{text:?}");
                    // exactly one head: no blank line before the end
                    assert_eq!(text.matches("\r\n\r\n").count(), 1, "{text:?}");
                }
                RespParse::Bad | RespParse::Partial => assert!(out.is_empty()),
            }
        }
    }

    /// The chunk follower finds the same end however the bytes arrive, and never reads
    /// past it or panics on garbage.
    #[test]
    fn fuzz_chunk_follower() {
        let mut rng = fastrand::Rng::with_seed(0x6368756e6b);
        for round in 0..20_000 {
            // a valid body, followed by bytes that belong to the next response
            let mut body = Vec::new();
            for _ in 0..rng.usize(..5) {
                let n = rng.usize(1..40);
                body.extend_from_slice(format!("{n:x}").as_bytes());
                if rng.bool() {
                    body.extend_from_slice(b";ext=\"v\"");
                }
                body.extend_from_slice(b"\r\n");
                body.extend((0..n).map(|_| rng.u8(..)));
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(b"0\r\n");
            if rng.bool() {
                body.extend_from_slice(b"X-Trailer: 1\r\n");
            }
            body.extend_from_slice(b"\r\n");
            let end = body.len();
            body.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            let damaged = round % 4 == 0;
            if damaged {
                body = mutate(&mut rng, &body);
            }
            let mut ck = Chunked::new();
            let mut at = 0;
            let mut failed = false;
            while at < body.len() && !ck.done() {
                let step = rng.usize(1..=(body.len() - at).min(17));
                match ck.feed(&body[at..at + step]) {
                    Ok(n) => {
                        assert!(n <= step);
                        assert!(n == step || ck.done());
                        at += n;
                    }
                    Err(()) => {
                        failed = true;
                        break;
                    }
                }
            }
            if !damaged {
                assert!(!failed && ck.done());
                assert_eq!(at, end);
            }
        }
    }
}
