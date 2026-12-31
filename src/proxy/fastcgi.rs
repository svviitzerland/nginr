//! `php_fastcgi`: PHP-FPM behind nginr, for WordPress, Laravel and the like.
//!
//! ```text
//! root * /var/www/html
//! php_fastcgi unix//run/php/php-fpm.sock
//! file_server
//! ```
//!
//! A path to a `.php` file that exists runs it. Any other file is left to `file_server`.
//! Everything else goes to `index.php`. Only files that exist are run, so an uploaded
//! `photo.jpg` can not be made to run as `photo.jpg/x.php`.

use crate::config::parser::Node;
use crate::http::handlers::file_server::safe_join;
use crate::http::placeholder::Template;
use crate::http::{
    BoxError, BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, canonical_path, encode_path,
    error_response, request_host,
};
use crate::proxy::watch;
use crate::util::Cidr;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::StreamExt;
use http::{HeaderName, HeaderValue, StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

const BEGIN: u8 = 1;
const ABORT: u8 = 2;
const END: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

/// The largest response head PHP may send.
pub(super) const MAX_HEAD: usize = 128 * 1024;
/// A body of unknown length is collected first, because PHP wants to know the length. So much
/// of it in memory, and a longer one in a file.
const IN_MEMORY: usize = 16 << 20;
/// What all those files together may take, or anybody could fill the disk.
const ON_DISK: u64 = 1 << 30;
static STORED: AtomicU64 = AtomicU64::new(0);

pub(super) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Addr {
    Tcp(String),
    Unix(PathBuf),
}

impl Addr {
    /// `host:9000`, `unix//run/php.sock` (Caddy) or `unix:/run/php.sock` (nginx)
    fn parse(s: &str) -> Option<Addr> {
        if let Some(p) = s.strip_prefix("unix/").or_else(|| s.strip_prefix("unix:")) {
            let p = p.trim_start_matches("//").trim_start_matches('/');
            return (!p.is_empty()).then(|| Addr::Unix(PathBuf::from(format!("/{p}"))));
        }
        let s = ["fastcgi://", "uwsgi://", "scgi://"]
            .iter()
            .find_map(|p| s.strip_prefix(p))
            .unwrap_or(s);
        let (h, p) = s.rsplit_once(':')?;
        let h = if h.is_empty() { "127.0.0.1" } else { h };
        p.parse::<u16>().ok()?;
        Some(Addr::Tcp(format!("{h}:{p}")))
    }
    pub(super) fn shown(&self) -> Arc<str> {
        match self {
            Addr::Tcp(a) => a.as_str().into(),
            Addr::Unix(p) => p.display().to_string().into(),
        }
    }
    async fn dial(&self, limit: Duration) -> std::io::Result<Box<dyn Io>> {
        match self {
            Addr::Tcp(a) => Ok(Box::new(super::dial::tcp(a, limit).await?)),
            #[cfg(unix)]
            Addr::Unix(p) => Ok(Box::new(tokio::net::UnixStream::connect(p).await?)),
            #[cfg(not(unix))]
            Addr::Unix(_) => Err(std::io::ErrorKind::Unsupported.into()),
        }
    }
}

/// How long an address that could not be reached is asked last, in milliseconds.
const REST: u64 = 10_000;

/// The addresses of an app.
pub(super) struct Backends {
    ups: Vec<Addr>,
    /// Until when each of them comes last, because it could not be reached.
    down: Vec<AtomicU64>,
    turn: AtomicUsize,
    pub(super) dial_timeout: Duration,
}

pub struct PhpFastCgi {
    ups: Backends,
    /// Where PHP sees the files, when that is not where nginr sees them.
    root: Option<String>,
    index: String,
    /// Whether `/a.php/more` runs `a.php`.
    path_info: bool,
    env: Vec<(String, Template)>,
    read_timeout: Duration,
    trusted: Vec<Cidr>,
    /// Where long bodies of unknown length wait.
    storage: PathBuf,
}

/// What to do with a path.
#[derive(Debug, PartialEq)]
enum Pick {
    /// Run this script, with the rest of the path.
    Run(String, String),
    /// Leave it to the handlers after this one.
    Pass,
    /// A directory without the slash its relative links need.
    Slash,
    Refuse,
}

async fn is_file(root: &Path, path: &str) -> bool {
    match safe_join(root, &encode_path(path)) {
        Some(p) => tokio::fs::metadata(p).await.is_ok_and(|m| m.is_file()),
        None => false,
    }
}

impl Backends {
    pub(super) fn build(n: &Node, such: &str) -> Result<Backends, String> {
        if n.args.is_empty() {
            return Err(format!(
                "{}: {} needs an address such as {such}",
                n.loc(),
                n.name
            ));
        }
        let ups = n.args.iter().map(|a| {
            Addr::parse(a).ok_or_else(|| {
                format!(
                    "{}: '{a}' is not an address for {}. Use {such}",
                    n.loc(),
                    n.name
                )
            })
        });
        let ups = ups.collect::<Result<Vec<_>, _>>()?;
        Ok(Backends {
            down: ups.iter().map(|_| AtomicU64::new(0)).collect(),
            ups,
            turn: AtomicUsize::new(0),
            dial_timeout: Duration::from_secs(3),
        })
    }

    pub(super) async fn dial(&self, who: &str) -> Option<(Box<dyn Io>, &Addr)> {
        let first = self.turn.fetch_add(1, Ordering::Relaxed);
        let all = (0..self.ups.len()).map(|i| first.wrapping_add(i) % self.ups.len());
        let now = watch::now_ms();
        let rests = |i: &usize| self.down[*i].load(Ordering::Relaxed) > now;
        let (late, order): (Vec<_>, Vec<_>) = all.partition(rests);
        for i in order.into_iter().chain(late) {
            let a = &self.ups[i];
            match tokio::time::timeout(self.dial_timeout, a.dial(self.dial_timeout)).await {
                Ok(Ok(s)) => {
                    self.down[i].store(0, Ordering::Relaxed);
                    return Some((s, a));
                }
                Ok(Err(e)) => tracing::warn!("{who}: {a:?}: {e}"),
                Err(_) => tracing::warn!("{who}: {a:?}: no connection in time"),
            }
            self.down[i].store(watch::now_ms() + REST, Ordering::Relaxed);
        }
        None
    }
}

impl PhpFastCgi {
    pub fn build(n: &Node, trusted: &[Cidr], storage: &Path) -> Result<PhpFastCgi, String> {
        let mut p = PhpFastCgi {
            ups: Backends::build(n, "php:9000 or unix//run/php/php-fpm.sock")?,
            root: None,
            index: "index.php".into(),
            path_info: true,
            env: Vec::new(),
            read_timeout: Duration::from_secs(60),
            trusted: trusted.to_vec(),
            storage: storage.to_path_buf(),
        };
        for c in n.children() {
            let a0 = || {
                c.args
                    .first()
                    .cloned()
                    .ok_or_else(|| format!("{}: {} needs a value", c.loc(), c.name))
            };
            match c.name.as_str() {
                "root" => p.root = Some(a0()?.trim_end_matches('/').to_string()),
                "index" => p.index = a0()?.trim_start_matches('/').to_string(),
                "path_info" => {
                    p.path_info = match a0()?.as_str() {
                        "on" => true,
                        "off" => false,
                        _ => return Err(format!("{}: path_info is on or off", c.loc())),
                    }
                }
                "env" => match c.args.as_slice() {
                    [k, v] => p.env.push((k.clone(), Template::parse(v))),
                    _ => return Err(format!("{}: usage: env <name> <value>", c.loc())),
                },
                "dial_timeout" => p.ups.dial_timeout = c.duration()?,
                "read_timeout" => p.read_timeout = c.duration()?,
                o => return Err(format!("{}: unknown php_fastcgi option '{o}'", c.loc())),
            }
        }
        Ok(p)
    }

    async fn pick(&self, root: &Path, path: &str) -> Pick {
        if path.contains('\0') {
            return Pick::Refuse;
        }
        let hidden = path
            .split('/')
            .any(|s| s.starts_with('.') && s != ".well-known");
        let (mut end, mut inside) = (0, false);
        for seg in path.split_inclusive('/') {
            end += seg.len();
            let name = seg.trim_end_matches('/');
            let script = &path[..end - (seg.len() - name.len())];
            if name.to_ascii_lowercase().ends_with(".php") && is_file(root, script).await {
                // `X.PHP` may be the same file as `x.php`. Its source must not be served.
                if hidden || !name.ends_with(".php") {
                    return Pick::Refuse;
                }
                // no script is meant, so the front controller gets it
                if !self.path_info && script.len() < path.len() {
                    inside = true;
                    break;
                }
                return Pick::Run(script.to_string(), path[script.len()..].to_string());
            }
        }
        // `/a.php/` is the script for the file system, and its source is for nobody
        if path != "/" && !inside && is_file(root, path).await {
            return Pick::Pass;
        }
        if !self.index.is_empty() && !hidden {
            let here = format!("{}/{}", path.trim_end_matches('/'), self.index);
            if is_file(root, &here).await {
                return match path.ends_with('/') {
                    true => Pick::Run(here, String::new()),
                    false => Pick::Slash,
                };
            }
        }
        let front = format!("/{}", self.index);
        if !self.index.is_empty() && is_file(root, &front).await {
            return Pick::Run(front, String::new());
        }
        if inside {
            return Pick::Refuse;
        }
        Pick::Pass
    }

    fn params(
        &self,
        req: &Req,
        ctx: &Ctx,
        root: &Path,
        script: &str,
        info: &str,
        length: Option<u64>,
    ) -> BytesMut {
        let mut out = BytesMut::with_capacity(2048);
        let mut put = |k: &str, v: &[u8]| {
            for l in [k.len(), v.len()] {
                if l < 128 {
                    out.put_u8(l as u8);
                } else {
                    out.put_u32(l as u32 | 1 << 31);
                }
            }
            out.put_slice(k.as_bytes());
            out.put_slice(v);
        };
        let root = match &self.root {
            Some(r) => r.clone(),
            None => std::path::absolute(root)
                .unwrap_or_else(|_| root.to_path_buf())
                .display()
                .to_string()
                .trim_end_matches('/')
                .to_string(),
        };
        let asked = ctx
            .original_uri
            .path_and_query()
            .map_or("/", |p| p.as_str());
        let host = request_host(req);
        let set: [(&str, String); 21] = [
            ("GATEWAY_INTERFACE", "CGI/1.1".into()),
            ("SERVER_SOFTWARE", "nginr".into()),
            (
                "SERVER_PROTOCOL",
                crate::http::placeholder::proto_str(req.version()).into(),
            ),
            ("REQUEST_METHOD", req.method().as_str().into()),
            ("REQUEST_URI", asked.into()),
            ("QUERY_STRING", req.uri().query().unwrap_or("").into()),
            ("DOCUMENT_ROOT", root.clone()),
            ("DOCUMENT_URI", format!("{script}{info}")),
            ("SCRIPT_NAME", script.into()),
            ("SCRIPT_FILENAME", format!("{root}{script}")),
            ("PATH_INFO", info.into()),
            ("REQUEST_SCHEME", ctx.scheme().into()),
            ("SERVER_NAME", host),
            ("SERVER_ADDR", ctx.local.ip().to_string()),
            ("SERVER_PORT", ctx.local.port().to_string()),
            ("REMOTE_ADDR", ctx.client.to_string()),
            ("REMOTE_PORT", ctx.remote.port().to_string()),
            ("REMOTE_USER", ctx.user.clone().unwrap_or_default()),
            // PHP refuses to run without it when it was built that way
            ("REDIRECT_STATUS", "200".into()),
            (
                "CONTENT_LENGTH",
                length
                    .filter(|l| *l > 0)
                    .map(|l| l.to_string())
                    .unwrap_or_default(),
            ),
            (
                "PATH_TRANSLATED",
                match info {
                    "" => String::new(),
                    i => format!("{root}{i}"),
                },
            ),
        ];
        for (k, v) in &set {
            put(k, v.as_bytes());
        }
        if ctx.tls {
            put("HTTPS", b"on");
        }
        let ctype = req.headers().get(header::CONTENT_TYPE);
        put("CONTENT_TYPE", ctype.map_or(b"", |v| v.as_bytes()));
        let trusted = self.trusted.iter().any(|c| c.contains(ctx.remote.ip()));
        header_vars(req, trusted, &mut put);
        for (k, t) in &self.env {
            put(k, t.render(req, ctx).as_bytes());
        }
        out
    }

    async fn run(&self, req: Req, ctx: &mut Ctx, root: &Path, script: &str, info: &str) -> Resp {
        let fail = |ctx: &mut Ctx, s: StatusCode| {
            ctx.error_status = Some(s);
            error_response(s)
        };
        use http_body::Body as _;
        let mut length = sized(req.headers());
        let mut req = req;
        if length.is_none() && !req.body().is_end_stream() {
            let (p, body) = req.into_parts();
            let (body, len) = match collect(body, &self.storage).await {
                Ok(b) => b,
                Err(s) => return fail(ctx, s),
            };
            length = Some(len);
            req = Req::from_parts(p, body);
        }
        let params = self.params(&req, ctx, root, script, info, length);
        let Some((io, addr)) = self.ups.dial("php_fastcgi").await else {
            crate::metrics::UPSTREAM_ERRORS.inc();
            return fail(ctx, StatusCode::BAD_GATEWAY);
        };
        crate::metrics::UPSTREAM_REQUESTS.inc();
        ctx.upstream = Some(addr.shown());
        let (r, w) = tokio::io::split(io);
        let moved = Arc::new(AtomicU64::new(watch::now_ms()));
        let writer = tokio::spawn(send(w, params, req.into_body(), moved.clone()));
        let mut rd = Records {
            io: r,
            buf: BytesMut::with_capacity(8192),
            limit: self.read_timeout,
            moved,
            _writer: AbortOnDrop(writer),
        };
        let mut head = BytesMut::new();
        let split = loop {
            match rd.next().await {
                Ok(Some(b)) => head.extend_from_slice(&b),
                Ok(None) => break head_end(&head),
                Err(e) => {
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    tracing::warn!(%script, "php_fastcgi: {e}");
                    return fail(ctx, no_answer(&e));
                }
            }
            if let Some(s) = head_end(&head) {
                break Some(s);
            }
            if head.len() > MAX_HEAD {
                break None;
            }
        };
        let Some((len, skip)) = split else {
            tracing::warn!(%script, "php_fastcgi: the answer has no header");
            return fail(ctx, StatusCode::BAD_GATEWAY);
        };
        let lines = head.split_to(len);
        head.advance(skip);
        let Some(mut resp) = parse_head(&lines) else {
            tracing::warn!(%script, "php_fastcgi: the answer has a broken header");
            return fail(ctx, StatusCode::BAD_GATEWAY);
        };
        crate::proxy::strip_hop(resp.headers_mut(), false);
        let first = head.freeze();
        let body = futures_util::stream::unfold((Some(rd), first), |(rd, first)| async move {
            if !first.is_empty() {
                return Some((Ok(http_body::Frame::data(first)), (rd, Bytes::new())));
            }
            let mut rd = rd?;
            match rd.next().await {
                Ok(Some(b)) => Some((Ok(http_body::Frame::data(b)), (Some(rd), Bytes::new()))),
                Ok(None) => None,
                Err(e) => Some((Err(Box::new(e) as BoxError), (None, Bytes::new()))),
            }
        });
        resp.map(|()| StreamBody::new(body).boxed_unsync())
    }
}

/// The headers of a request as an app of this kind wants them, `HTTP_USER_AGENT`.
pub(super) fn header_vars(req: &Req, trusted: bool, mut put: impl FnMut(&str, &[u8])) {
    for k in req.headers().keys() {
        let n = k.as_str();
        // `Proxy` would become HTTP_PROXY, which programs take for a setting. A name with
        // an underscore would pass for the one with a dash. What a client says about
        // forwarding counts only when a trusted proxy says it.
        if n == "proxy"
            || n.contains('_')
            || matches!(*k, header::CONTENT_LENGTH | header::CONTENT_TYPE)
            || (!trusted && (n.starts_with("x-forwarded-") || n == "forwarded" || n == "x-real-ip"))
        {
            continue;
        }
        let sep: &[u8] = if n == "cookie" { b"; " } else { b", " };
        let v: Vec<&[u8]> = req
            .headers()
            .get_all(k)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let name = format!("HTTP_{}", n.to_ascii_uppercase().replace('-', "_"));
        put(&name, &v.join(sep));
    }
}

pub(super) fn sized(h: &http::HeaderMap) -> Option<u64> {
    let v = h.get(header::CONTENT_LENGTH)?.to_str().ok()?;
    v.trim().parse().ok()
}

/// What a client is told when an app did not answer.
pub(super) fn no_answer(e: &std::io::Error) -> StatusCode {
    match e.kind() {
        std::io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    }
}

/// Where the head ends, and how long the empty line is.
pub(super) fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    (0..b.len()).find_map(|i| {
        let r = &b[i..];
        if r.starts_with(b"\r\n\r\n") {
            Some((i, 4))
        } else if r.starts_with(b"\n\n") {
            Some((i, 2))
        } else {
            None
        }
    })
}

pub(super) fn parse_head(b: &[u8]) -> Option<http::Response<()>> {
    let mut r = http::Response::new(());
    let mut status = None;
    for l in b.split(|b| *b == b'\n') {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        if l.is_empty() {
            continue;
        }
        // uWSGI starts with `HTTP/1.1 200 OK`
        if status.is_none() && r.headers().is_empty() && l.starts_with(b"HTTP/") {
            let code = l.split(|b| *b == b' ').nth(1)?;
            let code = StatusCode::from_bytes(code).ok()?;
            status = Some(code).filter(|c| c.as_u16() >= 200);
            status?;
            continue;
        }
        let i = l.iter().position(|b| *b == b':')?;
        let v = l[i + 1..].trim_ascii();
        if l[..i].eq_ignore_ascii_case(b"status") {
            let code = v.split(|b| *b == b' ').next()?;
            let code = StatusCode::from_bytes(code).ok()?;
            // 1xx is not a final answer
            status = Some(code).filter(|c| c.as_u16() >= 200);
            status?;
            continue;
        }
        r.headers_mut().append(
            HeaderName::from_bytes(&l[..i]).ok()?,
            HeaderValue::from_bytes(v).ok()?,
        );
    }
    *r.status_mut() = match status {
        Some(s) => s,
        None if r.headers().contains_key(header::LOCATION) => StatusCode::FOUND,
        None => StatusCode::OK,
    };
    Some(r)
}

/// A part of [`ON_DISK`], given back when the body is gone.
struct Stored(u64);

impl Stored {
    fn more(&mut self, n: u64) -> bool {
        self.0 += n;
        STORED.fetch_add(n, Ordering::Relaxed) + n <= ON_DISK
    }
}

impl Drop for Stored {
    fn drop(&mut self) {
        STORED.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// A file without a name, so nothing is left of it whatever happens.
async fn nameless(dir: &Path) -> std::io::Result<tokio::fs::File> {
    let path = dir.join(format!("body-{:016x}", fastrand::u64(..)));
    tokio::fs::create_dir_all(dir).await?;
    let mut o = tokio::fs::OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    let f = o.open(&path).await?;
    tokio::fs::remove_file(&path).await?;
    Ok(f)
}

/// Take in a whole body to learn its length.
pub(super) async fn collect(
    mut body: crate::http::Body,
    dir: &Path,
) -> Result<(crate::http::Body, u64), StatusCode> {
    let disk = |e: std::io::Error| {
        tracing::error!("a request body in {}: {e}", dir.display());
        StatusCode::INSUFFICIENT_STORAGE
    };
    let mut head = BytesMut::new();
    let mut rest = None;
    let mut stored = Stored(0);
    while let Some(f) = body.frame().await {
        let Ok(d) = f.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() else {
            continue;
        };
        if rest.is_none() && head.len() + d.len() <= IN_MEMORY {
            head.extend_from_slice(&d);
            continue;
        }
        if !stored.more(d.len() as u64) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let file = match &mut rest {
            Some(f) => f,
            None => rest.insert(nameless(dir).await.map_err(disk)?),
        };
        file.write_all(&d).await.map_err(disk)?;
    }
    let (head, len) = (head.freeze(), stored.0);
    let whole = head.len() as u64 + len;
    let Some(mut file) = rest else {
        return Ok((crate::http::full_body(head), whole));
    };
    file.flush().await.map_err(disk)?;
    file.rewind().await.map_err(disk)?;
    let first = futures_util::stream::iter([Ok(head)]);
    let file = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
    let all = first.chain(file).map(move |b| {
        let _ = &stored;
        b.map(http_body::Frame::data)
            .map_err(|e| Box::new(e) as BoxError)
    });
    Ok((StreamBody::new(all).boxed_unsync(), whole))
}

pub(super) struct AbortOnDrop(pub(super) tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn record(out: &mut BytesMut, kind: u8, data: &[u8]) {
    out.put_slice(&[1, kind, 0, 1]);
    out.put_u16(data.len() as u16);
    out.put_u16(0);
    out.put_slice(data);
}

/// `moved` tells the reader when the request last did, on the clock of [`watch::now_ms`].
async fn send(
    mut w: impl AsyncWrite + Unpin,
    params: BytesMut,
    mut body: crate::http::Body,
    moved: Arc<AtomicU64>,
) {
    let mut out = BytesMut::with_capacity(params.len() + 64);
    record(&mut out, BEGIN, &[0, 1, 0, 0, 0, 0, 0, 0]); // responder, one request
    for c in params.chunks(65528) {
        record(&mut out, PARAMS, c);
    }
    record(&mut out, PARAMS, &[]);
    loop {
        if !out.is_empty() && w.write_all(&out).await.is_err() {
            return; // PHP may answer without reading everything
        }
        out.clear();
        moved.store(watch::now_ms(), Ordering::Relaxed);
        match body.frame().await {
            Some(Ok(f)) => {
                for c in f.data_ref().into_iter().flat_map(|d| d.chunks(65528)) {
                    record(&mut out, STDIN, c);
                }
            }
            Some(Err(_)) => {
                record(&mut out, ABORT, &[]);
                let _ = w.write_all(&out).await;
                return;
            }
            None => {
                moved.store(watch::now_ms(), Ordering::Relaxed);
                record(&mut out, STDIN, &[]);
                let _ = w.write_all(&out).await;
                let _ = w.flush().await;
                return;
            }
        }
    }
}

/// Read what there is. The time counts from when the request last moved: an app says nothing
/// until it has all of it, and how long that takes is up to the client.
pub(super) async fn read_more(
    io: &mut (impl AsyncRead + Unpin),
    buf: &mut BytesMut,
    moved: &AtomicU64,
    limit: Duration,
) -> std::io::Result<usize> {
    let from = Instant::now();
    loop {
        let end = from.max(watch::at(moved.load(Ordering::Relaxed))) + limit;
        match tokio::time::timeout_at(end.into(), io.read_buf(buf)).await {
            Ok(r) => return r,
            Err(_) if watch::at(moved.load(Ordering::Relaxed)) + limit > end => {}
            Err(_) => {
                let e = std::io::ErrorKind::TimedOut;
                return Err(std::io::Error::new(e, "no answer in time"));
            }
        }
    }
}

struct Records<R> {
    io: R,
    buf: BytesMut,
    limit: Duration,
    /// When the request body last moved. PHP says nothing until it has all of it, and how
    /// long that takes is up to the client.
    moved: Arc<AtomicU64>,
    _writer: AbortOnDrop,
}

impl<R: AsyncRead + Unpin> Records<R> {
    /// The next piece of output, None at the end. An end without the record that says so
    /// is an error: the answer is cut off.
    async fn next(&mut self) -> std::io::Result<Option<Bytes>> {
        loop {
            while self.buf.len() >= 8 {
                let len = u16::from_be_bytes([self.buf[4], self.buf[5]]) as usize;
                let all = 8 + len + self.buf[6] as usize;
                if self.buf.len() < all {
                    self.buf.reserve(all - self.buf.len());
                    break;
                }
                let mut rec = self.buf.split_to(all);
                let kind = rec[1];
                rec.advance(8);
                rec.truncate(len);
                match kind {
                    STDOUT if len > 0 => return Ok(Some(rec.freeze())),
                    STDERR if len > 0 => {
                        tracing::warn!("php: {}", String::from_utf8_lossy(&rec).trim_end())
                    }
                    END => return Ok(None),
                    _ => {}
                }
            }
            let n = read_more(&mut self.io, &mut self.buf, &self.moved, self.limit).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

impl Handler for PhpFastCgi {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let root = ctx.root.clone().unwrap_or_else(|| PathBuf::from("."));
            let path = canonical_path(req.uri().path()).into_owned();
            match self.pick(&root, &path).await {
                Pick::Run(script, info) => Ok(self.run(req, ctx, &root, &script, &info).await),
                Pick::Pass => next.run(req, ctx).await,
                Pick::Refuse => Ok(crate::http::not_found()),
                Pick::Slash => {
                    let mut to = format!("{}/", encode_path(&path));
                    if let Some(q) = req.uri().query() {
                        to = format!("{to}?{q}");
                    }
                    let mut r = http::Response::new(crate::http::empty_body());
                    *r.status_mut() = StatusCode::PERMANENT_REDIRECT;
                    if let Ok(v) = HeaderValue::from_str(&to) {
                        r.headers_mut().insert(header::LOCATION, v);
                    }
                    Ok(r)
                }
            }
        })
    }
}

/// Read what a FastCGI server sent. The output is never more than what came in.
#[cfg(fuzzing)]
pub async fn fuzz(data: &[u8]) {
    let mut rd = Records {
        io: data,
        buf: BytesMut::new(),
        limit: Duration::from_secs(5),
        moved: Default::default(),
        _writer: AbortOnDrop(tokio::spawn(async {})),
    };
    let mut out = Vec::new();
    while let Ok(Some(b)) = rd.next().await {
        assert!(!b.is_empty());
        out.extend_from_slice(&b);
    }
    // lets the task above end
    drop(rd);
    tokio::task::yield_now().await;
    assert!(out.len() <= data.len());
    for b in [&out[..], data] {
        if let Some((len, skip)) = head_end(b) {
            assert!(len + skip <= b.len());
            let _ = parse_head(&b[..len]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let unix = Some(Addr::Unix("/run/php.sock".into()));
        assert_eq!(Addr::parse("unix//run/php.sock"), unix);
        assert_eq!(Addr::parse("unix:/run/php.sock"), unix);
        assert_eq!(Addr::parse("unix:///run/php.sock"), unix);
        assert_eq!(Addr::parse("php:9000"), Some(Addr::Tcp("php:9000".into())));
        assert_eq!(Addr::parse("php"), None);
    }

    #[test]
    fn heads() {
        let r =
            parse_head(b"Status: 404 Not Found\r\nX-A: b\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2")
                .unwrap();
        assert_eq!(r.status(), 404);
        assert_eq!(r.headers().get_all("set-cookie").iter().count(), 2);
        assert_eq!(parse_head(b"Location: /x").unwrap().status(), 302);
        assert!(parse_head(b"nonsense").is_none());
        assert!(parse_head(b"Status: 101 x").is_none());
        assert_eq!(head_end(b"a: b\n\nx"), Some((4, 2)));
    }

    #[tokio::test]
    async fn random_records_never_panic() {
        let mut r = fastrand::Rng::with_seed(7);
        for _ in 0..5_000 {
            let mut b = BytesMut::new();
            for _ in 0..r.usize(1..5) {
                let d: Vec<u8> = (0..r.usize(..40)).map(|_| r.u8(..)).collect();
                record(&mut b, r.u8(..9), &d);
            }
            for _ in 0..r.usize(..4) {
                let at = r.usize(..b.len());
                b[at] = r.u8(..);
            }
            let mut rd = Records {
                io: b.as_ref(),
                buf: BytesMut::new(),
                limit: Duration::from_secs(1),
                moved: Default::default(),
                _writer: AbortOnDrop(tokio::spawn(async {})),
            };
            while let Ok(Some(d)) = rd.next().await {
                let _ = head_end(&d);
                let _ = parse_head(&d);
            }
        }
    }

    #[tokio::test]
    async fn only_files_that_exist_run() {
        let d = tempfile::tempdir().unwrap();
        for (f, dir) in [
            ("index.php", ""),
            ("a.php", "sub"),
            ("index.php", "admin"),
            ("photo.jpg", "up"),
            ("x.php", ".git"),
            ("BIG.PHP", ""),
        ] {
            std::fs::create_dir_all(d.path().join(dir)).unwrap();
            std::fs::write(d.path().join(dir).join(f), "x").unwrap();
        }
        let n =
            &crate::config::parser::parse_str("x {\nphp_fastcgi php:9000\n}", "t", Path::new("."))
                .unwrap()
                .sites[0]
                .directives[0];
        let p = PhpFastCgi::build(n, &[], Path::new(".")).unwrap();
        let run = |s: &str, i: &str| Pick::Run(s.into(), i.into());
        for (path, want) in [
            ("/", run("/index.php", "")),
            ("/sub/a.php", run("/sub/a.php", "")),
            ("/sub/a.php/x/y", run("/sub/a.php", "/x/y")),
            ("/admin", Pick::Slash),
            ("/admin/", run("/admin/index.php", "")),
            ("/up/photo.jpg", Pick::Pass),
            ("/up/photo.jpg/x.php", run("/index.php", "")),
            ("/pretty/url", run("/index.php", "")),
            ("/none.php", run("/index.php", "")),
            ("/.git/x.php", Pick::Refuse),
            ("/BIG.PHP", Pick::Refuse),
            ("/a\0.php", Pick::Refuse),
        ] {
            assert_eq!(p.pick(d.path(), path).await, want, "{path}");
        }
        let p = PhpFastCgi {
            path_info: false,
            ..p
        };
        for (path, script) in [
            ("/sub/a.php", "/sub/a.php"),
            ("/sub/a.php/x", "/index.php"),
            ("/sub/a.php/", "/index.php"),
        ] {
            assert_eq!(p.pick(d.path(), path).await, run(script, ""), "{path}");
        }
    }
}
