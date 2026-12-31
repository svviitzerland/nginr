//! `uwsgi` and `scgi`: apps that speak neither HTTP nor FastCGI, most of them in Python.
//!
//! ```text
//! uwsgi localhost:3031
//! scgi unix//run/app.sock
//! ```
//!
//! Both get the variables that FastCGI has. `SCRIPT_NAME` is empty and `PATH_INFO` the whole
//! path, as a WSGI app at the root of a site expects.

use super::fastcgi::{
    AbortOnDrop, Backends, Io, MAX_HEAD, collect, head_end, header_vars, no_answer, parse_head,
    read_more, sized,
};
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{
    BoxError, BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, canonical_path, error_response,
    request_host,
};
use crate::proxy::watch;
use crate::util::Cidr;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt, ReadHalf};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Uwsgi,
    Scgi,
}

pub struct Gateway {
    kind: Kind,
    ups: Backends,
    env: Vec<(String, Template)>,
    read_timeout: Duration,
    trusted: Vec<Cidr>,
    storage: PathBuf,
}

type Vars = Vec<(String, Vec<u8>)>;

/// The head of a request. None: it is longer than the protocol can say.
fn head(kind: Kind, vars: &Vars) -> Option<BytesMut> {
    let mut out = BytesMut::with_capacity(2048);
    match kind {
        Kind::Uwsgi => {
            let mut all = BytesMut::with_capacity(2048);
            for (k, v) in vars {
                for part in [k.as_bytes(), v] {
                    all.put_u16_le(u16::try_from(part.len()).ok()?);
                    all.put_slice(part);
                }
            }
            out.put_u8(0);
            out.put_u16_le(u16::try_from(all.len()).ok()?);
            out.put_u8(0);
            out.extend_from_slice(&all);
        }
        Kind::Scgi => {
            let len: usize = vars.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
            out.put_slice(format!("{len}:").as_bytes());
            for (k, v) in vars {
                // a zero byte ends a value, so there is none in it
                if v.contains(&0) || k.as_bytes().contains(&0) {
                    return None;
                }
                out.put_slice(k.as_bytes());
                out.put_u8(0);
                out.put_slice(v);
                out.put_u8(0);
            }
            out.put_u8(b',');
        }
    }
    Some(out)
}

impl Gateway {
    pub fn build(n: &Node, trusted: &[Cidr], storage: &Path) -> Result<Gateway, String> {
        let kind = match n.name.as_str() {
            "uwsgi" => Kind::Uwsgi,
            _ => Kind::Scgi,
        };
        let mut g = Gateway {
            kind,
            ups: Backends::build(n, "app:3031 or unix//run/app.sock")?,
            env: Vec::new(),
            read_timeout: Duration::from_secs(60),
            trusted: trusted.to_vec(),
            storage: storage.to_path_buf(),
        };
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("env", [k, v]) => g.env.push((k.clone(), Template::parse(v))),
                ("env", _) => return Err(format!("{}: usage: env <name> <value>", c.loc())),
                ("dial_timeout", _) => g.ups.dial_timeout = c.duration()?,
                ("read_timeout", _) => g.read_timeout = c.duration()?,
                (o, _) => return Err(format!("{}: unknown {} option '{o}'", c.loc(), n.name)),
            }
        }
        Ok(g)
    }

    fn name(&self) -> &'static str {
        match self.kind {
            Kind::Uwsgi => "uwsgi",
            Kind::Scgi => "scgi",
        }
    }

    fn vars(&self, req: &Req, ctx: &Ctx, length: Option<u64>) -> Vars {
        let asked = ctx.original_uri.path_and_query();
        let path = canonical_path(req.uri().path()).into_owned();
        let root = ctx.root.as_ref().map(|r| r.display().to_string());
        // SCGI wants the length first
        let mut out: Vars = [
            ("CONTENT_LENGTH", length.unwrap_or(0).to_string()),
            ("REQUEST_METHOD", req.method().as_str().into()),
            ("REQUEST_URI", asked.map_or("/", |p| p.as_str()).into()),
            ("SCRIPT_NAME", String::new()),
            ("DOCUMENT_URI", path.clone()),
            ("PATH_INFO", path),
            ("QUERY_STRING", req.uri().query().unwrap_or("").into()),
            (
                "SERVER_PROTOCOL",
                crate::http::placeholder::proto_str(req.version()).into(),
            ),
            ("REQUEST_SCHEME", ctx.scheme().into()),
            ("SERVER_NAME", request_host(req)),
            ("SERVER_ADDR", ctx.local.ip().to_string()),
            ("SERVER_PORT", ctx.local.port().to_string()),
            ("REMOTE_ADDR", ctx.client.to_string()),
            ("REMOTE_PORT", ctx.remote.port().to_string()),
            ("REMOTE_USER", ctx.user.clone().unwrap_or_default()),
            ("DOCUMENT_ROOT", root.unwrap_or_default()),
        ]
        .map(|(k, v)| (k.to_string(), v.into_bytes()))
        .to_vec();
        if self.kind == Kind::Scgi {
            out.push(("SCGI".into(), b"1".to_vec()));
        }
        if ctx.tls {
            out.push(("HTTPS".into(), b"on".to_vec()));
        }
        let ctype = req.headers().get(header::CONTENT_TYPE);
        let ctype = ctype.map_or(Vec::new(), |v| v.as_bytes().to_vec());
        out.push(("CONTENT_TYPE".into(), ctype));
        let trusted = self.trusted.iter().any(|c| c.contains(ctx.remote.ip()));
        header_vars(req, trusted, |k, v| out.push((k.to_string(), v.to_vec())));
        for (k, t) in &self.env {
            let v = t.render(req, ctx).into_bytes();
            match out.iter_mut().find(|(o, _)| o == k) {
                Some(o) => o.1 = v,
                None => out.push((k.clone(), v)),
            }
        }
        out
    }

    async fn run(&self, mut req: Req, ctx: &mut Ctx) -> Resp {
        let name = self.name();
        let fail = |ctx: &mut Ctx, s: StatusCode| {
            ctx.error_status = Some(s);
            error_response(s)
        };
        use http_body::Body as _;
        let mut length = sized(req.headers());
        if length.is_none() && !req.body().is_end_stream() {
            let (p, body) = req.into_parts();
            let (body, len) = match collect(body, &self.storage).await {
                Ok(b) => b,
                Err(s) => return fail(ctx, s),
            };
            length = Some(len);
            req = Req::from_parts(p, body);
        }
        let head_only = req.method() == http::Method::HEAD;
        let Some(first) = head(self.kind, &self.vars(&req, ctx, length)) else {
            return fail(ctx, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        };
        let Some((io, addr)) = self.ups.dial(name).await else {
            crate::metrics::UPSTREAM_ERRORS.inc();
            return fail(ctx, StatusCode::BAD_GATEWAY);
        };
        crate::metrics::UPSTREAM_REQUESTS.inc();
        ctx.upstream = Some(addr.shown());
        let (io, w) = tokio::io::split(io);
        let moved = Arc::new(AtomicU64::new(watch::now_ms()));
        let writer = tokio::spawn(send(w, first, req.into_body(), moved.clone()));
        let mut rd = Raw {
            io,
            limit: self.read_timeout,
            moved,
            _writer: AbortOnDrop(writer),
        };
        let mut buf = BytesMut::with_capacity(8192);
        let (len, skip) = loop {
            if let Some(s) = head_end(&buf) {
                break s;
            }
            if buf.len() > MAX_HEAD {
                tracing::warn!("{name}: the answer has no header");
                return fail(ctx, StatusCode::BAD_GATEWAY);
            }
            match rd.more(&mut buf).await {
                Ok(0) => {
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    tracing::warn!("{name}: the app closed the connection without an answer");
                    return fail(ctx, StatusCode::BAD_GATEWAY);
                }
                Ok(_) => {}
                Err(e) => {
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    tracing::warn!("{name}: {e}");
                    return fail(ctx, no_answer(&e));
                }
            }
        };
        let lines = buf.split_to(len);
        buf.advance(skip);
        let Some(mut resp) = parse_head(&lines) else {
            tracing::warn!("{name}: the answer has a broken header");
            return fail(ctx, StatusCode::BAD_GATEWAY);
        };
        super::strip_hop(resp.headers_mut(), false);
        // what is still to come, if the app said so and there is a body at all
        let empty = head_only
            || resp.status() == StatusCode::NO_CONTENT
            || resp.status() == StatusCode::NOT_MODIFIED;
        let left = sized(resp.headers()).filter(|_| !empty);
        let state = (Some(rd), buf.freeze(), left);
        let body = futures_util::stream::unfold(state, |(rd, first, left)| async move {
            // what is longer than the app said ends where it said, as in nginx
            let cut = |mut b: Bytes| {
                let Some(l) = left else { return (b, None) };
                if b.len() as u64 > l {
                    tracing::warn!("the app sent more than its Content-Length");
                    b.truncate(l as usize);
                }
                let left = l - b.len() as u64;
                (b, Some(left))
            };
            if left == Some(0) {
                return None;
            }
            if !first.is_empty() {
                let (b, left) = cut(first);
                return Some((Ok(http_body::Frame::data(b)), (rd, Bytes::new(), left)));
            }
            let mut rd = rd?;
            let mut buf = BytesMut::with_capacity(16 * 1024);
            match rd.more(&mut buf).await {
                // half a page must not pass for a whole one, a `cache` would keep it
                Ok(0) if left.is_some() => {
                    let e = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                    Some((Err(Box::new(e) as BoxError), (None, Bytes::new(), None)))
                }
                Ok(0) => None,
                Ok(_) => {
                    let (b, left) = cut(buf.freeze());
                    Some((
                        Ok(http_body::Frame::data(b)),
                        (Some(rd), Bytes::new(), left),
                    ))
                }
                Err(e) => Some((Err(Box::new(e) as BoxError), (None, Bytes::new(), None))),
            }
        });
        resp.map(|()| StreamBody::new(body).boxed_unsync())
    }
}

struct Raw {
    io: ReadHalf<Box<dyn Io>>,
    limit: Duration,
    moved: Arc<AtomicU64>,
    _writer: AbortOnDrop,
}

impl Raw {
    async fn more(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        read_more(&mut self.io, buf, &self.moved, self.limit).await
    }
}

async fn send(
    mut w: impl AsyncWrite + Unpin,
    head: BytesMut,
    mut body: crate::http::Body,
    moved: Arc<AtomicU64>,
) {
    if w.write_all(&head).await.is_err() {
        return;
    }
    loop {
        moved.store(watch::now_ms(), Ordering::Relaxed);
        match body.frame().await {
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref()
                    && w.write_all(d).await.is_err()
                {
                    return; // the app may answer without reading everything
                }
            }
            // it is cut off, so the app must not take it for whole: the length does not fit
            Some(Err(_)) => {
                let _ = w.shutdown().await;
                return;
            }
            None => {
                let _ = w.flush().await;
                return;
            }
        }
    }
}

impl Handler for Gateway {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move { Ok(self.run(req, ctx).await) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads() {
        let vars = vec![
            ("CONTENT_LENGTH".to_string(), b"0".to_vec()),
            ("A".to_string(), b"bc".to_vec()),
        ];
        let u = head(Kind::Uwsgi, &vars).unwrap();
        assert_eq!(
            &u[..],
            b"\0\x1a\0\0\x0e\0CONTENT_LENGTH\x01\x000\x01\0A\x02\0bc"
        );
        let s = head(Kind::Scgi, &vars).unwrap();
        assert_eq!(&s[..], b"22:CONTENT_LENGTH\x000\0A\0bc\0,");
        let long = vec![("A".to_string(), vec![b'x'; 70_000])];
        assert!(head(Kind::Uwsgi, &long).is_none());
        let zero = vec![("A".to_string(), b"x\0EVIL\0y".to_vec())];
        assert!(head(Kind::Scgi, &zero).is_none());
    }
}
