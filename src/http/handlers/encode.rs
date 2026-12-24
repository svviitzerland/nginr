//! `encode [zstd] [br] [gzip] { minimum_length N; level L }` — streaming response compression.

use super::file_server::accepts;
use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp};
use async_compression::Level;
use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder, ZstdEncoder};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, BodyStream, StreamBody};
use tokio_util::io::{ReaderStream, StreamReader};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Enc {
    Zstd,
    Br,
    Gzip,
}

impl Enc {
    pub fn name(self) -> &'static str {
        match self {
            Enc::Zstd => "zstd",
            Enc::Br => "br",
            Enc::Gzip => "gzip",
        }
    }
}

pub struct Encode {
    encs: Vec<Enc>,
    min_len: u64,
    level: Option<i32>,
}

impl Encode {
    pub fn build(n: &Node) -> Result<Encode, String> {
        let mut encs = Vec::new();
        let parse = |s: &str| -> Result<Enc, String> {
            match s {
                "zstd" => Ok(Enc::Zstd),
                "br" => Ok(Enc::Br),
                "gzip" => Ok(Enc::Gzip),
                o => Err(format!("{}: unknown encoding '{o}'", n.loc())),
            }
        };
        for a in &n.args {
            encs.push(parse(a)?);
        }
        let mut min_len = 512;
        let mut level = None;
        for c in n.children() {
            match c.name.as_str() {
                "minimum_length" => {
                    min_len = c
                        .args
                        .first()
                        .and_then(|v| crate::util::parse_size(v))
                        .ok_or_else(|| format!("{}: bad minimum_length", c.loc()))?
                }
                "level" => level = c.args.first().and_then(|v| v.parse().ok()),
                "zstd" | "br" | "gzip" => encs.push(parse(&c.name)?),
                other => return Err(format!("{}: unknown encode option '{other}'", c.loc())),
            }
        }
        if encs.is_empty() {
            encs = vec![Enc::Zstd, Enc::Br, Enc::Gzip];
        }
        Ok(Encode {
            encs,
            min_len,
            level,
        })
    }

    pub fn default_set() -> Encode {
        Encode {
            encs: vec![Enc::Zstd, Enc::Br, Enc::Gzip],
            min_len: 512,
            level: None,
        }
    }

    pub fn fast_plan(&self) -> crate::fast::files::EncPlan {
        crate::fast::files::EncPlan {
            encs: self.encs.clone(),
            min_len: self.min_len,
            level: self.level,
        }
    }

    fn pick(&self, accept: &str) -> Option<Enc> {
        self.encs
            .iter()
            .copied()
            .find(|e| accepts(accept, e.name()))
    }
}

pub fn compressible(ct: &str) -> bool {
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
        || matches!(
            ct.as_str(),
            "application/json"
                | "application/javascript"
                | "application/x-javascript"
                | "application/xml"
                | "application/wasm"
                | "application/manifest+json"
                | "application/x-ndjson"
                | "application/graphql-response+json"
                | "image/svg+xml"
                | "image/x-icon"
                | "font/ttf"
                | "font/otf"
                | "application/vnd.ms-fontobject"
        )
}

fn should_encode(resp: &Resp, method: &Method, min_len: u64) -> bool {
    let s = resp.status();
    if s.is_informational()
        || s == StatusCode::NO_CONTENT
        || s == StatusCode::NOT_MODIFIED
        || s == StatusCode::PARTIAL_CONTENT
    {
        return false;
    }
    if method == Method::HEAD {
        return false;
    }
    let h = resp.headers();
    if h.contains_key(header::CONTENT_ENCODING) {
        return false;
    }
    if h.get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("no-transform"))
    {
        return false;
    }
    let Some(ct) = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if !compressible(ct) || ct.starts_with("text/event-stream") {
        return false;
    }
    if let Some(len) = h
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        && len < min_len
    {
        return false;
    }
    true
}

fn quality(enc: Enc, level: Option<i32>) -> Level {
    Level::Precise(level.unwrap_or(match enc {
        Enc::Gzip => 5,
        Enc::Br => 4,
        Enc::Zstd => 3,
    }))
}

/// Compress a whole in-memory body at once (the fast lane caches the result).
pub fn compress_bytes(data: &[u8], enc: Enc, level: Option<i32>) -> Option<Vec<u8>> {
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;
    let lvl = quality(enc, level);
    let mut out = Vec::with_capacity(data.len() / 3 + 64);
    // the source is memory, so the encoder never waits and one poll finishes it
    let done = match enc {
        Enc::Gzip => GzipEncoder::with_quality(data, lvl)
            .read_to_end(&mut out)
            .now_or_never(),
        Enc::Br => BrotliEncoder::with_quality(data, lvl)
            .read_to_end(&mut out)
            .now_or_never(),
        Enc::Zstd => ZstdEncoder::with_quality(data, lvl)
            .read_to_end(&mut out)
            .now_or_never(),
    };
    matches!(done, Some(Ok(_))).then_some(out)
}

/// What all running encoders may hold together, in units of half a megabyte: 256 MB. An
/// encoder keeps its memory for as long as its client takes to read, so slow clients could
/// use up the machine. Whoever comes on top of that gets the plain response.
const BUDGET: usize = 512;
static ENCODERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BUDGET);

/// Units an encoder takes, measured and rounded up.
fn weight(enc: Enc, level: Option<i32>) -> u32 {
    match (enc, level) {
        (Enc::Gzip, _) => 1,
        (Enc::Zstd, None | Some(..=3)) => 2,
        (Enc::Zstd, _) => 6,
        (Enc::Br, None | Some(..=4)) => 5,
        (Enc::Br, Some(..=9)) => 8,
        (Enc::Br, _) => 32,
    }
}

/// How far back a stream may refer: 128 KB. Larger windows cost memory and gain next to
/// nothing on the size of a web page.
const WINDOW_LOG: u32 = 17;

pub fn compress(resp: Resp, enc: Enc, level: Option<i32>) -> Resp {
    let Ok(turn) = ENCODERS.try_acquire_many(weight(enc, level)) else {
        return vary(resp);
    };
    let (mut parts, body) = resp.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::ACCEPT_RANGES);
    parts.headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(enc.name()),
    );
    parts
        .headers
        .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if let Some(et) = parts
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    {
        // body bytes differ → strong ETag must change
        let weak = if et.starts_with("W/") {
            et
        } else {
            format!("W/{et}")
        };
        if let Ok(v) = HeaderValue::from_str(&weak) {
            parts.headers.insert(header::ETAG, v);
        }
    }
    let stream = BodyStream::new(body)
        .try_filter_map(|f| async move { Ok(f.into_data().ok()) })
        .map_err(std::io::Error::other);
    let reader = StreamReader::new(stream);
    let body = match enc {
        Enc::Gzip => {
            let lvl = quality(enc, level);
            boxed(
                ReaderStream::new(GzipEncoder::with_quality(reader, lvl)),
                turn,
            )
        }
        Enc::Br => {
            use async_compression::brotli::EncoderParams;
            let p = EncoderParams::default()
                .quality(quality(enc, level))
                .window_size(WINDOW_LOG as i32)
                .block_size(16);
            boxed(
                ReaderStream::new(BrotliEncoder::with_params(reader, p)),
                turn,
            )
        }
        Enc::Zstd => {
            let lvl = quality(enc, level);
            use async_compression::zstd::CParameter as P;
            let mut params = vec![P::window_log(WINDOW_LOG)];
            if level.is_none_or(|l| l <= 3) {
                params.extend([P::hash_log(15), P::chain_log(15)]);
            }
            boxed(
                ReaderStream::new(ZstdEncoder::with_quality_and_params(reader, lvl, &params)),
                turn,
            )
        }
    };
    http::Response::from_parts(parts, body)
}

fn vary(mut resp: Resp) -> Resp {
    resp.headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    resp
}

fn boxed<S>(s: S, turn: tokio::sync::SemaphorePermit<'static>) -> crate::http::Body
where
    S: futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static,
{
    StreamBody::new(
        s.map_ok(move |b| {
            // held until the body is gone
            let _turn = &turn;
            http_body::Frame::data(b)
        })
        .map_err(|e| Box::new(e) as crate::http::BoxError),
    )
    .boxed_unsync()
}

impl Handler for Encode {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let accept = req
                .headers()
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let method = req.method().clone();
            let mut resp = next.run(req, ctx).await?;
            if let Some(enc) = self.pick(&accept)
                && should_encode(&resp, &method, self.min_len)
            {
                return Ok(compress(resp, enc, self.level));
            }
            // The answer could have been compressed for another client, so a cache must
            // key on Accept-Encoding even when this one gets the plain form.
            let varies = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| compressible(ct) && !ct.starts_with("text/event-stream"));
            if varies && !resp.headers().contains_key(header::CONTENT_ENCODING) {
                resp = vary(resp);
            }
            Ok(resp)
        })
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Encode(self))
    }
}
