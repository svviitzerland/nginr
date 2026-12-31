//! `replace`: other text in the pages of an app, as `sub_filter` does in nginx.
//!
//! ```text
//! replace http://old.example.com https://example.com
//! replace {
//!     </head> "<script src=/x.js></script></head>"
//!     re "v[0-9]+" v2
//! }
//! ```
//!
//! With `any_case` in the block large and small letters are the same, and
//! `types=text/html,text/css` names the kinds of pages, else it is all text: HTML, CSS,
//! JavaScript, JSON and so on. With plain words a page passes
//! through while it is changed. An expression needs the whole page, so up to 16 MB are
//! collected, and a longer one goes on as it is.

use super::encode::{compressible, kind};
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{
    Body, BoxError, BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, full_body,
};
use aho_corasick::{AhoCorasick, MatchKind};
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use regex::bytes::{Regex, RegexBuilder};
use std::sync::Arc;

const MAX: usize = 16 << 20;

pub struct Replace {
    words: AhoCorasick,
    with: Vec<Template>,
    list: Arc<Vec<String>>,
    patterns: Vec<(Regex, Template)>,
    any_case: bool,
    types: Vec<String>,
    /// The new text can be another one the next time, for the same address.
    varies: bool,
}

impl Replace {
    pub fn build(n: &Node) -> Result<Replace, String> {
        let mut words = Vec::new();
        let mut with = Vec::new();
        let mut patterns = Vec::new();
        let mut rows: Vec<(&Node, Vec<&String>)> = Vec::new();
        if !n.args.is_empty() {
            rows.push((n, n.args.iter().collect()));
        }
        let (mut any_case, mut types) = (false, Vec::new());
        for c in n.children() {
            if c.args.is_empty() && c.name == "any_case" {
                any_case = true;
                continue;
            }
            if let (true, Some(t)) = (c.args.is_empty(), c.name.strip_prefix("types=")) {
                types.extend(t.split(',').map(kind));
                continue;
            }
            rows.push((c, std::iter::once(&c.name).chain(&c.args).collect()));
        }
        for (n, row) in rows {
            match row.as_slice() {
                [re, p, t] if *re == "re" => {
                    let re = RegexBuilder::new(p).case_insensitive(any_case).build();
                    let re = re.map_err(|e| format!("{}: bad regex: {e}", n.loc()))?;
                    patterns.push((re, Template::parse(t)));
                }
                [w, t] if !w.is_empty() => {
                    words.push((*w).clone());
                    with.push(Template::parse(t));
                }
                _ => {
                    return Err(format!(
                        "{}: usage: replace <text> <new text>, or replace re <expression> <new text>",
                        n.loc()
                    ));
                }
            }
        }
        if words.is_empty() && patterns.is_empty() {
            return Err(format!("{}: replace needs a text and a new one", n.loc()));
        }
        let list = Arc::new(words);
        let words = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .ascii_case_insensitive(any_case)
            .build(list.iter())
            .map_err(|e| format!("{}: {e}", n.loc()))?;
        let varies = |t: &Template| !t.by_address();
        Ok(Replace {
            words,
            varies: with.iter().any(varies) || patterns.iter().any(|(_, t)| varies(t)),
            with,
            list,
            patterns,
            any_case,
            types,
        })
    }
}

/// Goes through a page piece by piece.
struct Pass {
    words: AhoCorasick,
    list: Arc<Vec<String>>,
    with: Vec<String>,
    any_case: bool,
    /// What could be the start of a word that goes on in the next piece.
    held: BytesMut,
}

impl Pass {
    fn push(&mut self, more: &[u8], end: bool) -> Bytes {
        self.held.extend_from_slice(more);
        // from here on it may be a word that is not here in full. An event of a stream has to
        // go out at once, so nothing else is held back
        let len = self.held.len();
        let longest = self.list.iter().map(String::len).max().unwrap_or(0);
        let part = |i: &usize| {
            let tail = &self.held[*i..];
            let goes_on = |w: &String| {
                let start = w.as_bytes().get(..tail.len());
                w.len() > tail.len()
                    && start.is_some_and(|s| match self.any_case {
                        true => s.eq_ignore_ascii_case(tail),
                        false => s == tail,
                    })
            };
            self.list.iter().any(goes_on)
        };
        let sure = match end {
            true => len,
            false => (len.saturating_sub(longest)..len).find(part).unwrap_or(len),
        };
        let mut out = BytesMut::with_capacity(self.held.len());
        let mut done = 0;
        for m in self.words.find_iter(&self.held[..]) {
            if m.start() >= sure {
                break;
            }
            out.extend_from_slice(&self.held[done..m.start()]);
            out.extend_from_slice(self.with[m.pattern().as_usize()].as_bytes());
            done = m.end();
        }
        if done < sure {
            out.extend_from_slice(&self.held[done..sure]);
            done = sure;
        }
        let _ = self.held.split_to(done);
        out.freeze()
    }
}

fn stream(body: Body, pass: Pass) -> Body {
    let all = futures_util::stream::unfold(Some((body, pass)), |s| async move {
        let (mut body, mut pass) = s?;
        loop {
            let out = match body.frame().await {
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) => pass.push(&d, false),
                    Err(_) => continue,
                },
                Some(Err(e)) => return Some((Err(e), None)),
                None => {
                    let last = pass.push(&[], true);
                    let last = (!last.is_empty()).then(|| http_body::Frame::data(last))?;
                    return Some((Ok(last), None));
                }
            };
            if !out.is_empty() {
                let out = Ok(http_body::Frame::data(out));
                return Some((out, Some((body, pass))));
            }
        }
    });
    StreamBody::new(all).boxed_unsync()
}

/// Up to [`MAX`] of a body, and the rest if there is more.
async fn gather(mut body: Body) -> Result<(BytesMut, Option<Body>), BoxError> {
    let mut out = BytesMut::new();
    while let Some(f) = body.frame().await {
        if let Ok(d) = f?.into_data() {
            out.extend_from_slice(&d);
        }
        if out.len() > MAX {
            return Ok((out, Some(body)));
        }
    }
    Ok((out, None))
}

fn is_text(r: &Resp, types: &[String]) -> bool {
    let h = r.headers();
    let ct = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let plain = h
        .get(header::CONTENT_ENCODING)
        .is_none_or(|v| v == "identity");
    let whole = ![
        StatusCode::PARTIAL_CONTENT,
        StatusCode::NO_CONTENT,
        StatusCode::NOT_MODIFIED,
        StatusCode::SWITCHING_PROTOCOLS,
    ]
    .contains(&r.status());
    let text = |ct: &str| {
        let ct = kind(ct);
        if !types.is_empty() {
            return types.iter().any(|t| *t == ct || t == "*");
        }
        let bytes = [
            "font/",
            "image/x-",
            "application/wasm",
            "application/vnd.ms-fontobject",
        ];
        compressible(&ct) && !bytes.iter().any(|p| ct.starts_with(p))
    };
    whole && plain && ct.is_some_and(text)
}

impl Handler for Replace {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        // the app has to send it whole and uncompressed. `encode` is further out
        for h in [header::ACCEPT_ENCODING, header::RANGE, header::IF_RANGE] {
            req.headers_mut().remove(h);
        }
        // the page below may be the same while the text put into it is not
        if self.varies {
            for h in [header::IF_NONE_MATCH, header::IF_MODIFIED_SINCE] {
                req.headers_mut().remove(h);
            }
        }
        let with: Vec<String> = self.with.iter().map(|t| t.render(&req, ctx)).collect();
        let patterns: Vec<String> = (self.patterns.iter())
            .map(|(_, t)| t.render(&req, ctx))
            .collect();
        let head = req.method() == Method::HEAD;
        Box::pin(async move {
            let r = next.run(req, ctx).await?;
            if !is_text(&r, &self.types) {
                return Ok(r);
            }
            let (mut parts, body) = r.into_parts();
            let h = &mut parts.headers;
            h.remove(header::CONTENT_LENGTH);
            h.remove(header::ACCEPT_RANGES);
            h.remove("content-md5");
            h.remove("digest");
            if self.varies {
                h.remove(header::ETAG);
                h.remove(header::LAST_MODIFIED);
            }
            if let Some(e) = h.get(header::ETAG).and_then(|v| v.to_str().ok())
                && !e.starts_with("W/")
                && let Ok(weak) = HeaderValue::from_str(&format!("W/{e}"))
            {
                h.insert(header::ETAG, weak);
            }
            if head {
                return Ok(Resp::from_parts(parts, body));
            }
            let mut pass = Pass {
                words: self.words.clone(),
                list: self.list.clone(),
                with,
                any_case: self.any_case,
                held: BytesMut::new(),
            };
            let events = (parts.headers.get(header::CONTENT_TYPE))
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| kind(v) == "text/event-stream");
            if self.patterns.is_empty() || events {
                return Ok(Resp::from_parts(parts, stream(body, pass)));
            }
            let (all, rest) = match gather(body).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!("replace: the page broke off: {e}");
                    ctx.error_status = Some(StatusCode::BAD_GATEWAY);
                    return Ok(crate::http::error_response(StatusCode::BAD_GATEWAY));
                }
            };
            if let Some(rest) = rest {
                tracing::warn!("replace: a page is longer than 16 MB and stays as it is");
                let first = futures_util::stream::iter([Ok(http_body::Frame::data(all.freeze()))]);
                let rest = futures_util::StreamExt::chain(
                    first,
                    futures_util::StreamExt::filter_map(
                        http_body_util::BodyStream::new(rest),
                        |f| async move { Some(f) },
                    ),
                );
                return Ok(Resp::from_parts(
                    parts,
                    StreamBody::new(rest).boxed_unsync(),
                ));
            }
            let mut text = pass.push(&all, true);
            for ((re, _), with) in self.patterns.iter().zip(&patterns) {
                text = Bytes::from(re.replace_all(&text, with.as_bytes()).into_owned());
            }
            Ok(Resp::from_parts(parts, full_body(text)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn however_it_is_cut() {
        let words = ["old", "older", "x"];
        let with = ["NEW", "NEWER", "yy"];
        let text = "old older ol xold olde older";
        let want = "NEW NEWER ol yyNEW NEWe NEWER";
        for size in 1..text.len() + 1 {
            let mut p = Pass {
                words: AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(words)
                    .unwrap(),
                with: with.map(str::to_string).to_vec(),
                list: Arc::new(words.map(str::to_string).to_vec()),
                any_case: false,
                held: BytesMut::new(),
            };
            let mut out = Vec::new();
            for c in text.as_bytes().chunks(size) {
                out.extend_from_slice(&p.push(c, false));
            }
            out.extend_from_slice(&p.push(&[], true));
            assert_eq!(String::from_utf8(out).unwrap(), want, "{size}");
        }
    }
}
