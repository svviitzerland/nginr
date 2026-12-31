//! `header` / `request_header`.
//!
//! Unlike nginx's `add_header` (where a child block silently discards the parent's headers),
//! header directives here compose: every matching `header` along the chain applies, and
//! response header edits run after the response is produced, so the config always wins. Where
//! two of them set the same field, the inner one counts, and in one block the later one.

use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};
use http::{HeaderMap, HeaderName, HeaderValue};
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum Op {
    Set(HeaderName, Template),
    Add(HeaderName, Template),
    Default(HeaderName, Template),
    Delete(HeaderName),
    DeletePrefix(String),
    Replace(HeaderName, String, String),
}

pub fn parse_op(field: &str, vals: &[String], n: &Node) -> Result<Op, String> {
    let hn = |s: &str| {
        HeaderName::from_bytes(s.as_bytes())
            .map_err(|_| format!("{}: invalid header name '{s}'", n.loc()))
    };
    let field = field.strip_prefix('>').unwrap_or(field);
    if let Some(f) = field.strip_prefix('-') {
        if let Some(pre) = f.strip_suffix('*') {
            return Ok(Op::DeletePrefix(pre.to_ascii_lowercase()));
        }
        return Ok(Op::Delete(hn(f)?));
    }
    if let Some(f) = field.strip_prefix('+') {
        return Ok(Op::Add(hn(f)?, Template::parse(&vals.join(" "))));
    }
    if let Some(f) = field.strip_prefix('?') {
        return Ok(Op::Default(hn(f)?, Template::parse(&vals.join(" "))));
    }
    match vals {
        [] => Err(format!(
            "{}: header '{field}' needs a value (use -{field} to delete)",
            n.loc()
        )),
        [find, repl] => Ok(Op::Replace(hn(field)?, find.clone(), repl.clone())),
        _ => Ok(Op::Set(hn(field)?, Template::parse(&vals.join(" ")))),
    }
}

pub fn apply(ops: &[Op], h: &mut HeaderMap, req: &Req, ctx: &Ctx) {
    for op in ops {
        match op {
            Op::Set(k, t) => match HeaderValue::from_str(&t.render(req, ctx)) {
                Ok(v) => {
                    h.insert(k.clone(), v);
                }
                // not a value a header can have. The one the client sent must not stay.
                Err(_) => {
                    h.remove(k);
                }
            },
            Op::Add(k, t) => {
                if let Ok(v) = HeaderValue::from_str(&t.render(req, ctx)) {
                    h.append(k.clone(), v);
                }
            }
            Op::Default(k, t) => {
                if !h.contains_key(k)
                    && let Ok(v) = HeaderValue::from_str(&t.render(req, ctx))
                {
                    h.insert(k.clone(), v);
                }
            }
            Op::Delete(k) => {
                h.remove(k);
            }
            Op::DeletePrefix(p) => {
                let keys: Vec<HeaderName> = h
                    .keys()
                    .filter(|k| k.as_str().starts_with(p.as_str()))
                    .cloned()
                    .collect();
                for k in keys {
                    h.remove(k);
                }
            }
            Op::Replace(k, find, repl) => {
                let new: Vec<HeaderValue> = h
                    .get_all(k)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .filter_map(|v| {
                        // `^http://a` only where a value starts with it
                        let new = match find.strip_prefix('^') {
                            Some(f) => match v.strip_prefix(f) {
                                Some(rest) => format!("{repl}{rest}"),
                                None => v.to_string(),
                            },
                            None => v.replace(find.as_str(), repl),
                        };
                        HeaderValue::from_str(&new).ok()
                    })
                    .collect();
                h.remove(k);
                for v in new {
                    h.append(k.clone(), v);
                }
            }
        }
    }
}

/// The names that `header` directives set, each with a bit of its own. So a request can
/// carry along at no cost which of them its answer has already. Those after the 64th have
/// none, and there the outer directive counts.
#[derive(Default, Clone)]
pub struct Names(Arc<Mutex<Vec<HeaderName>>>);

impl Names {
    fn bit(&self, k: &HeaderName) -> u64 {
        let mut all = self.0.lock();
        let at = all.iter().position(|n| n == k).unwrap_or_else(|| {
            all.push(k.clone());
            all.len() - 1
        });
        1u64.checked_shl(at as u32).unwrap_or(0)
    }

    /// The names behind the bits, for an answer that is kept longer than this config.
    pub fn of(&self, bits: u64) -> Vec<HeaderName> {
        if bits == 0 {
            return Vec::new();
        }
        let all = self.0.lock();
        let set = all.iter().take(64).enumerate();
        set.filter(|(i, _)| bits >> i & 1 == 1)
            .map(|(_, n)| n.clone())
            .collect()
    }

    pub fn bits(&self, names: &[HeaderName]) -> u64 {
        if names.is_empty() {
            return 0;
        }
        let all = self.0.lock();
        let set = all.iter().take(64).enumerate();
        set.filter(|(_, n)| names.contains(n))
            .fold(0, |b, (i, _)| b | 1 << i)
    }
}

/// Response extension: the config removed the Server header on purpose.
#[derive(Clone, Copy)]
pub struct NoServerHeader;

pub struct Header {
    ops: Vec<Op>,
    /// The bit of each operation that sets a field, and all of them together.
    bits: Vec<u64>,
    sets: u64,
    request: bool,
    dynamic: bool,
}

impl Header {
    pub fn build(n: &Node, request: bool, names: &Names) -> Result<Header, String> {
        let mut ops = Vec::new();
        if let Some(field) = n.args.first() {
            ops.push(parse_op(field, &n.args[1..], n)?);
        }
        for c in n.children() {
            ops.push(parse_op(&c.name, &c.args, c)?);
        }
        if ops.is_empty() {
            return Err(format!("{}: {} needs at least one field", n.loc(), n.name));
        }
        let dynamic = ops.iter().any(|o| match o {
            Op::Set(_, t) | Op::Add(_, t) | Op::Default(_, t) => !t.is_static(),
            _ => false,
        });
        let mut set = |o: &Op| match o {
            // our own `Alt-Svc` is the innermost, and there to be changed
            Op::Set(k, _) if k != http::header::ALT_SVC => names.bit(k),
            _ => 0,
        };
        let bits: Vec<u64> = ops.iter().map(&mut set).collect();
        Ok(Header {
            sets: bits.iter().fold(0, |a, b| a | b),
            bits,
            ops,
            request,
            dynamic,
        })
    }
}

/// How a fixed response field combines with what the response already carries.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum FixedMode {
    Set,
    Add,
    Default,
}

impl Header {
    /// The response fields this directive adds, when all of them are fixed text. The fast
    /// lane appends those as prepared bytes. None: only the handler chain can apply it.
    pub fn fixed_fields(&self) -> Option<Vec<(&str, &str, FixedMode)>> {
        if self.request {
            return None;
        }
        self.ops
            .iter()
            .map(|op| {
                let (k, t, mode) = match op {
                    Op::Set(k, t) => (k, t, FixedMode::Set),
                    Op::Add(k, t) => (k, t, FixedMode::Add),
                    Op::Default(k, t) => (k, t, FixedMode::Default),
                    _ => return None,
                };
                let v = t.literal()?;
                HeaderValue::from_str(v).ok()?;
                Some((k.as_str(), v, mode))
            })
            .collect()
    }
}

/// Copy of the request line + headers (no body) for rendering placeholders later.
pub fn snapshot(req: &Req) -> Req {
    let mut s = http::Request::new(crate::http::empty_body());
    *s.method_mut() = req.method().clone();
    *s.uri_mut() = req.uri().clone();
    *s.version_mut() = req.version();
    *s.headers_mut() = req.headers().clone();
    s
}

impl Header {
    /// `X-Real-IP {remote_host}` tells the app who asks and chooses nothing.
    fn chosen(&self, ctx: &mut Ctx) {
        let tells = |o: &Op| match o {
            Op::Set(_, t) | Op::Add(_, t) | Op::Default(_, t) => t.direct(),
            _ => false,
        };
        let host = |o: &Op| matches!(o, Op::Set(h, _) | Op::Add(h, _) | Op::Default(h, _) if *h == http::header::HOST);
        // the host counts as a part of the address, also for a `cache` around this
        ctx.private |= self.ops.iter().any(|o| host(o) && tells(o));
        if !self.ops.iter().all(tells) {
            ctx.choose();
        }
    }
}

impl Handler for Header {
    fn skipped(&self, ctx: &mut Ctx) {
        if self.request {
            self.chosen(ctx);
        }
    }
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            if self.request {
                // placeholders read the request, so it keeps its fields meanwhile
                let mut h = req.headers().clone();
                apply(&self.ops, &mut h, &req, ctx);
                *req.headers_mut() = h;
                self.chosen(ctx);
                return next.run(req, ctx).await;
            }
            // Snapshot what placeholders might need from the request before handing it on.
            let snapshot = if self.dynamic {
                snapshot(&req)
            } else {
                http::Request::new(crate::http::empty_body())
            };
            let mut resp = next.run(req, ctx).await?;
            if self.sets & ctx.decided == 0 {
                apply(&self.ops, resp.headers_mut(), &snapshot, ctx);
            } else {
                let all = self.ops.iter().zip(&self.bits);
                let open = all.filter(|(_, b)| *b & ctx.decided == 0);
                let ops: Vec<Op> = open.map(|(o, _)| o.clone()).collect();
                apply(&ops, resp.headers_mut(), &snapshot, ctx);
            }
            ctx.decided |= self.sets;
            if self
                .ops
                .iter()
                .any(|o| matches!(o, Op::Delete(h) if h == http::header::SERVER))
            {
                resp.extensions_mut().insert(NoServerHeader);
            }
            Ok(resp)
        })
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Header(self))
    }
}
