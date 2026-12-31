//! Directive registry and the small built-in handlers.

pub mod accel;
pub mod auth;
pub mod ban;
pub mod cache;
pub mod challenge;
pub mod circuit;
pub mod encode;
pub mod file_server;
pub mod forward_auth;
pub mod headers;
pub mod htpasswd;
pub mod intercept;
pub mod limits;
pub mod map;
pub mod mirror;
pub mod plugin;
pub mod replace;
pub mod rewrite;
pub mod secure_link;
pub mod split;
pub mod waf;

use super::placeholder::Template;
use super::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, SharedHandler, error_response};
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use http::{HeaderValue, Response, StatusCode};
use std::sync::Arc;

const KNOWN: &[&str] = &[
    "root",
    "vars",
    "allow",
    "deny",
    "header",
    "request_header",
    "request_body",
    "ban",
    "waf",
    "challenge",
    "redir",
    "rewrite",
    "uri",
    "try_files",
    "basic_auth",
    "basicauth",
    "forward_auth",
    "rate_limit",
    "limit_conn",
    "mirror",
    "split",
    "intercept",
    "skip_log",
    "encode",
    "cache",
    "handle",
    "handle_path",
    "location",
    "route",
    "abort",
    "error",
    "respond",
    "metrics",
    "status",
    "ai",
    "ui",
    "php_fastcgi",
    "uwsgi",
    "scgi",
    "map",
    "replace",
    "secure_link",
    "accel_redirect",
    "circuit_breaker",
    "reverse_proxy",
    "file_server",
];

pub fn is_known(name: &str) -> bool {
    KNOWN.contains(&name)
}

/// The complaint about a directive that does not exist, with the one that was probably meant.
pub fn unknown(n: &Node) -> String {
    let near = crate::http::route::ORDER
        .iter()
        .chain(crate::http::route::SITE_LEVEL)
        .map(|k| (crate::util::distance(&n.name, k), k))
        .min()
        .filter(|(d, _)| *d <= 2 && *d < n.name.len() / 2);
    let hint = near.map_or(String::new(), |(_, k)| format!(". Did you mean '{k}'?"));
    format!("{}: unknown directive '{}'{hint}", n.loc(), n.name)
}

pub fn build(n: &Node, b: &mut BuildCtx) -> Result<SharedHandler, String> {
    match n.name.as_str() {
        "abort" | "status" | "metrics" | "skip_log" => n.at_most(0)?,
        "root" | "rewrite" => n.at_most(1)?,
        "redir" | "error" => n.at_most(2)?,
        "try_files" | "uri" => n.no_block()?,
        "cache" => Node {
            block: None,
            ..n.clone()
        }
        .at_most(0)?,
        _ => {}
    }
    Ok(match n.name.as_str() {
        "respond" => Arc::new(Respond::build(n)?),
        "redir" => Arc::new(Redir::build(n)?),
        "abort" => Arc::new(AbortH),
        "error" => Arc::new(ErrorH::build(n)?),
        "root" => Arc::new(Root::build(n, b.root_at.take())?),
        "vars" => Arc::new(Vars::build(n)?),
        "header" => Arc::new(headers::Header::build(n, false, &b.names_set)?),
        "request_header" => Arc::new(headers::Header::build(n, true, &b.names_set)?),
        "rewrite" => Arc::new(rewrite::Rewrite::build(n)?),
        "uri" => Arc::new(rewrite::Uri::build(n)?),
        "try_files" => Arc::new(rewrite::TryFiles::build(n, b.in_location)?),
        "allow" | "deny" => Arc::new(limits::Access::build(&[(None, n.clone())], |_| true)?),
        "ban" => Arc::new(ban::Ban::build(n, b)?),
        "waf" => Arc::new(waf::Waf::build(n)?),
        "request_body" => Arc::new(limits::RequestBody::build(n)?),
        "rate_limit" => Arc::new(limits::RateLimit::build(n, b)?),
        "limit_conn" => Arc::new(limits::LimitConn::build(n)?),
        "mirror" => Arc::new(mirror::Mirror::build(n, b)?),
        "intercept" => Arc::new(intercept::Intercept::build(n, b)?),
        "skip_log" => Arc::new(SkipLog),
        "split" => Arc::new(split::Split::build(n, b)?),
        "basic_auth" | "basicauth" => Arc::new(auth::BasicAuth::build(n)?),
        "encode" => Arc::new(encode::Encode::build(n)?),
        "cache" => Arc::new(cache::Cache::build(n, b)?),
        "file_server" => Arc::new(file_server::FileServer::build(n)?),
        "reverse_proxy" => match map::Chosen::build(n, b)? {
            Some(c) => Arc::new(c),
            None => Arc::new(crate::proxy::ReverseProxy::build(n, b)?),
        },
        "map" => Arc::new(map::Map::build(n)?),
        "replace" => Arc::new(replace::Replace::build(n)?),
        "secure_link" => Arc::new(secure_link::SecureLink::build(n)?),
        "accel_redirect" => Arc::new(accel::Accel::build(n)?),
        "circuit_breaker" => Arc::new(circuit::Circuit::build(n)?),
        "uwsgi" | "scgi" => Arc::new(crate::proxy::gateway::Gateway::build(
            n,
            &b.global.trusted_proxies,
            &b.global.storage,
        )?),
        "forward_auth" => Arc::new(forward_auth::ForwardAuth::build(n, b)?),
        "ai" => {
            let ai = Arc::new(crate::ai::Ai::build(n, &b.global.storage, &b.saved)?);
            b.ai.push(ai.clone());
            ai
        }
        "ui" => Arc::new(crate::ui::Ui::build(n)?),
        "plugin" => Arc::new(plugin::PluginH::build(n, b)?),
        "challenge" => Arc::new(challenge::Challenge::build(n, b)?),
        "php_fastcgi" => Arc::new(crate::proxy::fastcgi::PhpFastCgi::build(
            n,
            &b.global.trusted_proxies,
            &b.global.storage,
        )?),
        "status" => Arc::new(StatusH),
        "metrics" => Arc::new(MetricsH),
        _ => return Err(unknown(n)),
    })
}

fn parse_status(s: &str, n: &Node) -> Result<StatusCode, String> {
    s.parse::<u16>()
        .ok()
        .and_then(|c| StatusCode::from_u16(c).ok())
        .ok_or_else(|| format!("{}: invalid status code '{s}'", n.loc()))
}

/// `respond [<matcher>] [<body>|<status>] [<status>] { body ..; close }`
pub struct Respond {
    status: StatusCode,
    body: Option<Template>,
    /// Decided by what the config says, never by what a client puts into a placeholder.
    ctype: &'static str,
    close: bool,
}

fn respond_type(body: &str) -> &'static str {
    let b = body.trim_start();
    let next = b.get(1..).unwrap_or("").trim_start();
    if b.starts_with('<') {
        "text/html; charset=utf-8"
    } else if b.starts_with('[') || (b.starts_with('{') && next.starts_with(['"', '}'])) {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    }
}

impl Respond {
    fn build(n: &Node) -> Result<Respond, String> {
        let mut status = StatusCode::OK;
        let mut body = None;
        match n.args.as_slice() {
            [] => {}
            [one] => {
                if one.len() == 3 && one.chars().all(|c| c.is_ascii_digit()) {
                    status = parse_status(one, n)?;
                } else {
                    body = Some(Template::parse(one));
                }
            }
            [b, s] => {
                body = Some(Template::parse(b));
                status = parse_status(s, n)?;
            }
            _ => {
                return Err(format!(
                    "{}: respond takes at most a body and a status",
                    n.loc()
                ));
            }
        }
        if status.is_informational() {
            // the client would go on waiting for the answer itself
            return Err(format!(
                "{}: {} is not a whole answer",
                n.loc(),
                status.as_u16()
            ));
        }
        let mut close = false;
        for c in n.children() {
            match c.name.as_str() {
                "body" => body = Some(Template::parse(&c.args.join(" "))),
                "close" => close = true,
                other => return Err(format!("{}: unknown respond option '{other}'", c.loc())),
            }
        }
        Ok(Respond {
            status,
            ctype: respond_type(body.as_ref().map_or("", |b| b.raw())),
            body,
            close,
        })
    }
}

impl Handler for Respond {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let body = self
            .body
            .as_ref()
            .map(|t| t.render(&req, ctx))
            .unwrap_or_default();
        let mut r = Response::new(super::full_body(body.clone()));
        *r.status_mut() = self.status;
        if !body.is_empty() {
            r.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(self.ctype),
            );
        }
        if self.close {
            r.headers_mut()
                .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        Box::pin(async move { Ok(r) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

/// `redir [<matcher>] <to> [<code>|permanent|temporary|html]`
pub struct Redir {
    to: Template,
    status: StatusCode,
}

impl Redir {
    fn build(n: &Node) -> Result<Redir, String> {
        let to = n
            .args
            .first()
            .ok_or_else(|| format!("{}: redir needs a target", n.loc()))?;
        let status = match n.args.get(1).map(String::as_str) {
            None | Some("temporary") => StatusCode::FOUND,
            Some("permanent") => StatusCode::MOVED_PERMANENTLY,
            Some("html") => StatusCode::OK,
            Some(s) => {
                let code = parse_status(s, n)?;
                if !code.is_redirection() {
                    return Err(format!("{}: {s} does not send anybody anywhere", n.loc()));
                }
                code
            }
        };
        Ok(Redir {
            to: Template::parse(to),
            status,
        })
    }
}

impl Handler for Redir {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let to = self.to.render(&req, ctx);
        let r = if self.status == StatusCode::OK {
            let esc = to
                .replace('&', "&amp;")
                .replace('"', "&quot;")
                .replace('<', "&lt;");
            let mut r = Response::new(super::full_body(format!(
                "<!DOCTYPE html><html><head><title>Redirecting...</title><meta http-equiv=\"refresh\" content=\"0; URL='{esc}'\"></head><body>Redirecting to <a href=\"{esc}\">{esc}</a>...</body></html>"
            )));
            r.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            r
        } else {
            let mut r = Response::new(super::empty_body());
            *r.status_mut() = self.status;
            if let Ok(v) = HeaderValue::from_str(&to) {
                r.headers_mut().insert(http::header::LOCATION, v);
            }
            r
        };
        Box::pin(async move { Ok(r) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

/// `skip_log`: nothing about the request goes into the access log.
struct SkipLog;
impl Handler for SkipLog {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.quiet = true;
        next.run(req, ctx)
    }
}

/// `status`: the status page of the admin API, for a browser that can not reach that.
pub struct StatusH;
impl Handler for StatusH {
    fn handle<'a>(
        &'a self,
        _req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        let r = match crate::admin::status() {
            Some(page) => {
                let mut r = Response::new(super::full_body(page));
                for (k, v) in [
                    (http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (http::header::CACHE_CONTROL, "no-store"),
                ] {
                    r.headers_mut().insert(k, HeaderValue::from_static(v));
                }
                r
            }
            None => super::not_found(),
        };
        Box::pin(async move { Ok(r) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

pub struct AbortH;
impl Handler for AbortH {
    fn handle<'a>(
        &'a self,
        _req: Req,
        _ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async { Err(super::Abort) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

/// `error [<matcher>] [<message>] <status>` — triggers handle_errors.
pub struct ErrorH {
    status: StatusCode,
    msg: Option<String>,
}
impl ErrorH {
    fn build(n: &Node) -> Result<ErrorH, String> {
        let parse_status = |s: &str, n: &Node| {
            let code = parse_status(s, n)?;
            match code.as_u16() {
                400..=599 => Ok(code),
                _ => Err(format!("{}: {s} is not an error", n.loc())),
            }
        };
        match n.args.as_slice() {
            [s] if s.chars().all(|c| c.is_ascii_digit()) => Ok(ErrorH {
                status: parse_status(s, n)?,
                msg: None,
            }),
            [m] => Ok(ErrorH {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                msg: Some(m.clone()),
            }),
            [m, s] => Ok(ErrorH {
                status: parse_status(s, n)?,
                msg: Some(m.clone()),
            }),
            _ => Err(format!("{}: usage: error [<message>] <status>", n.loc())),
        }
    }
}
impl Handler for ErrorH {
    fn handle<'a>(
        &'a self,
        _req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        if let Some(m) = &self.msg {
            ctx.vars.insert("err.message".into(), m.clone());
        }
        let r = error_response(self.status);
        Box::pin(async move { Ok(r) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}

/// `root [<matcher>] <path>`
pub struct Root {
    path: Arc<Template>,
    /// Set when the path has no placeholders.
    fixed: Option<std::path::PathBuf>,
    /// How many `..` the config itself has in the path.
    ups: usize,
    /// Its block and its place among those there, if some of them wait for a variable. The
    /// last one that fits counts, whenever it runs.
    at: Option<(u32, u32)>,
}

fn ups(path: &str) -> usize {
    path.split(['/', '\\']).filter(|c| *c == "..").count()
}

impl Root {
    fn build(n: &Node, at: Option<(u32, u32)>) -> Result<Root, String> {
        let p = n
            .args
            .first()
            .ok_or_else(|| format!("{}: root needs a path", n.loc()))?;
        let path = Template::parse(p);
        let fixed = (path.is_static() && !p.contains('\\')).then(|| p.into());
        Ok(Root {
            path: path.into(),
            fixed,
            ups: ups(p),
            at,
        })
    }
}
impl Handler for Root {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        if let Some((block, at)) = self.at {
            let so_far = &mut ctx.about().root_at;
            if so_far.is_some_and(|(b, last)| b == block && at < last) {
                return next.run(req, ctx);
            }
            *so_far = self.at;
        } else if let Some(a) = &mut ctx.about {
            a.root_at = None;
        }
        if let Some(p) = &self.fixed {
            ctx.root = Some(p.clone());
            ctx.choose();
            return next.run(req, ctx);
        }
        let root = self.path.render(&req, ctx);
        // a placeholder may pick a directory below the path, not climb out of it
        // and one that is empty would leave the folder nginr was started in
        if root.is_empty() || ups(&root) != self.ups || root.contains('\0') {
            return Box::pin(async { Ok(super::not_found()) });
        }
        ctx.root = Some(root.into());
        ctx.choose();
        if self.path.direct() {
            ctx.about().chosen_as.push(self.path.clone());
        }
        next.run(req, ctx)
    }
    fn fast(&self) -> Option<super::FastKind<'_>> {
        self.fixed.as_deref().map(super::FastKind::Root)
    }
    fn skipped(&self, ctx: &mut Ctx) {
        ctx.choose();
    }
}

/// `vars [<matcher>] <name> <value>` or a block of pairs.
pub struct Vars {
    pairs: Vec<(String, Template)>,
}
impl Vars {
    fn build(n: &Node) -> Result<Vars, String> {
        let mut pairs = Vec::new();
        if n.args.len() == 1 || n.args.is_empty() && n.children().is_empty() {
            return Err(format!("{}: vars needs a name and a value", n.loc()));
        }
        if n.args.len() >= 2 {
            pairs.push((n.args[0].clone(), Template::parse(&n.args[1..].join(" "))));
        }
        for c in n.children() {
            pairs.push((c.name.clone(), Template::parse(&c.args.join(" "))));
        }
        Ok(Vars { pairs })
    }
}
impl Handler for Vars {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        // a value can be the same for all, and who gets it not
        let by = ctx.by_visitor();
        for (k, t) in &self.pairs {
            let v = t.render(&req, ctx);
            let own = t.personal(ctx);
            ctx.set_var(k, v, own);
            if by {
                ctx.choose_var(k);
            }
        }
        next.run(req, ctx)
    }
    fn skipped(&self, ctx: &mut Ctx) {
        self.pairs.iter().for_each(|(k, _)| ctx.choose_var(k));
    }
}

/// `metrics` — Prometheus exposition at the matched path.
pub struct MetricsH;
impl Handler for MetricsH {
    fn handle<'a>(
        &'a self,
        _req: Req,
        _ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let mut r = Response::new(super::full_body(crate::metrics::render()));
        r.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4"),
        );
        Box::pin(async move { Ok(r) })
    }
    fn is_terminal(&self) -> bool {
        true
    }
}
