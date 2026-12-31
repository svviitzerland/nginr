//! `forward_auth`: ask another service whether a request may pass (Authelia, Authentik,
//! oauth2-proxy, or a route of your own).
//!
//! ```text
//! forward_auth authelia:9091 {
//!     uri /api/authz/forward-auth
//!     copy_headers Remote-User Remote-Groups
//!     login https://auth.example.com/?rd={scheme}://{host}{orig_uri_escaped}
//! }
//! ```
//!
//! The service gets a GET with the headers of the request and what was asked for in
//! `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri` and `-For`. A 2xx lets the request
//! through. Any other answer, a redirect to the login page for instance, goes to the client.

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::handlers::headers::snapshot;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};
use crate::proxy::ReverseProxy;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header};

pub struct ForwardAuth {
    proxy: ReverseProxy,
    uri: Template,
    /// (field of the answer, field of the request)
    copy: Vec<(HeaderName, HeaderName)>,
    /// Where to send somebody who has to log in first, on a 401.
    login: Option<Template>,
    method: Option<Method>,
    /// Only these fields of the request are shown to the service.
    send: Option<Vec<HeaderName>>,
    /// The client gets the cookies of the service, such as a session that goes on.
    cookies: bool,
    /// The path of the request is added to `uri`.
    add_path: bool,
    /// Only a 200 lets a request through, and no other 2xx.
    only_200: bool,
    /// It is asked with the method of the request, and not with GET.
    same_method: bool,
}

/// Fields that say where a message ends or belong to one connection. Copied into another
/// request they would make two of one.
pub fn never_copied(n: &HeaderName) -> bool {
    [
        "content-length",
        "transfer-encoding",
        "te",
        "connection",
        "keep-alive",
        "upgrade",
        "proxy-connection",
        "trailer",
        "http2-settings",
        "expect",
        "host",
        "authority",
        "proxy-authenticate",
        "proxy-authorization",
    ]
    .contains(&n.as_str())
}

impl ForwardAuth {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<ForwardAuth, String> {
        let (mut uri, mut login) = (None, None);
        let mut copy = Vec::new();
        let mut rest = Vec::new();
        let (mut method, mut send, mut cookies, mut add_path) = (None, None, false, false);
        let (mut only_200, mut same_method) = (false, false);
        let field = |s: &str, at: &Node| {
            HeaderName::from_bytes(s.as_bytes())
                .map_err(|_| format!("{}: invalid header name '{s}'", at.loc()))
        };
        for c in n.children() {
            match c.name.as_str() {
                "uri" => match c.args.as_slice() {
                    [u] if u.starts_with('/') => uri = Some(Template::parse(u)),
                    _ => return Err(format!("{}: uri needs a path", c.loc())),
                },
                "method" => match c.args.as_slice() {
                    [m] if m == "{method}" => same_method = true,
                    [m] => {
                        let m = Method::from_bytes(m.to_ascii_uppercase().as_bytes());
                        method = Some(m.map_err(|_| format!("{}: bad method", c.loc()))?);
                    }
                    _ => return Err(format!("{}: usage: method POST", c.loc())),
                },
                "send_headers" => {
                    let all = c.args.iter().map(|s| field(s, c));
                    send = Some(all.collect::<Result<Vec<_>, _>>()?);
                }
                "copy_cookies" => {
                    c.at_most(0)?;
                    cookies = true;
                }
                "only_200" => {
                    c.at_most(0)?;
                    only_200 = true;
                }
                "add_path" => {
                    c.at_most(0)?;
                    add_path = true;
                }
                "login" => match c.args.as_slice() {
                    [to] => login = Some(Template::parse(to)),
                    _ => return Err(format!("{}: login needs an address", c.loc())),
                },
                "copy_headers" => {
                    for f in c.args.iter().chain(c.children().iter().map(|l| &l.name)) {
                        let (from, to) = f.split_once('>').unwrap_or((f, f));
                        let to = field(to, c)?;
                        if never_copied(&to) {
                            return Err(format!("{}: {to} can not be copied", c.loc()));
                        }
                        copy.push((field(from, c)?, to));
                    }
                }
                _ => rest.push(c.clone()),
            }
        }
        let mut p = n.clone();
        p.block = Some(rest);
        Ok(ForwardAuth {
            proxy: ReverseProxy::build(&p, b)?,
            uri: uri
                .ok_or_else(|| format!("{}: forward_auth needs a uri, the path to ask", n.loc()))?,
            copy,
            login,
            method,
            send,
            cookies,
            add_path,
            only_200,
            same_method,
        })
    }

    /// The question for the auth service.
    fn ask(&self, req: &Req, ctx: &Ctx) -> Option<Req> {
        let mut q = snapshot(req);
        let h = q.headers_mut();
        for f in [
            header::CONTENT_LENGTH,
            header::CONTENT_TYPE,
            header::CONTENT_ENCODING,
            header::TRANSFER_ENCODING,
            header::EXPECT,
            header::UPGRADE,
            header::CONNECTION,
            header::TE,
            header::RANGE,
            header::IF_RANGE,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
        ] {
            h.remove(f);
        }
        if !h.contains_key(header::HOST)
            && let Some(a) = req.uri().authority()
        {
            h.insert(header::HOST, HeaderValue::from_str(a.as_str()).ok()?);
        }
        if let Some(only) = &self.send {
            let gone = h
                .keys()
                .filter(|k| *k != header::HOST && *k != header::AUTHORIZATION && !only.contains(k));
            for k in gone.cloned().collect::<Vec<_>>() {
                h.remove(k);
            }
        }
        let asked = req.uri().path_and_query().map_or("/", |p| p.as_str());
        remove_alike(h, "x-forwarded-method");
        remove_alike(h, "x-forwarded-uri");
        h.insert(
            "x-forwarded-method",
            HeaderValue::from_str(req.method().as_str()).ok()?,
        );
        h.insert("x-forwarded-uri", HeaderValue::from_str(asked).ok()?);
        let mut uri = self.uri.render(req, ctx);
        if self.add_path {
            uri.truncate(uri.trim_end_matches('/').len());
            uri.push_str(asked);
        }
        *q.uri_mut() = uri.parse().ok()?;
        *q.method_mut() = match (&self.method, self.same_method) {
            (Some(m), _) => m.clone(),
            (_, true) => req.method().clone(),
            _ => Method::GET,
        };
        *q.version_mut() = http::Version::HTTP_11;
        Some(q)
    }
}

/// Remove a field in every spelling a backend may take for it: many read `Remote_User`
/// and `Remote-User` as the same.
pub(super) fn remove_alike(h: &mut HeaderMap, name: &str) {
    let gone: Vec<HeaderName> =
        h.keys()
            .filter(|k| {
                k.as_str().len() == name.len()
                    && k.as_str().bytes().zip(name.bytes()).all(|(a, b)| {
                        a == b || (matches!(a, b'_' | b'-') && matches!(b, b'_' | b'-'))
                    })
            })
            .cloned()
            .collect();
    for k in gone {
        h.remove(k);
    }
}

impl Handler for ForwardAuth {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        Box::pin(async move {
            let Some(q) = self.ask(&req, ctx) else {
                return Ok(crate::http::error_response(http::StatusCode::BAD_REQUEST));
            };
            let upstream = ctx.upstream.clone();
            let answer = self.proxy.handle(q, ctx, Next::empty()).await?;
            if answer.status() == http::StatusCode::UNAUTHORIZED
                && let Some(to) = &self.login
                && let Ok(to) = HeaderValue::from_str(&to.render(&req, ctx))
            {
                let mut r = http::Response::new(crate::http::empty_body());
                *r.status_mut() = http::StatusCode::FOUND;
                r.headers_mut().insert(header::LOCATION, to);
                // such as the one that remembers where the login was asked for
                for c in answer.headers().get_all(header::SET_COOKIE) {
                    r.headers_mut().append(header::SET_COOKIE, c.clone());
                }
                return Ok(r);
            }
            if !answer.status().is_success() {
                return Ok(answer);
            }
            if self.only_200 && answer.status() != http::StatusCode::OK {
                return Ok(crate::http::error_response(http::StatusCode::FORBIDDEN));
            }
            ctx.upstream = upstream;
            let (head, body) = answer.into_parts();
            // read to the end, so that the connection can be used again
            let rest = crate::http::read_body(body, 64 * 1024);
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), rest).await;
            // what the client sent under these names is never passed on
            for (_, to) in &self.copy {
                remove_alike(req.headers_mut(), to.as_str());
                // a `cache` further in must not give the page of one user to another
                ctx.choose_field(to.as_str());
            }
            for (from, to) in &self.copy {
                for v in head.headers.get_all(from) {
                    req.headers_mut().append(to.clone(), v.clone());
                }
            }
            let cookies = head.headers.get_all(header::SET_COOKIE).iter();
            let cookies: Vec<_> = cookies.filter(|_| self.cookies).cloned().collect();
            let mut r = next.run(req, ctx).await?;
            for c in cookies {
                r.headers_mut().append(header::SET_COOKIE, c);
            }
            Ok(r)
        })
    }
}
