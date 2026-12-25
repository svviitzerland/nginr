//! Requests as HTTP/2 and HTTP/3 carry them: a list of fields. The checks are the same for
//! both, and they matter for the HTTP/1 server behind us.

use super::{files, hpack::Fields};
use crate::config::build::{ListenerKind, Runtime, Site};
use crate::http::FastKind;
use crate::proxy::fast::relay::Relay;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

pub struct Req<'f> {
    fields: &'f Fields,
    pub method: &'f [u8],
    pub scheme: &'f [u8],
    /// `:authority`, or else `Host`. Can be empty.
    pub authority: &'f [u8],
    pub path: &'f [u8],
    pub length: Option<u64>,
    /// There is no body.
    end: bool,
    /// Asks for a whole file, without conditions that only the full pipeline checks.
    plain: bool,
    if_none_match: Option<&'f [u8]>,
    if_modified_since: Option<&'f [u8]>,
    accept_encoding: Option<&'f [u8]>,
    user_agent: &'f [u8],
    referer: &'f [u8],
}

/// Who answers a request.
pub(crate) enum Quick {
    /// The file cache has. The clock as read afterwards.
    Done(Instant),
    /// An upstream, with nothing in between that needs the full pipeline.
    Relay(Box<Relay>),
    Full,
}

impl<'f> Req<'f> {
    /// None if the request is malformed (RFC 9113 section 8, RFC 9114 section 4).
    pub fn read(fields: &'f Fields, end: bool) -> Option<Req<'f>> {
        let mut method: Option<&[u8]> = None;
        let mut scheme: Option<&[u8]> = None;
        let mut authority: Option<&[u8]> = None;
        let mut path: Option<&[u8]> = None;
        let mut host: Option<&[u8]> = None;
        let mut r = Req {
            fields,
            method: b"",
            scheme: b"",
            authority: b"",
            path: b"",
            length: None,
            end,
            plain: true,
            if_none_match: None,
            if_modified_since: None,
            accept_encoding: None,
            user_agent: b"",
            referer: b"",
        };
        let mut regular = false;
        for (n, v) in fields.iter() {
            if v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return None;
            }
            if n.first() == Some(&b':') {
                let slot = match n {
                    b":method" => &mut method,
                    b":scheme" => &mut scheme,
                    b":authority" => &mut authority,
                    b":path" => &mut path,
                    _ => return None,
                };
                if regular || slot.is_some() {
                    return None;
                }
                *slot = Some(v);
                continue;
            }
            regular = true;
            if n.is_empty() || n.iter().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            match n {
                b"host" => {
                    if host.replace(v).is_some() {
                        return None;
                    }
                }
                b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
                | b"upgrade" => return None,
                b"te" if v != b"trailers" => return None,
                b"if-none-match" => {
                    // a list over more than one line is for the full handler
                    if r.if_none_match.replace(v).is_some() {
                        r.plain = false;
                    }
                }
                b"if-modified-since" => r.if_modified_since = Some(v),
                b"accept-encoding" => r.accept_encoding = Some(v),
                b"range" | b"if-range" | b"if-match" | b"if-unmodified-since" => r.plain = false,
                b"user-agent" => r.user_agent = v,
                b"referer" => r.referer = v,
                b"content-length" => {
                    // digits only: `parse` alone would take `+5`, which others read differently
                    let n = std::str::from_utf8(v)
                        .ok()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u64>().ok())?;
                    if r.length.is_some_and(|l| l != n) {
                        return None;
                    }
                    r.length = Some(n);
                }
                _ => {}
            }
        }
        (r.method, r.scheme, r.path) = (method?, scheme?, path?);
        // `*` asks about the server as a whole
        if r.path.first() != Some(&b'/') && (r.path, r.method) != (b"*", b"OPTIONS")
            || r.method == b"CONNECT"
            || (end && r.length.is_some_and(|l| l != 0))
        {
            return None;
        }
        // One name per request. A Host that disagrees with :authority would let routing and
        // the upstream see different sites, and userinfo has no business here.
        if let (Some(a), Some(h)) = (authority, host)
            && !crate::http::same_host(a, h)
        {
            return None;
        }
        r.authority = authority.or(host).unwrap_or(b"");
        if r.authority.iter().any(|b| b"@/?#\\".contains(b)) {
            return None;
        }
        Some(r)
    }

    pub fn head_only(&self) -> bool {
        self.method == b"HEAD"
    }

    /// Answer from the file cache with `f`, and count and log the request, or make it one
    /// for an upstream.
    pub(crate) fn quick(
        &self,
        rt: &Runtime,
        key: &SocketAddr,
        remote: IpAddr,
        proto: &'static str,
        now: Instant,
        f: impl FnOnce(files::Hit, bool),
    ) -> Quick {
        self.try_quick(rt, key, remote, proto, now, f)
            .unwrap_or(Quick::Full)
    }

    fn try_quick(
        &self,
        rt: &Runtime,
        key: &SocketAddr,
        remote: IpAddr,
        proto: &'static str,
        now: Instant,
        f: impl FnOnce(files::Hit, bool),
    ) -> Option<Quick> {
        let head_only = self.head_only();
        if !self.end || !(head_only || self.method == b"GET") {
            return None;
        }
        let uri = std::str::from_utf8(self.path).ok()?;
        let mut lower = [0u8; 255];
        let host = super::route_host(self.authority, &mut lower)?;
        let ListenerKind::Http(router) = &rt.listeners.get(key)?.kind else {
            return None;
        };
        let site = router.route(host)?;
        let plan = site.fast.as_ref()?;
        let files = match &plan.serve {
            super::Serve::Files(f) if self.plain => Some(f),
            super::Serve::Files(_) => return None,
            super::Serve::Proxy(..) => None,
        };
        let client = super::client_of(rt, remote, self.fields.iter());
        let gate = &plan.gate;
        if !gate.passes(uri, self.user_agent, client, false, self.fields.iter()) {
            return None;
        }
        let Some(files) = files else {
            let r = self.relay(rt, site, host, remote, client, proto, now)?;
            return Some(Quick::Relay(Box::new(r)));
        };
        let q = files::Query {
            path: uri.split('?').next().unwrap_or("/"),
            head_only,
            if_none_match: self.if_none_match,
            if_modified_since: self.if_modified_since,
            accept_encoding: self.accept_encoding,
        };
        let (status, size) = files::lookup(files, &q, now, |hit| {
            let seen = (hit.status, hit.length);
            f(hit, rt.global.server_header);
            seen
        })?;
        let after = Instant::now();
        site.stats
            .observe(status, after.duration_since(now).as_secs_f64());
        gate.count(client, status);
        if let Some(l) = &site.log {
            let line = super::Line {
                remote,
                client,
                method: if head_only { "HEAD" } else { "GET" },
                host,
                uri,
                proto,
                status,
                size,
                started: now,
                user_agent: self.user_agent,
                referer: self.referer,
                upstream: None,
            };
            super::log(l, line);
        }
        Some(Quick::Done(after))
    }

    /// The request as an upstream gets it. None if it is one that the full pipeline has to
    /// look at. Kept out of the way of cached files, which are answered in the caller.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn relay(
        &self,
        rt: &Runtime,
        site: &Arc<Site>,
        host: &str,
        remote: IpAddr,
        client: IpAddr,
        proto: &'static str,
        started: Instant,
    ) -> Option<Relay> {
        let super::Serve::Proxy(h, _) = &site.fast.as_ref()?.serve else {
            return None;
        };
        let FastKind::Proxy(rp) = h.fast()? else {
            return None;
        };
        let method = if self.head_only() { "HEAD" } else { "GET" };
        // An HTTP/1 server is about to read this. Whatever could end a line or a word in it,
        // or has a meaning of its own, is not for a shortcut.
        let clean = |v: &[u8]| v.iter().all(|b| (0x21..0x7f).contains(b));
        if !clean(self.path) || self.path.contains(&b'#') || !clean(self.authority) {
            return None;
        }
        let path = std::str::from_utf8(self.path).ok()?;
        let mut cookies = 0;
        for (n, v) in self.fields.iter().filter(|(n, _)| n[0] != b':') {
            let token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
            let text = |b: &u8| *b == b'\t' || (*b >= 0x20 && *b != 0x7f);
            if !n.iter().all(token) || !v.iter().all(text) || matches!(n, b"expect" | b"trailer") {
                return None;
            }
            cookies += (n == b"cookie") as usize;
        }
        // Cookie may be split into one field per pair. HTTP/1 backends expect one line.
        let mut cookie: Vec<u8> = Vec::new();
        if cookies > 1 {
            for (_, v) in self.fields.iter().filter(|(n, _)| *n == b"cookie") {
                if !cookie.is_empty() {
                    cookie.extend_from_slice(b"; ");
                }
                cookie.extend_from_slice(v);
            }
        }
        let own = |n: &[u8]| {
            n[0] == b':'
                || matches!(n, b"host" | b"content-length")
                || cookies > 1 && n == b"cookie"
        };
        let fields = std::iter::once(("host", self.authority))
            .chain(
                self.fields
                    .iter()
                    .filter(|(n, _)| !own(n))
                    // checked above
                    .map(|(n, v)| (std::str::from_utf8(n).unwrap_or("x"), v)),
            )
            .chain((cookies > 1).then_some(("cookie", cookie.as_slice())));
        let mut head = Vec::with_capacity(512);
        let who = (method, path, self.authority);
        if !rp.request_head(who, fields, &mut head, remote, &remote.to_string(), true) {
            return None;
        }
        let kept = site.log.is_some().then(|| {
            let mut k = super::Kept::default();
            k.set([
                method.as_bytes(),
                host.as_bytes(),
                self.path,
                self.user_agent,
                self.referer,
            ]);
            k
        });
        Some(Relay {
            site: site.clone(),
            head,
            remote,
            client,
            proto,
            started,
            head_only: self.head_only(),
            server_header: rt.global.server_header,
            kept,
        })
    }

    /// The request for the full pipeline.
    pub fn build<B>(&self, version: http::Version, body: B) -> Option<http::Request<B>> {
        let (scheme, authority, path) = (self.scheme, self.authority, self.path);
        if !matches!(scheme, b"http" | b"https") {
            return None;
        }
        let mut uri = Vec::with_capacity(scheme.len() + authority.len() + path.len() + 3);
        if !authority.is_empty() {
            uri.extend_from_slice(scheme);
            uri.extend_from_slice(b"://");
            uri.extend_from_slice(authority);
        }
        // `*` does not fit behind a name in one text, only as a part of its own
        let star = path == b"*";
        uri.extend_from_slice(if star { b"/" } else { path });
        let mut uri = http::Uri::try_from(uri.as_slice()).ok()?;
        if star {
            let mut parts = uri.into_parts();
            parts.path_and_query = Some(http::uri::PathAndQuery::from_static("*"));
            uri = http::Uri::from_parts(parts).ok()?;
        }
        let mut b = http::Request::builder()
            .method(self.method)
            .uri(uri)
            .version(version);
        // Cookie may be split into one field per pair. HTTP/1 backends expect one line.
        let mut cookie: Vec<u8> = Vec::new();
        let mut sized = false;
        for (n, v) in self.fields.iter().filter(|(n, _)| n.first() != Some(&b':')) {
            if n == b"cookie" {
                if !cookie.is_empty() {
                    cookie.extend_from_slice(b"; ");
                }
                cookie.extend_from_slice(v);
                continue;
            }
            // repeated with the same value: one is enough
            if n == b"content-length" && std::mem::replace(&mut sized, true) {
                continue;
            }
            b = b.header(n, v);
        }
        if !cookie.is_empty() {
            b = b.header(http::header::COOKIE, cookie.as_slice());
        }
        b.body(body).ok()
    }
}

/// Upstreams name their fields in any case, these protocols know only small letters.
pub(crate) fn lower<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    let mut b = [0u8; 64];
    match b.get_mut(..name.len()) {
        Some(l) => {
            l.copy_from_slice(name.as_bytes());
            l.make_ascii_lowercase();
            f(std::str::from_utf8(l).unwrap_or(name))
        }
        None => f(&name.to_ascii_lowercase()),
    }
}
