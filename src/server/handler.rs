//! Per-request entry point: ACME challenges, host routing, handle_errors, logging, metrics.

use crate::config::build::ListenerKind;
use crate::http::placeholder::proto_str;
use crate::http::{Abort, Ctx, ErrorMarker, Next, Resp, full_body};
use crate::logging::Record;
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::BodyExt;
use std::net::SocketAddr;

static SERVER: HeaderValue = HeaderValue::from_static("nginr");

pub async fn handle<B>(
    req: http::Request<B>,
    rt: super::LocalRt,
    key: SocketAddr,
    remote: SocketAddr,
    local: SocketAddr,
    tls: bool,
) -> Result<Resp, Abort>
where
    B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
    B::Error: Into<crate::http::BoxError>,
{
    // ACME HTTP-01 challenges are answered before any routing.
    if !tls
        && req.uri().path().starts_with("/.well-known/acme-challenge/")
        && let Some(ka) = crate::tls::acme::challenge_response(req.uri().path())
    {
        let mut r = Response::new(full_body(ka));
        r.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        return Ok(r);
    }
    let mut req = req.map(|b| {
        if b.is_end_stream() {
            b.map_err(Into::into).boxed_unsync()
        } else {
            let limit = rt.global.read_body_timeout;
            crate::http::IdleBody::new(b.map_err(Into::into).boxed_unsync(), limit).boxed_unsync()
        }
    });
    if req.version() >= http::Version::HTTP_2 {
        join_cookies(req.headers_mut());
    }
    let host = match host_of(&mut req) {
        Ok(h) if !crate::http::hidden_dots(req.uri().path()) => h,
        r => {
            let r = crate::http::error_response(r.err().unwrap_or(StatusCode::BAD_REQUEST));
            metrics_observe(&r, &Ctx::new(remote, local, tls, "/".parse().unwrap()));
            return Ok(r);
        }
    };
    let Some(ListenerKind::Http(router)) = listener(&rt, &key, local, tls).map(|l| &l.kind) else {
        let mut r = crate::http::error_response(StatusCode::MISDIRECTED_REQUEST);
        if req.version() < http::Version::HTTP_2 {
            // the next one goes where somebody listens now
            r.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        return Ok(r);
    };
    let Some(site) = router.route(&host).cloned() else {
        let mut r = crate::http::text_response(
            StatusCode::NOT_FOUND,
            format!("no site configured for host '{host}'\n"),
        );
        r.headers_mut().insert(header::SERVER, SERVER.clone());
        metrics_observe(&r, &Ctx::new(remote, local, tls, "/".parse().unwrap()));
        return Ok(r);
    };

    let mut ctx = Ctx::new(remote, local, tls, req.uri().clone());
    if let Some(auth) = &site.client_auth {
        // The name of the handshake may have been that of another site, or the rules are new.
        ctx.peer = req.extensions_mut().remove();
        if !auth.admits(ctx.peer.as_ref()) {
            let mut r = crate::http::error_response(StatusCode::MISDIRECTED_REQUEST);
            if req.version() < http::Version::HTTP_2 {
                r.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            site.stats.observe(421, ctx.start.elapsed().as_secs_f64());
            return Ok(r);
        }
    }
    if !rt.global.trusted_proxies.is_empty() {
        ctx.client = crate::util::client_ip(
            &rt.global.trusted_proxies,
            remote.ip(),
            req.headers()
                .get_all("x-forwarded-for")
                .iter()
                .map(|v| v.as_bytes()),
        );
    }
    ctx.geo = rt.global.geoip.clone();
    if crate::crowdsec::blocks(ctx.client) {
        let r = crate::http::error_response(StatusCode::FORBIDDEN);
        crate::metrics::CROWDSEC_BLOCKED.inc();
        site.stats.observe(403, ctx.start.elapsed().as_secs_f64());
        return Ok(r);
    }
    drop_listed(req.headers_mut());
    let span = rt.global.tracing.as_ref().map(|c| {
        let trusted = &rt.global.trusted_proxies;
        let trusted = trusted.iter().any(|t| t.contains(remote.ip()));
        let s = crate::otlp::begin(req.headers_mut(), c, trusted);
        (s, c, req.method().clone(), proto_str(req.version()))
    });
    // Request facts kept for logging and for handle_errors (which needs a request to route).
    let need_snapshot = site.log.is_some() || site.errors.is_some();
    let snapshot = need_snapshot.then(|| crate::http::handlers::headers::snapshot(&req));

    let chain = Next {
        chain: &site.entries,
        parent: None,
    };
    let mut resp = chain.run(req, &mut ctx).await?;

    if let Some(marker) = resp.extensions().get::<ErrorMarker>().copied()
        && let Some(errors) = site
            .errors
            .as_ref()
            .and_then(|e| e.iter().find(|e| e.covers(marker.0.as_u16())))
    {
        ctx.error_status = Some(marker.0);
        if let Some(snap) = &snapshot {
            let mut ereq = crate::http::handlers::headers::snapshot(snap);
            *ereq.uri_mut() = ctx.original_uri.clone();
            // The error page is a page of its own: it is fetched, whatever was asked for,
            // and what the client said about the first answer or its body does not apply.
            if *ereq.method() != http::Method::HEAD {
                *ereq.method_mut() = http::Method::GET;
            }
            for h in [
                header::RANGE,
                header::IF_RANGE,
                header::IF_MATCH,
                header::IF_NONE_MATCH,
                header::IF_MODIFIED_SINCE,
                header::IF_UNMODIFIED_SINCE,
                header::CONTENT_LENGTH,
                header::CONTENT_TYPE,
                header::CONTENT_ENCODING,
                header::TRANSFER_ENCODING,
                header::EXPECT,
                header::UPGRADE,
            ] {
                ereq.headers_mut().remove(h);
            }
            let n = Next {
                chain: &errors.entries,
                parent: None,
            };
            // another answer, with fields of its own
            ctx.decided = 0;
            let mut er = n.run(ereq, &mut ctx).await?;
            // keep the original status unless the error route chose one explicitly
            if er.status() == StatusCode::OK || er.extensions().get::<ErrorMarker>().is_some() {
                *er.status_mut() = marker.0;
            }
            // the status means little without these
            for h in [
                header::WWW_AUTHENTICATE,
                header::ALLOW,
                header::RETRY_AFTER,
                header::CONTENT_RANGE,
            ] {
                if !er.headers().contains_key(&h)
                    && let Some(v) = resp.headers().get(&h)
                {
                    er.headers_mut().insert(h, v.clone());
                }
            }
            resp = er;
        }
    }

    let server_hdr_removed = resp
        .extensions_mut()
        .remove::<crate::http::handlers::headers::NoServerHeader>()
        .is_some();
    if rt.global.server_header
        && !server_hdr_removed
        && !resp.headers().contains_key(header::SERVER)
    {
        resp.headers_mut().insert(header::SERVER, SERVER.clone());
    }
    resp.extensions_mut().remove::<ErrorMarker>();

    site.stats
        .observe(resp.status().as_u16(), ctx.start.elapsed().as_secs_f64());
    if let Some((s, cfg, method, proto)) = &span {
        crate::otlp::end(s, cfg, method, &host, proto, &resp, &ctx);
    }
    if let (Some(log), Some(s)) = (&site.log, &snapshot)
        && !ctx.quiet
    {
        let hdr = |h: header::HeaderName| {
            s.headers()
                .get(h)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };
        let ua = hdr(header::USER_AGENT);
        let referer = hdr(header::REFERER);
        let uri = ctx
            .original_uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        let size = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        log.write(&Record {
            ts: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            remote_ip: ctx.remote.ip(),
            client_ip: (ctx.client != ctx.remote.ip()).then_some(ctx.client),
            method: s.method().as_str(),
            host: &host,
            uri: &uri,
            proto: proto_str(s.version()),
            status: resp.status().as_u16(),
            size,
            duration_ms: ctx.start.elapsed().as_secs_f64() * 1000.0,
            user_agent: &ua,
            referer: &referer,
            upstream: ctx.upstream.as_deref(),
            cache: ctx.cache_status,
            user: ctx.user.as_deref(),
            request_id: crate::logging::RequestId(ctx.request_id),
            trace_id: span.as_ref().map(|s| format!("{:032x}", s.0.trace)),
        });
    }
    Ok(resp)
}

/// The host a request is for. An error for what two readers could take for different
/// requests, RFC 9112 sections 3.2 and 6.1 and RFC 9113 section 8.3.1.
fn host_of(req: &mut crate::http::Req) -> Result<String, StatusCode> {
    let bad = Err(StatusCode::BAD_REQUEST);
    let h1 = req.version() < http::Version::HTTP_2;
    if h1 {
        // a coding under the chunks would be lost on the way
        let mut te = req.headers().get_all(header::TRANSFER_ENCODING).iter();
        if te.any(|v| !v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"chunked")) {
            return Err(StatusCode::NOT_IMPLEMENTED);
        }
    }
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() || host.is_none() && req.version() == http::Version::HTTP_11 {
        return bad;
    }
    let Some(address) = req.uri().authority() else {
        // as nearly every HTTP/1 request comes
        return match host.map_or(Ok(""), |h| h.to_str()) {
            Ok(h) => crate::http::host_name(h).ok_or(StatusCode::BAD_REQUEST),
            Err(_) => bad,
        };
    };
    if h1 {
        // `GET x`, which is neither a path nor a URL
        if req.uri().scheme().is_none() && req.method() != http::Method::CONNECT {
            return bad;
        }
    } else {
        if host.is_some_and(|h| !crate::http::same_host(h.as_bytes(), address.as_str().as_bytes()))
        {
            return bad;
        }
        let mut all = req.headers().get_all(header::CONTENT_LENGTH).iter();
        if let Some(first) = all.next()
            && all.any(|l| l != first)
        {
            return bad;
        }
    }
    // HTTP/2 and HTTP/3 carry the host in the address, as HTTP/1.1 may. That is the one that
    // counts (RFC 9112 section 3.2.2), and whatever looks for the field, PHP and matchers for
    // example, should not have to know where it came from.
    let name = crate::http::host_name(address.as_str()).ok_or(StatusCode::BAD_REQUEST)?;
    let field = HeaderValue::from_str(address.as_str());
    if let Some(l) = req.headers().get(header::CONTENT_LENGTH).filter(|_| !h1) {
        let l = l.clone();
        req.headers_mut().insert(header::CONTENT_LENGTH, l);
    }
    req.headers_mut()
        .insert(header::HOST, field.map_err(|_| StatusCode::BAD_REQUEST)?);
    Ok(name)
}

/// HTTP/2 clients may send one Cookie field per pair. Everything behind this point, HTTP/1
/// upstreams first of all, expects a single one (RFC 9113 section 8.2.3).
fn join_cookies(h: &mut http::HeaderMap) {
    if h.get_all(header::COOKIE).iter().nth(1).is_none() {
        return;
    }
    let all: Vec<&[u8]> = h
        .get_all(header::COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    if let Ok(v) = HeaderValue::from_bytes(&all.join(&b"; "[..])) {
        h.insert(header::COOKIE, v);
    }
}

/// Remove the fields a client's `Connection` names, before anything else runs. Later on the
/// same names may be fields that the config has set for the upstream.
fn drop_listed(h: &mut http::HeaderMap) {
    let known = |t: &str| {
        ["close", "keep-alive", "upgrade", "te"]
            .iter()
            .any(|k| t.eq_ignore_ascii_case(k))
    };
    let mut keep = Vec::new();
    let mut listed = Vec::new();
    for v in h.get_all(header::CONNECTION) {
        for t in v.to_str().unwrap_or("").split(',').map(str::trim) {
            if known(t) {
                keep.push(t.to_string());
            } else if !t.is_empty() {
                listed.push(t.to_string());
            }
        }
    }
    if listed.is_empty() {
        return;
    }
    for t in listed {
        if let Ok(n) = header::HeaderName::from_bytes(t.as_bytes())
            && !matches!(
                n,
                header::HOST | header::CONTENT_LENGTH | header::TRANSFER_ENCODING
            )
        {
            h.remove(n);
        }
    }
    h.remove(header::CONNECTION);
    if let Ok(v) = HeaderValue::from_str(&keep.join(", "))
        && !v.is_empty()
    {
        h.insert(header::CONNECTION, v);
    }
}

fn metrics_observe(resp: &Resp, ctx: &Ctx) {
    crate::metrics::observe(resp.status().as_u16(), ctx.start.elapsed().as_secs_f64());
}

/// The listener of a connection. A reload may have moved it to another address, and what
/// would reach that one now goes on there.
fn listener<'a>(
    rt: &'a crate::config::build::Runtime,
    key: &SocketAddr,
    local: SocketAddr,
    tls: bool,
) -> Option<&'a crate::config::build::ListenerCfg> {
    rt.listeners.get(key).or_else(|| {
        let ip = local.ip().to_canonical();
        rt.listeners.values().find(|l| {
            let at = l.addr.ip();
            l.addr.port() == key.port()
                && l.tls == tls
                && (at.to_canonical() == ip
                    || at.is_unspecified() && (at.is_ipv6() || ip.is_ipv4()))
        })
    })
}
