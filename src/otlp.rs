//! Request tracing: W3C `traceparent` towards the upstreams, spans to an OpenTelemetry
//! collector as OTLP over HTTP with JSON.

use crate::config::parser::Node;
use crate::http::{Ctx, Resp};
use http::{HeaderMap, HeaderValue, Method};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TRACEPARENT: &str = "traceparent";
const EVERY: Duration = Duration::from_secs(2);
/// Spans wait here for the next round. More than this in one round are dropped.
const MAX_WAITING: usize = 8192;
const MAX_BATCH: usize = 512;

/// `tracing { otlp http://collector:4318  sample 10%  service shop }`
#[derive(Clone, Debug)]
pub struct Cfg {
    pub url: Option<String>,
    /// Share of the requests that are recorded, 0 to 1.
    pub sample: f64,
    pub service: String,
    /// Spans that are not sent yet. They belong to the collector of this configuration, also
    /// when a reload has named another one since.
    waiting: Arc<Mutex<Vec<Value>>>,
}

impl Cfg {
    pub fn parse(n: &Node) -> Result<Cfg, String> {
        let mut c = Cfg {
            url: None,
            sample: 1.0,
            service: "nginr".into(),
            waiting: Arc::default(),
        };
        for o in n.children() {
            let v = o.args.first().map_or("", String::as_str);
            let bad = |what: &str| format!("{}: {} needs {what}, not '{v}'", o.loc(), o.name);
            match o.name.as_str() {
                "otlp" => {
                    let u: http::Uri = v.parse().map_err(|_| bad("a URL"))?;
                    if !matches!(u.scheme_str(), Some("http" | "https")) || u.host().is_none() {
                        return Err(bad("a URL such as http://collector:4318"));
                    }
                    let base = v.trim_end_matches('/').trim_end_matches("/v1/traces");
                    c.url = Some(format!("{base}/v1/traces"));
                }
                "sample" => {
                    let (num, div) = v.strip_suffix('%').map_or((v, 1.0), |p| (p, 100.0));
                    c.sample = num
                        .parse::<f64>()
                        .ok()
                        .map(|x| x / div)
                        .filter(|x| (0.0..=1.0).contains(x))
                        .ok_or_else(|| bad("a share such as 10%"))?;
                }
                "service" if !v.is_empty() => c.service = v.into(),
                "service" => return Err(bad("a name")),
                x => return Err(format!("{}: unknown tracing option '{x}'", o.loc())),
            }
        }
        Ok(c)
    }
}

/// The place of one request in its trace.
#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub trace: u128,
    id: u64,
    parent: Option<u64>,
    sampled: bool,
}

/// `00-<32 hex>-<16 hex>-<2 hex>`
fn parse(v: &str) -> Option<(u128, u64, bool)> {
    let hex = |s: &str, n: usize| {
        s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut p = v.trim().split('-');
    let (ver, trace, id, flags) = (p.next()?, p.next()?, p.next()?, p.next()?);
    // later versions may add fields at the end
    if !hex(ver, 2) || ver == "ff" || ver == "00" && p.next().is_some() {
        return None;
    }
    if !hex(trace, 32) || !hex(id, 16) || !hex(flags, 2) {
        return None;
    }
    let trace = u128::from_str_radix(trace, 16).ok().filter(|t| *t != 0)?;
    let id = u64::from_str_radix(id, 16).ok().filter(|i| *i != 0)?;
    Some((trace, id, u8::from_str_radix(flags, 16).ok()? & 1 == 1))
}

/// Continue the trace a request belongs to, or begin one, and tell the upstream. Whether to
/// record is only up to the client when it is a trusted proxy.
pub fn begin(h: &mut HeaderMap, cfg: &Cfg, trusted: bool) -> Span {
    let mut all = h.get_all(TRACEPARENT).iter();
    let got = match (all.next(), all.next()) {
        (Some(v), None) => v.to_str().ok().and_then(parse),
        _ => None,
    };
    if got.is_none() {
        h.remove("tracestate");
    }
    let s = Span {
        trace: got.map_or_else(|| fastrand::u128(1..), |g| g.0),
        id: fastrand::u64(1..),
        parent: got.map(|g| g.1),
        sampled: match got {
            Some(g) if trusted => g.2,
            _ => fastrand::f64() < cfg.sample,
        },
    };
    let v = format!("00-{:032x}-{:016x}-{:02x}", s.trace, s.id, s.sampled as u8);
    if let Ok(v) = HeaderValue::from_str(&v) {
        h.insert(TRACEPARENT, v);
    }
    s
}

/// Queue the span of a request that has its answer.
pub fn end(s: &Span, cfg: &Cfg, method: &Method, host: &str, proto: &str, resp: &Resp, ctx: &Ctx) {
    if !s.sampled || cfg.url.is_none() {
        return;
    }
    let nanos = |d: Duration| d.as_nanos().to_string();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let status = resp.status().as_u16();
    let text = |k: &str, v: &str| json!({"key": k, "value": {"stringValue": v}});
    let mut at = vec![
        text("http.request.method", method.as_str()),
        text("url.path", ctx.original_uri.path()),
        text("url.scheme", ctx.scheme()),
        text("server.address", host),
        text("client.address", &ctx.client.to_string()),
        text(
            "network.protocol.version",
            proto.trim_start_matches("HTTP/"),
        ),
        json!({"key": "http.response.status_code", "value": {"intValue": status.to_string()}}),
    ];
    if let Some(u) = &ctx.upstream {
        at.push(text("nginr.upstream", u));
    }
    if let Some(c) = ctx.cache_status {
        at.push(text("nginr.cache", c));
    }
    let mut span = json!({
        "traceId": format!("{:032x}", s.trace),
        "spanId": format!("{:016x}", s.id),
        "name": method.as_str(),
        "kind": 2,
        "startTimeUnixNano": nanos(now.saturating_sub(ctx.start.elapsed())),
        "endTimeUnixNano": nanos(now),
        "attributes": at,
        "status": if status >= 500 { json!({"code": 2}) } else { json!({}) },
    });
    if let Some(p) = s.parent {
        span["parentSpanId"] = json!(format!("{p:016x}"));
    }
    let mut w = cfg.waiting.lock();
    if w.len() < MAX_WAITING {
        w.push(span);
    }
}

async fn send(url: &str, service: &str, spans: &[Value]) -> Result<(), String> {
    let body = json!({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
        "scopeSpans": [{
            "scope": {"name": "nginr", "version": env!("CARGO_PKG_VERSION")},
            "spans": spans,
        }],
    }]});
    let req = http::Request::post(url)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(crate::http::full_body(body.to_string()))
        .map_err(|e| e.to_string())?;
    let c = crate::proxy::transport::client(&Default::default());
    let r = c.request(req).await.map_err(|e| e.to_string())?;
    let status = r.status();
    // read to the end, so the connection is used again
    let _ = http_body_util::Limited::new(r.into_body(), 64 << 10)
        .collect()
        .await;
    match status.is_success() {
        true => Ok(()),
        false => Err(format!("answered {status}")),
    }
}

/// Send what is waiting. What the collector does not take is lost: requests matter more.
pub async fn flush(cfg: &Cfg) {
    let Some(url) = &cfg.url else { return };
    let spans = std::mem::take(&mut *cfg.waiting.lock());
    for batch in spans.chunks(MAX_BATCH) {
        let sent = tokio::time::timeout(Duration::from_secs(5), send(url, &cfg.service, batch));
        match sent.await {
            Ok(Ok(())) => {}
            r => {
                let e = r.map_or("no answer in 5s".into(), |r| r.unwrap_err());
                tracing::warn!("sending traces to {url}: {e}");
                return;
            }
        }
    }
}

/// Send spans until the configuration is gone, which is after its last request.
pub async fn run(cfg: Cfg) {
    loop {
        tokio::time::sleep(EVERY).await;
        let last = Arc::strong_count(&cfg.waiting) == 1;
        flush(&cfg).await;
        if last {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent() {
        let good = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert_eq!(
            parse(good),
            Some((0x4bf92f3577b34da6a3ce929d0e0e4736, 0x00f067aa0ba902b7, true))
        );
        assert!(parse(&good.replace("00-4", "01-4").replace("-01", "-01-more")).is_some());
        for bad in [
            "",
            "00",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        let cfg = Cfg {
            url: None,
            sample: 0.0,
            service: "x".into(),
            waiting: Arc::default(),
        };
        let mut h = HeaderMap::new();
        h.insert(TRACEPARENT, HeaderValue::from_static(good));
        let s = begin(&mut h, &cfg, false);
        assert!(!s.sampled, "a stranger does not decide what is recorded");
        assert_eq!(s.parent, Some(0x00f067aa0ba902b7));
        let sent = h[TRACEPARENT].to_str().unwrap();
        assert!(sent.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-") && sent != good);
        h.insert(TRACEPARENT, HeaderValue::from_static(good));
        assert!(begin(&mut h, &cfg, true).sampled);
    }
}
