//! Admin API (default `localhost:2019`), Caddy-style: live config load/reload without
//! restarts, upstream health, metrics, cache purge and a status page.

use crate::config::build::Runtime;
use crate::http::{Resp, full_body};
use crate::server::Server;
use http::{HeaderValue, Method, Response, StatusCode, header};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use std::sync::{Arc, LazyLock};
use tokio_util::sync::CancellationToken;

static RUNNING: LazyLock<Mutex<Option<(String, CancellationToken)>>> =
    LazyLock::new(|| Mutex::new(None));

type Control = tokio::runtime::Handle;

/// The server that `status` and `ui` in a site show, and the threads that change it.
static SERVER: Mutex<Option<(std::sync::Weak<Server>, Control)>> = Mutex::new(None);

pub fn serve_status(s: &Arc<Server>) {
    *SERVER.lock() = Some((Arc::downgrade(s), Control::current()));
}

pub fn server() -> Option<(Arc<Server>, Control)> {
    let s = SERVER.lock();
    let (s, control) = s.as_ref()?;
    Some((s.upgrade()?, control.clone()))
}

pub fn status() -> Option<String> {
    let (s, _) = server()?;
    Some(status_page(&s))
}

/// What the admin API does once a config is in use.
pub enum Prepared {
    /// It has the address already, or there is none.
    Stay,
    Off,
    /// None: somebody still has the address and is about to give it up.
    On(String, Option<tokio::net::TcpListener>),
}

/// Take the address of a config. Nothing has changed until this is put to use. An error only
/// if there is an admin API: without one there is nothing to lose.
pub async fn prepare(rt: &Runtime, old: Option<&Runtime>) -> Result<Prepared, String> {
    let now = RUNNING.lock().as_ref().map(|(a, _)| a.clone());
    let Some(addr) = &rt.global.admin else {
        return Ok(Prepared::Off);
    };
    let bind = match addr.strip_prefix("localhost:") {
        Some(port) => format!("127.0.0.1:{port}"),
        None => addr.clone(),
    };
    if now.as_ref() == Some(&bind) {
        return Ok(Prepared::Stay);
    }
    let port = |a: &str| a.rsplit(':').next().map(str::to_string);
    // a site that is gone with this config gives its port up right after
    let freed = old.is_some_and(|o| {
        let mut gone = o.listeners.keys().filter(|k| !rt.listeners.contains_key(k));
        gone.any(|k| Some(k.port().to_string()) == port(&bind))
    });
    match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => Ok(Prepared::On(bind, Some(l))),
        // The one before has the same port, or, during an upgrade, the old process has the
        // address until it starts to drain.
        Err(e)
            if e.kind() == std::io::ErrorKind::AddrInUse
                && (freed
                    || now.as_deref().and_then(port) == port(&bind)
                    || now.is_none()
                        && std::env::var_os(crate::server::listener::PARENT_ENV).is_some()) =>
        {
            Ok(Prepared::On(bind, None))
        }
        Err(e) if now.is_some() => Err(format!("admin API on {addr}: {e}")),
        Err(e) => {
            tracing::warn!("admin API not started on {addr}: {e}");
            Ok(Prepared::Stay)
        }
    }
}

impl Prepared {
    pub fn commit(self, server: Arc<Server>) {
        let (bind, l) = match self {
            Prepared::Stay => return,
            Prepared::Off => return stop(),
            Prepared::On(bind, l) => (bind, l),
        };
        stop();
        serve(server, bind, l);
    }
}

fn serve(server: Arc<Server>, addr: String, l: Option<tokio::net::TcpListener>) {
    let tok = CancellationToken::new();
    if l.as_ref()
        .and_then(|l| l.local_addr().ok())
        .is_some_and(|a| !a.ip().is_loopback())
    {
        tracing::warn!(
            "the admin API on {addr} can be reached from other machines and has no login. Whoever reaches it controls this server"
        );
    }
    *RUNNING.lock() = Some((addr.clone(), tok.clone()));
    if l.is_some() {
        tracing::info!("admin API on http://{addr}");
    }
    tokio::spawn(async move {
        let l = match l {
            Some(l) => l,
            None => tokio::select! {
                _ = tok.cancelled() => return,
                l = take_over(&addr) => {
                    tracing::info!("admin API on http://{addr}");
                    l
                }
            },
        };
        loop {
            let (s, _) = tokio::select! {
                _ = tok.cancelled() => return,
                r = l.accept() => match r {
                    Ok(v) => v,
                    Err(_) => {
                        // out of file descriptors: trying again at once would spin
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let server = server.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let server = server.clone();
                    async move { Ok::<_, std::convert::Infallible>(route(req, server).await) }
                });
                let mut http = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                http.http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(std::time::Duration::from_secs(30));
                let _ = http.serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
}

/// Bind an address another process is about to give up.
async fn take_over(addr: &str) -> tokio::net::TcpListener {
    loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => return l,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

/// Give the address up, for the process that takes over.
pub fn stop() {
    if let Some((_, tok)) = RUNNING.lock().take() {
        tok.cancel();
    }
}

fn json(status: StatusCode, v: serde_json::Value) -> Resp {
    let mut r = Response::new(full_body(serde_json::to_vec_pretty(&v).unwrap_or_default()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

fn text(status: StatusCode, s: impl Into<String>, ct: &'static str) -> Resp {
    let mut r = Response::new(full_body(s.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    r
}

/// Block DNS-rebinding / cross-site requests: only loopback hosts, no foreign Origin.
fn allowed(req: &http::Request<Incoming>) -> bool {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let h = crate::http::strip_port(host);
    let local = matches!(h, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    let origin_ok = match req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        None => true,
        // only pages of the admin API itself, not of whatever else runs on localhost
        Some(o) => o
            .split_once("://")
            .is_some_and(|(_, o)| o.eq_ignore_ascii_case(host)),
    };
    // Something in front that sends visitors here opens it to all of them, whatever name it
    // was given for this machine. nginr itself always says for whom it asks.
    let direct = !req.headers().contains_key("x-forwarded-for");
    local && origin_ok && direct
}

async fn route(req: http::Request<Incoming>, server: Arc<Server>) -> Resp {
    if !allowed(&req) {
        return json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "admin API only accepts loopback hosts"}),
        );
    }
    let path = req.uri().path().trim_end_matches('/').to_string();
    let method = req.method().clone();
    match (method, path.as_str()) {
        (Method::GET, "") => json(
            StatusCode::OK,
            serde_json::json!({
                "server": "nginr", "version": env!("CARGO_PKG_VERSION"),
                "endpoints": ["GET /config", "GET /config.json", "POST /load", "POST /reload", "POST /stop", "POST /upgrade",
                              "GET /metrics", "GET /upstreams", "GET /certificates", "DELETE /cache", "GET /bans", "DELETE /bans?ip=<address>", "GET /status", "GET /health", "GET /ready",
                              "GET /ai", "POST and DELETE /ai/providers, /ai/keys, /ai/models", "POST /ai/check?name=<provider>",
                              "GET, POST and DELETE /sites", "GET, POST and DELETE /notify", "POST /notify/test", "GET, POST and DELETE /ui/people"]
            }),
        ),
        (Method::GET, "/ready") => match crate::apps::ready(crate::apps::By::Kubernetes) {
            true => text(StatusCode::OK, "ok\n", "text/plain"),
            false => text(
                StatusCode::SERVICE_UNAVAILABLE,
                "the cluster is not read yet\n",
                "text/plain",
            ),
        },
        (Method::GET, "/health") => text(StatusCode::OK, "ok\n", "text/plain"),
        (Method::GET, "/config") => text(
            StatusCode::OK,
            server.current.load().source.clone(),
            "text/plain; charset=utf-8",
        ),
        (Method::GET, "/config.json") => json(
            StatusCode::OK,
            serde_json::to_value(without_keys(&server.current.load().doc)).unwrap_or_default(),
        ),
        (Method::POST, "/load") => {
            let body = match req.into_body().collect().await {
                Ok(b) => b.to_bytes(),
                Err(e) => {
                    return json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": e.to_string()}),
                    );
                }
            };
            let src = String::from_utf8_lossy(&body).to_string();
            let file = server
                .config_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "admin".into());
            match server.load(&src, &file).await {
                Ok(()) => json(StatusCode::OK, serde_json::json!({"status": "loaded"})),
                Err(e) => json(StatusCode::BAD_REQUEST, serde_json::json!({"error": e})),
            }
        }
        (Method::POST, "/reload") => match server.reload_from_file().await {
            Ok(()) => json(StatusCode::OK, serde_json::json!({"status": "reloaded"})),
            Err(e) => json(StatusCode::BAD_REQUEST, serde_json::json!({"error": e})),
        },
        (Method::POST, "/stop") => {
            server.trigger_shutdown();
            json(StatusCode::OK, serde_json::json!({"status": "stopping"}))
        }
        #[cfg(unix)]
        (Method::POST, "/upgrade") => match server.upgrade() {
            Ok(pid) => match server.upgraded().await {
                Some(false) => json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"error": "the new process did not start, the old one \
                        goes on. The log tells why, and so does `nginr check`"}),
                ),
                done => json(
                    StatusCode::OK,
                    serde_json::json!({
                        "status": if done.is_some() { "upgraded" } else { "upgrading" },
                        "new_pid": pid,
                    }),
                ),
            },
            Err(e) => json(
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({"error": e}),
            ),
        },
        (Method::GET, "/metrics") => text(
            StatusCode::OK,
            crate::metrics::render(),
            "text/plain; version=0.0.4",
        ),
        (Method::GET, "/upstreams") | (Method::GET, "/reverse_proxy/upstreams") => json(
            StatusCode::OK,
            serde_json::to_value(crate::proxy::upstream::status_all()).unwrap_or_default(),
        ),
        (Method::GET, "/certificates") => {
            json(StatusCode::OK, serde_json::json!(crate::tls::STORE.names()))
        }
        (Method::GET, "/bans") => json(
            StatusCode::OK,
            crate::http::handlers::ban::list()
                .into_iter()
                .map(|(ip, left)| serde_json::json!({"client": ip, "seconds_left": left}))
                .collect(),
        ),
        (Method::DELETE, "/bans") => {
            let ip = crate::http::placeholder::query_param(req.uri().query().unwrap_or(""), "ip");
            match ip.map(|s| s.parse()).transpose() {
                Ok(ip) => json(
                    StatusCode::OK,
                    serde_json::json!({"lifted": crate::http::handlers::ban::lift(ip)}),
                ),
                Err(_) => json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "ip is not an address"}),
                ),
            }
        }
        (Method::DELETE, "/cache") | (Method::POST, "/cache/purge") => {
            let zones = crate::http::handlers::cache::purge_all();
            json(StatusCode::OK, serde_json::json!({"purged_zones": zones}))
        }
        (Method::GET, "/status") => text(
            StatusCode::OK,
            status_page(&server),
            "text/html; charset=utf-8",
        ),
        (method, path)
            if path == "/ai"
                || path.starts_with("/ai/")
                || path == "/sites"
                || path == "/notify"
                || path == "/notify/test"
                || path == "/ui/people" =>
        {
            let q = req.uri().query().unwrap_or("").to_string();
            let name = crate::http::placeholder::query_param(&q, "name");
            let body = http_body_util::Limited::new(req.into_body(), 1 << 20);
            let Ok(body) = body.collect().await else {
                return json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "the request could not be read"}),
                );
            };
            let body = body.to_bytes();
            let r = match (method.as_str(), path) {
                (_, "/ui/people") => {
                    crate::ui::people(&server, &method, name.as_deref(), &body).await
                }
                _ => {
                    crate::manage::route(
                        &server,
                        crate::manage::By::Command,
                        &method,
                        path,
                        name.as_deref(),
                        &body,
                    )
                    .await
                }
            };
            match r {
                Some(Ok(v)) => json(StatusCode::OK, v),
                Some(Err(e)) => json(StatusCode::BAD_REQUEST, serde_json::json!({"error": e})),
                None => json(
                    StatusCode::NOT_FOUND,
                    serde_json::json!({"error": "not found"}),
                ),
            }
        }
        _ => json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"error": "not found"}),
        ),
    }
}

/// The config without the keys of AI providers. They came out of the environment, so whoever
/// can read the config has not seen them yet.
fn without_keys(doc: &crate::config::parser::Document) -> crate::config::parser::Document {
    fn walk(nodes: &mut [crate::config::parser::Node], provider: bool) {
        for n in nodes {
            if provider && n.name == "key" {
                n.args = vec!["(hidden)".into()];
            }
            let inside = n.name == "provider";
            walk(n.block.as_deref_mut().unwrap_or(&mut []), inside);
        }
    }
    let mut doc = doc.clone();
    for s in &mut doc.sites {
        walk(&mut s.directives, false);
    }
    doc
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn status_page(server: &Server) -> String {
    use crate::metrics::*;
    let rt = server.current.load();
    let mut sites = String::new();
    for (addr, l) in &rt.listeners {
        let (kind, labels) = match &l.kind {
            crate::config::build::ListenerKind::Tcp(_) => ("tcp", vec!["tcp proxy".to_string()]),
            crate::config::build::ListenerKind::Mail(_, on) => {
                (on.name(), vec!["mail proxy".to_string()])
            }
            crate::config::build::ListenerKind::Egress(_) => {
                ("egress", vec!["proxy for the way out".to_string()])
            }
            crate::config::build::ListenerKind::Http(r) => {
                let mut v: Vec<String> = r.sites().iter().map(|s| s.label.clone()).collect();
                v.sort();
                v.dedup();
                (if l.tls { "https" } else { "http" }, v)
            }
        };
        sites.push_str(&format!(
            "<tr><td>{kind}://{addr}</td><td>{}</td></tr>",
            labels
                .iter()
                .map(|l| esc(l))
                .collect::<Vec<_>>()
                .join("<br>")
        ));
    }
    for addr in rt.udp.keys() {
        sites.push_str(&format!("<tr><td>udp://{addr}</td><td>udp proxy</td></tr>"));
    }
    let mut ups = String::new();
    for u in crate::proxy::upstream::status_all() {
        let ok = u.healthy && !u.passive_down;
        ups.push_str(&format!(
            "<tr><td>{}</td><td class={}>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.1} ms</td></tr>",
            esc(&u.address),
            if ok { "ok" } else { "bad" },
            if ok { "healthy" } else { "down" },
            u.num_requests,
            u.total_requests,
            u.fails,
            u.last_latency_ms
        ));
    }
    if ups.is_empty() {
        ups = "<tr><td colspan=7>no upstreams</td></tr>".into();
    }
    let status: Vec<String> = (1..6)
        .map(|i| format!("{i}xx: {}", STATUS[i].get()))
        .collect();
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>nginr status</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
h1{{font-size:1.4rem}}h2{{font-size:1rem;margin-top:2rem}}table{{border-collapse:collapse;width:100%}}
td,th{{text-align:left;padding:.3rem .6rem;border-bottom:1px solid #e5e5e5;vertical-align:top}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(10rem,1fr));gap:.75rem}}
.card{{border:1px solid #e5e5e5;border-radius:8px;padding:.75rem}}.card b{{display:block;font-size:1.3rem}}
.ok{{color:#0a7d32}}.bad{{color:#c62828;font-weight:600}}
@media(prefers-color-scheme:dark){{body{{background:#121212;color:#e6e6e6}}td,th,.card{{border-color:#2c2c2c}}}}</style></head>
<body><h1>nginr {ver}</h1>
<div class=grid>
<div class=card>Active connections<b>{active}</b></div>
<div class=card>Requests<b>{reqs}</b></div>
<div class=card>Upstream errors<b>{uerr}</b></div>
<div class=card>Cache hit / miss<b>{ch} / {cm}</b></div>
<div class=card>Rate limited<b>{rl}</b></div>
<div class=card>Banned now<b>{bans}</b></div>
<div class=card>CrowdSec list<b>{cs}</b></div>
<div class=card>Challenged<b>{chal}</b></div>
<div class=card>Reloads<b>{rel}</b></div>
</div>
<p>{status}</p>
<h2>Listeners</h2><table><tr><th>Address</th><th>Sites</th></tr>{sites}</table>
<h2>Upstreams</h2><table><tr><th>Address</th><th>Health</th><th>In flight</th><th>Requests</th><th>Fails</th><th>Latency</th></tr>{ups}</table>
<h2>Certificates</h2><p>{certs}</p>
</body></html>"#,
        ver = env!("CARGO_PKG_VERSION"),
        active = server.active_connections(),
        reqs = REQUESTS.get(),
        uerr = UPSTREAM_ERRORS.get(),
        ch = CACHE_HITS.get(),
        cm = CACHE_MISSES.get(),
        rl = RATE_LIMITED.get(),
        bans = crate::http::handlers::ban::list().len(),
        cs = crate::crowdsec::size(),
        chal = CHALLENGED.get(),
        rel = CONFIG_RELOADS.get(),
        status = status.join(" · "),
        certs = esc(&crate::tls::STORE.names().join(", ")),
    )
}
