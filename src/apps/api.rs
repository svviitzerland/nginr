//! Talking to the API of whoever knows the apps.

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const ANSWER: usize = 256 * 1024 * 1024;
const LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum At {
    Unix(String),
    /// `http://host:port` or with https.
    Url(String),
}

impl At {
    /// `unix:///path`, `/path`, `tcp://host:port`, `http://host:port` or `https://host:port`.
    pub fn parse(a: &str) -> Result<At, String> {
        let path = a.strip_prefix("unix://").unwrap_or(a);
        if path.starts_with('/') {
            return Ok(At::Unix(path.to_string()));
        }
        let a = a.trim_end_matches('/');
        let url = match a.strip_prefix("tcp://") {
            Some(t) => format!("http://{t}"),
            None => a.to_string(),
        };
        let host = url.strip_prefix("http://").or(url.strip_prefix("https://"));
        match host.is_some_and(|h| !h.is_empty() && !h.contains(['/', '@'])) {
            true => Ok(At::Url(url)),
            false => Err(format!(
                "'{a}' is not an address such as unix:///path or http://host:port"
            )),
        }
    }
}

pub(crate) struct Api {
    pub at: At,
    /// A file, since tokens are replaced.
    pub token: Option<PathBuf>,
    /// The authority of the server. Without it the usual ones count.
    pub ca: Option<PathBuf>,
    /// How long an answer may take to begin.
    pub limit: Duration,
}

impl Api {
    pub async fn call(
        &self,
        m: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<Response<Incoming>, String> {
        tokio::time::timeout(self.limit, self.ask(m, path, body))
            .await
            .map_err(|_| "no answer in time".to_string())?
    }

    pub async fn get(&self, path: &str) -> Result<Value, String> {
        whole(self.call(Method::GET, path, None).await?.into_body()).await
    }

    async fn ask(
        &self,
        m: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<Response<Incoming>, String> {
        let url = match &self.at {
            #[cfg(unix)]
            At::Unix(p) => {
                let s = tokio::net::UnixStream::connect(p).await;
                let s = s.map_err(|e| format!("{p}: {e}"))?;
                return send(s, self, "localhost", m, path, body).await;
            }
            #[cfg(not(unix))]
            At::Unix(_) => return Err("there are no unix sockets here".into()),
            At::Url(u) => u,
        };
        let u: http::Uri = url.parse().map_err(|_| format!("bad address {url}"))?;
        let https = u.scheme_str() == Some("https");
        let host = u.host().unwrap_or("");
        let port = u.port_u16().unwrap_or(if https { 443 } else { 80 });
        let at = format!("{host}:{port}");
        let s = crate::proxy::dial::tcp(&at, Duration::from_secs(10))
            .await
            .map_err(|e| format!("{at}: {e}"))?;
        crate::server::listener::keep_alive(&s);
        if !https {
            return send(s, self, &at, m, path, body).await;
        }
        let name = host.trim_matches(['[', ']']).to_string();
        let name = rustls::pki_types::ServerName::try_from(name).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(trust(self.ca.as_deref())?));
        let s = tls
            .connect(name, s)
            .await
            .map_err(|e| format!("{at}: {e}"))?;
        send(s, self, &at, m, path, body).await
    }
}

/// All of an answer.
pub(crate) async fn whole(b: Incoming) -> Result<Value, String> {
    let read = Limited::new(b, ANSWER).collect();
    let b = tokio::time::timeout(LIMIT, read)
        .await
        .map_err(|_| "no answer in time")?
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&b.to_bytes()).map_err(|e| e.to_string())
}

fn trust(ca: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(p) => {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            let bad = |e: String| format!("{}: {e}", p.display());
            let all = CertificateDer::pem_file_iter(p).map_err(|e| bad(e.to_string()))?;
            for c in all {
                let c = c.map_err(|e| bad(e.to_string()))?;
                roots.add(c).map_err(|e| bad(e.to_string()))?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn send<S>(
    s: S,
    api: &Api,
    host: &str,
    m: Method,
    path: &str,
    body: Option<String>,
) -> Result<Response<Incoming>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let patch = m == Method::PATCH;
    let mut req = http::Request::builder()
        .method(m)
        .uri(path)
        .header("host", host)
        .header("accept", "application/json")
        .header("user-agent", concat!("nginr/", env!("CARGO_PKG_VERSION")));
    if body.is_some() {
        let kind = match path.contains("fieldManager=") {
            true => "application/apply-patch+yaml",
            false if patch => "application/merge-patch+json",
            false => "application/json",
        };
        req = req.header("content-type", kind);
    }
    if let Some(p) = &api.token {
        // it is replaced every hour
        let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut v = http::HeaderValue::from_str(&format!("Bearer {}", t.trim()))
            .map_err(|_| format!("{} holds no token", p.display()))?;
        v.set_sensitive(true);
        req = req.header("authorization", v);
    }
    let body = http_body_util::Full::new(Bytes::from(body.unwrap_or_default()));
    let req = req.body(body).map_err(|e| e.to_string())?;
    let r = tx.send_request(req).await.map_err(|e| e.to_string())?;
    match r.status() {
        s if s.is_success() => Ok(r),
        // for a watch that is too old, and the list is read again
        StatusCode::GONE => Err("the list is too old".into()),
        s => {
            let at = path.split('?').next().unwrap_or("");
            Err(format!("{at} answered {} ({s})", s.as_u16()))
        }
    }
}
