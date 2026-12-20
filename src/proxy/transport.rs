//! Upstream HTTP clients. Identical transport settings share one client — and therefore one
//! connection pool — across every proxy, site and worker thread.

use crate::http::Body;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

pub type Client = hyper_util::client::legacy::Client<
    super::watch::Watch<hyper_rustls::HttpsConnector<HttpConnector>>,
    Body,
>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportCfg {
    pub dial_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_idle_per_host: usize,
    pub insecure: bool,
    pub h2c: bool,
}

impl Default for TransportCfg {
    fn default() -> Self {
        TransportCfg {
            dial_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(90),
            max_idle_per_host: 256,
            insecure: false,
            h2c: false,
        }
    }
}

thread_local! {
    /// One upstream pool per worker thread, like nginx's per-worker `keepalive` pool: a
    /// pooled connection is always driven by the thread that uses it.
    static CLIENTS: std::cell::RefCell<HashMap<TransportCfg, Client>> = std::cell::RefCell::new(HashMap::new());
}

pub fn client(cfg: &TransportCfg) -> Client {
    CLIENTS.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(c) = m.get(cfg) {
            return c.clone();
        }
        let c = build(cfg);
        m.insert(cfg.clone(), c.clone());
        c
    })
}

fn build(cfg: &TransportCfg) -> Client {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(cfg.dial_timeout));
    http.set_keepalive(Some(Duration::from_secs(60)));
    http.set_happy_eyeballs_timeout(Some(Duration::from_millis(300)));

    let tls = tls_client_config(cfg.insecure);
    let builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    let conn = builder.enable_http1().enable_http2().wrap_connector(http);

    let mut b = hyper_util::client::legacy::Client::builder(TokioExecutor::new());
    b.timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(cfg.idle_timeout)
        .pool_max_idle_per_host(cfg.max_idle_per_host)
        .http1_preserve_header_case(false)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(30)))
        .http2_keep_alive_while_idle(false);
    if cfg.h2c {
        b.http2_only(true);
    }
    b.build(super::watch::Watch(conn))
}

pub fn tls_client_config(insecure: bool) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions");
    let cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    // ALPN is filled in by hyper-rustls from the enabled HTTP versions.
    cfg
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
