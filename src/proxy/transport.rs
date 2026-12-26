//! Upstream HTTP clients. Identical transport settings share one client — and therefore one
//! connection pool — across every proxy, site and worker thread.

use crate::http::Body;
use hyper_rustls::FixedServerNameResolver;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

pub type Connector = super::watch::Watch<hyper_rustls::HttpsConnector<Dial>>;
pub type Client = hyper_util::client::legacy::Client<Connector, Body>;

/// The unix sockets named in a configuration. A URL can not hold a path as its host, so
/// each gets a host name of its own, and only sockets with such a name can be reached.
static SOCKETS: LazyLock<parking_lot::RwLock<Vec<PathBuf>>> = LazyLock::new(Default::default);
const SOCKET_NAME: &str = ".socket.nginr.invalid";

/// The host name that stands for a unix socket in a URL.
pub fn socket_name(path: &str) -> String {
    let mut all = SOCKETS.write();
    let path = PathBuf::from(path);
    let i = all.iter().position(|p| *p == path).unwrap_or_else(|| {
        all.push(path);
        all.len() - 1
    });
    format!("{i}{SOCKET_NAME}")
}

/// The same for a tunnel, whose name goes in front of it.
const TUNNEL_NAME: &str = ".tunnel.nginr.invalid";

/// `home` or `home/app` as a host.
pub fn tunnel_name(route: &str) -> String {
    match super::home::split(route) {
        (tunnel, Some(app)) => format!("{app}.{tunnel}{TUNNEL_NAME}"),
        (tunnel, None) => format!("{tunnel}{TUNNEL_NAME}"),
    }
}

/// A connection to an upstream.
pub enum Sock {
    Tcp(TokioIo<tokio::net::TcpStream>),
    Unix(TokioIo<tokio::net::UnixStream>),
    /// Through a connection that the other side has opened.
    Tunnel(hyper::upgrade::Upgraded),
}

macro_rules! either {
    ($me:expr, $s:ident => $e:expr) => {
        match $me.get_mut() {
            Sock::Tcp($s) => $e,
            Sock::Unix($s) => $e,
            Sock::Tunnel($s) => $e,
        }
    };
}

impl hyper::rt::Read for Sock {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        either!(self, s => Pin::new(s).poll_read(cx, buf))
    }
}

impl hyper::rt::Write for Sock {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        either!(self, s => Pin::new(s).poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        either!(self, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        either!(self, s => Pin::new(s).poll_shutdown(cx))
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Sock::Tcp(s) => s.is_write_vectored(),
            Sock::Unix(s) => s.is_write_vectored(),
            Sock::Tunnel(s) => s.is_write_vectored(),
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        either!(self, s => Pin::new(s).poll_write_vectored(cx, bufs))
    }
}

impl Connection for Sock {
    fn connected(&self) -> Connected {
        match self {
            Sock::Tcp(s) => s.connected(),
            Sock::Unix(_) | Sock::Tunnel(_) => Connected::new(),
        }
    }
}

/// Connects over TCP, or to a unix socket when the host is a [`socket_name`], or through a
/// tunnel.
#[derive(Clone)]
pub struct Dial {
    tcp: HttpConnector,
    timeout: Duration,
}

impl tower_service::Service<http::Uri> for Dial {
    type Response = Sock;
    type Error = crate::http::BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Sock, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.tcp.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, dst: http::Uri) -> Self::Future {
        let socket = dst.host().and_then(|h| h.strip_suffix(SOCKET_NAME));
        if let Some(i) = socket.and_then(|i| i.parse::<usize>().ok()) {
            let path = SOCKETS.read().get(i).cloned();
            let limit = self.timeout;
            return Box::pin(async move {
                let path = path.ok_or("no such socket")?;
                let s =
                    tokio::time::timeout(limit, tokio::net::UnixStream::connect(path)).await??;
                Ok(Sock::Unix(TokioIo::new(s)))
            });
        }
        if let Some(name) = dst.host().and_then(|h| h.strip_suffix(TUNNEL_NAME)) {
            let route = match name.split_once('.') {
                Some((app, tunnel)) => format!("{tunnel}/{app}"),
                None => name.to_string(),
            };
            let limit = self.timeout;
            let kind = super::home::Kind::Tcp;
            return Box::pin(async move { Ok(super::home::sock(&route, kind, limit).await?) });
        }
        let f = self.tcp.call(dst);
        Box::pin(async move {
            let s = f.await.inspect_err(|e| {
                let io = std::error::Error::source(e).and_then(|e| e.downcast_ref());
                if let Some(io) = io {
                    super::dial::note(io);
                }
            });
            Ok(Sock::Tcp(s?))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportCfg {
    pub dial_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_idle_per_host: usize,
    pub insecure: bool,
    pub h2c: bool,
    /// Never HTTP/2, also when the upstream offers it.
    pub h1_only: bool,
    pub tls: Option<Arc<UpstreamTls>>,
}

/// How an upstream proves who it is, and how nginr does.
#[derive(Default)]
pub struct UpstreamTls {
    /// Of all that is below: two that are the same share their connections.
    id: [u8; 32],
    /// In place of the public authorities.
    roots: Vec<CertificateDer<'static>>,
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    /// The name to ask for, if it is not that of the address.
    name: Option<ServerName<'static>>,
    /// The certificate has to be for one of these, and not for the name asked for.
    sans: Vec<San>,
    /// Only TLS 1.2 (false) or only 1.3.
    only: Option<bool>,
}

#[derive(Clone, Debug)]
enum San {
    Dns(ServerName<'static>),
    Uri(String),
}

impl PartialEq for UpstreamTls {
    fn eq(&self, o: &Self) -> bool {
        self.id == o.id
    }
}
impl Eq for UpstreamTls {}
impl std::hash::Hash for UpstreamTls {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.id.hash(h);
    }
}
impl std::fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // there is a private key in it
        f.write_str("UpstreamTls")
    }
}

impl UpstreamTls {
    pub fn option(&mut self, n: &crate::config::parser::Node) -> Result<(), String> {
        use crate::tls::client_auth::{pool, read_certs, read_key};
        let at = |e: String| format!("{}: {e}", n.loc());
        match (n.name.as_str(), n.args.as_slice()) {
            ("tls_client_auth", [cert, key]) => {
                self.client = Some((read_certs(cert).map_err(at)?, read_key(key).map_err(at)?));
            }
            ("tls_client_auth", _) => {
                return Err(at("usage: tls_client_auth <cert.pem> <key.pem>".into()));
            }
            ("tls_server_name", [name]) => {
                let name = ServerName::try_from(name.clone());
                self.name = Some(name.map_err(|e| at(e.to_string()))?);
            }
            ("tls_server_name", _) => return Err(at("usage: tls_server_name <name>".into())),
            ("tls_verify_names", all) if !all.is_empty() => {
                for s in all {
                    self.sans.push(match s.contains(':') {
                        true => San::Uri(s.clone()),
                        false => {
                            let name = ServerName::try_from(s.clone());
                            San::Dns(name.map_err(|e| at(e.to_string()))?)
                        }
                    });
                }
            }
            ("tls_protocols", all) if !all.is_empty() => {
                let has = |v: &str| all.iter().any(|a| a == v);
                let known = |a: &String| a == "tls1.2" || a == "tls1.3";
                if !all.iter().all(known) {
                    return Err(at("tls_protocols takes tls1.2 and tls1.3".into()));
                }
                self.only = (has("tls1.2") != has("tls1.3")).then(|| has("tls1.3"));
            }
            ("tls_verify_names" | "tls_protocols", _) => {
                return Err(at(format!("{} needs a value", n.name)));
            }
            _ => self.roots.extend(pool(n)?),
        }
        Ok(())
    }

    /// The name in the certificate, unless an option says another.
    pub fn for_name(&mut self, name: &str) -> Result<(), String> {
        if self.name.is_none() {
            let name = ServerName::try_from(name.to_string());
            self.name = Some(name.map_err(|e| e.to_string())?);
        }
        Ok(())
    }

    /// Nothing, if there was no option.
    pub fn done(mut self) -> Option<Arc<UpstreamTls>> {
        if self.roots.is_empty()
            && self.client.is_none()
            && self.name.is_none()
            && self.sans.is_empty()
            && self.only.is_none()
        {
            return None;
        }
        use aws_lc_rs::digest;
        let mut c = digest::Context::new(&digest::SHA256);
        let mut add = |b: &[u8]| {
            c.update(&(b.len() as u64).to_be_bytes());
            c.update(b);
        };
        add(&[self.roots.len() as u8]);
        self.roots.iter().for_each(|r| add(r));
        if let Some((certs, key)) = &self.client {
            add(b"client");
            certs.iter().for_each(|r| add(r));
            add(key.secret_der());
        }
        add(self
            .name
            .as_ref()
            .map_or("".into(), |n| n.to_str())
            .as_bytes());
        add(format!("{:?} {:?}", self.sans, self.only).as_bytes());
        self.id = c.finish().as_ref().try_into().expect("32 bytes");
        Some(Arc::new(self))
    }
}

impl Default for TransportCfg {
    fn default() -> Self {
        TransportCfg {
            dial_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(90),
            max_idle_per_host: 256,
            insecure: false,
            h2c: false,
            h1_only: false,
            tls: None,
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

/// Dials, and does the TLS handshake.
pub fn connector(cfg: &TransportCfg) -> Connector {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(cfg.dial_timeout));
    use crate::server::listener::{PROBE_AFTER, PROBE_EVERY, PROBES};
    http.set_keepalive(Some(PROBE_AFTER));
    http.set_keepalive_interval(Some(PROBE_EVERY));
    http.set_keepalive_retries(Some(PROBES));
    http.set_happy_eyeballs_timeout(Some(Duration::from_millis(300)));

    let tls = tls_client_config(cfg).expect("checked with the config");
    let builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    let builder = match cfg.tls.as_ref().and_then(|t| t.name.clone()) {
        Some(n) => builder.with_server_name_resolver(FixedServerNameResolver::new(n)),
        None => builder,
    };
    let dial = Dial {
        tcp: http,
        timeout: cfg.dial_timeout,
    };
    let conn = match cfg.h1_only {
        true => builder.enable_http1().wrap_connector(dial),
        false => builder.enable_http1().enable_http2().wrap_connector(dial),
    };
    super::watch::Watch {
        inner: conn,
        // the timeout for TCP, and as much again for TLS
        limit: cfg.dial_timeout * 2,
    }
}

fn build(cfg: &TransportCfg) -> Client {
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
    b.build(connector(cfg))
}

/// Whether the connection ended before a byte of an answer.
pub fn hung_up(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut e = Some(e);
    while let Some(s) = e {
        if let Some(h) = s.downcast_ref::<hyper::Error>()
            && h.is_incomplete_message()
        {
            return true;
        }
        if let Some(i) = s.downcast_ref::<io::Error>() {
            use io::ErrorKind::{BrokenPipe, ConnectionReset};
            return matches!(i.kind(), ConnectionReset | BrokenPipe);
        }
        e = s.source();
    }
    false
}

/// Whether an HTTP/2 upstream says that it has not looked at the request: it was refused,
/// or came after the last one that a connection about to close still takes.
pub fn untouched(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut e = Some(e);
    while let Some(s) = e {
        if let Some(h) = s.downcast_ref::<h2::Error>() {
            let refused = h.is_reset() && h.reason() == Some(h2::Reason::REFUSED_STREAM);
            let leaving = h.is_go_away() && h.reason() == Some(h2::Reason::NO_ERROR);
            return h.is_remote() && (refused || leaving);
        }
        e = s.source();
    }
    false
}

pub fn tls_client_config(cfg: &TransportCfg) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let own = cfg.tls.as_deref();
    let versions: &[&rustls::SupportedProtocolVersion] = match own.and_then(|t| t.only) {
        None => rustls::DEFAULT_VERSIONS,
        Some(true) => &[&rustls::version::TLS13],
        Some(false) => &[&rustls::version::TLS12],
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .expect("the provider has both versions");
    let builder = if cfg.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
    } else {
        let mut roots = rustls::RootCertStore::empty();
        match own.filter(|t| !t.roots.is_empty()) {
            Some(t) => {
                for c in &t.roots {
                    roots.add(c.clone())?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        match own.filter(|t| !t.sans.is_empty()) {
            None => builder.with_root_certificates(roots),
            Some(t) => {
                let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                );
                let inner = inner
                    .build()
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                let sans = t.sans.clone();
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(OneOf { inner, sans }))
            }
        }
    };
    // ALPN is filled in by hyper-rustls from the enabled HTTP versions.
    match own.and_then(|t| t.client.as_ref()) {
        Some((certs, key)) => builder.with_client_auth_cert(certs.clone(), key.clone_key()),
        None => Ok(builder.with_no_client_auth()),
    }
}

/// Checks the chain as always, and that the certificate has one of these names.
#[derive(Debug)]
struct OneOf {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    sans: Vec<San>,
}

impl OneOf {
    fn has_uri(cert: &CertificateDer, want: &str) -> bool {
        use x509_parser::extensions::GeneralName;
        let Ok((_, c)) = x509_parser::parse_x509_certificate(cert) else {
            return false;
        };
        let Ok(Some(names)) = c.subject_alternative_name() else {
            return false;
        };
        let is = |n: &GeneralName| matches!(n, GeneralName::URI(u) if *u == want);
        names.value.general_names.iter().any(is)
    }
}

impl rustls::client::danger::ServerCertVerifier for OneOf {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use rustls::CertificateError::{NotValidForName, NotValidForNameContext};
        let wrong = rustls::Error::InvalidCertificate(NotValidForName);
        for s in &self.sans {
            // for a URI the name is not looked at, but the rest is all the same
            let any = ServerName::try_from("san.invalid").expect("a name");
            let name = match s {
                San::Dns(n) => n,
                San::Uri(_) => &any,
            };
            match self.inner.verify_server_cert(cert, others, name, ocsp, now) {
                Ok(v) => return Ok(v),
                Err(rustls::Error::InvalidCertificate(
                    NotValidForName | NotValidForNameContext { .. },
                )) => {
                    if matches!(s, San::Uri(u) if Self::has_uri(cert, u)) {
                        return Ok(rustls::client::danger::ServerCertVerified::assertion());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(wrong)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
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
