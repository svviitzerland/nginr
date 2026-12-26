//! The way out: a proxy for programs that may only reach what is on a list, such as an AI
//! agent or a build. It can add an API key on the way, so that the program never has it.
//!
//! ```text
//! egress/:3128 {
//!     allow api.github.com *.npmjs.org
//!     header api.openai.com Authorization "Bearer {$OPENAI_KEY}"
//! }
//! ```

use crate::config::parser::Node;
use crate::http::{Body, Resp, text_response};
use crate::server::ConnSlot;
use crate::util::{Cidr, public};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper::client::conn::http1::{SendRequest, handshake};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a client may take to begin with TLS.
const FIRST: Duration = Duration::from_secs(60);
const DIAL: Duration = Duration::from_secs(10);
/// How long a client may take for the head of a request, and between two of them.
const HEAD: Duration = Duration::from_secs(75);
const CHUNK: usize = 16 * 1024;

type Asked = http::Request<hyper::body::Incoming>;

/// `example.com`, `*.example.com` or `*`, with a port or for 80 and 443.
struct Pattern {
    host: String,
    port: Option<u16>,
}

impl Pattern {
    fn parse(s: &str) -> Result<Pattern, String> {
        // an IPv6 address has colons of its own
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') => {
                let p = p.parse().map_err(|_| format!("bad port in '{s}'"))?;
                (h, Some(p))
            }
            _ => (s, None),
        };
        let host = plain(host);
        let rest = host.strip_prefix("*.").unwrap_or(&host);
        if host != "*" && (rest.is_empty() || rest.contains(['*', '/', '@'])) {
            return Err(format!(
                "'{s}' is no name. It is example.com, *.example.com or *, and a port can follow"
            ));
        }
        Ok(Pattern { host, port })
    }

    fn fits(&self, host: &str, port: u16) -> bool {
        let named = match self.host.strip_prefix('*') {
            Some(end) => host.len() > end.len() && host.ends_with(end),
            None => self.host == host,
        };
        named && self.port.map_or(matches!(port, 80 | 443), |p| p == port)
    }
}

/// A name in one spelling only.
fn plain(host: &str) -> String {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()
}

pub struct Egress {
    allow: Vec<Pattern>,
    /// Headers for a host, which the program can not see.
    headers: Vec<(Pattern, HeaderName, HeaderValue)>,
    clients: Vec<Cidr>,
    /// Addresses that are not on the internet and may be reached even so.
    private: Vec<Cidr>,
    log: bool,
    tls: Arc<rustls::ClientConfig>,
}

/// Why a program does not get where it wants to.
struct Refused(StatusCode, String);

impl Egress {
    pub fn build(directives: &[Node]) -> Result<Egress, String> {
        let (mut allow, mut headers) = (Vec::new(), Vec::new());
        let (mut clients, mut private) = (Vec::new(), Vec::new());
        let (mut log, mut ca) = (false, None);
        for n in directives {
            n.no_block()?;
            let at = |e: String| format!("{}: {e}", n.loc());
            match (n.name.as_str(), n.args.as_slice()) {
                ("allow", [_, ..]) => {
                    // an environment variable may hold several
                    for a in n.args.iter().flat_map(|a| a.split_whitespace()) {
                        allow.push(Pattern::parse(a).map_err(at)?);
                    }
                }
                ("header", [host, name, value]) => {
                    let to = Pattern::parse(host).map_err(at)?;
                    if to.host.starts_with('*') {
                        return Err(at(format!(
                            "header needs a full name, because anybody could have one under '{host}' and get the key"
                        )));
                    }
                    let name = name
                        .parse()
                        .map_err(|_| at(format!("bad header '{name}'")))?;
                    let hop = [
                        header::HOST,
                        header::CONTENT_LENGTH,
                        header::TRANSFER_ENCODING,
                    ];
                    if hop.contains(&name) || HOP.contains(&name) {
                        return Err(at(format!("{name} can not be set here")));
                    }
                    // the value stays out of the message
                    let mut value = HeaderValue::from_str(value)
                        .map_err(|_| at(format!("the value for {name} can not be sent")))?;
                    if value.is_empty() {
                        return Err(at(format!("the value for {name} is empty")));
                    }
                    value.set_sensitive(true);
                    headers.push((to, name, value));
                }
                ("clients", [_, ..]) => clients.extend(n.networks()?),
                ("private", [_, ..]) => private.extend(n.networks()?),
                ("ca", [file]) => ca = Some(std::path::PathBuf::from(file)),
                ("log", []) => log = true,
                (other, _) => {
                    return Err(at(format!(
                        "{other}: an egress proxy takes `allow <names>`, `header <name> <header> <value>`, `clients <networks>`, `private <networks>`, `ca <file>` and `log`"
                    )));
                }
            }
        }
        if allow.is_empty() && headers.is_empty() {
            return Err(
                "an egress proxy needs `allow` with the names that may be reached".to_string(),
            );
        }
        if clients.is_empty() {
            // never open to everybody by accident
            clients = Cidr::private_ranges();
        }
        Ok(Egress {
            allow,
            headers,
            clients,
            private,
            log,
            tls: Arc::new(trust(ca.as_deref())?),
        })
    }

    /// Whether it has to answer in the name of others.
    pub fn signs(&self) -> bool {
        !self.headers.is_empty()
    }

    fn extra(&self, host: &str, port: u16) -> Vec<(HeaderName, HeaderValue)> {
        let fits = self.headers.iter().filter(|(p, _, _)| p.fits(host, port));
        fits.map(|(_, k, v)| (k.clone(), v.clone())).collect()
    }

    fn may(&self, host: &str, port: u16) -> bool {
        self.allow.iter().any(|p| p.fits(host, port))
            || self.headers.iter().any(|(p, _, _)| p.fits(host, port))
    }

    /// Connect to a name on the list. What counts for the address is what the name leads to
    /// now, and that very address is used.
    async fn dial(&self, host: &str, port: u16) -> Result<TcpStream, Refused> {
        if !self.may(host, port) {
            return Err(Refused(
                StatusCode::FORBIDDEN,
                format!("{host}:{port} is not on the list of this proxy"),
            ));
        }
        let failed = |e: Error| {
            let why = format!("{host}:{port} can not be reached: {e}");
            Refused(StatusCode::BAD_GATEWAY, why)
        };
        let find = async {
            let all: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            let ok = |ip: IpAddr| public(ip) || self.private.iter().any(|c| c.contains(ip));
            let some = all.len();
            let all: Vec<_> = all.into_iter().filter(|a| ok(a.ip())).collect();
            if all.is_empty() && some > 0 {
                return Ok(None);
            }
            super::dial::first(all.into_iter()).await.map(Some)
        };
        let late = |_| Err(ErrorKind::TimedOut.into());
        let s = tokio::time::timeout(DIAL, find).await.unwrap_or_else(late);
        let s = s.map_err(failed)?.ok_or_else(|| {
            let why = format!(
                "{host} leads to a private address. `private <network>` in the config allows that"
            );
            Refused(StatusCode::FORBIDDEN, why)
        })?;
        let _ = s.set_nodelay(true);
        crate::server::listener::keep_alive(&s);
        Ok(s)
    }

    fn note(&self, remote: SocketAddr, to: &str, r: &Result<TcpStream, Refused>) {
        match r {
            Ok(_) if self.log => tracing::info!(client = %remote.ip(), %to, "egress: allowed"),
            Ok(_) => tracing::debug!(client = %remote.ip(), %to, "egress: allowed"),
            Err(Refused(_, e)) => tracing::warn!(client = %remote.ip(), "egress: {e}"),
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        stream: TcpStream,
        remote: SocketAddr,
        key: SocketAddr,
        place: Arc<ConnSlot>,
    ) {
        if !self.clients.iter().any(|c| c.contains(remote.ip())) {
            return tracing::debug!(%remote, "egress: not one of the clients");
        }
        let service = service_fn(move |req: Asked| {
            let from = From {
                remote,
                key,
                place: place.clone(),
            };
            async move {
                // a connection that stays open follows a new list too
                let r = match from.now() {
                    Some(me) => me.answer(req, from).await,
                    None => no(StatusCode::FORBIDDEN, "this proxy is not for you anymore"),
                };
                Ok::<_, std::convert::Infallible>(r)
            }
        });
        serve(stream, service).await;
    }

    async fn answer(self: Arc<Self>, mut req: Asked, from: From) -> Resp {
        let remote = from.remote;
        if req.method() == Method::CONNECT {
            let Some((host, port)) = target(req.uri(), None) else {
                return no(StatusCode::BAD_REQUEST, "CONNECT needs a name and a port");
            };
            let to = format!("{host}:{port}");
            let out = self.dial(&host, port).await;
            self.note(remote, &to, &out);
            let out = match out {
                Ok(s) => s,
                Err(Refused(s, e)) => return no(s, &e),
            };
            let up = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let Ok(client) = up.await else { return };
                let client = TokioIo::new(client);
                let extra = self.extra(&host, port);
                let r = match extra.is_empty() {
                    true => through(client, out, &host, port)
                        .await
                        .map_err(|e| e.to_string()),
                    false => self.open(client, out, host, port, from.clone()).await,
                };
                if let Err(e) = r {
                    tracing::debug!(%remote, %to, "egress: {e}");
                }
                // it counts as a connection until here, and a stop waits for it
                drop(from);
            });
            return http::Response::new(crate::http::empty_body());
        }
        if req.uri().scheme().is_none() {
            // asked as a web server. What a program needs to trust the proxy is no secret
            let ca = crate::tls::internal::root();
            return match ca.filter(|_| self.signs() && req.uri().path() == "/ca.crt") {
                Some(pem) => text_response(StatusCode::OK, pem),
                None => no(StatusCode::BAD_REQUEST, "this is a proxy for the way out"),
            };
        }
        let http = req.uri().scheme() == Some(&http::uri::Scheme::HTTP);
        let Some((host, port)) = target(req.uri(), Some(80)).filter(|_| http) else {
            return no(
                StatusCode::BAD_REQUEST,
                "only http:// here, and CONNECT for the rest",
            );
        };
        if !self.extra(&host, port).is_empty() {
            let why = "this host gets a key from the proxy, and that only goes over https";
            return no(StatusCode::FORBIDDEN, why);
        }
        let out = self.dial(&host, port).await;
        self.note(remote, &format!("{host}:{port}"), &out);
        let out = match out {
            Ok(s) => s,
            Err(Refused(s, e)) => return no(s, &e),
        };
        let Some(at) = req.uri().authority().map(|a| a.as_str().to_string()) else {
            return no(StatusCode::BAD_REQUEST, "the address has no host");
        };
        let at = at.rsplit('@').next().unwrap_or_default().to_string();
        match connect(out).await {
            Ok(mut tx) => pass(&mut tx, req, &at, &[], &from).await,
            Err(e) => no(StatusCode::BAD_GATEWAY, &format!("{host}: {e}")),
        }
    }

    /// Read what is said to a host that gets a header from us.
    async fn open<C>(
        self: Arc<Self>,
        client: C,
        out: TcpStream,
        host: String,
        port: u16,
        from: From,
    ) -> Result<(), String>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let ck = crate::tls::internal::on_demand(&host).ok_or("no certificate for this name")?;
        let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server(ck)?));
        let client = tokio::time::timeout(DIAL, accept.accept(client));
        let client = client.await.map_err(|_| "no TLS from the client")?;
        // most of the time the program does not know the authority
        let client = client.map_err(|e| {
            tracing::warn!("egress: {host}: the client does not trust the certificate of nginr, it is at /ca.crt of this proxy: {e}");
            e.to_string()
        })?;
        let at = match port {
            443 => host.clone(),
            _ => format!("{host}:{port}"),
        };
        let first = self.secure(out, &host).await?;
        let tx = Arc::new(tokio::sync::Mutex::new(first));
        let service = service_fn(move |req: Asked| {
            let (from, tx, at, host) = (from.clone(), tx.clone(), at.clone(), host.clone());
            async move {
                // the key is for this host and not for another one behind the same address
                let said = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok());
                let said = said.and_then(|h| h.parse::<Uri>().ok());
                let same = said.and_then(|u| target(&u, Some(port))) == Some((host.clone(), port));
                if !same {
                    let why = "the Host is another one than that of the connection";
                    return Ok::<_, std::convert::Infallible>(no(
                        StatusCode::MISDIRECTED_REQUEST,
                        why,
                    ));
                }
                // the list and the keys as they are now
                let Some(me) = from.now().filter(|e| e.may(&host, port)) else {
                    let why = "this host is not on the list of this proxy anymore";
                    return Ok(no(StatusCode::FORBIDDEN, why));
                };
                let extra = me.extra(&host, port);
                let mut tx = tx.lock().await;
                if tx.ready().await.is_err() {
                    let again = match me.dial(&host, port).await {
                        Ok(s) => me.secure(s, &host).await,
                        Err(Refused(_, e)) => Err(e),
                    };
                    match again {
                        Ok(new) => *tx = new,
                        Err(e) => return Ok(no(StatusCode::BAD_GATEWAY, &e)),
                    }
                }
                Ok(pass(&mut tx, req, &at, &extra, &from).await)
            }
        });
        serve(client, service).await;
        Ok(())
    }

    async fn secure(&self, out: TcpStream, host: &str) -> Result<SendRequest<Body>, String> {
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone());
        let s = tokio::time::timeout(DIAL, tls.connect(name, out)).await;
        let s = s.map_err(|_| format!("{host}: no TLS in time"))?;
        connect(s.map_err(|e| format!("{host}: {e}"))?).await
    }
}

/// Who asks, and the place of that connection in the limits.
#[derive(Clone)]
struct From {
    remote: SocketAddr,
    key: SocketAddr,
    place: Arc<ConnSlot>,
}

impl From {
    /// The proxy as the config has it now, if this client may still use it.
    fn now(&self) -> Option<Arc<Egress>> {
        let e = self.place.egress(self.key)?;
        let ip = self.remote.ip();
        e.clients.iter().any(|c| c.contains(ip)).then_some(e)
    }
}

/// Bytes as they are, for a host that gets nothing from us.
async fn through<C>(mut client: C, mut out: TcpStream, host: &str, port: u16) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    if port == 443 {
        // one name on the list must not open the way to others at the same address
        let mut said = Vec::new();
        let name = super::stream::hello(&mut client, &mut said, FIRST).await?;
        if said.is_empty() {
            // with TLS the client begins, and what comes later would not be looked at
            return Err(ErrorKind::TimedOut.into());
        }
        if let Some(n) = name.filter(|n| plain(n) != host) {
            tracing::warn!("egress: a connection for {host} asks for {n}, and is refused");
            return Ok(());
        }
        out.write_all(&said).await?;
    }
    super::tunnel::run(&mut client, &mut out, CHUNK, None).await
}

async fn serve<S, F>(
    stream: S,
    service: impl hyper::service::Service<
        Asked,
        Response = Resp,
        Error = std::convert::Infallible,
        Future = F,
    >,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Future<Output = Result<Resp, std::convert::Infallible>>,
{
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new()).header_read_timeout(HEAD);
    let conn = b.serve_connection(TokioIo::new(stream), service);
    if let Err(e) = conn.with_upgrades().await {
        tracing::debug!("egress: {e}");
    }
}

async fn connect<S>(s: S) -> Result<SendRequest<Body>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (tx, conn) = handshake(TokioIo::new(s))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(tx)
}

const HOP: [HeaderName; 6] = [
    header::CONNECTION,
    header::UPGRADE,
    header::TE,
    header::PROXY_AUTHORIZATION,
    header::PROXY_AUTHENTICATE,
    HeaderName::from_static("proxy-connection"),
];

/// Leave out what is only for the next one on the way.
fn local(h: &mut HeaderMap) -> Option<HeaderValue> {
    let up = h.get(header::UPGRADE).cloned();
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for n in named.iter().chain(&HOP) {
        h.remove(n);
    }
    up
}

/// Send a request on, and what comes back. Both sides may go on with another protocol.
async fn pass(
    tx: &mut SendRequest<Body>,
    mut req: Asked,
    at: &str,
    extra: &[(HeaderName, HeaderValue)],
    from: &From,
) -> Resp {
    let client = hyper::upgrade::on(&mut req);
    let (mut head, body) = req.into_parts();
    let up = local(&mut head.headers);
    let path = head.uri.path_and_query().map_or("/", |p| p.as_str());
    let (Ok(uri), Ok(host)) = (path.parse::<Uri>(), HeaderValue::from_str(at)) else {
        return no(StatusCode::BAD_REQUEST, "bad address");
    };
    head.uri = uri;
    head.version = http::Version::HTTP_11;
    head.headers.insert(header::HOST, host);
    for (k, _) in extra {
        head.headers.remove(k);
    }
    for (k, v) in extra {
        head.headers.append(k, v.clone());
    }
    if let Some(u) = up {
        let v = HeaderValue::from_static("upgrade");
        head.headers.insert(header::CONNECTION, v);
        head.headers.insert(header::UPGRADE, u);
    }
    let body = body.map_err(|e| Box::new(e) as _).boxed_unsync();
    let mut r = match tx.send_request(http::Request::from_parts(head, body)).await {
        Ok(r) => r,
        Err(e) => return no(StatusCode::BAD_GATEWAY, &format!("{at}: {e}")),
    };
    if r.status() == StatusCode::SWITCHING_PROTOCOLS {
        let server = hyper::upgrade::on(&mut r);
        let place = from.place.clone();
        tokio::spawn(async move {
            let _place = place;
            if let (Ok(a), Ok(b)) = tokio::join!(client, server) {
                let (a, b) = (TokioIo::new(a), TokioIo::new(b));
                let _ = super::tunnel::run(a, b, CHUNK, None).await;
            }
        });
    } else {
        local(r.headers_mut());
    }
    r.map(|b| b.map_err(|e| Box::new(e) as _).boxed_unsync())
}

fn target(u: &Uri, port: Option<u16>) -> Option<(String, u16)> {
    let host = plain(u.host().filter(|h| !h.is_empty())?);
    Some((host, u.port_u16().or(port)?))
}

fn no(status: StatusCode, why: &str) -> Resp {
    text_response(status, format!("nginr: {why}\n"))
}

pub(super) fn trust(ca: Option<&std::path::Path>) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(p) = ca {
        let bad = |e: String| format!("ca {}: {e}", p.display());
        let all = CertificateDer::pem_file_iter(p).map_err(|e| bad(e.to_string()))?;
        for c in all {
            let c = c.map_err(|e| bad(e.to_string()))?;
            roots.add(c).map_err(|e| bad(e.to_string()))?;
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(c)
}

fn server(ck: Arc<rustls::sign::CertifiedKey>) -> Result<rustls::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut c = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(ck)));
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(s: &str) -> Result<Egress, String> {
        let src = format!("egress/:1 {{\n{s}\n}}");
        let d = crate::config::parser::parse_str(&src, "t", ".".as_ref()).unwrap();
        Egress::build(&d.sites[0].directives)
    }

    #[test]
    fn who_is_on_the_list() {
        let e = site("allow a.com *.b.com db.c:5432\nheader K.com X-Key v").unwrap();
        for (h, p) in [
            ("a.com", 443),
            ("a.com", 80),
            ("x.y.b.com", 443),
            ("db.c", 5432),
            ("k.com", 443),
        ] {
            assert!(e.may(h, p), "{h}:{p}");
        }
        for (h, p) in [
            ("a.com", 22),
            ("b.com", 443),
            ("xb.com", 443),
            ("x.a.com", 443),
            ("db.c", 443),
            ("a.com.evil", 443),
        ] {
            assert!(!e.may(h, p), "{h}:{p}");
        }
        assert!(site("allow *").unwrap().may("any.where", 443));
        assert_eq!(plain("A.com."), "a.com");
        assert_eq!(plain("[::1]"), "::1");
        assert!(
            !e.clients
                .iter()
                .any(|c| c.contains("8.8.8.8".parse().unwrap()))
        );
    }

    #[test]
    fn what_is_refused() {
        for bad in [
            "",
            "log",
            "allow",
            "allow a.*.com",
            "allow https://a.com",
            "allow a.com:x",
            "header *.a.com X y",
            "header a.com Host y",
            "header a.com X \"\"",
            "allow a.com {\nlog\n}",
            "deny a.com",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
        // a key does not show up in what is printed
        let e = site("header a.com X \"secret\u{1}\"").err().unwrap();
        assert!(!e.contains("secret"), "{e}");
    }
}
