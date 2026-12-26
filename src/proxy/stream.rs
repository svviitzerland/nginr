//! Layer-4 TCP proxy (nginx `stream` module) — built in, no plugin build needed.
//!
//! ```text
//! tcp/:5432 {
//!     proxy 10.0.0.1:5432 10.0.0.2:5432 {
//!         lb_policy least_conn
//!         dial_timeout 3s
//!     }
//!     allow 10.0.0.0/8
//!     deny all
//! }
//!
//! tcp/:443 {
//!     sni db.example.com {
//!         proxy 10.0.0.1:443
//!     }
//!     proxy 10.0.0.9:443
//! }
//! ```
//!
//! With `tls cert.pem key.pem` beside a `proxy` nginr does the TLS and the app sees plain TCP.
//! Below `sni` a `tls` without files gets the certificate by itself.

use super::upstream::{Policy, Upstream};
use crate::config::parser::Node;
use crate::http::Ctx;
use crate::http::Req;
use crate::http::handlers::limits::Access;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::either::Either;

/// How long a client may take to say which name it wants.
const HELLO: Duration = Duration::from_secs(10);
/// One that says nothing may be waiting for the server to speak first, as with MySQL.
const SILENCE: Duration = Duration::from_secs(3);
/// The most of a TLS hello, which has 16 KB in one record.
const HELLO_MAX: usize = 64 * 1024;

/// Upstreams and how to choose one, for TCP and UDP.
pub struct Pool {
    pub ups: Arc<Vec<Upstream>>,
    policy: Policy,
    pub dial_timeout: Duration,
    max_fails: u32,
    fail_duration: Duration,
}

impl Pool {
    /// `more` takes the options that only one of the two has, and says whether it did.
    pub fn build(
        n: &Node,
        kind: &str,
        mut more: impl FnMut(&Node) -> Result<bool, String>,
    ) -> Result<Pool, String> {
        let mut specs = n.args.clone();
        let mut policy = None;
        let mut dial_timeout = Duration::from_secs(5);
        let mut max_fails = 1;
        let mut fail_duration = Duration::from_secs(10);
        for c in n.children() {
            match c.name.as_str() {
                "to" => specs.extend(c.args.iter().cloned()),
                "lb_policy" => policy = Some(c),
                "dial_timeout" => dial_timeout = c.duration()?,
                "max_fails" => max_fails = c.number()?,
                "fail_duration" | "fail_timeout" => fail_duration = c.duration()?,
                _ if more(c)? => {}
                other => return Err(format!("{}: unknown proxy option '{other}'", c.loc())),
            }
        }
        let mut ups = Vec::new();
        for s in &specs {
            if let Some(w) = s.strip_prefix("weight=") {
                if let Some(last) = ups.last_mut() {
                    let last: &mut Upstream = last;
                    last.weight = w
                        .parse()
                        .map_err(|_| format!("{}: bad value in '{s}'", n.loc()))?;
                }
                continue;
            }
            let mut u = Upstream::parse(s, false).map_err(|e| format!("{}: {e}", n.loc()))?;
            if u.is_unix() {
                return Err(format!(
                    "{}: a {kind} proxy can not use a unix socket (yet)",
                    n.loc()
                ));
            }
            u.state = super::upstream::UpstreamState::get(&format!("{kind}://{}", u.hostport));
            ups.push(u);
        }
        if ups.is_empty() {
            return Err(format!("{}: proxy needs at least one upstream", n.loc()));
        }
        let policy = Policy::of(policy, &ups).map_err(|e| format!("{}: {e}", n.loc()))?;
        if matches!(policy, Policy::Sticky(_)) {
            return Err(format!(
                "{}: there are no cookies in {kind}, use lb_policy ip_hash",
                n.loc()
            ));
        }
        Ok(Pool {
            ups: Arc::new(ups),
            policy,
            dial_timeout,
            max_fails,
            fail_duration,
        })
    }

    /// What asks the machines of the upstreams how busy they are.
    pub fn watch(&self) -> Option<impl Future<Output = ()> + Send + use<>> {
        Some(self.policy.agents()?.watch(self.ups.clone()))
    }

    pub fn select(&self, req: &Req, ctx: &Ctx, tried: &[usize]) -> Option<usize> {
        self.policy.select(&self.ups, req, ctx, tried)
    }

    pub fn failed(&self, i: usize) {
        let s = &self.ups[i].state;
        s.record_failure(self.max_fails, self.fail_duration);
        if self.policy.learns() {
            s.learned.failed();
        }
    }
}

/// Who may connect.
pub(super) fn rules(directives: &[Node]) -> Result<Access, String> {
    let rule = |n: &&Node| matches!(n.name.as_str(), "allow" | "deny");
    let all = directives.iter().filter(rule);
    let all: Vec<_> = all.map(|n| (None, n.clone())).collect();
    let only = !all.iter().any(|(_, n)| n.name == "deny");
    Access::build(&all, |_| only)
}

struct Route {
    pool: Pool,
    idle_timeout: Option<Duration>,
    /// Tell the upstream who the client is: Some(true) with version 2 of the protocol.
    send_proxy: Option<bool>,
    /// TLS ends here, and the upstream gets what is in it.
    tls: Option<Arc<rustls::ServerConfig>>,
}

/// What `tls` asks for. The names are those of `sni`, which need a certificate.
fn ends_tls(
    n: &Node,
    names: &[String],
    own: &mut Certs,
) -> Result<Arc<rustls::ServerConfig>, String> {
    n.no_block()?;
    let plain = |s: &String| !s.contains('*');
    let named = !names.is_empty() && names.iter().all(plain);
    let names = names.iter().map(|n| n.to_ascii_lowercase());
    match n.args.as_slice() {
        [cert, key] => {
            let ck = crate::tls::load_manual(cert.as_ref(), key.as_ref());
            let ck = ck.map_err(|e| format!("{}: {e}", n.loc()))?;
            return Ok(crate::tls::plain_config(Some(ck)));
        }
        [] if named => own.order.extend(names),
        [i] if i == "internal" && named => own.sign.extend(names),
        _ => {
            return Err(format!(
                "{}: usage: tls <cert.pem> <key.pem>. Below `sni` with whole names also `tls` and `tls internal`",
                n.loc()
            ));
        }
    }
    Ok(crate::tls::plain_config(None))
}

/// The names that need a certificate which nobody has given.
#[derive(Default)]
pub struct Certs {
    pub order: Vec<String>,
    pub sign: Vec<String>,
}

impl Route {
    fn build(n: &Node) -> Result<Route, String> {
        let (mut idle_timeout, mut send_proxy) = (None, None);
        let pool = Pool::build(n, "tcp", |c| {
            match c.name.as_str() {
                "max_duration" => idle_timeout = Some(c.duration()?),
                "proxy_protocol" => {
                    send_proxy = match c.args.first().map(String::as_str) {
                        Some("v1") => Some(false),
                        None | Some("v2") => Some(true),
                        _ => return Err(format!("{}: proxy_protocol is v1 or v2", c.loc())),
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(Route {
            pool,
            idle_timeout,
            send_proxy,
            tls: None,
        })
    }
}

pub enum Asks {
    Through,
    Https,
    Nobody,
}

pub struct StreamProxy {
    /// By the name that a TLS client asks for. None closes the connection.
    names: Vec<(String, Option<Arc<Route>>)>,
    rest: Option<Route>,
    rules: Access,
    geo: Option<Arc<crate::geoip::Geo>>,
    pub certs: Certs,
}

impl StreamProxy {
    pub fn build(
        directives: &[Node],
        geo: Option<Arc<crate::geoip::Geo>>,
    ) -> Result<StreamProxy, String> {
        let mut rest = None;
        let mut names: Vec<(String, Option<Arc<Route>>)> = Vec::new();
        let (mut certs, mut tls) = (Certs::default(), None);
        for d in directives {
            match d.name.as_str() {
                "proxy" | "reverse_proxy" if rest.is_none() => rest = Some(Route::build(d)?),
                "proxy" | "reverse_proxy" => {
                    return Err(format!("{}: only one 'proxy' can count", d.loc()));
                }
                "sni" => {
                    let (own, rest): (Vec<_>, Vec<_>) =
                        d.children().iter().partition(|c| c.name == "tls");
                    let ([n], [] | [_]) = (rest.as_slice(), own.as_slice()) else {
                        return Err(format!(
                            "{}: usage: sni <name...> {{ proxy <to> }}",
                            d.loc()
                        ));
                    };
                    let to = match n.name.as_str() {
                        "proxy" | "reverse_proxy" if !d.args.is_empty() => {
                            let mut to = Route::build(n)?;
                            if let [t] = own.as_slice() {
                                to.tls = Some(ends_tls(t, &d.args, &mut certs)?);
                            }
                            Some(Arc::new(to))
                        }
                        "close" if !d.args.is_empty() && n.args.is_empty() && own.is_empty() => {
                            None
                        }
                        _ => {
                            return Err(format!(
                                "{}: usage: sni <name...> {{ proxy <to> }}",
                                d.loc()
                            ));
                        }
                    };
                    for name in &d.args {
                        let name = name.trim_end_matches('.').to_ascii_lowercase();
                        let plain = name.strip_prefix("*.").unwrap_or(&name);
                        if plain.contains('*') || !crate::http::valid_host(plain.as_bytes()) {
                            return Err(format!("{}: '{name}' is no host name", d.loc()));
                        }
                        if names.iter().any(|(n, _)| *n == name) {
                            return Err(format!("{}: '{name}' is there twice", d.loc()));
                        }
                        names.push((name, to.clone()));
                    }
                }
                "tls" if tls.is_none() => tls = Some(ends_tls(d, &[], &mut certs)?),
                "allow" | "deny" => {}
                other => {
                    return Err(format!(
                        "{}: unknown tcp directive '{other}' (expected proxy/sni/tls/allow/deny)",
                        d.loc()
                    ));
                }
            }
        }
        match &mut rest {
            Some(r) => r.tls = tls,
            None if tls.is_some() => {
                return Err("`tls` belongs beside a proxy, or below `sni`".into());
            }
            None => {}
        }
        if rest.is_none() && names.is_empty() {
            return Err("tcp server needs a 'proxy' directive".into());
        }
        // `a.b.c` before `*.b.c` before `*.c`
        names.sort_by_key(|(n, _)| (n.starts_with('*'), std::cmp::Reverse(n.len())));
        Ok(StreamProxy {
            names,
            rest,
            rules: rules(directives)?,
            geo,
            certs,
        })
    }

    fn route(&self, name: Option<&str>) -> Option<&Route> {
        self.named(name).unwrap_or(self.rest.as_ref())
    }

    /// Where a connection for this name goes, if it is one of ours.
    fn named(&self, name: Option<&str>) -> Option<Option<&Route>> {
        let name = name.map(|n| n.trim_end_matches('.').to_ascii_lowercase());
        let fits = |p: &str, n: &str| match p.strip_prefix('*') {
            Some(end) => n.len() > end.len() && n.ends_with(end),
            None => p == n,
        };
        name.and_then(|n| self.names.iter().find(|(p, _)| fits(p, &n)))
            .map(|(_, r)| r.as_deref())
    }

    pub fn pools(&self) -> impl Iterator<Item = &Pool> {
        let named = self.names.iter().filter_map(|(_, r)| r.as_deref());
        named.chain(&self.rest).map(|r| &r.pool)
    }

    /// Whether it has names and nothing for the others.
    pub fn only_names(&self) -> bool {
        self.rest.is_none()
    }

    /// Who the connection is for, on a port with HTTPS too. Nothing is taken from it.
    /// Names that nobody has would get a certificate that is not theirs, so they are closed.
    pub async fn asks(&self, s: &TcpStream, https: impl Fn(&str) -> bool) -> Asks {
        let mut b = vec![0; 4096];
        let end = tokio::time::Instant::now() + HELLO;
        let mut had = 0;
        loop {
            let Ok(Ok(n)) = tokio::time::timeout_at(end, s.peek(&mut b)).await else {
                return Asks::Https;
            };
            if n == 0 || b[0] != 22 {
                return Asks::Https;
            }
            if n > had {
                let mut tls = rustls::server::Acceptor::default();
                let mut new = &b[..n];
                while !new.is_empty() {
                    if tls.read_tls(&mut new).unwrap_or(0) == 0 {
                        break;
                    }
                    match tls.accept() {
                        Ok(Some(a)) => {
                            let hello = a.client_hello();
                            return match hello.server_name() {
                                n if self.named(n).is_some() => Asks::Through,
                                Some(n) if !https(&n.to_ascii_lowercase()) => Asks::Nobody,
                                _ => Asks::Https,
                            };
                        }
                        Ok(None) => {}
                        Err(_) => return Asks::Https,
                    }
                }
            }
            if n == b.len() {
                if n >= HELLO_MAX {
                    return Asks::Https;
                }
                b.resize(2 * n, 0);
            } else {
                // the rest is on its way, and what is there already would wake us at once
                if tokio::time::Instant::now() >= end {
                    return Asks::Https;
                }
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            had = n;
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        mut inbound: TcpStream,
        remote: SocketAddr,
        local: SocketAddr,
    ) {
        let ip = remote.ip();
        if !self.rules.admits(ip, self.geo.as_deref(), |_| true) {
            return;
        }
        if crate::crowdsec::blocks(remote.ip()) {
            crate::metrics::CROWDSEC_BLOCKED.inc();
            return;
        }
        let (mut said, mut name) = (Vec::new(), None);
        if !self.names.is_empty() {
            match hello(&mut inbound, &mut said, SILENCE).await {
                Ok(n) => name = n,
                Err(e) => return tracing::debug!(%remote, "tcp: {e}"),
            }
        }
        let Some(to) = self.route(name.as_deref()) else {
            return tracing::debug!(%remote, ?name, "tcp: no upstream for this name");
        };
        let Some(tls) = to.tls.clone() else {
            return to.serve(inbound, said, remote, local).await;
        };
        let inbound = Again {
            said,
            at: 0,
            io: inbound,
        };
        let shake = tokio_rustls::TlsAcceptor::from(tls).accept(inbound);
        match tokio::time::timeout(HELLO, shake).await {
            Ok(Ok(s)) => to.serve(s, Vec::new(), remote, local).await,
            Ok(Err(e)) => tracing::debug!(%remote, "tcp: TLS: {e}"),
            Err(_) => tracing::debug!(%remote, "tcp: TLS took too long"),
        }
    }
}

impl Route {
    async fn serve(
        &self,
        mut inbound: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        mut said: Vec<u8>,
        remote: SocketAddr,
        local: SocketAddr,
    ) {
        let to = self;
        // Hash policies key on the client address.
        let req = http::Request::new(crate::http::empty_body());
        let ctx = Ctx::new(remote, local, false, "/".parse().unwrap());
        let mut tried = Vec::new();
        loop {
            let Some(i) = to.pool.select(&req, &ctx, &tried) else {
                tracing::warn!(%remote, "tcp: no upstream available");
                return;
            };
            tried.push(i);
            let up = &to.pool.ups[i];
            let t0 = std::time::Instant::now();
            let limit = to.pool.dial_timeout;
            let out = match up.route() {
                Some(r) => super::home::sock(r, super::home::Kind::Tcp, limit)
                    .await
                    .map(|s| Either::Right(TokioIo::new(s))),
                None => super::dial::tcp(&up.hostport, limit)
                    .await
                    .map(Either::Left),
            };
            match out {
                Ok(mut out) => {
                    if to.pool.policy.learns() {
                        up.state.learned.answer(200, Some(t0.elapsed()));
                    }
                    let _busy = up.state.begin();
                    up.state.requests.inc();
                    // finds peers that vanished without a word
                    // the client's side has it from the listener
                    if let Either::Left(s) = &out {
                        crate::server::listener::keep_alive(s);
                    }
                    let mut first = match to.send_proxy {
                        Some(v2) => crate::server::proxy_protocol::header(v2, remote, local),
                        None => Vec::new(),
                    };
                    first.append(&mut said);
                    if !first.is_empty() && out.write_all(&first).await.is_err() {
                        return;
                    }
                    drop(first);
                    let copy = super::tunnel::run(&mut inbound, &mut out, 16 * 1024, None);
                    let _ = match to.idle_timeout {
                        Some(t) => tokio::time::timeout(t, copy).await.unwrap_or(Ok(())),
                        None => copy.await,
                    };
                    return;
                }
                Err(e) => {
                    to.pool.failed(i);
                    tracing::warn!(upstream = %up.hostport, "tcp: dial failed: {e}");
                    if tried.len() >= to.pool.ups.len() {
                        return;
                    }
                }
            }
        }
    }
}

/// A connection from the beginning, though its first bytes were read already.
struct Again {
    said: Vec<u8>,
    at: usize,
    io: TcpStream,
}

impl tokio::io::AsyncRead for Again {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        to: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.at < self.said.len() {
            let n = to.remaining().min(self.said.len() - self.at);
            to.put_slice(&self.said[self.at..self.at + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, to)
    }
}

impl tokio::io::AsyncWrite for Again {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The name that a TLS client asks for. None if it does not speak TLS, gives none, or waits
/// for the server to begin. What was read of it is in `said` and has to go to the upstream.
pub(super) async fn hello(
    s: &mut (impl tokio::io::AsyncRead + Unpin),
    said: &mut Vec<u8>,
    silence: Duration,
) -> std::io::Result<Option<String>> {
    let mut tls = rustls::server::Acceptor::default();
    let end = tokio::time::Instant::now() + silence.max(HELLO);
    loop {
        let from = said.len();
        let limit = match from {
            0 => tokio::time::Instant::now() + silence,
            _ => end,
        };
        match tokio::time::timeout_at(limit, s.read_buf(said)).await {
            Err(_) if from == 0 => return Ok(None),
            Err(_) => return Err(std::io::ErrorKind::TimedOut.into()),
            Ok(r) => {
                if r? == 0 {
                    return Ok(None);
                }
            }
        }
        // a handshake
        if said[0] != 22 {
            return Ok(None);
        }
        let mut new = &said[from..];
        while !new.is_empty() {
            if tls.read_tls(&mut new)? == 0 {
                break;
            }
            match tls.accept() {
                Ok(Some(a)) => return Ok(a.client_hello().server_name().map(str::to_string)),
                Ok(None) => {}
                Err(_) => return Ok(None),
            }
        }
        if said.len() > HELLO_MAX {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(s: &str) -> Result<StreamProxy, String> {
        let d = crate::config::parser::parse_str(&format!("tcp/:1 {{\n{s}\n}}"), "t", ".".as_ref());
        StreamProxy::build(&d.unwrap().sites[0].directives, None)
    }

    #[test]
    fn names() {
        let all = "sni *.a.com {\nproxy w:1\n}\nsni x.a.com y.com {\nproxy x:1\n}\nsni *.b.a.com {\nproxy b:1\n}";
        let s = site(&format!("{all}\nproxy r:1")).unwrap();
        let to = |n| {
            s.route(n)
                .map(|r| r.pool.ups[0].hostport.to_string())
                .unwrap()
        };
        assert_eq!(to(Some("X.a.com")), "x:1");
        assert_eq!(to(Some("y.com.")), "x:1");
        assert_eq!(to(Some("z.a.com")), "w:1");
        assert_eq!(to(Some("z.b.a.com")), "b:1");
        for other in [Some("a.com"), Some("xa.com"), None] {
            assert_eq!(to(other), "r:1");
        }
        assert!(site(all).unwrap().route(Some("c.com")).is_none());
        let shut = site("sni a.com {\nclose\n}\nproxy r:1").unwrap();
        assert!(shut.route(Some("a.com")).is_none() && shut.route(Some("b.com")).is_some());
        for bad in [
            "",
            "allow 10.0.0.0/8",
            "proxy a:1\nproxy b:1",
            "sni a.com",
            "sni {\nproxy a:1\n}",
            "sni a.*.com {\nproxy a:1\n}",
            "sni a.com {\nrespond ok\n}",
            "sni a.com {\nclose now\n}",
            "sni a.com A.com {\nproxy a:1\n}",
            "proxy a:1 {\nresponses 1\n}",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
    }
}
