//! An app behind a router that lets nobody in, such as one at home. nginr runs on both sides.
//! The one at home dials out to the one on the internet and stays connected, and requests
//! come back over that connection.
//!
//! ```text
//! {
//!     tunnel home {$TUNNEL_KEY}
//! }
//! cloud.example.com {
//!     reverse_proxy tunnel/home
//! }
//! ```
//!
//! At home: `NGINR_TUNNEL_KEY=... nginr tunnel cloud.example.com --name home --to localhost:8080`
//!
//! One tunnel leads to any number of apps. `--to ssh=localhost:22` gives one a name, and
//! `tcp/:2222 { proxy tunnel/home/ssh }` leads there. `--udp` is the same for UDP.
//!
//! It is one connection to the HTTPS port that is there anyway. After the key was checked it
//! speaks HTTP/2 the other way round: home is the server, and each connection that the proxy
//! would open to an app is a CONNECT, and so is each session of UDP. What keeps it safe:
//! - Home decides where that leads. The other side can not name another place.
//! - A name can only be taken with its key, and the key is only sent over checked TLS.
//! - A key that is changed or removed ends its connections with the reload.

use super::transport::Sock;
use crate::config::parser::Node;
use crate::http::{Req, Resp, empty_body, text_response};
use crate::server::ConnSlot;
use aws_lc_rs::digest;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Empty;
use hyper::client::conn::http2::SendRequest;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// How an upstream is written.
pub const PREFIX: &str = "tunnel/";
const PATH: &str = "/.well-known/nginr-tunnel";
const PROTOCOL: &str = "nginr-tunnel";
const NAME: &str = "nginr-tunnel-name";
/// Which app of those that home names, such as `tcp/ssh`, or `tcp/` for the one without a name.
const TO: &str = "nginr-tunnel-to";
/// Asks home for a new connection, because this process stops.
const LEAVE: &str = "/leave";

/// Both sides ask this often whether the other is still there, also to keep the entry that a
/// router has for the connection.
const PING: Duration = Duration::from_secs(10);
/// How much of one answer may wait for a slow visitor, and of all of them together. If all
/// had to share a small window, a few slow visitors would hold up everybody.
/// This is also what one download can have on its way, so at 100 ms it ends at 160 Mbit/s.
const STREAM: u32 = 2 * 1024 * 1024;
const ALL: u32 = 512 * 1024 * 1024;
/// Every open TCP connection and every client of UDP is one.
const STREAMS: u32 = 20_000;
/// For so long after it was there a request waits for a tunnel to come back.
const BACK: Duration = Duration::from_secs(15);
const DIAL: Duration = Duration::from_secs(10);

type Sender = SendRequest<Empty<Bytes>>;
type Digest = [u8; 32];

fn hash(key: &str) -> Digest {
    let d = digest::digest(&digest::SHA256, key.as_bytes());
    d.as_ref().try_into().expect("32 bytes")
}

pub fn good_name(n: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=63).contains(&n.len()) && n.bytes().all(ok) && !n.starts_with('-') && !n.ends_with('-')
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Tcp,
    Udp,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Tcp => "tcp",
            Kind::Udp => "udp",
        }
    }
    /// How an app of this kind is given at home.
    fn option(self) -> &'static str {
        match self {
            Kind::Tcp => "--to",
            Kind::Udp => "--udp",
        }
    }
}

/// `home` or `home/ssh`: the tunnel, and the app if it has a name.
pub fn split(route: &str) -> (&str, Option<&str>) {
    match route.split_once('/') {
        Some((tunnel, app)) => (tunnel, Some(app)),
        None => (route, None),
    }
}

pub fn good_route(route: &str) -> bool {
    let (tunnel, app) = split(route);
    good_name(tunnel) && app.is_none_or(good_name)
}

fn good_key(key: &str) -> Result<&str, String> {
    let key = key.trim();
    match key.len() >= 32 && key.bytes().all(|b| b.is_ascii_graphic()) {
        true => Ok(key),
        false => Err(
            "the key of a tunnel needs 32 letters or more, make one with `openssl rand -hex 32`"
                .into(),
        ),
    }
}

/// `tunnel <name> <key>` in the global options.
#[derive(Clone, PartialEq)]
pub struct Allowed {
    pub name: String,
    key: Digest,
}

/// Never shows the key.
impl std::fmt::Debug for Allowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tunnel {}", self.name)
    }
}

impl Link {
    fn usable(&self) -> bool {
        !self.ending && !self.to.is_closed()
    }
}

impl Allowed {
    pub fn build(n: &Node) -> Result<Allowed, String> {
        n.no_block()?;
        let at = |e: String| format!("{}: {e}", n.loc());
        let [name, key] = n.args.as_slice() else {
            return Err(at("usage: tunnel <name> <key>".into()));
        };
        if !good_name(name) {
            return Err(at(format!(
                "'{name}' can not be the name of a tunnel. It takes small letters, digits and -"
            )));
        }
        let key = hash(good_key(key).map_err(at)?);
        let name = name.clone();
        Ok(Allowed { name, key })
    }

    /// One that was made by a command. None if the file does not hold what it should.
    pub fn saved(t: &crate::saved::Tunnel) -> Option<Allowed> {
        let h = t.hash.strip_prefix("sha256:").filter(|h| h.is_ascii())?;
        let mut key = Digest::default();
        if h.len() != 2 * key.len() || !good_name(&t.name) {
            return None;
        }
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
        }
        let name = t.name.clone();
        Some(Allowed { name, key })
    }
}

/// A new key, and what is saved of it.
pub fn create(name: &str) -> Result<(String, crate::saved::Tunnel), String> {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "no random numbers")?;
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let key = hex(&b);
    let hash = format!("sha256:{}", hex(&hash(&key)));
    let name = name.to_string();
    Ok((key, crate::saved::Tunnel { name, hash }))
}

/// A connection from home.
struct Link {
    id: u64,
    key: Digest,
    to: Sender,
    /// It takes nothing new, and only what is open goes on.
    ending: bool,
    /// Ends it together with all that goes through it.
    cut: CancellationToken,
}

/// The newest one of a name comes last and is used. An older one may be dead without anybody
/// knowing yet.
static LINKS: LazyLock<Mutex<HashMap<String, Vec<Link>>>> = LazyLock::new(Default::default);
/// When a tunnel was there last.
static SEEN: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);
/// What each server of this process allows.
static ALLOWED: LazyLock<Mutex<HashMap<u64, Vec<Allowed>>>> = LazyLock::new(Default::default);
static CAME: Notify = Notify::const_new();
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// What a server allows from now on. Nothing when it ends.
pub fn allow(server: u64, new: &[Allowed]) {
    LazyLock::force(&START);
    let mut all = ALLOWED.lock();
    match new.is_empty() {
        true => all.remove(&server),
        false => all.insert(server, new.to_vec()),
    };
    LINKS.lock().retain(|name, links| {
        links.retain(|l| {
            let mut now = all.values().flatten();
            let stays = now.any(|a| a.name == *name && a.key == l.key);
            if !stays {
                tracing::info!("tunnel {name}: its key is not in the config anymore");
                l.cut.cancel();
            }
            stays
        });
        !links.is_empty()
    });
}

/// The tunnels of the config, and whether they are there.
pub fn status() -> Vec<(String, bool)> {
    let all = ALLOWED.lock();
    let mut names: Vec<_> = all.values().flatten().map(|a| a.name.clone()).collect();
    drop(all);
    names.sort();
    names.dedup();
    let with = |n: String| {
        let is = connected(&n);
        (n, is)
    };
    names.into_iter().map(with).collect()
}

pub fn connected(name: &str) -> bool {
    let all = LINKS.lock();
    all.get(name).is_some_and(|l| l.iter().any(Link::usable))
}

/// Whether a request is one from home and not from a visitor.
pub fn asks(req: &Req) -> bool {
    req.uri().path() == PATH
        && (req.headers().get(header::UPGRADE)).is_some_and(|v| v.as_bytes() == PROTOCOL.as_bytes())
}

/// Take a connection from home, if it has the key.
pub fn enter(mut req: Req, allowed: &[Allowed], remote: SocketAddr, tls: bool) -> Resp {
    let no = |s: StatusCode, why: &str| {
        tracing::warn!(client = %remote.ip(), "tunnel refused: {why}");
        text_response(s, format!("{why}\n"))
    };
    if !tls && !remote.ip().to_canonical().is_loopback() {
        return no(StatusCode::FORBIDDEN, "a tunnel needs HTTPS");
    }
    let field = |n| req.headers().get(n).and_then(|v| v.to_str().ok());
    let name = field(header::HeaderName::from_static(NAME)).unwrap_or("");
    let key = field(header::AUTHORIZATION).and_then(|v| v.strip_prefix("Bearer "));
    let key = hash(key.unwrap_or(""));
    let mine = allowed.iter().find(|a| {
        a.name == name && aws_lc_rs::constant_time::verify_slices_are_equal(&a.key, &key).is_ok()
    });
    let Some(mine) = mine.cloned() else {
        // which of the two is wrong is not for everybody
        return no(StatusCode::FORBIDDEN, "no tunnel with this name and key");
    };
    let Some(place) = req.extensions().get::<Arc<ConnSlot>>().cloned() else {
        return no(StatusCode::BAD_REQUEST, "a tunnel needs HTTP/1.1");
    };
    let up = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        match up.await {
            Ok(up) => hold(up, mine, remote, place).await,
            Err(e) => tracing::debug!("tunnel {}: {e}", mine.name),
        }
    });
    let mut r = Response::new(empty_body());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = r.headers_mut();
    h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    h.insert(header::UPGRADE, HeaderValue::from_static(PROTOCOL));
    r
}

/// A connection that can be ended from outside. hyper reads and writes it in a task of its
/// own, which goes on when the rest is dropped.
struct Cut {
    io: Upgraded,
    end: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl hyper::rt::Read for Cut {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::new(ErrorKind::ConnectionAborted, "cut off")));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for Cut {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
}

/// Keep a connection from home for as long as it lasts.
async fn hold(up: Upgraded, mine: Allowed, remote: SocketAddr, place: Arc<ConnSlot>) {
    static ID: AtomicU64 = AtomicU64::new(0);
    let Allowed { name, key } = mine;
    let cut = CancellationToken::new();
    let up = Cut {
        io: up,
        end: Box::pin(cut.clone().cancelled_owned()),
    };
    let made = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(PING)
        .keep_alive_timeout(PING)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(STREAM)
        .initial_connection_window_size(ALL)
        .handshake::<_, Empty<Bytes>>(up)
        .await;
    let (mut to, conn) = match made {
        Ok(m) => m,
        Err(e) => return tracing::debug!("tunnel {name}: {e}"),
    };
    let id = ID.fetch_add(1, Ordering::Relaxed);
    {
        // a reload in the meantime may have taken the key away
        let all = ALLOWED.lock();
        let mut now = all.values().flatten();
        if !now.any(|a| a.name == name && a.key == key) {
            return;
        }
        let link = Link {
            id,
            key,
            to: to.clone(),
            ending: false,
            cut,
        };
        LINKS.lock().entry(name.clone()).or_default().push(link);
    }
    CAME.notify_waiters();
    tracing::info!(client = %remote.ip(), "tunnel {name}: connected");
    let forget = || {
        let mut all = LINKS.lock();
        if let Some(l) = all.get_mut(&name) {
            l.retain(|l| l.id != id);
            if l.is_empty() {
                all.remove(&name);
            }
        }
        SEEN.lock().insert(name.clone(), Instant::now());
    };
    let stop = place.stopping();
    tokio::pin!(conn);
    let why = tokio::select! {
        r = &mut conn => r.err().map(|e| e.to_string()),
        _ = stop.cancelled() => {
            // a new connection goes to whoever takes over
            let leave = Request::get(format!("http://home{LEAVE}")).body(Empty::new());
            let asked = to.send_request(leave.expect("a good request"));
            drop(to);
            // This one stays for the visitors who are still here. Their connections keep the
            // process, and connections to the app that wait for nothing do not.
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), asked).await;
                drop(place);
            });
            conn.await.err().map(|e| e.to_string())
        }
    };
    forget();
    match why {
        Some(e) => tracing::warn!("tunnel {name}: lost, {e}"),
        None => tracing::info!("tunnel {name}: closed"),
    }
}

/// A connection to an app at home, within `limit`. What goes through one for UDP is made of
/// packets, see [`super::udp`].
pub async fn sock(route: &str, kind: Kind, limit: Duration) -> std::io::Result<Sock> {
    let (name, app) = split(route);
    match tokio::time::timeout(limit, dial(name, app.unwrap_or(""), kind)).await {
        Ok(r) => r.map(Sock::Tunnel),
        Err(_) => Err(Error::new(
            ErrorKind::TimedOut,
            format!("nothing came through the tunnel {name} in time"),
        )),
    }
}

async fn dial(name: &str, app: &str, kind: Kind) -> std::io::Result<Upgraded> {
    let gone = || {
        let why = format!("the tunnel {name} is not connected");
        Error::new(ErrorKind::NotConnected, why)
    };
    loop {
        let came = CAME.notified();
        tokio::pin!(came);
        came.as_mut().enable();
        let link = {
            let all = LINKS.lock();
            let open = all.get(name).and_then(|l| l.iter().rfind(|l| l.usable()));
            open.map(|l| (l.id, l.to.clone()))
        };
        let Some((id, to)) = link else {
            // it comes back within seconds after a restart on either side
            let was = SEEN.lock().get(name).copied().unwrap_or(*START);
            let Some(left) = BACK.checked_sub(was.elapsed()) else {
                return Err(gone());
            };
            tokio::time::timeout(left, came).await.map_err(|_| gone())?;
            continue;
        };
        match open(to, app, kind).await {
            Ok(up) => return Ok(up),
            // it was lost in between, and there may be another
            Err(Failed::Link(e)) => {
                tracing::debug!("tunnel {name}: {e}");
                if let Some(l) = LINKS.lock().get_mut(name) {
                    l.iter_mut()
                        .filter(|l| l.id == id)
                        .for_each(|l| l.ending = true);
                }
                SEEN.lock().insert(name.to_string(), Instant::now());
            }
            // that was about this one request, and the others go on
            Err(Failed::Stream(e)) => return Err(Error::other(e)),
            Err(Failed::App) => {
                let why = format!("nobody answers at the other end of the tunnel {name}");
                return Err(Error::new(ErrorKind::ConnectionRefused, why));
            }
            Err(Failed::Unknown) => {
                let at = if app.is_empty() { "" } else { "=" };
                let why = format!(
                    "the other end of the tunnel {name} has no app for this. Start it with `{} {app}{at}localhost:<port>`",
                    kind.option()
                );
                return Err(Error::new(ErrorKind::ConnectionRefused, why));
            }
        }
    }
}

enum Failed {
    Link(hyper::Error),
    Stream(hyper::Error),
    /// It does not answer.
    App,
    /// Home did not name it.
    Unknown,
}

impl From<hyper::Error> for Failed {
    fn from(e: hyper::Error) -> Failed {
        let h2 = std::error::Error::source(&e).and_then(|e| e.downcast_ref::<h2::Error>());
        match h2.is_some_and(|e| e.is_reset()) {
            true => Failed::Stream(e),
            false => Failed::Link(e),
        }
    }
}

async fn open(mut to: Sender, app: &str, kind: Kind) -> Result<Upgraded, Failed> {
    to.ready().await?;
    let which = format!("{}/{app}", kind.name());
    let req = Request::builder().method(Method::CONNECT).uri("app:80");
    let req = req.header(TO, which);
    let req = req.body(Empty::new()).expect("a good request");
    let mut r = to.send_request(req).await?;
    match r.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Err(Failed::Unknown),
        _ => return Err(Failed::App),
    }
    Ok(hyper::upgrade::on(&mut r).await?)
}

/// `nginr tunnel`: the side at home.
pub struct Home {
    /// `host:port` of the nginr on the internet, and the name in its certificate.
    server: String,
    host: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    name: String,
    key: String,
    apps: Vec<App>,
}

struct App {
    kind: Kind,
    /// Empty for the one that is meant without a name.
    name: String,
    to: String,
}

impl App {
    /// `localhost:8080` or `ssh=localhost:22`.
    fn parse(kind: Kind, s: &str) -> Result<App, String> {
        let (name, to) = s.split_once('=').unwrap_or(("", s));
        if s.contains('=') && !good_name(name) {
            return Err(format!(
                "'{name}' can not be the name of an app. It takes small letters, digits and -"
            ));
        }
        let at: Result<http::uri::Authority, _> = to.parse();
        if !at.is_ok_and(|a| a.port_u16().is_some_and(|p| p > 0) && !a.as_str().contains('@')) {
            return Err(format!(
                "{} needs a host and a port, such as localhost:8080, and not '{to}'",
                kind.option()
            ));
        }
        let (name, to) = (name.to_string(), to.to_string());
        Ok(App { kind, name, to })
    }
}

impl Home {
    pub fn new(
        server: &str,
        name: &str,
        to: &[String],
        udp: &[String],
        key: &str,
        ca: Option<PathBuf>,
    ) -> Result<Home, String> {
        let bad = || format!("'{server}' is not an address such as cloud.example.com");
        let (plain, rest) = match server.strip_prefix("http://") {
            Some(r) => (true, r),
            None => (false, server.strip_prefix("https://").unwrap_or(server)),
        };
        let rest = rest.trim_end_matches('/');
        let at: http::uri::Authority = rest.parse().map_err(|_| bad())?;
        let host = at.host().trim_matches(['[', ']']).to_string();
        if host.is_empty() || rest.contains('@') {
            return Err(bad());
        }
        let here = host == "localhost"
            || (host.parse::<std::net::IpAddr>()).is_ok_and(|i| i.is_loopback());
        if plain && !here {
            return Err("the key would travel in the open, so the address needs https://".into());
        }
        if !good_name(name) {
            return Err(format!("'{name}' can not be the name of a tunnel"));
        }
        let tcp = to.iter().map(|t| App::parse(Kind::Tcp, t));
        let udp = udp.iter().map(|t| App::parse(Kind::Udp, t));
        let apps = tcp.chain(udp).collect::<Result<Vec<_>, _>>()?;
        if apps.is_empty() {
            return Err("say where the app is, such as --to localhost:8080".into());
        }
        for (i, a) in apps.iter().enumerate() {
            let same = |o: &App| o.kind == a.kind && o.name == a.name;
            if apps[..i].iter().any(same) {
                return Err(match a.name.as_str() {
                    "" => format!(
                        "only one {0} can be without a name. Give the others one, such as {0} blog={1}",
                        a.kind.option(),
                        a.to
                    ),
                    n => format!("{} {n} is there twice", a.kind.option()),
                });
            }
        }
        let port = at.port_u16().unwrap_or(if plain { 80 } else { 443 });
        let tls = match plain {
            true => None,
            false => Some(Arc::new(super::egress::trust(ca.as_deref())?)),
        };
        Ok(Home {
            server: format!("{}:{port}", at.host()),
            host,
            tls,
            name: name.to_string(),
            key: good_key(key)?.to_string(),
            apps,
        })
    }

    /// Stay connected until `stop`.
    pub async fn run(self, stop: CancellationToken) {
        const SHORT: Duration = Duration::from_secs(1);
        const LONG: Duration = Duration::from_secs(30);
        let me = Arc::new(self);
        let mut wait = SHORT;
        let mut open = tokio::task::JoinSet::new();
        while !stop.is_cancelled() {
            let r = tokio::select! {
                r = me.connect() => r,
                _ = stop.cancelled() => break,
            };
            let e = match r {
                Ok(up) => {
                    let apps: Vec<_> = me
                        .apps
                        .iter()
                        .map(|a| match a.name.as_str() {
                            "" => format!("{} {}", a.kind.name(), a.to),
                            n => format!("{} {n}={}", a.kind.name(), a.to),
                        })
                        .collect();
                    tracing::info!(
                        "tunnel {}: connected to {}, for {}",
                        me.name,
                        me.server,
                        apps.join(", ")
                    );
                    let (since, left) = (Instant::now(), Arc::new(Notify::new()));
                    let work = me.clone().serve(up, left.clone(), stop.clone());
                    let one = open.spawn(work);
                    let asked = tokio::select! {
                        _ = left.notified() => true,
                        _ = over(&mut open, one.id()) => false,
                        _ = stop.cancelled() => break,
                    };
                    if since.elapsed() > LONG {
                        wait = SHORT;
                    }
                    if asked {
                        // the next one is there already after an upgrade
                        tracing::info!("tunnel {}: {} restarts", me.name, me.server);
                        wait = SHORT;
                        // it may have come to the old one again
                        tokio::time::sleep(SHORT / 4).await;
                        continue;
                    }
                    "the connection ended".to_string()
                }
                Err(e) => e,
            };
            // not all at the same moment after an outage
            let pause = wait.mul_f64(0.75 + fastrand::f64() / 2.0);
            tracing::warn!("tunnel {}: {e}. Trying again in {pause:.0?}", me.name);
            wait = (wait * 2).min(LONG);
            tokio::select! {
                _ = tokio::time::sleep(pause) => {}
                _ = stop.cancelled() => break,
            }
        }
        // what is under way gets a moment
        let rest = async { while open.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(DIAL / 2, rest).await;
    }

    async fn connect(&self) -> Result<Upgraded, String> {
        let late = |_| format!("{} does not answer", self.server);
        let ask = async {
            let s = super::dial::tcp(&self.server, DIAL).await;
            let s = s.map_err(|e| format!("{} can not be reached: {e}", self.server))?;
            crate::server::listener::keep_alive(&s);
            match &self.tls {
                None => self.ask(s).await,
                Some(c) => {
                    let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                        .map_err(|e| e.to_string())?;
                    let tls = tokio_rustls::TlsConnector::from(c.clone());
                    let s = tls.connect(name, s).await;
                    self.ask(s.map_err(|e| format!("{}: {e}", self.server))?)
                        .await
                }
            }
        };
        tokio::time::timeout(2 * DIAL, ask).await.map_err(late)?
    }

    async fn ask<S>(&self, s: S) -> Result<Upgraded, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let e = |e: hyper::Error| format!("{}: {e}", self.server);
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
            .await
            .map_err(e)?;
        tokio::spawn(conn.with_upgrades());
        let mut key = HeaderValue::from_str(&format!("Bearer {}", self.key))
            .map_err(|_| "the key can not be sent")?;
        key.set_sensitive(true);
        let at = match self.server.strip_suffix(":443") {
            Some(h) if self.tls.is_some() => h,
            _ => &self.server,
        };
        let req = Request::get(PATH)
            .header(header::HOST, at)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, PROTOCOL)
            .header(header::AUTHORIZATION, key)
            .header(NAME, &self.name)
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let mut r = tx.send_request(req).await.map_err(e)?;
        match r.status() {
            StatusCode::SWITCHING_PROTOCOLS => hyper::upgrade::on(&mut r).await.map_err(e),
            StatusCode::FORBIDDEN => Err(format!(
                "{} refuses it. Its Nginrfile needs `tunnel {} <key>` in the global options, with the same key",
                self.server, self.name
            )),
            s => Err(format!(
                "{} answers {s}, so there is no nginr with a tunnel at this address",
                self.server
            )),
        }
    }

    /// Answer the other side over one connection, until it ends.
    async fn serve(self: Arc<Self>, up: Upgraded, left: Arc<Notify>, stop: CancellationToken) {
        let me = self.clone();
        let service = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
            let (me, left) = (me.clone(), left.clone());
            async move {
                let mut r = Response::new(Empty::<Bytes>::new());
                if req.method() != Method::CONNECT {
                    match req.uri().path() {
                        LEAVE => left.notify_one(),
                        _ => *r.status_mut() = StatusCode::NOT_FOUND,
                    }
                    return Ok::<_, std::convert::Infallible>(r);
                }
                // only one of these, whatever was asked for
                let which = req.headers().get(TO).and_then(|v| v.to_str().ok());
                let (kind, name) = which.and_then(|w| w.split_once('/')).unwrap_or(("tcp", ""));
                let mut apps = me.apps.iter();
                let Some(app) = apps.find(|a| a.kind.name() == kind && a.name == name) else {
                    tracing::warn!(
                        "tunnel {}: {} asks for {kind}/{name:?}, which is not among the apps here",
                        me.name,
                        me.server
                    );
                    *r.status_mut() = StatusCode::NOT_FOUND;
                    return Ok(r);
                };
                let to = &app.to;
                if app.kind == Kind::Udp {
                    let sock = tokio::time::timeout(DIAL / 2, super::udp::open(to)).await;
                    let sock = match sock.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into())) {
                        Ok((s, _)) => s,
                        Err(e) => {
                            tracing::warn!("tunnel {}: {to} can not be reached: {e}", me.name);
                            *r.status_mut() = StatusCode::BAD_GATEWAY;
                            return Ok(r);
                        }
                    };
                    let up = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(up) = up.await {
                            let e = super::udp::carry(TokioIo::new(up), sock).await;
                            tracing::debug!("tunnel {}: udp: {e:?}", me.name);
                        }
                    });
                    return Ok(r);
                }
                let app = match super::dial::tcp(to, DIAL / 2).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!("tunnel {}: {to} can not be reached: {e}", me.name);
                        *r.status_mut() = StatusCode::BAD_GATEWAY;
                        return Ok(r);
                    }
                };
                crate::server::listener::keep_alive(&app);
                let up = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(up) = up.await {
                        let _ = super::tunnel::run(TokioIo::new(up), app, 16 * 1024, None).await;
                    }
                });
                Ok(r)
            }
        });
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(PING)
            .keep_alive_timeout(PING)
            .initial_stream_window_size(STREAM)
            .initial_connection_window_size(ALL)
            .max_concurrent_streams(STREAMS)
            .serve_connection(up, service);
        tokio::pin!(conn);
        tokio::select! {
            r = &mut conn => return ended(&self.name, r),
            _ = stop.cancelled() => conn.as_mut().graceful_shutdown(),
        }
        ended(&self.name, conn.await)
    }
}

fn ended(name: &str, r: hyper::Result<()>) {
    if let Err(e) = r {
        tracing::debug!("tunnel {name}: {e}");
    }
}

/// Until this one of the connections has ended.
async fn over(open: &mut tokio::task::JoinSet<()>, id: tokio::task::Id) {
    while let Some(r) = open.join_next_with_id().await {
        if r.map_or_else(|e| e.id(), |(i, ())| i) == id {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn what_a_tunnel_takes() {
        let home = |server, name, to: &str, key| {
            Home::new(server, name, &[to.to_string()], &[], key, None).map(|h| h.server)
        };
        crate::init_crypto();
        assert_eq!(
            home("a.test", "home", "localhost:80", KEY).unwrap(),
            "a.test:443"
        );
        assert_eq!(
            home("https://a.test:8443/", "home", "[::1]:80", KEY).unwrap(),
            "a.test:8443"
        );
        assert_eq!(
            home("http://127.0.0.1:81", "home", "nas:80", KEY).unwrap(),
            "127.0.0.1:81"
        );
        for (server, name, to, key) in [
            ("http://a.test", "home", "localhost:80", KEY),
            ("a.test/x", "home", "localhost:80", KEY),
            ("me@a.test", "home", "localhost:80", KEY),
            ("", "home", "localhost:80", KEY),
            ("a.test", "Home", "localhost:80", KEY),
            ("a.test", "a.b", "localhost:80", KEY),
            ("a.test", "home", "localhost", KEY),
            ("a.test", "home", "http://localhost:80", KEY),
            ("a.test", "home", "localhost:80", "short"),
        ] {
            assert!(home(server, name, to, key).is_err(), "{server} {name} {to}");
        }
        let apps = |to: &[&str], udp: &[&str]| {
            let [to, udp] = [to, udp].map(|l| l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            Home::new("a.test", "home", &to, &udp, KEY, None).map(|h| h.apps.len())
        };
        assert_eq!(apps(&["a:1", "ssh=a:22"], &["ssh=a:22", "a:53"]), Ok(4));
        assert_eq!(apps(&[], &["a:53"]), Ok(1));
        for (to, udp) in [
            (&[][..], &[][..]),
            (&["a:1", "b:1"], &[]),
            (&["x=a:1", "x=b:1"], &[]),
            (&["=a:1"], &[]),
            (&["X=a:1"], &[]),
            (&["x/y=a:1"], &[]),
            (&["x="], &[]),
            (&[], &["a"]),
        ] {
            assert!(apps(to, udp).is_err(), "{to:?} {udp:?}");
        }
        assert!(good_route("home") && good_route("home/2222"));
        for bad in ["", "/", "home/", "/ssh", "home/a/b", "home/a b"] {
            assert!(!good_route(bad), "{bad}");
        }
    }

    #[test]
    fn a_made_key_is_the_saved_one() {
        let (key, mut t) = create("home").unwrap();
        assert!(good_key(&key).is_ok() && !t.hash.contains(&key));
        assert!(Allowed::saved(&t).unwrap().key == hash(&key));
        for bad in ["", "sha256:", "sha256:zz", &t.hash[..70], &t.hash[7..]] {
            let hash = bad.to_string();
            let name = t.name.clone();
            assert!(Allowed::saved(&crate::saved::Tunnel { name, hash }).is_none());
        }
        t.name = "a b".into();
        assert!(Allowed::saved(&t).is_none());
    }

    #[test]
    fn the_key_is_not_shown() {
        let a = Allowed {
            name: "home".into(),
            key: hash(KEY),
        };
        assert_eq!(format!("{a:?}"), "tunnel home");
    }
}
