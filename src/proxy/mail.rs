//! Mail proxy (nginx `mail` module): IMAP, POP3 and SMTP for people who send and read mail.
//!
//! ```text
//! mail/mail.example.com {
//!     proxy 10.0.0.5
//!     user *@shop.example {
//!         proxy tls://10.0.0.6
//!     }
//! }
//! ```
//!
//! nginr does the TLS and reads the login. The server it belongs to is asked with the same
//! login, and once that one agrees the connection is passed on as it is. With `auth` a service
//! of your own decides, which speaks what nginx calls `auth_http`.
//!
//! Nobody can send a password before the connection is encrypted.

use super::stream::Pool;
use super::transport::{TransportCfg, UpstreamTls, tls_client_config};
use crate::config::parser::Node;
use crate::http::Ctx;
use crate::http::handlers::ban::Ban;
use crate::http::handlers::limits::Access;
use base64::Engine;
use base64::prelude::BASE64_STANDARD as B64;
use http::Method;
use hyper_util::rt::TokioIo;
use percent_encoding::{AsciiSet, CONTROLS, percent_encode};
use rustls::pki_types::ServerName;
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long a client may take until it is logged in.
const LOGIN: Duration = Duration::from_secs(120);
/// How long a server may take for one answer. Some of them wait before they refuse.
const ANSWER: Duration = Duration::from_secs(30);
/// How long a wrong login waits for its answer.
const WRONG: Duration = Duration::from_secs(1);
/// Wrong logins on one connection.
const TRIES: u32 = 3;
/// Commands before the login.
const COMMANDS: u32 = 50;
/// The longest line. A login with a token is the longest there is.
const LINE: usize = 16 * 1024;
/// The longest name or password that comes with its length.
const LITERAL: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Imap,
    Pop3,
    Smtp,
}

impl Proto {
    const ALL: [Proto; 3] = [Proto::Imap, Proto::Pop3, Proto::Smtp];

    pub fn name(self) -> &'static str {
        match self {
            Proto::Imap => "imap",
            Proto::Pop3 => "pop3",
            Proto::Smtp => "smtp",
        }
    }

    /// The usual port, with TLS from the first byte or without.
    fn port(self, tls: bool) -> u16 {
        match (self, tls) {
            (Proto::Imap, true) => 993,
            (Proto::Imap, false) => 143,
            (Proto::Pop3, true) => 995,
            (Proto::Pop3, false) => 110,
            (Proto::Smtp, true) => 465,
            (Proto::Smtp, false) => 587,
        }
    }
}

/// A port of a mail site.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Listen {
    pub proto: Proto,
    /// TLS from the first byte. Otherwise the client asks for it with STARTTLS.
    pub tls: bool,
    pub port: u16,
}

impl Listen {
    pub fn name(&self) -> &'static str {
        match (self.proto, self.tls) {
            (Proto::Imap, true) => "imaps",
            (Proto::Pop3, true) => "pop3s",
            (Proto::Smtp, true) => "smtps",
            (p, false) => p.name(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Secure {
    No,
    Tls,
    StartTls,
}

/// `tls://10.0.0.5` as how to talk to it and where it is.
fn target(s: &str, proto: Proto) -> Result<(Secure, String), String> {
    let (secure, rest) = match s.split_once("://") {
        None => (Secure::No, s),
        Some(("tls", r)) => (Secure::Tls, r),
        Some(("starttls", r)) => (Secure::StartTls, r),
        Some((o, _)) => {
            return Err(format!(
                "a mail server is <host>, tls://<host> or starttls://<host>, not {o}://"
            ));
        }
    };
    if rest.starts_with(super::home::PREFIX) {
        return match secure {
            Secure::No => Ok((secure, rest.into())),
            _ => Err(format!("'{s}': a tunnel is encrypted already")),
        };
    }
    let own = match rest.strip_prefix('[') {
        Some(v6) => v6.contains("]:"),
        None => rest.contains(':'),
    };
    Ok(match own {
        true => (secure, rest.into()),
        false => (
            secure,
            format!("{rest}:{}", proto.port(secure == Secure::Tls)),
        ),
    })
}

/// The mail servers for one protocol.
struct Servers {
    pool: Pool,
    secure: Vec<Secure>,
    tls: tokio_rustls::TlsConnector,
    name: Option<ServerName<'static>>,
    /// Tell the server who the client is: Some(true) with version 2 of the protocol.
    proxy_protocol: Option<bool>,
}

fn connector(insecure: bool, own: UpstreamTls) -> Result<tokio_rustls::TlsConnector, String> {
    let cfg = TransportCfg {
        insecure,
        tls: own.done(),
        ..Default::default()
    };
    let c = tls_client_config(&cfg).map_err(|e| e.to_string())?;
    Ok(Arc::new(c).into())
}

impl Servers {
    fn build(n: &Node, proto: Proto) -> Result<Servers, String> {
        let at = |e: String| format!("{}: {e}", n.loc());
        let mut n = n.clone();
        let mut secure = Vec::new();
        let more = n.block.iter_mut().flatten().filter(|c| c.name == "to");
        for a in n.args.iter_mut().chain(more.flat_map(|c| &mut c.args)) {
            if !a.starts_with("weight=") {
                let (s, to) = target(a, proto).map_err(at)?;
                secure.push(s);
                *a = to;
            }
        }
        let (mut insecure, mut tls, mut proxy_protocol) = (false, UpstreamTls::default(), None);
        let mut name = None;
        let pool = Pool::build(&n, proto.name(), |c| {
            match c.name.as_str() {
                "proxy_protocol" => {
                    proxy_protocol = match c.args.first().map(String::as_str) {
                        Some("v1") => Some(false),
                        None | Some("v2") => Some(true),
                        _ => return Err(format!("{}: proxy_protocol is v1 or v2", c.loc())),
                    }
                }
                "tls_insecure_skip_verify" => {
                    c.at_most(0)?;
                    insecure = true;
                }
                "tls_server_name" => {
                    tls.option(c)?;
                    name = c
                        .args
                        .first()
                        .and_then(|n| ServerName::try_from(n.clone()).ok());
                }
                n if n.starts_with("tls_") => tls.option(c)?,
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(Servers {
            pool,
            secure,
            tls: connector(insecure, tls).map_err(|e| format!("{}: {e}", n.loc()))?,
            name,
            proxy_protocol,
        })
    }
}

/// Where the mail of some people is.
#[derive(Default)]
struct Route([Option<Servers>; 3]);

impl Route {
    fn of(&self, p: Proto) -> Option<&Servers> {
        self.0[p as usize].as_ref()
    }

    fn line(&mut self, d: &Node) -> Result<(), String> {
        let which: &[Proto] = match d.name.as_str() {
            "proxy" => &Proto::ALL,
            "imap" => &[Proto::Imap],
            "pop3" => &[Proto::Pop3],
            _ => &[Proto::Smtp],
        };
        if which.len() > 1 {
            let more = d.children().iter().filter(|c| c.name == "to");
            for a in d.args.iter().chain(more.flat_map(|c| &c.args)) {
                let host = a.split_once("://").map_or(a.as_str(), |(_, r)| r);
                let (_, usual) =
                    target(host, Proto::Imap).map_err(|e| format!("{}: {e}", d.loc()))?;
                if !a.starts_with("weight=") && usual == host {
                    return Err(format!(
                        "{}: '{a}' is one port, and `proxy` is for all protocols. Leave the port out, or say `imap {a}`, `pop3` or `smtp`",
                        d.loc()
                    ));
                }
            }
        }
        for p in which {
            let slot = &mut self.0[*p as usize];
            *slot = Some(Servers::build(d, *p)?);
        }
        Ok(())
    }

    fn build(lines: &[&Node]) -> Result<Route, String> {
        for (i, l) in lines.iter().enumerate() {
            if lines[..i].iter().any(|o| o.name == l.name) {
                return Err(format!("{}: only one '{}' can count", l.loc(), l.name));
            }
        }
        let mut r = Route::default();
        // the line for one protocol counts more than the one for all
        let all = lines.iter().filter(|l| l.name == "proxy");
        for l in all.chain(lines.iter().filter(|l| l.name != "proxy")) {
            r.line(l)?;
        }
        Ok(r)
    }
}

/// A service that knows who may log in.
struct Auth {
    url: String,
    headers: Vec<(String, String)>,
}

pub struct MailProxy {
    /// How it calls itself.
    host: String,
    pub listens: Vec<Listen>,
    /// By the name people log in with, such as `*@example.com`. The first that fits counts.
    users: Vec<(Vec<String>, Route)>,
    rest: Route,
    auth: Option<Auth>,
    rules: Access,
    geo: Option<Arc<crate::geoip::Geo>>,
    ban: Option<Ban>,
    tls: tokio_rustls::TlsAcceptor,
    /// For servers that only the service knows.
    public: tokio_rustls::TlsConnector,
}

fn listen(n: &Node) -> Result<Vec<Listen>, String> {
    let bad = |a: &str| {
        format!(
            "{}: '{a}' is not one of imaps, pop3s, smtps, imap, pop3 and smtp, with a port as in imaps:1993 if it is not the usual one",
            n.loc()
        )
    };
    let mut out = Vec::new();
    for a in &n.args {
        let (name, port) = match a.split_once(':') {
            Some((n, p)) => (n, Some(p)),
            None => (a.as_str(), None),
        };
        let all = Proto::ALL.into_iter();
        let mut all = all.flat_map(|p| [(p, false), (p, true)]);
        let (proto, tls) = all
            .find(|(p, tls)| match tls {
                true => name.strip_suffix('s') == Some(p.name()),
                false => name == p.name(),
            })
            .ok_or_else(|| bad(a))?;
        let port = match port {
            Some(p) => p.parse().ok().filter(|p| *p > 0).ok_or_else(|| bad(a))?,
            None => proto.port(tls),
        };
        out.push(Listen { proto, tls, port });
    }
    match out.is_empty() {
        true => Err(format!(
            "{}: listen needs a protocol, such as imaps",
            n.loc()
        )),
        false => Ok(out),
    }
}

impl MailProxy {
    pub fn build(
        host: &str,
        directives: &[Node],
        geo: Option<Arc<crate::geoip::Geo>>,
        spare: &[crate::util::Cidr],
    ) -> Result<MailProxy, String> {
        let mut own = Vec::new();
        let mut users: Vec<(Vec<String>, Route)> = Vec::new();
        let mut listens = Vec::new();
        let mut auth = None;
        let mut ban = Some(Ban::logins(spare));
        for d in directives {
            match d.name.as_str() {
                "proxy" | "imap" | "pop3" | "smtp" => own.push(d),
                "user" => {
                    let usage = || {
                        format!(
                            "{}: usage: user <*@example.com> {{ proxy <host> }}",
                            d.loc()
                        )
                    };
                    let lines: Vec<&Node> = d.children().iter().collect();
                    let ok =
                        |l: &&Node| matches!(l.name.as_str(), "proxy" | "imap" | "pop3" | "smtp");
                    let whole = |a: &String| !a.strip_prefix('*').unwrap_or(a).contains('*');
                    if d.args.is_empty()
                        || lines.is_empty()
                        || !lines.iter().all(ok)
                        || !d.args.iter().all(whole)
                    {
                        return Err(usage());
                    }
                    let names = d.args.iter().map(|a| a.to_lowercase()).collect();
                    users.push((names, Route::build(&lines)?));
                }
                "listen" => listens.extend(listen(d)?),
                "auth" if auth.is_none() => {
                    let [url] = d.args.as_slice() else {
                        return Err(format!("{}: usage: auth <http://...>", d.loc()));
                    };
                    let web = url.starts_with("http://") || url.starts_with("https://");
                    if !web || url.parse::<http::Uri>().is_err() {
                        return Err(format!("{}: '{url}' is no http:// address", d.loc()));
                    }
                    let mut headers = Vec::new();
                    for c in d.children() {
                        match (c.name.as_str(), c.args.as_slice()) {
                            ("header", [k, v])
                                if http::HeaderName::try_from(k).is_ok()
                                    && http::HeaderValue::try_from(v).is_ok() =>
                            {
                                headers.push((k.clone(), v.clone()))
                            }
                            _ => {
                                return Err(format!(
                                    "{}: auth only takes `header <name> <value>`",
                                    c.loc()
                                ));
                            }
                        }
                    }
                    auth = Some(Auth {
                        url: url.clone(),
                        headers,
                    });
                }
                "ban" => {
                    ban = match d.args.as_slice() {
                        [off] if off == "off" => None,
                        _ => {
                            d.no_block()?;
                            Some(Ban::of(d, spare)?.only(&[401]))
                        }
                    }
                }
                "allow" | "deny" | "tls" | "bind" => {}
                other => {
                    return Err(format!(
                        "{}: unknown mail directive '{other}' (expected proxy/imap/pop3/smtp/user/listen/auth/ban/tls/bind/allow/deny)",
                        d.loc()
                    ));
                }
            }
        }
        let rest = Route::build(&own)?;
        let served = |p: Proto| {
            auth.is_some() || rest.of(p).is_some() || users.iter().any(|(_, r)| r.of(p).is_some())
        };
        if !Proto::ALL.into_iter().any(served) {
            return Err("a mail site needs `proxy <host>`, the mail server".into());
        }
        if listens.is_empty() {
            let all = Proto::ALL.into_iter().filter(|p| served(*p));
            listens = all
                .map(|proto| Listen {
                    proto,
                    tls: true,
                    port: proto.port(true),
                })
                .collect();
        }
        for (i, l) in listens.iter().enumerate() {
            if !served(l.proto) {
                return Err(format!(
                    "`listen` has {0}, and there is no server for it. Add `{0} <host>`",
                    l.proto.name()
                ));
            }
            if listens[..i].iter().any(|o| o.port == l.port) {
                return Err(format!("`listen` has port {} twice", l.port));
            }
        }
        Ok(MailProxy {
            host: host.into(),
            listens,
            users,
            rest,
            auth,
            rules: super::stream::rules(directives)?,
            geo,
            ban,
            tls: crate::tls::named_config(host).into(),
            public: connector(false, UpstreamTls::default())?,
        })
    }

    pub fn pools(&self) -> impl Iterator<Item = &Pool> {
        let all = self.users.iter().map(|(_, r)| r).chain([&self.rest]);
        all.flat_map(|r| r.0.iter().flatten()).map(|s| &s.pool)
    }

    fn servers(&self, user: &str, proto: Proto) -> Option<&Servers> {
        let user = user.to_lowercase();
        let fits = |m: &String| match m.strip_prefix('*') {
            Some(end) => user.len() > end.len() && user.ends_with(end),
            None => *m == user,
        };
        match self.users.iter().find(|(m, _)| m.iter().any(fits)) {
            Some((_, r)) => r.of(proto),
            None => self.rest.of(proto),
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        inbound: TcpStream,
        remote: SocketAddr,
        local: SocketAddr,
        on: Listen,
    ) {
        let ip = remote.ip();
        if !self.rules.admits(ip, self.geo.as_deref(), |_| true) || self.banned(remote) {
            return;
        }
        if crate::crowdsec::blocks(ip) {
            crate::metrics::CROWDSEC_BLOCKED.inc();
            return;
        }
        let mut s = Session {
            to: &self,
            c: Conn::new(inbound),
            on,
            secure: false,
            remote,
            local,
            wrong: 0,
        };
        let name = on.proto.name();
        match tokio::time::timeout(LOGIN, s.login()).await {
            Ok(Ok(Some(link))) => {
                let (mut c, mut l) = (s.c, link);
                let first = async {
                    // what either side has sent already
                    l.c.write(&std::mem::take(&mut c.buf)).await?;
                    c.write(&std::mem::take(&mut l.c.buf)).await
                };
                if first.await.is_ok() {
                    let _ =
                        super::tunnel::run(c.io.into_inner(), l.c.io.into_inner(), 16 * 1024, None)
                            .await;
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::debug!(%remote, "{name}: {e}"),
            Err(_) => tracing::debug!(%remote, "{name}: no login in time"),
        }
    }

    fn banned(&self, remote: SocketAddr) -> bool {
        let b = self.ban.as_ref();
        b.is_some_and(|b| b.banned(remote.ip()).is_some())
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// One side, read line by line.
struct Conn {
    /// Never locked. A tunnel can not be shared between threads, and this says that it is not.
    io: parking_lot::Mutex<Box<dyn Io>>,
    /// Read and not used so far.
    buf: Vec<u8>,
}

fn bad(why: &str) -> Error {
    Error::new(ErrorKind::InvalidData, why)
}

impl Conn {
    fn new(io: impl Io + 'static) -> Conn {
        Conn {
            io: parking_lot::Mutex::new(Box::new(io)),
            buf: Vec::new(),
        }
    }

    /// The connection, to put the encrypted one in its place.
    fn take(&mut self) -> Box<dyn Io> {
        std::mem::replace(self.io.get_mut(), Box::new(tokio::io::empty()))
    }

    async fn more(&mut self) -> std::io::Result<()> {
        match self.io.get_mut().read_buf(&mut self.buf).await? {
            0 => Err(ErrorKind::UnexpectedEof.into()),
            _ => Ok(()),
        }
    }

    /// The next line without its end.
    async fn line(&mut self) -> std::io::Result<Vec<u8>> {
        let mut seen = 0;
        loop {
            if let Some(i) = self.buf[seen..].iter().position(|b| *b == b'\n') {
                let mut l: Vec<u8> = self.buf.drain(..=seen + i).collect();
                l.pop();
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                return Ok(l);
            }
            seen = self.buf.len();
            if seen > LINE {
                return Err(bad("a line that is too long"));
            }
            self.more().await?;
        }
    }

    async fn exact(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        while self.buf.len() < n {
            self.more().await?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    async fn write(&mut self, b: &[u8]) -> std::io::Result<()> {
        if b.is_empty() {
            return Ok(());
        }
        self.io.get_mut().write_all(b).await?;
        self.io.get_mut().flush().await
    }

    async fn say(&mut self, s: &str) -> std::io::Result<()> {
        self.write(format!("{s}\r\n").as_bytes()).await
    }

    /// What came before the encryption can be from anybody, and must not count after it.
    fn clean(&self) -> std::io::Result<()> {
        match self.buf.is_empty() {
            true => Ok(()),
            false => Err(bad("more than STARTTLS before the encryption")),
        }
    }
}

struct Creds {
    user: String,
    pass: Vec<u8>,
}

impl Creds {
    /// Nothing that could be read as one more command further on.
    fn new(user: Vec<u8>, pass: Vec<u8>) -> Option<Creds> {
        let user = String::from_utf8(user).ok()?;
        let fine = !user.is_empty()
            && !user.contains(char::is_control)
            && !pass.is_empty()
            && !pass.iter().any(|b| matches!(b, 0 | b'\r' | b'\n'));
        fine.then_some(Creds { user, pass })
    }
}

enum Fail {
    /// Wrong name or password. Some servers want it to take longer.
    Wrong(Duration),
    /// It is not the fault of who wants in.
    Later,
}

/// Why one server did not let us in.
enum No {
    Wrong,
    Later(String),
    Broken(String),
}

impl From<Error> for No {
    fn from(e: Error) -> No {
        No::Broken(e.to_string())
    }
}

/// A server that has accepted the login, and what the client hears of it.
struct Link {
    c: Conn,
    /// Lines before the last one, which only IMAP has.
    before: Vec<Vec<u8>>,
    last: String,
    _busy: Option<super::upstream::Busy>,
}

struct Session<'a> {
    to: &'a MailProxy,
    c: Conn,
    on: Listen,
    secure: bool,
    remote: SocketAddr,
    local: SocketAddr,
    wrong: u32,
}

/// What a client wants, in the words of its protocol.
enum Wish {
    Login(Option<Creds>),
    Done,
    Quit,
}

const ESCAPE: &AsciiSet = &CONTROLS.add(b' ').add(b'%').add(b'+');

impl Session<'_> {
    async fn encrypt(&mut self) -> std::io::Result<()> {
        self.c.clean()?;
        let io = self.c.take();
        *self.c.io.get_mut() = Box::new(self.to.tls.accept(io).await?);
        self.secure = true;
        Ok(())
    }

    async fn login(&mut self) -> std::io::Result<Option<Link>> {
        if self.on.tls {
            self.encrypt().await?;
        }
        let host = &self.to.host;
        let hello = match self.on.proto {
            Proto::Imap => format!("* OK [CAPABILITY {}] {host} ready", self.imap_can()),
            Proto::Pop3 => format!("+OK {host} ready"),
            Proto::Smtp => format!("220 {host} ESMTP"),
        };
        self.c.say(&hello).await?;
        // IMAP repeats it in the answer, and POP3 sends the name before
        let (mut tag, mut name) = (String::new(), None);
        for _ in 0..COMMANDS {
            let line = self.c.line().await?;
            let wish = match self.on.proto {
                Proto::Imap => self.imap(line, &mut tag).await?,
                Proto::Pop3 => self.pop3(line, &mut name).await?,
                Proto::Smtp => self.smtp(line).await?,
            };
            let who = match wish {
                Wish::Done => continue,
                Wish::Quit => return Ok(None),
                Wish::Login(who) => who,
            };
            let r = match &who {
                Some(who) => self.ask(who).await,
                None => Err(Fail::Wrong(WRONG)),
            };
            let (proto, remote) = (self.on.proto, self.remote);
            let user = who.as_ref().map_or("", |w| &w.user);
            match r {
                Ok(link) => {
                    tracing::info!(client = %remote.ip(), user, "{}: logged in", proto.name());
                    for l in &link.before {
                        self.c.write(&[l, &b"\r\n"[..]].concat()).await?;
                    }
                    match proto {
                        Proto::Imap => self.c.say(&format!("{tag} {}", link.last)).await?,
                        _ => self.c.say(&link.last).await?,
                    }
                    return Ok(Some(link));
                }
                Err(Fail::Later) => {
                    let no = match proto {
                        Proto::Imap => format!("{tag} NO [UNAVAILABLE] Try again later"),
                        Proto::Pop3 => "-ERR [SYS/TEMP] Try again later".into(),
                        Proto::Smtp => "454 4.7.0 Try again later".into(),
                    };
                    self.c.say(&no).await?;
                }
                Err(Fail::Wrong(wait)) => {
                    tracing::warn!(client = %remote.ip(), user, "{}: wrong login", proto.name());
                    if let Some(b) = &self.to.ban {
                        b.count(remote.ip(), 401);
                    }
                    tokio::time::sleep(wait).await;
                    let no = match proto {
                        Proto::Imap => {
                            format!("{tag} NO [AUTHENTICATIONFAILED] Wrong name or password")
                        }
                        Proto::Pop3 => "-ERR [AUTH] Wrong name or password".into(),
                        Proto::Smtp => "535 5.7.8 Wrong name or password".into(),
                    };
                    self.c.say(&no).await?;
                    self.wrong += 1;
                    if self.wrong >= TRIES || self.to.banned(remote) {
                        break;
                    }
                }
            }
        }
        let bye = match self.on.proto {
            Proto::Imap => "* BYE Too many tries",
            Proto::Pop3 => return Ok(None),
            Proto::Smtp => "421 4.7.0 Too many tries",
        };
        self.c.say(bye).await?;
        Ok(None)
    }

    // ───────────────────────────── the client ─────────────────────────────

    fn imap_can(&self) -> &'static str {
        match self.secure {
            true => "IMAP4rev1 SASL-IR ID AUTH=PLAIN AUTH=LOGIN",
            false => "IMAP4rev1 ID STARTTLS LOGINDISABLED",
        }
    }

    async fn imap(&mut self, line: Vec<u8>, tag: &mut String) -> std::io::Result<Wish> {
        let mut parts = line.splitn(3, |b| *b == b' ');
        let word = |w: Option<&[u8]>| String::from_utf8_lossy(w.unwrap_or(b"")).into_owned();
        *tag = word(parts.next());
        let command = word(parts.next()).to_ascii_uppercase();
        let rest = parts.next().unwrap_or(b"").to_vec();
        let good = |c: char| c.is_ascii_graphic() && !"(){%*\"\\+".contains(c);
        if tag.is_empty() || !tag.chars().all(good) {
            self.c.say("* BAD That is no command").await?;
            return Ok(Wish::Done);
        }
        let ok = match command.as_str() {
            "CAPABILITY" => {
                let can = format!("* CAPABILITY {}", self.imap_can());
                self.c.say(&can).await?;
                "OK Done"
            }
            "NOOP" => "OK Done",
            "ID" => {
                self.imap_args(rest).await?;
                self.c.say("* ID NIL").await?;
                "OK Done"
            }
            "LOGOUT" => {
                self.c
                    .say(&format!("* BYE Goodbye\r\n{tag} OK Done"))
                    .await?;
                return Ok(Wish::Quit);
            }
            "STARTTLS" if !self.secure => {
                self.c.clean()?;
                self.c.say(&format!("{tag} OK Go ahead")).await?;
                self.encrypt().await?;
                return Ok(Wish::Done);
            }
            "LOGIN" | "AUTHENTICATE" if !self.secure => {
                "NO [PRIVACYREQUIRED] Encrypt the connection first"
            }
            "LOGIN" => {
                let Some(args) = self.imap_args(rest).await? else {
                    return Ok(Wish::Login(None));
                };
                return Ok(match <[Vec<u8>; 2]>::try_from(args) {
                    Ok([user, pass]) => Wish::Login(Creds::new(user, pass)),
                    Err(_) => {
                        self.c
                            .say(&format!("{tag} BAD LOGIN needs a name and a password"))
                            .await?;
                        Wish::Done
                    }
                });
            }
            "AUTHENTICATE" => match self.sasl(&rest, "+ ").await? {
                Some(w) => return Ok(w),
                None => "NO This way to log in is not there",
            },
            _ => "BAD Log in first",
        };
        self.c.say(&format!("{tag} {ok}")).await?;
        Ok(Wish::Done)
    }

    /// The words after an IMAP command, which can be `"quoted"` or come with their length.
    /// None if one was too long.
    async fn imap_args(&mut self, mut line: Vec<u8>) -> std::io::Result<Option<Vec<Vec<u8>>>> {
        let mut out = Vec::new();
        loop {
            let mut i = 0;
            let mut long = None;
            while i < line.len() {
                match line[i] {
                    b' ' => i += 1,
                    b'"' => {
                        let mut w = Vec::new();
                        i += 1;
                        while i < line.len() && line[i] != b'"' {
                            if line[i] == b'\\' {
                                i += 1;
                            }
                            w.extend(line.get(i));
                            i += 1;
                        }
                        i += 1;
                        out.push(w);
                    }
                    b'{' if line.ends_with(b"}") => {
                        let n = std::str::from_utf8(&line[i + 1..line.len() - 1]).unwrap_or("");
                        let wait = !n.ends_with('+');
                        let n = n.trim_end_matches('+').parse::<usize>();
                        long = Some((n.map_err(|_| bad("a length that is no number"))?, wait));
                        break;
                    }
                    _ => {
                        let end = line[i..].iter().position(|b| *b == b' ');
                        let end = end.map_or(line.len(), |n| i + n);
                        out.push(line[i..end].to_vec());
                        i = end;
                    }
                }
            }
            let Some((n, wait)) = long else {
                return Ok(Some(out));
            };
            if n > LITERAL || out.len() > 64 {
                return match wait {
                    true => Ok(None),
                    // it is on its way already
                    false => Err(bad("a value that is too long")),
                };
            }
            if wait {
                self.c.say("+ Go ahead").await?;
            }
            out.push(self.c.exact(n).await?);
            line = self.c.line().await?;
        }
    }

    async fn pop3(&mut self, line: Vec<u8>, name: &mut Option<Vec<u8>>) -> std::io::Result<Wish> {
        // a password can have spaces, at its end too
        let (command, rest) = match line.iter().position(|b| *b == b' ') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (&line[..], &b""[..]),
        };
        let command = String::from_utf8_lossy(command).to_ascii_uppercase();
        let say = match command.as_str() {
            "CAPA" => match self.secure {
                true => "+OK\r\nUSER\r\nSASL PLAIN LOGIN\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\n.",
                false => "+OK\r\nSTLS\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\n.",
            },
            "NOOP" => "+OK",
            "QUIT" => {
                self.c.say("+OK Goodbye").await?;
                return Ok(Wish::Quit);
            }
            "STLS" if !self.secure => {
                self.c.clean()?;
                self.c.say("+OK Go ahead").await?;
                self.encrypt().await?;
                return Ok(Wish::Done);
            }
            "USER" | "PASS" | "AUTH" if !self.secure => "-ERR Encrypt the connection first",
            "USER" => {
                *name = Some(rest.to_vec());
                "+OK"
            }
            "PASS" => match name.take() {
                Some(user) => return Ok(Wish::Login(Creds::new(user, rest.to_vec()))),
                None => "-ERR USER comes first",
            },
            "AUTH" if rest.is_empty() => "+OK\r\nPLAIN\r\nLOGIN\r\n.",
            "AUTH" => match self.sasl(rest, "+ ").await? {
                Some(w) => return Ok(w),
                None => "-ERR This way to log in is not there",
            },
            _ => "-ERR Log in first",
        };
        self.c.say(say).await?;
        Ok(Wish::Done)
    }

    async fn smtp(&mut self, line: Vec<u8>) -> std::io::Result<Wish> {
        let (command, rest) = match line.iter().position(|b| *b == b' ') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (&line[..], &b""[..]),
        };
        let command = String::from_utf8_lossy(command).to_ascii_uppercase();
        let host = &self.to.host;
        let say = match command.as_str() {
            "EHLO" => match self.secure {
                true => format!("250-{host}\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN"),
                false => format!("250-{host}\r\n250-8BITMIME\r\n250 STARTTLS"),
            },
            "HELO" => format!("250 {host}"),
            "NOOP" | "RSET" => "250 2.0.0 OK".into(),
            "QUIT" => {
                self.c.say("221 2.0.0 Goodbye").await?;
                return Ok(Wish::Quit);
            }
            "STARTTLS" if !self.secure => {
                self.c.clean()?;
                self.c.say("220 2.0.0 Go ahead").await?;
                self.encrypt().await?;
                return Ok(Wish::Done);
            }
            _ if !self.secure => "530 5.7.0 Encrypt the connection first".into(),
            "AUTH" => match self.sasl(rest, "334 ").await? {
                Some(w) => return Ok(w),
                None => "504 5.5.4 This way to log in is not there".into(),
            },
            _ => "530 5.7.0 Log in first".into(),
        };
        self.c.say(&say).await?;
        Ok(Wish::Done)
    }

    /// `PLAIN <base64>` and the like, after AUTH or AUTHENTICATE. None: some other way.
    async fn sasl(&mut self, rest: &[u8], prompt: &str) -> std::io::Result<Option<Wish>> {
        let rest = String::from_utf8_lossy(rest);
        let mut words = rest.split_whitespace();
        let how = words.next().unwrap_or("").to_ascii_uppercase();
        let mut first = words
            .next()
            .map(|w| if w == "=" { "" } else { w }.to_string());
        let asks: &[&str] = match how.as_str() {
            "PLAIN" => &[""],
            "LOGIN" => &["Username:", "Password:"],
            _ => return Ok(None),
        };
        let mut said = Vec::new();
        for ask in asks {
            let l = match first.take() {
                Some(f) => f.into_bytes(),
                None => {
                    self.c.say(&format!("{prompt}{}", B64.encode(ask))).await?;
                    self.c.line().await?
                }
            };
            // `*` is for giving up, and no base64 either
            match B64.decode(&l) {
                Ok(v) => said.push(v),
                Err(_) => return Ok(Some(Wish::Login(None))),
            }
        }
        let who = match said.len() {
            2 => Creds::new(said.remove(0), said.remove(0)),
            _ => {
                let mut p = said[0].splitn(3, |b| *b == 0).map(<[u8]>::to_vec);
                match (p.next(), p.next(), p.next()) {
                    // for somebody else is more than a login says
                    (Some(other), Some(u), Some(p)) if other.is_empty() || other == u => {
                        Creds::new(u, p)
                    }
                    _ => None,
                }
            }
        };
        Ok(Some(Wish::Login(who)))
    }

    // ───────────────────────────── the servers ─────────────────────────────

    async fn ask(&self, who: &Creds) -> Result<Link, Fail> {
        let proto = self.on.proto;
        let mut other = None;
        if let Some(a) = &self.to.auth {
            let (to, own) = self.service(a, who).await?;
            if let Some((secure, at)) = to {
                let who = own.as_ref().unwrap_or(who);
                let r = tokio::time::timeout(ANSWER, async {
                    let s = super::dial::tcp(&at, Duration::from_secs(5)).await?;
                    crate::server::listener::keep_alive(&s);
                    let name = server_name(&at)?;
                    enter(
                        Conn::new(s),
                        proto,
                        secure,
                        (&self.to.public, name),
                        who,
                        &self.to.host,
                    )
                    .await
                });
                return match r.await {
                    Ok(Ok(l)) => Ok(l),
                    Ok(Err(No::Wrong)) => Err(Fail::Wrong(WRONG)),
                    Ok(Err(No::Later(e) | No::Broken(e))) => {
                        tracing::warn!(upstream = %at, "{}: {e}", proto.name());
                        Err(Fail::Later)
                    }
                    Err(_) => Err(Fail::Later),
                };
            }
            other = own;
        }
        let who = other.as_ref().unwrap_or(who);
        let Some(s) = self.to.servers(&who.user, proto) else {
            return Err(Fail::Wrong(WRONG));
        };
        let req = http::Request::new(crate::http::empty_body());
        let ctx = Ctx::new(self.remote, self.local, self.secure, "/".parse().unwrap());
        let mut tried = Vec::new();
        while tried.len() < s.pool.ups.len() {
            let Some(i) = s.pool.select(&req, &ctx, &tried) else {
                break;
            };
            tried.push(i);
            let up = &s.pool.ups[i];
            let r = tokio::time::timeout(ANSWER, self.enter(s, i, who)).await;
            match r.unwrap_or_else(|_| Err(No::Broken("no answer in time".into()))) {
                Ok(mut l) => {
                    up.state.requests.inc();
                    l._busy = Some(up.state.begin());
                    return Ok(l);
                }
                Err(No::Wrong) => return Err(Fail::Wrong(WRONG)),
                Err(No::Later(e)) => {
                    tracing::warn!(upstream = %up.hostport, "{}: {e}", proto.name());
                    return Err(Fail::Later);
                }
                Err(No::Broken(e)) => {
                    s.pool.failed(i);
                    tracing::warn!(upstream = %up.hostport, "{}: {e}", proto.name());
                }
            }
        }
        tracing::warn!("{}: no mail server available", proto.name());
        Err(Fail::Later)
    }

    async fn enter(&self, s: &Servers, i: usize, who: &Creds) -> Result<Link, No> {
        let up = &s.pool.ups[i];
        let limit = s.pool.dial_timeout;
        let mut c = match up.route() {
            Some(r) => {
                let s = super::home::sock(r, super::home::Kind::Tcp, limit).await?;
                Conn::new(TokioIo::new(s))
            }
            None => {
                let s = super::dial::tcp(&up.hostport, limit).await?;
                // finds peers that vanished without a word
                crate::server::listener::keep_alive(&s);
                Conn::new(s)
            }
        };
        if let Some(v2) = s.proxy_protocol {
            let h = crate::server::proxy_protocol::header(v2, self.remote, self.local);
            c.write(&h).await?;
        }
        let name = match &s.name {
            Some(n) => n.clone(),
            None if s.secure[i] == Secure::No => ServerName::try_from("localhost").unwrap(),
            None => server_name(&up.hostport)?,
        };
        let proto = self.on.proto;
        enter(c, proto, s.secure[i], (&s.tls, name), who, &self.to.host).await
    }

    /// Ask the service, in the words of nginx. Gives the server, if it names one, and the
    /// login for that server, if it is another one.
    async fn service(
        &self,
        a: &Auth,
        who: &Creds,
    ) -> Result<(Option<(Secure, String)>, Option<Creds>), Fail> {
        let later = |e: String| {
            tracing::warn!("auth {}: {e}", a.url);
            Fail::Later
        };
        let user = percent_encode(who.user.as_bytes(), ESCAPE).to_string();
        let pass = percent_encode(&who.pass, ESCAPE).to_string();
        let (tries, ip) = ((self.wrong + 1).to_string(), self.remote.ip().to_string());
        let mut headers = vec![
            ("Auth-Method", "plain"),
            ("Auth-User", &user),
            ("Auth-Pass", &pass),
            ("Auth-Protocol", self.on.proto.name()),
            ("Auth-Login-Attempt", &tries),
            ("Client-IP", &ip),
            ("Auth-SSL", "on"),
        ];
        headers.extend(a.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let r = crate::fetch::fetch_all(Method::GET, &a.url, &headers, "", ANSWER).await;
        let (status, head, _) = r.map_err(later)?;
        if !status.is_success() {
            return Err(later(format!("answered {status}")));
        }
        let get = |k: &str| head.get(k).and_then(|v| v.to_str().ok()).map(str::trim);
        match get("auth-status") {
            Some("OK") => {}
            None => return Err(later("the answer has no Auth-Status".into())),
            Some(_) => {
                let wait = get("auth-wait").and_then(|w| w.parse().ok()).unwrap_or(1);
                return Err(Fail::Wrong(Duration::from_secs(wait).clamp(WRONG, ANSWER)));
            }
        }
        let to = match get("auth-server") {
            None => None,
            Some(s) => {
                let whole = match get("auth-port") {
                    None => s.to_string(),
                    // an IPv6 address comes without brackets
                    Some(p) if s.parse::<std::net::Ipv6Addr>().is_ok() => format!("[{s}]:{p}"),
                    Some(p) => format!("{s}:{p}"),
                };
                Some(target(&whole, self.on.proto).map_err(later)?)
            }
        };
        let (user, pass) = (get("auth-user"), get("auth-pass"));
        let own = match user.is_some() || pass.is_some() {
            false => None,
            true => {
                let user = user.unwrap_or(&who.user).as_bytes().to_vec();
                let pass = pass.map_or(who.pass.clone(), |p| p.as_bytes().to_vec());
                let c = Creds::new(user, pass);
                Some(c.ok_or_else(|| later("Auth-User or Auth-Pass can not be used".into()))?)
            }
        };
        Ok((to, own))
    }
}

fn server_name(hostport: &str) -> Result<ServerName<'static>, No> {
    let host = crate::http::strip_port(hostport);
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    ServerName::try_from(host).map_err(|e| No::Broken(e.to_string()))
}

const NEEDS_TLS: &str =
    "the server only takes logins over TLS. Write tls:// or starttls:// before its address";

/// Log in at a server that has just been reached.
async fn enter(
    mut c: Conn,
    proto: Proto,
    secure: Secure,
    (tls, name): (&tokio_rustls::TlsConnector, ServerName<'static>),
    who: &Creds,
    host: &str,
) -> Result<Link, No> {
    if secure == Secure::Tls {
        let io = c.take();
        *c.io.get_mut() = Box::new(tls.connect(name.clone(), io).await?);
    }
    let text = |l: &[u8]| String::from_utf8_lossy(l).into_owned();
    let hello = match proto {
        Proto::Smtp => smtp_reply(&mut c).await?.1.join(" "),
        _ => text(&c.line().await?),
    };
    let fine = match proto {
        Proto::Imap => hello.starts_with("* OK"),
        Proto::Pop3 => hello.starts_with("+OK"),
        Proto::Smtp => hello.starts_with("220"),
    };
    if !fine {
        return Err(No::Broken(format!("the server says {hello:?}")));
    }
    if secure == Secure::StartTls {
        let ok = match proto {
            Proto::Imap => {
                c.say("n0 STARTTLS").await?;
                imap_reply(&mut c, "n0").await?.1.starts_with("OK")
            }
            Proto::Pop3 => {
                c.say("STLS").await?;
                c.line().await?.starts_with(b"+OK")
            }
            Proto::Smtp => {
                c.say(&format!("EHLO {host}")).await?;
                smtp_reply(&mut c).await?;
                c.say("STARTTLS").await?;
                smtp_reply(&mut c).await?.0 == 220
            }
        };
        if !ok {
            return Err(No::Broken("the server has no STARTTLS".into()));
        }
        c.clean()?;
        let io = c.take();
        *c.io.get_mut() = Box::new(tls.connect(name, io).await?);
    }
    let mut before = Vec::new();
    let last = match proto {
        Proto::Imap => {
            // with their length nothing in them can be read as a command
            let steps = [
                format!("n1 LOGIN {{{}}}\r\n", who.user.len()).into_bytes(),
                format!("{} {{{}}}\r\n", who.user, who.pass.len()).into_bytes(),
                [&who.pass[..], b"\r\n"].concat(),
            ];
            let mut last = String::new();
            for (i, s) in steps.iter().enumerate() {
                c.write(s).await?;
                let (more, r) = imap_reply(&mut c, "n1").await?;
                before.extend(more);
                last = r;
                if i < 2 && last != "+" {
                    break;
                }
            }
            let up = last.to_ascii_uppercase();
            if up.contains("[PRIVACYREQUIRED]") {
                return Err(No::Later(NEEDS_TLS.into()));
            }
            let busy = ["[UNAVAILABLE]", "[INUSE]", "[LIMIT]"];
            if busy.iter().any(|b| up.contains(b)) {
                return Err(No::Later(last));
            }
            if !up.starts_with("OK") {
                return Err(No::Wrong);
            }
            last
        }
        Proto::Pop3 => {
            let mut last = String::new();
            for (k, v) in [("USER ", who.user.as_bytes()), ("PASS ", &who.pass)] {
                c.write(&[k.as_bytes(), v, b"\r\n"].concat()).await?;
                last = text(&c.line().await?);
                if !last.starts_with("+OK") {
                    let up = last.to_ascii_uppercase();
                    let busy = up.contains("[SYS/") || up.contains("[IN-USE]");
                    // no password was sent so far
                    if busy || k == "USER " {
                        return Err(No::Later(last));
                    }
                    return Err(No::Wrong);
                }
            }
            last
        }
        Proto::Smtp => {
            c.say(&format!("EHLO {host}")).await?;
            let (_, can) = smtp_reply(&mut c).await?;
            let can = can.iter().map(|l| l.to_ascii_uppercase());
            let auth = can.filter_map(|l| {
                let l = l.get(4..)?;
                Some(
                    l.strip_prefix("AUTH ")
                        .or(l.strip_prefix("AUTH="))?
                        .to_string(),
                )
            });
            let auth: Vec<String> = auth.collect();
            let has = |w: &str| auth.iter().any(|l| l.split(' ').any(|a| a == w));
            let steps = if has("PLAIN") {
                let all = [b"\0", who.user.as_bytes(), b"\0", &who.pass].concat();
                vec![format!("AUTH PLAIN {}", B64.encode(all))]
            } else if has("LOGIN") {
                let (u, p) = (B64.encode(&who.user), B64.encode(&who.pass));
                vec!["AUTH LOGIN".into(), u, p]
            } else {
                return Err(No::Later(match secure {
                    Secure::No => NEEDS_TLS.into(),
                    _ => "the server has no login with a name and a password".into(),
                }));
            };
            let mut r = (0, Vec::new());
            for s in &steps {
                c.say(s).await?;
                r = smtp_reply(&mut c).await?;
                if r.0 != 334 {
                    break;
                }
            }
            match r.0 {
                235 => "235 2.7.0 Welcome".into(),
                530 | 538 => return Err(No::Later(NEEDS_TLS.into())),
                400..=499 => return Err(No::Later(r.1.join(" "))),
                _ => return Err(No::Wrong),
            }
        }
    };
    Ok(Link {
        c,
        before,
        last,
        _busy: None,
    })
}

/// The answer to `tag` without it, or `+` if the server waits for more, and the lines before.
async fn imap_reply(c: &mut Conn, tag: &str) -> Result<(Vec<Vec<u8>>, String), No> {
    let mut before = Vec::new();
    loop {
        let l = c.line().await?;
        if l.starts_with(b"+") {
            return Ok((before, "+".into()));
        }
        if let Some(r) = l.strip_prefix(tag.as_bytes()) {
            return Ok((before, String::from_utf8_lossy(r).trim_start().to_string()));
        }
        if !l.starts_with(b"* ") || before.len() > 100 {
            return Err(No::Broken("the server does not speak IMAP".into()));
        }
        before.push(l);
    }
}

async fn smtp_reply(c: &mut Conn) -> Result<(u16, Vec<String>), No> {
    let mut all = Vec::new();
    loop {
        let l = String::from_utf8_lossy(&c.line().await?).into_owned();
        let code = l.get(..3).and_then(|c| c.parse().ok());
        let Some(code) = code.filter(|_| all.len() < 100) else {
            return Err(No::Broken("the server does not speak SMTP".into()));
        };
        let more = l.as_bytes().get(3) == Some(&b'-');
        all.push(l);
        if !more {
            return Ok((code, all));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(s: &str) -> Result<MailProxy, String> {
        crate::init_crypto();
        let src = format!("mail/m.test {{\n{s}\n}}");
        let d = crate::config::parser::parse_str(&src, "t", ".".as_ref()).unwrap();
        MailProxy::build("m.test", &d.sites[0].directives, None, &[])
    }

    #[test]
    fn where_a_server_is() {
        let t = |s| target(s, Proto::Imap).unwrap();
        assert_eq!(t("a"), (Secure::No, "a:143".into()));
        assert_eq!(t("tls://a"), (Secure::Tls, "a:993".into()));
        assert_eq!(t("starttls://a"), (Secure::StartTls, "a:143".into()));
        assert_eq!(t("tls://[::1]"), (Secure::Tls, "[::1]:993".into()));
        assert_eq!(t("[::1]:1"), (Secure::No, "[::1]:1".into()));
        assert_eq!(t("tunnel/home/imap").1, "tunnel/home/imap");
        assert!(target("https://a", Proto::Imap).is_err());
        assert!(target("tls://tunnel/home", Proto::Imap).is_err());
    }

    #[test]
    fn who_goes_where() {
        let s = site(
            "proxy a\nimap b:1143\nuser *@X.org boss@y.org {\nproxy c d weight=2\n}\nuser *@z.org {\npop3 e\n}",
        )
        .unwrap();
        let to = |u, p| s.servers(u, p).map(|s| s.pool.ups[0].hostport.to_string());
        assert_eq!(to("me@a.org", Proto::Imap).unwrap(), "b:1143");
        assert_eq!(to("me@a.org", Proto::Smtp).unwrap(), "a:587");
        assert_eq!(to("Me@x.ORG", Proto::Imap).unwrap(), "c:143");
        assert_eq!(to("boss@y.org", Proto::Pop3).unwrap(), "c:110");
        assert_eq!(to("notboss@y.org", Proto::Pop3).unwrap(), "a:110");
        assert_eq!(to("@x.org", Proto::Pop3).unwrap(), "a:110");
        // whoever has a rule does not end up at the server for the rest
        assert_eq!(to("me@z.org", Proto::Imap), None);
        let ports = |s: &MailProxy| s.listens.iter().map(|l| l.port).collect::<Vec<_>>();
        assert_eq!(ports(&s), [993, 995, 465]);
        assert_eq!(ports(&site("imap a").unwrap()), [993]);
        let own = site("proxy a\nlisten imaps smtp smtps:4650").unwrap();
        assert_eq!(ports(&own), [993, 587, 4650]);
    }

    #[test]
    fn what_can_not_be() {
        for bad in [
            "",
            "allow 10.0.0.0/8",
            "proxy",
            "proxy a:143",
            "proxy tunnel/home/x",
            "proxy a\nproxy b",
            "proxy http://a",
            "proxy a {\nunknown 1\n}",
            "imap a\nlisten smtps",
            "proxy a\nlisten",
            "proxy a\nlisten http",
            "proxy a\nlisten imaps:0",
            "proxy a\nlisten imap:1 pop3:1",
            "user *@a.org",
            "user {\nproxy a\n}",
            "user *@a.org {\nrespond ok\n}",
            "user a*b@c.org {\nproxy a\n}",
            "auth localhost:9000",
            "auth http://a {\nother 1\n}",
            "proxy a\nban 3",
            "proxy a\nreverse_proxy b",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
        assert!(site("auth http://a/x {\nheader X-Key 1\n}").is_ok());
        assert!(site("proxy a\nban off").unwrap().ban.is_none());
    }

    #[test]
    fn no_command_hides_in_a_login() {
        let c = |u: &str, p: &str| Creds::new(u.into(), p.into()).is_some();
        assert!(c("me@a.org", "pass word"));
        for (u, p) in [
            ("", "x"),
            ("a", ""),
            ("a\r\nX", "x"),
            ("a", "x\nDELE 1"),
            ("a\0", "x"),
        ] {
            assert!(!c(u, p), "{u:?} {p:?}");
        }
    }
}
