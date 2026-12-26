//! Layer-4 UDP proxy: DNS, game servers, WireGuard, syslog.
//!
//! ```text
//! udp/:53 {
//!     proxy 10.0.0.1:53 10.0.0.2:53 {
//!         idle_timeout 30s
//!         responses 1
//!     }
//!     allow 10.0.0.0/8
//!     deny all
//! }
//! ```
//!
//! UDP knows no connections. What stands in for one is a session: a client address with a
//! socket of its own towards one upstream, so that answers find their way back. It ends when
//! nothing has come from either side for a while.

use super::stream::{Pool, rules};
use super::watch::now_ms;
use crate::config::parser::Node;
use crate::http::Ctx;
use crate::http::handlers::limits::Access;
use crate::server::{Server, workers};
use parking_lot::Mutex;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use std::collections::HashMap;
use std::io::{ErrorKind, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

/// Buffers filled by one system call, each large enough for the largest datagram and for
/// several that the kernel put together.
const READS: usize = 8;
const READ_SIZE: usize = 64 * 1024;
/// How many packets of a client wait while its upstream is looked up.
const WAITING: usize = 32;
/// After `nginr upgrade` the kernel gives some packets to the old process for as long as it
/// has its socket, so it goes on for a moment.
const HANDING_OVER: Duration = Duration::from_secs(5);

pub struct UdpProxy {
    pub pool: Pool,
    rules: Access,
    geo: Option<Arc<crate::geoip::Geo>>,
    idle: Duration,
    /// The session is over after so many answers.
    responses: Option<u32>,
    /// The source of a packet can be forged, so anybody can ask for any number of sessions.
    most: usize,
}

impl UdpProxy {
    pub fn build(
        directives: &[Node],
        geo: Option<Arc<crate::geoip::Geo>>,
    ) -> Result<UdpProxy, String> {
        let mut proxy = None;
        for d in directives {
            match d.name.as_str() {
                "proxy" | "reverse_proxy" if proxy.is_none() => proxy = Some(d),
                "allow" | "deny" => {}
                other => {
                    return Err(format!(
                        "{}: unknown udp directive '{other}' (expected one proxy, and allow/deny)",
                        d.loc()
                    ));
                }
            }
        }
        let n = proxy.ok_or("udp server needs a 'proxy' directive")?;
        let (mut idle, mut responses, mut most) = (Duration::from_secs(60), None, 10_000);
        let pool = Pool::build(n, "udp", |c| {
            match c.name.as_str() {
                "idle_timeout" => idle = c.duration()?.max(Duration::from_millis(100)),
                "responses" => responses = Some(c.number::<u32>()?.max(1)),
                "max_sessions" => most = c.number::<usize>()?.max(1),
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(UdpProxy {
            pool,
            rules: rules(directives)?,
            geo,
            idle,
            responses,
            most,
        })
    }

    fn admits(&self, ip: IpAddr) -> bool {
        if !self.rules.admits(ip, self.geo.as_deref(), |_| true) {
            return false;
        }
        let blocked = crate::crowdsec::blocks(ip);
        if blocked {
            crate::metrics::CROWDSEC_BLOCKED.inc();
        }
        !blocked
    }
}

/// The client, and which of our addresses it talks to: the answer has to come from there.
type Key = (SocketAddr, Option<IpAddr>);

struct Session {
    /// Set once an upstream is chosen.
    out: OnceLock<UdpSocket>,
    waiting: mpsc::Sender<Box<[u8]>>,
    moved: AtomicU64,
    /// The config that this client was checked with last, and the upstream it got.
    checked: Mutex<Arc<UdpProxy>>,
    up: OnceLock<Arc<str>>,
    /// Set when a new config does not have this session anymore.
    over: Notify,
    /// Packets of the client and answers so far.
    asked: AtomicU32,
    count: AtomicU32,
    /// A packet came back: nobody listens at the upstream.
    refused: Notify,
}

/// One socket and the sessions of the clients that the kernel brings to it.
struct Port {
    io: UdpSocket,
    state: UdpSocketState,
    sessions: Mutex<HashMap<Key, Arc<Session>, ahash::RandomState>>,
    /// The sessions of all sockets of this address.
    open: Arc<AtomicUsize>,
    server: Arc<Server>,
    addr: SocketAddr,
}

/// quinn wants to know how large a packet may be on the way and forbids to split it. Here
/// that would lose the large ones.
fn may_split(io: &UdpSocket) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    let all = [
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
    ];
    #[cfg(target_vendor = "apple")]
    let all = [
        (libc::IPPROTO_IP, libc::IP_DONTFRAG),
        (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
    ];
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    let all: [(libc::c_int, libc::c_int); 0] = [];
    for (level, name) in all {
        let zero: libc::c_int = 0;
        // SAFETY: plain setsockopt with a valid int argument on a live fd. One of the two
        // fails on a socket that has only the other protocol, which does no harm.
        unsafe {
            libc::setsockopt(
                io.as_raw_fd(),
                level,
                name,
                &zero as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Serve `socks` until `cancel`, or until the server shuts down.
pub fn serve(
    server: &Arc<Server>,
    addr: SocketAddr,
    socks: Vec<std::net::UdpSocket>,
    cancel: &CancellationToken,
) {
    let open = Arc::new(AtomicUsize::new(0));
    for (sock, worker) in socks.into_iter().zip(workers::handles()) {
        let (server, cancel, open) = (server.clone(), cancel.clone(), open.clone());
        worker.spawn(async move {
            let made = UdpSocketState::new((&sock).into())
                .and_then(|state| Ok((state, UdpSocket::from_std(sock)?)));
            let (state, io) = match made {
                Ok(m) => m,
                Err(e) => return tracing::error!(%addr, "udp: {e}"),
            };
            may_split(&io);
            let port = Arc::new(Port {
                io,
                state,
                sessions: Default::default(),
                open,
                server: server.clone(),
                addr,
            });
            let all = CancellationToken::new();
            let _end = all.clone().drop_guard();
            tokio::select! {
                _ = port.clone().run(all) => {}
                _ = cancel.cancelled() => {}
                _ = server.udp_deadline(HANDING_OVER) => {}
            }
        });
    }
}

impl Port {
    async fn run(self: Arc<Self>, all: CancellationToken) {
        let mut mem = vec![0; READS * READ_SIZE];
        loop {
            if self.io.readable().await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            let mut meta = [RecvMeta::default(); READS];
            let mut bufs = mem.chunks_mut(READ_SIZE).map(IoSliceMut::new);
            let mut bufs: [_; READS] = std::array::from_fn(|_| bufs.next().expect("READS chunks"));
            let got = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), &mut bufs, &mut meta)
            });
            // an error is about one packet that was sent before, if it is not WouldBlock
            let Ok(n) = got else { continue };
            for (m, b) in meta.iter().zip(&bufs).take(n) {
                let key = (m.addr, m.dst_ip);
                let Some(s) = self.session(key, &all) else {
                    continue;
                };
                s.moved.store(now_ms(), Relaxed);
                if m.len == 0 {
                    s.pass(&[]);
                }
                for d in b[..m.len].chunks(m.stride.max(1)) {
                    s.pass(d);
                }
            }
        }
    }

    /// The session of a client, a new one if it has none and may have one.
    fn session(self: &Arc<Self>, key: Key, all: &CancellationToken) -> Option<Arc<Session>> {
        let rt = self.server.current.load();
        let p = rt.udp.get(&self.addr)?;
        let old = self.sessions.lock().get(&key).cloned();
        if let Some(s) = old {
            if s.stays(p, key.0.ip()) {
                return Some(s);
            }
            self.sessions.lock().remove(&key);
            s.over.notify_one();
        }
        if !p.admits(key.0.ip().to_canonical()) {
            return None;
        }
        if self.open.fetch_add(1, Relaxed) >= p.most {
            self.open.fetch_sub(1, Relaxed);
            crate::metrics::CONNECTIONS_SHED.inc();
            return None;
        }
        let (tx, rx) = mpsc::channel(WAITING);
        let s = Arc::new(Session {
            out: OnceLock::new(),
            waiting: tx,
            moved: AtomicU64::new(now_ms()),
            checked: Mutex::new(p.clone()),
            up: OnceLock::new(),
            over: Notify::new(),
            asked: AtomicU32::new(0),
            count: AtomicU32::new(0),
            refused: Notify::new(),
        });
        self.sessions.lock().insert(key, s.clone());
        crate::metrics::CONNECTIONS_ACTIVE.inc();
        crate::metrics::CONNECTIONS_TOTAL.inc();
        let place = Place(self.clone(), key, s.clone());
        let (p, me, all) = (p.clone(), s.clone(), all.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = all.cancelled() => {}
                _ = place.0.clone().answers(key, p, me, rx) => {}
            }
            drop(place);
        });
        Some(s)
    }

    /// Find an upstream and bring its answers to the client.
    async fn answers(
        self: Arc<Self>,
        (client, ours): Key,
        p: Arc<UdpProxy>,
        s: Arc<Session>,
        mut rx: mpsc::Receiver<Box<[u8]>>,
    ) {
        let plain = SocketAddr::new(client.ip().to_canonical(), client.port());
        let local = SocketAddr::new(ours.unwrap_or(self.addr.ip()), self.addr.port());
        // Hash policies key on the client address.
        let req = http::Request::new(crate::http::empty_body());
        let ctx = Ctx::new(plain, local, false, "/".parse().unwrap());
        let mut tried = Vec::new();
        let (up, sock, others) = loop {
            let Some(i) = p.pool.select(&req, &ctx, &tried) else {
                tracing::warn!(remote = %plain, "udp: no upstream available");
                return;
            };
            tried.push(i);
            let up = &p.pool.ups[i];
            match tokio::time::timeout(p.pool.dial_timeout, open(&up.hostport)).await {
                Ok(Ok((sock, others))) => break (up, sock, others),
                r => {
                    let why = r.map_or("it took too long".into(), |r| r.unwrap_err().to_string());
                    tracing::warn!(upstream = %up.hostport, "udp: {why}");
                    p.pool.failed(i);
                }
            }
        };
        let _ = s.up.set(up.hostport.clone());
        let _busy = up.state.begin();
        let refuses = || {
            // the name may have another address, and that one is next
            if !refused_by(sock_addr(&s)) || !others {
                p.pool.failed(tried[tried.len() - 1]);
            }
        };
        up.state.requests.inc();
        let sock = s.out.get_or_init(|| sock);
        while let Ok(d) = rx.try_recv() {
            s.to(sock, &d);
        }
        rx.close();
        while let Ok(d) = rx.try_recv() {
            s.to(sock, &d);
        }
        loop {
            let quiet = Duration::from_millis(now_ms().saturating_sub(s.moved.load(Relaxed)));
            let Some(left) = p.idle.checked_sub(quiet).filter(|d| !d.is_zero()) else {
                return;
            };
            // not one buffer for each of ten thousand sessions
            // Linux tells that nobody listens as an error, and does not call that readable
            let news = async {
                tokio::select! {
                    r = sock.ready(Interest::READABLE | Interest::ERROR) => r.map(|_| false),
                    _ = s.refused.notified() => Ok(true),
                    _ = s.over.notified() => Err(ErrorKind::ConnectionAborted.into()),
                }
            };
            let refused = match tokio::time::timeout(left, news).await {
                Err(_) => continue,
                Ok(Err(_)) => return,
                Ok(Ok(r)) => r || matches!(sock.take_error(), Ok(Some(_))),
            };
            if refused {
                tracing::debug!(upstream = %up.hostport, "udp: nobody listens");
                refuses();
                return;
            }
            // seen, or the next wait would end at once
            let _ = sock.try_io(Interest::ERROR, || {
                Err::<(), _>(std::io::Error::from(ErrorKind::WouldBlock))
            });
            let got = BUF.with_borrow_mut(|b| {
                b.resize(READ_SIZE, 0);
                let n = sock.try_recv(b)?;
                self.send(&b[..n], client, ours);
                Ok::<_, std::io::Error>(())
            });
            match got {
                Ok(()) => {
                    s.moved.store(now_ms(), Relaxed);
                    let n = s.count.fetch_add(1, Relaxed) + 1;
                    // two questions from one socket are two times as many answers
                    let asked = s.asked.load(Relaxed);
                    if p.responses
                        .is_some_and(|most| n >= most.saturating_mul(asked))
                    {
                        return;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => {
                    // the machine is there and nobody listens. The next packet of this
                    // client goes to another upstream
                    tracing::debug!(upstream = %up.hostport, "udp: {e}");
                    refuses();
                    return;
                }
            }
        }
    }

    /// To a client. What the system has no room for is lost, as on any other part of the way.
    fn send(&self, d: &[u8], client: SocketAddr, ours: Option<IpAddr>) {
        let t = Transmit {
            destination: client,
            ecn: None,
            contents: d,
            segment_size: None,
            src_ip: ours,
        };
        let _ = self.io.try_io(Interest::WRITABLE, || {
            self.state.send((&self.io).into(), &t)
        });
    }
}

thread_local! {
    static BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The place of a session among the others.
struct Place(Arc<Port>, Key, Arc<Session>);

impl Drop for Place {
    fn drop(&mut self) {
        let mut all = self.0.sessions.lock();
        // the client may have another one by now
        if all.get(&self.1).is_some_and(|s| Arc::ptr_eq(s, &self.2)) {
            all.remove(&self.1);
        }
        drop(all);
        self.0.open.fetch_sub(1, Relaxed);
        crate::metrics::CONNECTIONS_ACTIVE.dec();
    }
}

impl Session {
    /// Whether the config in use now would have it as well.
    fn stays(&self, p: &Arc<UdpProxy>, client: IpAddr) -> bool {
        let mut checked = self.checked.lock();
        if Arc::ptr_eq(&checked, p) {
            return true;
        }
        let there = |at: &Arc<str>| p.pool.ups.iter().any(|u| u.hostport == *at);
        if !p.admits(client.to_canonical()) || !self.up.get().is_none_or(there) {
            return false;
        }
        *checked = p.clone();
        true
    }

    /// To the upstream. The error about an earlier packet is told only once, so it may be here
    /// and not where answers are read.
    fn to(&self, o: &UdpSocket, d: &[u8]) {
        if o.try_send(d)
            .is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
        {
            self.refused.notify_one();
        }
    }

    fn pass(&self, d: &[u8]) {
        self.asked.fetch_add(1, Relaxed);
        match self.out.get() {
            Some(o) => self.to(o, d),
            None => {
                // if the upstream was found just now, the queue is closed
                if self.waiting.try_send(d.into()).is_err()
                    && let Some(o) = self.out.get()
                {
                    self.to(o, d);
                }
            }
        }
    }
}

/// Addresses where nobody listened, and until when they come last.
static REFUSED: Mutex<Vec<(SocketAddr, u64)>> = Mutex::new(Vec::new());
const REST: u64 = 30_000;

fn sock_addr(s: &Session) -> Option<SocketAddr> {
    s.out.get()?.peer_addr().ok()
}

/// Note that nobody listens there. False if that is not known for the first time.
fn refused_by(a: Option<SocketAddr>) -> bool {
    let Some(a) = a else { return false };
    let now = now_ms();
    let mut all = REFUSED.lock();
    all.retain(|(_, until)| *until > now);
    let new = all.iter().all(|(b, _)| *b != a);
    if new {
        all.push((a, now + REST));
    }
    new
}

/// A socket to the first address of a name that is not known to refuse, and whether the name
/// has more of them.
async fn open(hostport: &str) -> std::io::Result<(UdpSocket, bool)> {
    let mut last = std::io::Error::new(ErrorKind::NotFound, "the name has no address");
    let mut all: Vec<_> = tokio::net::lookup_host(hostport).await?.collect();
    if all.len() > 1 {
        let now = now_ms();
        let bad = REFUSED.lock();
        all.sort_by_key(|a| bad.iter().any(|(b, until)| a == b && *until > now));
    }
    let others = all.len() > 1;
    for a in all {
        let any: SocketAddr = match a.is_ipv4() {
            true => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            false => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let made = async {
            let s = UdpSocket::bind(any).await?;
            s.connect(a).await?;
            // a new socket takes nothing until it was asked once whether it does
            s.writable().await?;
            Ok(s)
        };
        match made.await {
            Ok(s) => return Ok((s, others)),
            Err(e) => last = e,
        }
    }
    super::dial::note(&last);
    Err(last)
}
