//! The server: listeners, connections, hot reload, graceful shutdown and binary upgrade.
//!
//! * Each connection pins the config generation it was accepted under (like nginx's old
//!   workers finishing their requests) while new connections see the new config at once —
//!   but without spawning new processes for a reload.
//! * Listeners persist across reloads; only added/removed addresses are (un)bound.
//! * `SIGUSR2` starts a new binary that inherits the listening sockets (Pingora-style
//!   graceful upgrade); the old process drains and exits.

pub mod h3;
pub mod handler;
pub mod listener;
mod padding;
pub mod proxy_protocol;
pub mod quic;
pub mod quiet;
pub mod workers;

use crate::config::build::{ListenerKind, Runtime};
use crate::metrics;
use crate::tls::client_auth::Peer;
use arc_swap::ArcSwap;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// One accepted connection's place in the counts: the total, the gauge and its address's
/// share of `max_connections_per_ip`. Released when dropped. An upgraded connection
/// (WebSocket) hands this to the task that carries its tunnel, so the place stays taken
/// for as long as the socket is open.
pub struct ConnSlot {
    server: Arc<Server>,
    per_ip: Option<std::net::IpAddr>,
    /// A stop waits for it, within the grace period.
    _open: tokio_util::task::task_tracker::TaskTrackerToken,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        if let Some(ip) = self.per_ip {
            self.server.per_ip.leave(ip);
        }
        self.server.active.fetch_sub(1, Ordering::Relaxed);
        metrics::CONNECTIONS_ACTIVE.dec();
    }
}

impl ConnSlot {
    /// Cancelled when the server stops.
    pub fn stopping(&self) -> CancellationToken {
        self.server.shutdown.clone()
    }

    /// What the config in use now says about the proxy at `key`.
    pub fn egress(&self, key: SocketAddr) -> Option<Arc<crate::proxy::egress::Egress>> {
        match &self.server.current.load().listeners.get(&key)?.kind {
            ListenerKind::Egress(e) => Some(e.clone()),
            _ => None,
        }
    }

    /// Read the PROXY header of a balancer we trust and take the client's place in the
    /// limits. A connection without one is refused: it would count as the balancer's.
    async fn client(
        &mut self,
        stream: &mut tokio::net::TcpStream,
        rt: &Runtime,
        peer: SocketAddr,
    ) -> Option<SocketAddr> {
        let read = proxy_protocol::read(stream);
        let client = match tokio::time::timeout(Duration::from_secs(5), read).await {
            Ok(Ok(Some(c))) => c,
            // the balancer speaks for itself, to see whether we are alive
            Ok(Ok(None)) => return Some(peer),
            Ok(Err(e)) => {
                tracing::debug!(%peer, "refused: {e}");
                return None;
            }
            Err(_) => return None,
        };
        let max = rt.global.max_connections_per_ip;
        if max > 0 {
            if !self.server.per_ip.enter(client.ip(), max) {
                metrics::CONNECTIONS_SHED.inc();
                return None;
            }
            self.per_ip = Some(client.ip());
        }
        Some(client)
    }
}

struct ListenerHandle {
    cancel: CancellationToken,
    #[cfg(unix)]
    fds: Vec<i32>,
}

/// A configuration as seen from one worker thread. Each worker wraps the shared runtime in
/// its own Arc, so per-request clones bump a counter only that core touches.
pub type LocalRt = Arc<Arc<Runtime>>;

static SERVER_IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

thread_local! {
    static LOCAL_RT: std::cell::RefCell<Vec<(u64, u64, LocalRt)>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub struct Server {
    pub current: ArcSwap<Runtime>,
    listeners: Mutex<HashMap<SocketAddr, ListenerHandle>>,
    /// The UDP side of HTTPS listeners, when HTTP/3 is on.
    quic: Mutex<HashMap<SocketAddr, CancellationToken>>,
    /// `udp/` sites.
    udp: Mutex<HashMap<SocketAddr, CancellationToken>>,
    pub config_path: Option<PathBuf>,
    shutdown: CancellationToken,
    /// True once shutdown has started. Connections ask this on every poll, so it is a
    /// plain flag: asking the token takes a lock that every worker would share.
    stopping: std::sync::atomic::AtomicBool,
    /// A new process has been started to take over.
    handing_over: std::sync::atomic::AtomicBool,
    /// Whoever is still connected after an upgrade gets the ordinary grace period now.
    hurry: CancellationToken,
    generation: Mutex<CancellationToken>,
    conns: TaskTracker,
    active: AtomicUsize,
    per_ip: crate::limits::PerIp,
    reload_lock: tokio::sync::Mutex<()>,
    id: u64,
    cfg_gen: std::sync::atomic::AtomicU64,
}

impl Server {
    pub fn new(rt: Runtime, config_path: Option<PathBuf>) -> Arc<Server> {
        Arc::new(Server {
            current: ArcSwap::from_pointee(rt),
            listeners: Mutex::new(HashMap::new()),
            quic: Mutex::new(HashMap::new()),
            udp: Mutex::new(HashMap::new()),
            config_path,
            shutdown: CancellationToken::new(),
            stopping: std::sync::atomic::AtomicBool::new(false),
            handing_over: std::sync::atomic::AtomicBool::new(false),
            hurry: CancellationToken::new(),
            generation: Mutex::new(CancellationToken::new()),
            conns: TaskTracker::new(),
            active: AtomicUsize::new(0),
            per_ip: Default::default(),
            reload_lock: tokio::sync::Mutex::new(()),
            id: SERVER_IDS.fetch_add(1, Ordering::Relaxed),
            cfg_gen: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The current config for this thread. Only a shared read on the hot path: the generation
    /// counter changes on reload, and then this thread takes a fresh copy once.
    pub fn local_runtime(&self) -> LocalRt {
        let g = self.cfg_gen.load(Ordering::Acquire);
        LOCAL_RT.with(|c| {
            let mut c = c.borrow_mut();
            if let Some(e) = c.iter_mut().find(|e| e.0 == self.id) {
                if e.1 != g {
                    *e = (self.id, g, Arc::new(self.current.load_full()));
                }
                return e.2.clone();
            }
            let rt: LocalRt = Arc::new(self.current.load_full());
            c.push((self.id, g, rt.clone()));
            rt
        })
    }

    /// Bind listeners and start everything for the initial configuration.
    pub async fn start(self: &Arc<Self>) -> Result<(), String> {
        let rt = self.current.load_full();
        crate::tls::prepare(&rt, None)?.commit();
        crate::http::handlers::ban::restore(&rt.global.storage);
        crate::ai::keys::restore(&rt.global.storage);
        crate::admin::serve_status(self);
        self.sync_listeners(&rt, || {})?;
        crate::proxy::upstream::live(self.id, rt.ups.clone());
        crate::proxy::home::allow(self.id, &rt.global.tunnels);
        #[cfg(unix)]
        listener::close_unused();
        self.start_tasks(&rt);
        match crate::admin::prepare(&rt, None).await {
            Ok(a) => a.commit(self.clone()),
            Err(e) => tracing::warn!("{e}"),
        }
        tokio::spawn(async {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                crate::http::handlers::ban::save();
                crate::ai::keys::save();
            }
        });
        crate::apps::start(self, &rt.global);
        crate::proxy::names::start(self, &rt.resolve);
        for (addr, l) in &rt.listeners {
            let kind = match (&l.kind, l.tls) {
                (ListenerKind::Tcp(_), _) => "tcp",
                (ListenerKind::Egress(_), _) => "egress",
                (ListenerKind::Mail(_, on), _) => on.name(),
                (_, true) if rt.global.h3 => "https (and HTTP/3)",
                (_, true) => "https",
                _ => "http",
            };
            tracing::info!("listening on {kind}://{addr}");
        }
        for addr in rt.udp.keys() {
            tracing::info!("listening on udp://{addr}");
        }
        Ok(())
    }

    fn start_tasks(self: &Arc<Self>, rt: &Runtime) {
        let token = CancellationToken::new();
        let old = std::mem::replace(&mut *self.generation.lock(), token.clone());
        old.cancel();
        let tasks: Vec<_> = std::mem::take(&mut *rt.tasks.lock());
        for t in tasks {
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = t => {}
                }
            });
        }
        match &rt.global.crowdsec {
            Some(c) => {
                let work = c.clone().sparing(&rt.global.trusted_proxies).follow();
                let tok = token.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = tok.cancelled() => {}
                        _ = work => {}
                    }
                });
            }
            None => crate::crowdsec::clear(),
        }
        if let Some(g) = &rt.global.geoip {
            let work = g.clone().follow(rt.global.storage.clone());
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = work => {}
                }
            });
        }
        if let Some(c) = &rt.global.dynamic_dns {
            let work = c.clone().follow();
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = work => {}
                }
            });
        }
        {
            let work = crate::plugins::lists::follow(self.clone(), rt.doc.clone());
            let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(work);
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = work => {}
                }
            });
        }
        if let Some(c) = &rt.global.tracing {
            // ends by itself, requests of this configuration may outlive it
            tokio::spawn(crate::otlp::run(c.clone()));
        }
        if !rt.global.notify.is_empty() {
            let work = crate::notify::follow(self.clone(), rt.global.notify.clone());
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = work => {}
                }
            });
        }
        if !rt.certs.internal.is_empty() {
            let names = rt.certs.internal.clone();
            let tok = token.clone();
            tokio::spawn(async move {
                // often, and by the clock on the wall: it may be wrong at the start of a
                // machine, and then so are the certificates
                let mut tick = tokio::time::interval(Duration::from_secs(60));
                loop {
                    tokio::select! {
                        _ = tok.cancelled() => return,
                        _ = tick.tick() => {}
                    }
                    if let Err(e) = crate::tls::internal::ensure(&names) {
                        tracing::error!("renewing local certificates: {e}");
                    }
                }
            });
        }
        if !rt.certs.acme.is_empty() {
            let cfg = crate::tls::acme::AcmeCfg::of(rt);
            let domains = rt.certs.acme.clone();
            let tok = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tok.cancelled() => {}
                    _ = crate::tls::acme::manage(cfg, domains) => {}
                }
            });
        }
    }

    /// `commit` runs once nothing can fail any more and before a new socket accepts.
    fn sync_listeners(self: &Arc<Self>, rt: &Runtime, commit: impl FnOnce()) -> Result<(), String> {
        let mut ls = self.listeners.lock();
        // bind new first so a failure leaves the old config untouched
        let mut fresh = Vec::new();
        let n = workers::count();
        for (addr, l) in &rt.listeners {
            if !ls.contains_key(addr) {
                // Steering saves CPU time, but while a burst of packets comes in, the worker
                // on the same CPU waits. For a file it pays off. A proxied request is spread
                // over several CPUs anyway, and is answered sooner without. A reload that
                // turns one into the other keeps what the socket was opened with.
                let steer = !matches!(&l.kind, ListenerKind::Http(r) if r.only_proxies());
                match listener::bind_group(*addr, n, steer) {
                    Ok(l) => fresh.push((*addr, l, steer)),
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        let mut quic = self.quic.lock();
        let wanted = |a: &SocketAddr| {
            rt.global.h3
                && rt
                    .listeners
                    .get(a)
                    .is_some_and(|l| l.tls && matches!(l.kind, ListenerKind::Http(_)))
        };
        let mut udp = Vec::new();
        for addr in rt.listeners.keys() {
            if wanted(addr) && !quic.contains_key(addr) {
                udp.push((*addr, h3::bind(*addr, n).map_err(|e| e.to_string())?));
            }
        }
        let mut ports = self.udp.lock();
        let mut fresh_udp = Vec::new();
        for addr in rt.udp.keys() {
            if !ports.contains_key(addr) {
                fresh_udp.push((*addr, h3::bind(*addr, n).map_err(|e| e.to_string())?));
            }
        }
        commit();
        ports.retain(|a, c| {
            let keep = rt.udp.contains_key(a);
            if !keep {
                c.cancel();
            }
            keep
        });
        for (addr, socks) in fresh_udp {
            let cancel = CancellationToken::new();
            ports.insert(addr, cancel.clone());
            crate::proxy::udp::serve(self, addr, socks, &cancel);
        }
        drop(ports);
        quic.retain(|a, c| {
            let keep = wanted(a);
            if !keep {
                c.cancel();
            }
            keep
        });
        for (addr, socks) in udp {
            let cancel = CancellationToken::new();
            quic.insert(addr, cancel.clone());
            h3::serve(self, addr, socks, &cancel);
        }
        drop(quic);
        let removed: Vec<SocketAddr> = ls
            .keys()
            .filter(|a| !rt.listeners.contains_key(a))
            .cloned()
            .collect();
        for a in removed {
            if let Some(h) = ls.remove(&a) {
                h.cancel.cancel();
                tracing::info!(addr = %a, "stopped listening");
            }
        }
        for (addr, group, steer) in fresh {
            let cancel = CancellationToken::new();
            #[cfg(unix)]
            let fds = group.iter().map(std::os::fd::AsRawFd::as_raw_fd).collect();
            ls.insert(
                addr,
                ListenerHandle {
                    cancel: cancel.clone(),
                    #[cfg(unix)]
                    fds,
                },
            );
            for (i, (l, h)) in group.into_iter().zip(workers::handles()).enumerate() {
                let me = self.clone();
                let cancel = cancel.clone();
                h.spawn(async move {
                    match tokio::net::TcpListener::from_std(l) {
                        Ok(l) => me.accept_loop(addr, l, i, steer, cancel).await,
                        Err(e) => tracing::error!(%addr, "registering listener: {e}"),
                    }
                });
            }
        }
        Ok(())
    }

    async fn accept_loop(
        self: Arc<Self>,
        addr: SocketAddr,
        l: tokio::net::TcpListener,
        worker: usize,
        steer: bool,
        cancel: CancellationToken,
    ) {
        listener::keep_alive(&l);
        let mut steered = cfg!(target_os = "linux") && steer && workers::pinned();
        // registered once: doing it per connection would take the tokens' shared locks
        // on every accept
        let closed = cancel.cancelled();
        let stopped = self.shutdown.cancelled();
        tokio::pin!(closed, stopped);
        loop {
            let accepted = tokio::select! {
                biased;
                r = l.accept() => r,
                _ = &mut closed => return,
                _ = &mut stopped => return,
            };
            match accepted {
                Ok((stream, remote)) => {
                    if steered && workers::accepted(worker) {
                        steered = false;
                        #[cfg(target_os = "linux")]
                        listener::unsteer(&l);
                    }
                    // dual-stack sockets report IPv4 clients as ::ffff:a.b.c.d
                    let remote = SocketAddr::new(remote.ip().to_canonical(), remote.port());
                    let rt = self.local_runtime();
                    let max = rt.global.max_connections;
                    if max > 0 && self.active.load(Ordering::Relaxed) >= max {
                        // shed load early instead of letting latency balloon
                        metrics::CONNECTIONS_SHED.inc();
                        drop(stream);
                        continue;
                    }
                    // behind a balancer the client is known once its header is read
                    let relayed = rt
                        .global
                        .proxy_protocol
                        .iter()
                        .any(|c| c.contains(remote.ip()));
                    let per_ip = match relayed {
                        true => 0,
                        false => rt.global.max_connections_per_ip,
                    };
                    if per_ip > 0 && !self.per_ip.enter(remote.ip(), per_ip) {
                        metrics::CONNECTIONS_SHED.inc();
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    listener::accepted(&stream);
                    let local = stream
                        .local_addr()
                        .map(|l| SocketAddr::new(l.ip().to_canonical(), l.port()))
                        .unwrap_or(addr);
                    self.active.fetch_add(1, Ordering::Relaxed);
                    metrics::CONNECTIONS_ACTIVE.inc();
                    metrics::CONNECTIONS_TOTAL.inc();
                    let slot = ConnSlot {
                        server: self.clone(),
                        per_ip: (per_ip > 0).then(|| remote.ip()),
                        _open: self.conns.token(),
                    };
                    self.conns.spawn(Self::connection(
                        stream, addr, remote, local, rt, slot, relayed,
                    ));
                }
                Err(e) => {
                    // EMFILE/ENFILE etc.: back off briefly rather than spinning
                    tracing::error!(%addr, "accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// One accepted connection. What stays in the task for the connection's whole life is
    /// kept small, because ten thousand idle connections each hold one: the rarer and
    /// larger paths (TLS, HTTP/2, the full pipeline, TCP proxying) live in their own
    /// allocation, made only when a connection takes them.
    async fn connection(
        mut stream: tokio::net::TcpStream,
        key: SocketAddr,
        mut remote: SocketAddr,
        local: SocketAddr,
        rt: LocalRt,
        mut slot: ConnSlot,
        relayed: bool,
    ) {
        if relayed {
            match Box::pin(slot.client(&mut stream, &rt, remote)).await {
                Some(r) => remote = r,
                None => return,
            }
        }
        // the slot holds the server for as long as the connection lives
        let me = &slot.server;
        let Some(lcfg) = rt.listeners.get(&key) else {
            return;
        };
        match &lcfg.kind {
            ListenerKind::Tcp(sp) => {
                let sp = sp.clone();
                Box::pin(async {
                    tokio::select! {
                        _ = sp.serve(stream, remote, local) => {}
                        _ = me.shutdown_deadline() => {}
                    }
                })
                .await;
            }
            ListenerKind::Mail(m, on) => {
                let (m, on) = (m.clone(), *on);
                Box::pin(async {
                    tokio::select! {
                        _ = m.serve(stream, remote, local, on) => {}
                        _ = me.shutdown_deadline() => {}
                    }
                })
                .await;
            }
            ListenerKind::Egress(e) => {
                let (e, server) = (e.clone(), me.clone());
                // a tunnel has a task of its own, and its place stays taken there
                let place = Arc::new(slot);
                Box::pin(async {
                    tokio::select! {
                        _ = e.serve(stream, remote, key, place) => {}
                        _ = server.shutdown_deadline() => {}
                    }
                })
                .await;
            }
            ListenerKind::Http(router) => {
                let fast = router.fast;
                if lcfg.tls {
                    if let Some(sp) = &lcfg.through {
                        use crate::proxy::stream::Asks;
                        match sp.asks(&stream, |n| router.route(n).is_some()).await {
                            Asks::Https => {}
                            Asks::Nobody => return,
                            Asks::Through => {
                                let sp = sp.clone();
                                return Box::pin(async {
                                    tokio::select! {
                                        _ = sp.serve(stream, remote, local) => {}
                                        _ = me.shutdown_deadline() => {}
                                    }
                                })
                                .await;
                            }
                        }
                    }
                    let server = me.clone();
                    Box::pin(server.tls_connection(stream, key, remote, local, rt, slot)).await;
                    return;
                }
                let pre = if fast {
                    match me.fast_lane(&mut stream, key, remote, false, &rt).await {
                        Some(pre) => pre,
                        None => return,
                    }
                } else {
                    bytes::Bytes::new()
                };
                let server = me.clone();
                Box::pin(server.pipeline(stream, pre, key, remote, local, rt, slot, false, None))
                    .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn tls_connection(
        self: &Arc<Self>,
        stream: tokio::net::TcpStream,
        key: SocketAddr,
        remote: SocketAddr,
        local: SocketAddr,
        rt: LocalRt,
        slot: ConnSlot,
    ) {
        let Some(ListenerKind::Http(router)) = rt.listeners.get(&key).map(|l| &l.kind) else {
            return;
        };
        let limit = Duration::from_secs(10);
        let accept = async {
            let h2 = rt.global.h2;
            if !router.client_auth && !router.on_demand {
                let a = tokio_rustls::TlsAcceptor::from(crate::tls::server_config(h2));
                return Ok((a.accept(stream).await?, None));
            }
            // the name decides whether the client is asked for a certificate
            let hello = tokio_rustls::LazyConfigAcceptor::new(Default::default(), stream);
            let hello = tokio::time::timeout(limit, hello).await??;
            let name = (hello.client_hello().server_name()).and_then(crate::http::host_name);
            let site = match hello.client_hello().server_name() {
                Some(n) => crate::http::host_name(n).and_then(|n| router.route(&n)),
                // a client sends none for an address
                None => router.route(&match local.ip().to_canonical() {
                    std::net::IpAddr::V6(a) => format!("[{a}]"),
                    a => a.to_string(),
                }),
            };
            if let Some(name) = name.filter(|_| site.is_some_and(|s| s.on_demand))
                && !crate::tls::ondemand::ensure(&rt, &name).await
            {
                return Err(std::io::Error::other(format!("no certificate for {name}")));
            }
            let Some(auth) = site.and_then(|s| s.client_auth.as_ref()) else {
                let s = hello.into_stream(crate::tls::server_config(h2));
                return Ok((tokio::time::timeout(limit, s).await??, None));
            };
            let s = tokio::time::timeout(limit, hello.into_stream(auth.config(h2))).await??;
            let peer = auth.peer(s.get_ref().1);
            Ok::<_, std::io::Error>((s, Some(peer)))
        };
        // a certificate that has to be ordered first takes longer
        let all = match router.on_demand {
            true => Duration::from_secs(120),
            false => limit,
        };
        let (mut s, peer) = match tokio::time::timeout(all, accept).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                metrics::TLS_HANDSHAKE_ERRORS.inc();
                tracing::debug!(%remote, "TLS handshake failed: {e}");
                return;
            }
            Err(_) => {
                metrics::TLS_HANDSHAKE_ERRORS.inc();
                return;
            }
        };
        let fast = router.fast;
        let h2 = s.get_ref().1.alpn_protocol() == Some(b"h2");
        // This one also has all that the full pipeline needs. hyper would not tell a client
        // that waits for `100 Continue` to go on.
        if h2 && rt.global.fast_lane {
            let st = crate::fast::ConnState::new(rt.global.read_header_timeout);
            let pace = crate::fast::Pace::default();
            let cx = crate::fast::ConnCx {
                server: self,
                key,
                remote,
                tls: true,
                peer,
                w: crate::fast::Wr::new(true, &rt.global, &pace),
                st: &st,
            };
            drop(rt);
            let mut fut = Box::pin(crate::fast::h2::serve(&mut s, cx, local));
            crate::fast::Guard::new(fut.as_mut(), &st, self).await;
            return;
        }
        let pre = if fast && !h2 {
            match self.fast_lane(&mut s, key, remote, true, &rt).await {
                Some(pre) => pre,
                None => return,
            }
        } else {
            bytes::Bytes::new()
        };
        Box::pin(self.pipeline(s, pre, key, remote, local, rt, slot, true, peer)).await;
    }

    /// The full pipeline on hyper, for a connection the fast lane does not serve.
    #[allow(clippy::too_many_arguments)]
    async fn pipeline<S>(
        self: &Arc<Self>,
        stream: S,
        pre: bytes::Bytes,
        key: SocketAddr,
        remote: SocketAddr,
        local: SocketAddr,
        rt: LocalRt,
        slot: ConnSlot,
        tls: bool,
        peer: Option<Arc<Peer>>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Each request uses the configuration that is current when it arrives, so a reload
        // takes effect on keep-alive and HTTP/2 connections immediately; in-flight requests
        // finish on the generation they started with.
        let me = self.clone();
        let slot = Arc::new(slot);
        let quiet = quiet::Quiet::new();
        let seen = quiet.clone();
        let service = hyper::service::service_fn(
            move |mut req: hyper::Request<hyper::body::Incoming>| {
                let rt = me.local_runtime();
                if req.headers().contains_key(hyper::header::UPGRADE) {
                    // a tunnel outlives this function: it keeps the slot
                    req.extensions_mut().insert(slot.clone());
                }
                if let Some(p) = &peer {
                    req.extensions_mut().insert(p.clone());
                }
                let me = me.clone();
                let h1 = req.version() < hyper::Version::HTTP_2;
                let bare = h1 && hyper::body::Body::is_end_stream(req.body());
                if h1 {
                    seen.is_h1(!bare);
                }
                let open = seen.open();
                async move {
                    let mut r = handler::handle(req, rt, key, remote, local, tls).await;
                    if h1
                        && matches!(&r, Ok(r) if r.status() == hyper::StatusCode::SWITCHING_PROTOCOLS)
                    {
                        open.is_tunnel();
                    }
                    if h1
                        && me.stopping.load(Ordering::Relaxed)
                        && let Ok(r) = &mut r
                        && r.status() != hyper::StatusCode::SWITCHING_PROTOCOLS
                    {
                        r.headers_mut().insert(
                            hyper::header::CONNECTION,
                            hyper::header::HeaderValue::from_static("close"),
                        );
                    }
                    if bare {
                        // whatever comes from the client now is its next request
                        return r;
                    }
                    r.map(|r| open.watch(r))
                }
            },
        );
        let io = crate::fast::Rewind::new(pre, stream, self.clone(), quiet.clone());
        let io = TokioIo::new(io);
        if tls || rt.global.h2c {
            let builder = http_builder(&rt);
            drop(rt);
            let http = self.serve_http(&builder, io, service);
            let limit = || {
                let g = &self.current.load().global;
                g.idle_timeout.max(g.read_header_timeout)
            };
            tokio::select! {
                _ = http => {}
                _ = quiet.wait(limit) => {}
            }
            return;
        }
        // plain HTTP/1.x: no protocol sniffing
        let conn = h1_builder(&rt)
            .serve_connection(io, service)
            .with_upgrades();
        drop(rt);
        tokio::pin!(conn);
        if !(ShutdownAware {
            fut: conn.as_mut(),
            token: &self.shutdown,
            stop: &self.stopping,
            wait: None,
        })
        .await
        {
            let grace = self.grace();
            // a request on its way is still answered, with `Connection: close`
            let linger = grace.min(crate::fast::LINGER);
            if tokio::time::timeout(linger, conn.as_mut()).await.is_err() {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(grace - linger, conn).await;
            }
        }
    }

    /// Serve the connection on the fast lane. Returns the unread bytes when the full
    /// pipeline has to take over, None when the connection is finished.
    async fn fast_lane<S: crate::fast::FastIo>(
        self: &Arc<Self>,
        io: &mut S,
        key: SocketAddr,
        remote: SocketAddr,
        tls: bool,
        rt: &Runtime,
    ) -> Option<bytes::Bytes> {
        let st = crate::fast::ConnState::new(rt.global.read_header_timeout);
        let pace = crate::fast::Pace::default();
        let cx = crate::fast::ConnCx {
            server: self,
            key,
            remote,
            tls,
            // sites that ask for one do not use this lane
            peer: None,
            w: crate::fast::Wr::new(tls, &rt.global, &pace),
            st: &st,
        };
        let fut = crate::fast::serve(io, &cx);
        tokio::pin!(fut);
        let guard = crate::fast::Guard::new(fut.as_mut(), &st, self);
        match guard.await {
            Some(crate::fast::Outcome::Handoff(pre)) => Some(pre),
            _ => None,
        }
    }

    async fn serve_http<I, S>(&self, builder: &auto::Builder<TokioExecutor>, io: I, service: S)
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
        S: hyper::service::Service<
                hyper::Request<hyper::body::Incoming>,
                Response = crate::http::Resp,
                Error = crate::http::Abort,
            > + Send
            + 'static,
        S::Future: Send + 'static,
    {
        let conn = builder.serve_connection_with_upgrades(io, service);
        tokio::pin!(conn);
        if (ShutdownAware {
            fut: conn.as_mut(),
            token: &self.shutdown,
            stop: &self.stopping,
            wait: None,
        })
        .await
        {
            return;
        }
        // graceful: finish in-flight requests, refuse new ones on this connection
        let grace = self.grace();
        let linger = grace.min(crate::fast::LINGER);
        if tokio::time::timeout(linger, conn.as_mut()).await.is_err() {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(grace - linger, conn).await;
        }
    }

    /// When a socket for UDP has to go: at once, or `after` a new process has taken over.
    pub async fn udp_deadline(&self, after: Duration) {
        let _open = self.conns.token();
        self.shutdown.cancelled().await;
        if self.handing_over.load(Ordering::Acquire) {
            tokio::time::sleep(after).await;
        }
    }

    async fn shutdown_deadline(&self) {
        self.shutdown.cancelled().await;
        tokio::time::sleep(self.grace()).await;
    }

    /// How long a connection may go on once this process stops. After an upgrade nobody
    /// waits for its end, so a download or a WebSocket gets more time.
    pub fn grace(&self) -> Duration {
        let g = &self.current.load().global;
        match self.handing_over.load(Ordering::Acquire) {
            true => g.upgrade_grace_period.max(g.grace_period),
            false => g.grace_period,
        }
    }

    pub fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Relaxed)
    }

    /// Validate and apply a new configuration without dropping connections.
    pub async fn apply(self: &Arc<Self>, rt: Runtime) -> Result<(), String> {
        let _g = self.reload_lock.lock().await;
        self.go_on_with(rt).await
    }

    async fn go_on_with(self: &Arc<Self>, rt: Runtime) -> Result<(), String> {
        // apps came or went since this was built
        let old = (crate::apps::any(&rt.global) || !rt.resolve.is_empty())
            && rt.apps != crate::apps::version();
        let rt = match old {
            true => crate::apps::again(&rt)?,
            false => rt,
        };
        // a new config may have fixed what kept a certificate from being issued
        crate::tls::acme::try_again();
        self.switch(rt).await
    }

    /// The current config again, with the apps that run now.
    pub async fn rebuild(self: &Arc<Self>) -> Result<(), String> {
        let _g = self.reload_lock.lock().await;
        let rt = crate::apps::again(&self.current.load_full())?;
        self.switch(rt).await
    }

    async fn switch(self: &Arc<Self>, rt: Runtime) -> Result<(), String> {
        let certs = crate::tls::prepare(&rt, Some(&self.current.load()))?;
        let admin = crate::admin::prepare(&rt, Some(&self.current.load_full())).await?;
        let rt = Arc::new(rt);
        self.sync_listeners(&rt, || {
            self.current.store(rt.clone());
            self.cfg_gen.fetch_add(1, Ordering::Release);
            certs.commit();
        })?;
        crate::proxy::upstream::live(self.id, rt.ups.clone());
        crate::proxy::home::allow(self.id, &rt.global.tunnels);
        self.start_tasks(&rt);
        admin.commit(self.clone());
        crate::apps::start(self, &rt.global);
        crate::proxy::names::start(self, &rt.resolve);
        metrics::CONFIG_RELOADS.inc();
        tracing::info!("configuration reloaded");
        Ok(())
    }

    pub async fn reload_from_file(self: &Arc<Self>) -> Result<(), String> {
        let path = self
            .config_path
            .clone()
            .ok_or("no config file to reload (started without --config)")?;
        let src = std::fs::read_to_string(&path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        self.load(&src, &path.display().to_string()).await
    }

    /// Go on with this config. `name` is what errors call it.
    pub async fn load(self: &Arc<Self>, src: &str, name: &str) -> Result<(), String> {
        // first: what is saved must not change between reading it and using it
        let _g = self.reload_lock.lock().await;
        // an editor empties a file before it writes it
        if src.trim().is_empty() && !self.current.load().doc.sites.is_empty() {
            return Err(format!("{name} is empty, the config before it stays"));
        }
        self.go_on_with(crate::config::build::load_str(src, name)?)
            .await
    }

    /// The first time the connections get their time. If that is long, because of an
    /// upgrade, asking again makes it the ordinary grace period.
    #[cfg(unix)]
    fn asked_to_stop(&self, signal: &str) {
        if self.is_stopping() {
            tracing::info!("{signal}: not waiting much longer");
            return self.hurry.cancel();
        }
        tracing::info!("{signal}: graceful shutdown");
        self.trigger_shutdown();
    }

    pub fn trigger_shutdown(&self) {
        // the flag first: the token wakes the connections, which then read the flag
        self.stopping.store(true, Ordering::Release);
        self.shutdown.cancel();
        crate::proxy::upstream::live(self.id, vec![]);
    }

    /// Stop accepting, let in-flight requests finish (bounded by grace_period), then return.
    pub async fn wait_shutdown(&self) {
        self.shutdown.cancelled().await;
        self.generation.lock().cancel();
        crate::admin::stop();
        self.conns.close();
        let left = tokio::spawn(crate::kubernetes::share::leave());
        let grace = self.grace();
        let n = self.active.load(Ordering::Relaxed);
        if n > 0 {
            tracing::info!("draining {n} connection(s), up to {grace:?}");
        }
        let half = Duration::from_millis(500);
        let short = async {
            self.hurry.cancelled().await;
            tokio::time::sleep(self.current.load().global.grace_period + half).await;
        };
        let late = tokio::select! {
            _ = self.conns.wait() => false,
            _ = tokio::time::sleep(grace + half) => true,
            _ = short => true,
        };
        if late {
            tracing::warn!("grace period elapsed; closing remaining connections");
        }
        crate::proxy::home::allow(self.id, &[]);
        // without connections there was no time for it yet
        let _ = tokio::time::timeout(Duration::from_secs(2), left).await;
        crate::http::handlers::ban::save();
        crate::ai::keys::save();
        if let Some(c) = &self.current.load_full().global.tracing {
            crate::otlp::flush(c).await;
        }
    }

    /// Zero-downtime binary upgrade: spawn the (possibly new) executable with our listening
    /// sockets; it signals us to drain once it is serving.
    #[cfg(unix)]
    pub fn upgrade(self: &Arc<Self>) -> Result<u32, String> {
        if self.is_stopping() {
            return Err("this server is stopping".into());
        }
        // systemd stops everything once the process it started has ended, unless it is told
        // which one comes next
        let own = std::process::id().to_string();
        if std::env::var("SYSTEMD_EXEC_PID").is_ok_and(|p| p == own)
            && std::env::var_os("NOTIFY_SOCKET").is_none()
        {
            return Err(
                "systemd would stop the new process together with this one. Add \
                        `NotifyAccess=all` to the [Service] part of the unit, or use \
                        `systemctl restart nginr`"
                    .into(),
            );
        }
        if self.handing_over.swap(true, Ordering::AcqRel) {
            return Err("an upgrade is already under way".into());
        }
        // the new process reads the bans and keeps the file from then on
        crate::http::handlers::ban::hand_over(true);
        let mut child = match self.successor() {
            Ok(c) => c,
            Err(e) => {
                self.keep();
                return Err(e);
            }
        };
        let pid = child.id();
        tracing::info!(
            pid,
            "started new process for upgrade; waiting for it to take over"
        );
        let me = self.clone();
        std::thread::spawn(move || {
            let Ok(st) = child.wait() else { return };
            if me.is_stopping() {
                // it did take over. If it was stopped so should we be, but not if another
                // upgrade came after it
                if st.code() != Some(HANDED_ON) {
                    me.hurry.cancel();
                }
            } else {
                me.keep();
                tracing::error!(pid, "the new process ended ({st}), this one keeps serving");
            }
        });
        Ok(pid)
    }

    /// Whether the new process has taken over, once that is known. None if it takes long.
    #[cfg(unix)]
    pub async fn upgraded(&self) -> Option<bool> {
        // this process may have nothing else to wait for, and the answer has to get out
        let stay = self.conns.token();
        for _ in 0..500 {
            if self.is_stopping() {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    drop(stay);
                });
                return Some(true);
            }
            if !self.handing_over.load(Ordering::Acquire) {
                return Some(false);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    /// What this process ends with. A successor that has a successor of its own tells the
    /// process before it, which may still have connections. Nobody else waits for it.
    #[cfg(unix)]
    pub fn exit_code(&self) -> i32 {
        let second = std::env::var_os(listener::PARENT_ENV).is_some();
        match second && self.handing_over.load(Ordering::Acquire) {
            true => HANDED_ON,
            false => 0,
        }
    }

    /// The upgrade came to nothing.
    #[cfg(unix)]
    fn keep(&self) {
        crate::http::handlers::ban::hand_over(false);
        self.handing_over.store(false, Ordering::Release);
    }

    #[cfg(unix)]
    fn successor(&self) -> Result<std::process::Child, String> {
        let exe = installed(std::env::current_exe().map_err(|e| e.to_string())?);
        let ls = self.listeners.lock();
        let mut spec = String::new();
        for (addr, h) in ls.iter() {
            let fds: Vec<String> = h.fds.iter().map(|fd| fd.to_string()).collect();
            for fd in &h.fds {
                listener::set_cloexec(*fd, false);
            }
            spec.push_str(&format!("{addr}={};", fds.join(",")));
        }
        let child = std::process::Command::new(&exe)
            .args(std::env::args_os().skip(1))
            .env(listener::INHERIT_ENV, spec)
            .env(listener::PARENT_ENV, std::process::id().to_string())
            .spawn();
        for h in ls.values() {
            for fd in &h.fds {
                listener::set_cloexec(*fd, true);
            }
        }
        child.map_err(|e| format!("starting {}: {e}", exe.display()))
    }

    pub fn active_connections(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}

/// Ends a process that took over from one and has handed over to another.
#[cfg(unix)]
const HANDED_ON: i32 = 3;

/// Where the program is. Linux adds a note to the path once the file has been replaced,
/// and that is what an upgrade is for.
#[cfg(unix)]
fn installed(exe: PathBuf) -> PathBuf {
    match exe.to_str().and_then(|p| p.strip_suffix(" (deleted)")) {
        Some(p) if !exe.exists() => p.into(),
        _ => exe,
    }
}

/// Drives a connection until it ends (true) or shutdown starts (false). Unlike a select!
/// over the cancellation token, the token is polled once to register for wakeup and after
/// that only checked with an atomic load, so connection wakeups stay cheap.
struct ShutdownAware<'a, F> {
    fut: Pin<&'a mut F>,
    token: &'a CancellationToken,
    stop: &'a std::sync::atomic::AtomicBool,
    wait: Option<Pin<Box<tokio_util::sync::WaitForCancellationFuture<'a>>>>,
}

impl<F: Future> Future for ShutdownAware<'_, F>
where
    F::Output: ResultLike,
{
    type Output = bool;
    fn poll(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<bool> {
        if let std::task::Poll::Ready(r) = self.fut.as_mut().poll(cx) {
            r.trace();
            return std::task::Poll::Ready(true);
        }
        if self.wait.is_none() {
            let w = Box::pin(self.token.cancelled());
            self.wait = Some(w);
            if self.wait.as_mut().unwrap().as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(false);
            }
        } else if self.stop.load(Ordering::Relaxed) {
            return std::task::Poll::Ready(false);
        }
        std::task::Poll::Pending
    }
}

trait ResultLike {
    fn trace(self);
}

impl<E: std::fmt::Display> ResultLike for Result<(), E> {
    fn trace(self) {
        if let Err(e) = self {
            tracing::trace!("connection error: {e}");
        }
    }
}

/// For hyper the wait for a request and for its head are one. [`crate::fast::Rewind`] knows
/// them apart and ends the second one earlier.
fn waits(rt: &Runtime) -> Duration {
    rt.global.idle_timeout.max(rt.global.read_header_timeout)
}

fn h1_builder(rt: &Runtime) -> hyper::server::conn::http1::Builder {
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(waits(rt))
        .keep_alive(true)
        // as the fast lane, nginx and Caddy write them
        .title_case_headers(true)
        .half_close(false)
        .max_buf_size(256 * 1024);
    b
}

fn http_builder(rt: &Runtime) -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(waits(rt))
        .keep_alive(true)
        // as the fast lane, nginx and Caddy write them
        .title_case_headers(true)
        .half_close(false)
        .max_buf_size(256 * 1024);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(256)
        .adaptive_window(true)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20))
        .max_header_list_size(64 * 1024);
    if !rt.global.h2 {
        b = b.http1_only();
    }
    b
}

/// Process signals: HUP reload, USR2 upgrade, TERM/INT/QUIT graceful stop.
#[cfg(unix)]
pub async fn signals(server: Arc<Server>) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
    let mut usr2 = signal(SignalKind::user_defined2()).expect("SIGUSR2 handler");
    let mut usr1 = signal(SignalKind::user_defined1()).expect("SIGUSR1 handler");
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    let mut quit = signal(SignalKind::quit()).expect("SIGQUIT handler");
    loop {
        tokio::select! {
            // another process has the sockets now, only the end is left to wait for
            _ = hup.recv(), if !server.is_stopping() => {
                tracing::info!("SIGHUP: reloading configuration");
                if let Err(e) = server.reload_from_file().await {
                    tracing::error!("reload failed, keeping current config: {e}");
                }
            }
            _ = usr2.recv(), if !server.is_stopping() => {
                tracing::info!("SIGUSR2: starting binary upgrade");
                if let Err(e) = server.upgrade() {
                    tracing::error!("upgrade failed: {e}");
                }
            }
            // other servers open their logs again, and scripts for those end up here
            _ = usr1.recv() => {
                tracing::info!("SIGUSR1: nothing to do, a log that was moved is noticed without it");
            }
            _ = term.recv() => server.asked_to_stop("SIGTERM"),
            _ = int.recv() => server.asked_to_stop("SIGINT"),
            _ = quit.recv() => server.asked_to_stop("SIGQUIT"),
        }
    }
}

/// Say that the service is this process from now on. Before the parent ends: it is what
/// systemd has watched so far.
#[cfg(target_os = "linux")]
fn tell_systemd() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(to) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = || {
        let to = match to.to_str().and_then(|t| t.strip_prefix('@')) {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(&to)?,
        };
        let text = format!("MAINPID={}\nREADY=1", std::process::id());
        UnixDatagram::unbound()?.send_to_addr(text.as_bytes(), &to)
    };
    if let Err(e) = sent() {
        tracing::error!("telling systemd about the new process: {e}");
    }
}

/// When started by an upgrading parent, tell it we're serving so it can drain.
#[cfg(unix)]
pub fn notify_parent() {
    if let Ok(pid) = std::env::var(listener::PARENT_ENV)
        && let Ok(pid) = pid.parse::<i32>()
    {
        #[cfg(target_os = "linux")]
        tell_systemd();
        // SAFETY: sending a signal has no memory-safety implications.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        tracing::info!(parent = pid, "took over listeners; asked parent to drain");
    }
}
