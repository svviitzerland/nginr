//! HTTP/3: QUIC on the UDP port next to every HTTPS listener (`protocols h1 h2 h3`).
//!
//! Every worker has its own socket (see [`super::quic`]) and one task that does everything
//! for the connections on it: read packets, run the protocol, answer, send. Nothing is
//! locked or handed over on the way, and the packets of one connection leave together, as
//! many as one system call takes.

use super::quic::{Group, Ids};
use super::{ConnSlot, Server, workers};
use crate::config::build::GlobalOptions;
use crate::fast::h3::{Conn, Env, Msg};
use crate::metrics;
use aws_lc_rs::hmac;
use bytes::BytesMut;
use quinn_proto as quic;
use quinn_proto::{ConnectionHandle, DatagramEvent};
use quinn_udp::{RecvMeta, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Sleep;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// With this many open connections on a worker, a client first proves that its address is
/// its own.
const RETRY_FROM: usize = 1024;
/// Buffers filled by one system call, each large enough for packets that the kernel put
/// together.
const READS: usize = 8;
const READ_SIZE: usize = 64 * 1024;
/// How often one turn reads the socket, and how often it sends for one connection, before
/// others have their turn.
const READ_TURNS: usize = 4;
const SEND_TURNS: usize = 4;
/// The most that one datagram can hold, and with it one system call.
const MAX_SEND: usize = 65_000;
const TICK: Duration = Duration::from_secs(1);

/// One socket per worker where the kernel spreads packets over them, or else a single one.
pub fn bind(addr: SocketAddr, workers: usize) -> std::io::Result<Vec<std::net::UdpSocket>> {
    let n = if cfg!(target_os = "linux") {
        workers.clamp(1, 256)
    } else {
        1
    };
    (0..n).map(|_| bind_one(addr)).collect()
}

fn bind_one(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use crate::server::listener::without_ipv6;
    let v4 = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), addr.port());
    let s = match Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)) {
        Err(e) if without_ipv6(addr, &e) => return bind_one(v4),
        s => s?,
    };
    // `nginr upgrade` starts the new process while the old one still has the port
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    s.set_reuse_port(true)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = s.set_only_v6(false);
    }
    // as much as the system allows: every connection shares this socket
    let _ = s.set_recv_buffer_size(4 << 20);
    let _ = s.set_send_buffer_size(4 << 20);
    s.set_nonblocking(true)?;
    // Also says that packets come with the address they were sent to. Those that arrive before
    // that is asked for have none, so it comes before the port is open.
    UdpSocketState::new((&s).into())?;
    match s.bind(&addr.into()) {
        Ok(()) => Ok(s.into()),
        Err(e) if without_ipv6(addr, &e) => bind_one(v4),
        Err(e) => Err(std::io::Error::new(
            e.kind(),
            format!("binding {addr} (UDP): {e}"),
        )),
    }
}

fn quic_config(g: &GlobalOptions) -> Result<quic::ServerConfig, String> {
    let tls = crate::tls::quic_config();
    let tls = quic::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut t = quic::TransportConfig::default();
    t.max_concurrent_bidi_streams(128u32.into())
        .max_concurrent_uni_streams(8u32.into())
        // What one client may have us hold in memory. A stream moves at most this much per
        // round trip, so less would make an upload from far away crawl.
        .stream_receive_window((1u32 << 20).into())
        .receive_window((4u32 << 20).into())
        .send_window(4 << 20)
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(quic::IdleTimeout::try_from(g.idle_timeout).ok());
    let tls = super::padding::Config(Arc::new(tls));
    let mut c = quic::ServerConfig::with_crypto(Arc::new(tls));
    c.transport_config(Arc::new(t));
    Ok(c)
}

/// Serve `socks` until `cancel`, or until the server shuts down.
pub fn serve(
    server: &Arc<Server>,
    key: SocketAddr,
    socks: Vec<std::net::UdpSocket>,
    cancel: &CancellationToken,
) {
    let g = server.current.load();
    let config = match quic_config(&g.global) {
        Ok(c) => Arc::new(c),
        Err(e) => return tracing::error!(addr = %key, "HTTP/3: {e}"),
    };
    // the one in `config`: a worker may only start after the next reload
    let idle = g.global.idle_timeout;
    // With the key of the process before it, this one can tell clients that their connection
    // is gone. They would wait for an answer until they time out otherwise.
    let (secret, _) = crate::tls::internal::secret(&g.global.storage.join("quic.key"));
    let reset = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let group = Group::new(socks.len());
    for (me, (sock, worker)) in socks.into_iter().zip(workers::handles()).enumerate() {
        let (server, cancel) = (server.clone(), cancel.clone());
        let (config, group) = (config.clone(), group.clone());
        let mut ep = quic::EndpointConfig::new(Arc::new(reset.clone()));
        let ids = group.clone();
        ep.cid_generator(move || {
            Box::new(Ids {
                group: ids.clone(),
                me,
            })
        });
        worker.spawn(async move {
            let made = UdpSocketState::new((&sock).into())
                .and_then(|state| Ok((state, UdpSocket::from_std(sock)?)));
            let (state, io) = match made {
                Ok(m) => m,
                Err(e) => return tracing::error!(addr = %key, "HTTP/3: {e}"),
            };
            let mtud = !state.may_fragment();
            let (tx, rx) = mpsc::unbounded_channel();
            let mut w = Worker {
                stop: Box::pin(cancel.cancelled_owned()),
                shutdown: Box::pin(server.shutdown.clone().cancelled_owned()),
                stopping: false,
                server,
                key,
                me,
                group,
                state,
                io,
                ep: quic::Endpoint::new(Arc::new(ep), Some(config), mtud, None),
                idle,
                conns: Vec::new(),
                open: 0,
                serial: 0,
                ready: VecDeque::new(),
                timers: BinaryHeap::new(),
                sleep: Box::pin(tokio::time::sleep(TICK)),
                tick: Instant::now() + TICK,
                tx,
                rx,
                rbuf: vec![0; READS * READ_SIZE],
                sbuf: Vec::with_capacity(MAX_SEND + 2048),
                stuck: None,
            };
            std::future::poll_fn(|cx| w.turn(cx)).await;
        });
    }
}

struct Live {
    q: quic::Connection,
    h3: Conn,
    /// Counts as an open connection until it is closed.
    slot: Option<ConnSlot>,
    /// Is in `ready`.
    ready: bool,
    /// The earliest of its entries in `timers`.
    timer: Option<Instant>,
}

struct Worker {
    server: Arc<Server>,
    key: SocketAddr,
    me: usize,
    group: Arc<Group>,
    io: UdpSocket,
    state: UdpSocketState,
    ep: quic::Endpoint,
    /// The idle timeout that `ep` gives to new connections.
    idle: Duration,
    /// By the number that the endpoint gave them.
    conns: Vec<Option<Box<Live>>>,
    /// How many are not closed yet.
    open: usize,
    serial: u64,
    ready: VecDeque<usize>,
    /// When to look at a connection again. Entries that no longer hold stay until they are
    /// due: a deadline that moves with every packet would cost more.
    timers: BinaryHeap<Reverse<(Instant, usize)>>,
    sleep: Pin<Box<Sleep>>,
    tick: Instant,
    tx: mpsc::UnboundedSender<Msg>,
    rx: mpsc::UnboundedReceiver<Msg>,
    rbuf: Vec<u8>,
    sbuf: Vec<u8>,
    /// Packets that the socket had no room for.
    stuck: Option<(quic::Transmit, Vec<u8>)>,
    stop: Pin<Box<WaitForCancellationFutureOwned>>,
    shutdown: Pin<Box<WaitForCancellationFutureOwned>>,
    stopping: bool,
}

impl Worker {
    /// Everything there is to do now. Done when a stopped listener has no connections.
    fn turn(&mut self, cx: &mut Context) -> Poll<()> {
        let now = Instant::now();
        if !self.stopping
            && (self.stop.as_mut().poll(cx).is_ready()
                || self.shutdown.as_mut().poll(cx).is_ready())
        {
            // new connections are refused from here on, see `accept`
            self.stopping = true;
            for i in 0..self.conns.len() {
                if let Some(l) = &mut self.conns[i] {
                    l.h3.leave(&mut l.q, now);
                    self.wake(i);
                }
            }
        }
        let mut more = self.receive(cx, now);
        while let Poll::Ready(Some(m)) = self.rx.poll_recv(cx) {
            let i = m.conn;
            if let Some(Some(l)) = self.conns.get_mut(i)
                && l.h3.serial() == m.serial
            {
                l.h3.on_msg(&mut l.q, now, m);
                self.wake(i);
            }
        }
        self.time(now);
        more |= self.send(cx, now);
        // A closed connection is not waited for until it is forgotten: the socket has to go.
        // The process after this one listens on the same port, and until then the kernel
        // brings some of its clients here.
        if self.stopping && self.open == 0 && self.stuck.is_none() {
            return Poll::Ready(());
        }
        let next = match self.timers.peek() {
            Some(Reverse((t, _))) => self.tick.min(*t),
            None => self.tick,
        };
        if self.sleep.is_elapsed() || self.sleep.deadline().into_std() > next {
            self.sleep.as_mut().reset(next.into());
        }
        if self.sleep.as_mut().poll(cx).is_ready() || more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn wake(&mut self, i: usize) {
        if let Some(Some(l)) = self.conns.get_mut(i)
            && !std::mem::replace(&mut l.ready, true)
        {
            self.ready.push_back(i);
        }
    }

    /// Read the socket. True if there may be more in it.
    fn receive(&mut self, cx: &mut Context, now: Instant) -> bool {
        while let Poll::Ready((data, meta)) = self.group.poll_take(self.me, cx) {
            self.packet(now, &meta, BytesMut::from(&data[..]));
        }
        let (group, me) = (self.group.clone(), self.me);
        let foreign = |d: &[u8]| group.owner(d).filter(|w| *w != me);
        let mut rbuf = std::mem::take(&mut self.rbuf);
        let mut turns = 0;
        let more = loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                _ => break false,
            }
            if turns == READ_TURNS {
                break true;
            }
            let mut meta = [RecvMeta::default(); READS];
            let mut bufs = rbuf.chunks_mut(READ_SIZE).map(IoSliceMut::new);
            let mut bufs: [_; READS] = std::array::from_fn(|_| bufs.next().expect("READS chunks"));
            let got = self.io.try_io(Interest::READABLE, || {
                self.state.recv((&self.io).into(), &mut bufs, &mut meta)
            });
            // an error is about one packet that was sent before, if it is not WouldBlock
            let Ok(n) = got else { continue };
            turns += 1;
            for (m, b) in meta.iter().zip(&bufs).take(n) {
                let data = &b[..m.len];
                let stride = m.stride.max(1);
                if group.sockets() > 1 && data.chunks(stride).any(|d| foreign(d).is_some()) {
                    for d in data.chunks(stride) {
                        match foreign(d) {
                            Some(w) => group.pass(w, d, m),
                            None => self.packet(now, m, BytesMut::from(d)),
                        }
                    }
                    continue;
                }
                let mut data = BytesMut::from(data);
                while !data.is_empty() {
                    let d = data.split_to(stride.min(data.len()));
                    self.packet(now, m, d);
                }
            }
        };
        self.rbuf = rbuf;
        more
    }

    fn packet(&mut self, now: Instant, m: &RecvMeta, data: BytesMut) {
        let ecn = m.ecn.and_then(|e| quic::EcnCodepoint::from_bits(e as u8));
        self.sbuf.clear();
        let ev = self
            .ep
            .handle(now, m.addr, m.dst_ip, ecn, data, &mut self.sbuf);
        match ev {
            Some(DatagramEvent::ConnectionEvent(h, e)) => {
                if let Some(Some(l)) = self.conns.get_mut(h.0) {
                    l.q.handle_event(e);
                    self.wake(h.0);
                }
            }
            Some(DatagramEvent::NewConnection(i)) => self.accept(now, i),
            Some(DatagramEvent::Response(t)) => self.reply(t),
            None => {}
        }
    }

    /// Send an answer that belongs to no connection. If there is no room, the client asks
    /// again.
    fn reply(&self, t: quic::Transmit) {
        let _ = self.try_send(&t, &self.sbuf);
    }

    fn accept(&mut self, now: Instant, incoming: quic::Incoming) {
        let server = self.server.clone();
        let g = &server.current.load().global;
        let peer = incoming.remote_address();
        let ip = peer.ip().to_canonical();
        let per_ip = g.max_connections_per_ip;
        self.sbuf.clear();
        let full =
            g.max_connections > 0 && server.active.load(Ordering::Relaxed) >= g.max_connections;
        // The source of a UDP packet can be forged. Before one is counted against a client,
        // or when there is much to do, it has to answer from that address.
        if !full
            && !self.stopping
            && !incoming.remote_address_validated()
            && incoming.may_retry()
            && (per_ip > 0 || self.open > RETRY_FROM)
        {
            if let Ok(t) = self.ep.retry(incoming, &mut self.sbuf) {
                self.reply(t);
            }
            return;
        }
        if full || self.stopping || (per_ip > 0 && !server.per_ip.enter(ip, per_ip)) {
            metrics::CONNECTIONS_SHED.inc();
            let t = self.ep.refuse(incoming, &mut self.sbuf);
            return self.reply(t);
        }
        server.active.fetch_add(1, Ordering::Relaxed);
        metrics::CONNECTIONS_ACTIVE.inc();
        metrics::CONNECTIONS_TOTAL.inc();
        let slot = ConnSlot {
            server: server.clone(),
            per_ip: (per_ip > 0).then_some(ip),
            _open: server.conns.token(),
        };
        let local = incoming.local_ip().unwrap_or(self.key.ip());
        let (h, q) = match self.ep.accept(incoming, now, &mut self.sbuf, None) {
            Ok(x) => x,
            Err(e) => {
                metrics::TLS_HANDSHAKE_ERRORS.inc();
                if let Some(t) = e.response {
                    self.reply(t);
                }
                return;
            }
        };
        self.serial += 1;
        let env = Env {
            key: self.key,
            remote: SocketAddr::new(ip, peer.port()),
            idle: self.idle,
            local: SocketAddr::new(local.to_canonical(), self.key.port()),
            tx: self.tx.clone(),
            conn: h.0,
            serial: self.serial,
            server,
        };
        if self.conns.len() <= h.0 {
            self.conns.resize_with(h.0 + 1, || None);
        }
        self.conns[h.0] = Some(Box::new(Live {
            q,
            h3: Conn::new(env, now),
            slot: Some(slot),
            ready: false,
            timer: None,
        }));
        self.open += 1;
        self.wake(h.0);
    }

    fn time(&mut self, now: Instant) {
        while let Some(Reverse((at, i))) = self.timers.peek().copied()
            && at <= now
        {
            self.timers.pop();
            let Some(Some(l)) = self.conns.get_mut(i) else {
                continue;
            };
            if l.timer != Some(at) {
                continue;
            }
            l.timer = None;
            match l.q.poll_timeout() {
                Some(t) if t <= now => {
                    l.q.handle_timeout(now);
                    self.wake(i);
                }
                Some(t) => {
                    l.timer = Some(t);
                    self.timers.push(Reverse((t, i)));
                }
                None => {}
            }
        }
        if now >= self.tick {
            self.tick = now + TICK;
            let rt = self.server.current.load();
            if rt.global.idle_timeout != self.idle
                && let Ok(c) = quic_config(&rt.global)
            {
                self.idle = rt.global.idle_timeout;
                self.ep.set_server_config(Some(Arc::new(c)));
            }
            drop(rt);
            for i in 0..self.conns.len() {
                if let Some(l) = &mut self.conns[i] {
                    l.h3.tick(&mut l.q, now);
                    self.wake(i);
                }
            }
        }
    }

    fn try_send(&self, t: &quic::Transmit, buf: &[u8]) -> std::io::Result<()> {
        let t = quinn_udp::Transmit {
            destination: t.destination,
            ecn: t
                .ecn
                .and_then(|e| quinn_udp::EcnCodepoint::from_bits(e as u8)),
            contents: &buf[..t.size],
            segment_size: t.segment_size,
            src_ip: t.src_ip,
        };
        self.io.try_io(Interest::WRITABLE, || {
            self.state.send((&self.io).into(), &t)
        })
    }

    /// Give every connection that has something to do its turn. True if one has more.
    fn send(&mut self, cx: &mut Context, now: Instant) -> bool {
        let count = self.ready.len();
        for _ in 0..count {
            while let Some((t, buf)) = &self.stuck {
                match self.try_send(t, buf) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if self.io.poll_send_ready(cx).is_pending() {
                            return false;
                        }
                    }
                    _ => self.stuck = None,
                }
            }
            let Some(i) = self.ready.pop_front() else {
                break;
            };
            if self.serve(i, now) {
                self.wake(i);
            }
        }
        !self.ready.is_empty()
    }

    /// Run one connection and send its packets. True if it has more to send.
    fn serve(&mut self, i: usize, now: Instant) -> bool {
        let Some(mut l) = self.conns.get_mut(i).and_then(Option::take) else {
            return false;
        };
        l.ready = false;
        let mut drained = self.events(i, &mut l, now);
        l.h3.settle(&mut l.q, now);
        let mut more = false;
        for turn in 0.. {
            if self.stuck.is_some() || turn == SEND_TURNS {
                more = true;
                break;
            }
            let most = MAX_SEND / l.q.current_mtu() as usize;
            let most = self.state.max_gso_segments().min(most).max(1);
            self.sbuf.clear();
            let Some(t) = l.q.poll_transmit(now, most, &mut self.sbuf) else {
                break;
            };
            if let Err(e) = self.try_send(&t, &self.sbuf)
                && e.kind() == ErrorKind::WouldBlock
            {
                self.stuck = Some((t, self.sbuf.clone()));
            }
        }
        drained |= self.events(i, &mut l, now);
        if (l.h3.closed || drained) && l.slot.take().is_some() {
            self.open -= 1;
            if !l.h3.connected {
                metrics::TLS_HANDSHAKE_ERRORS.inc();
            }
        }
        if drained {
            return false;
        }
        if let Some(t) = l.q.poll_timeout()
            && l.timer.is_none_or(|old| t < old)
        {
            l.timer = Some(t);
            self.timers.push(Reverse((t, i)));
        }
        self.conns[i] = Some(l);
        more
    }

    /// Handle what the protocol reports. True once nothing is left of the connection.
    fn events(&mut self, i: usize, l: &mut Live, now: Instant) -> bool {
        let mut drained = false;
        loop {
            while let Some(e) = l.q.poll_endpoint_events() {
                drained |= e.is_drained();
                if let Some(e) = self.ep.handle_event(ConnectionHandle(i), e) {
                    l.q.handle_event(e);
                }
            }
            match l.q.poll() {
                Some(e) => l.h3.on_event(&mut l.q, now, e),
                None => return drained,
            }
        }
    }
}
