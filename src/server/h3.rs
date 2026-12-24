//! HTTP/3: QUIC on the UDP port next to every HTTPS listener (`protocols h1 h2 h3`).
//!
//! One endpoint reads the socket, and hands each connection to a worker. Requests go
//! through the same pipeline as those of HTTP/1 and HTTP/2.

use super::{ConnSlot, Server, handler, workers};
use crate::config::build::GlobalOptions;
use crate::http::{BoxError, Resp};
use crate::metrics;
use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::server::RequestStream;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// How long the QUIC and TLS handshake may take.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a client has to read the last answer before the connection is closed.
const LAST_READ: Duration = Duration::from_secs(1);
/// Request headers larger than this in total are refused.
const MAX_FIELDS: u64 = 64 * 1024;
/// With this many open connections, a client first proves that its address is its own.
const RETRY_FROM: usize = 1024;
/// A write that moves less than this within the write timeout has stalled.
const PIECE: usize = 16 * 1024;

type Send_ = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type Recv = RequestStream<h3_quinn::RecvStream, Bytes>;

pub fn bind(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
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
    match s.bind(&addr.into()) {
        Ok(()) => Ok(s.into()),
        // host without IPv6
        Err(e)
            if addr.is_ipv6()
                && addr.ip().is_unspecified()
                && e.kind() == std::io::ErrorKind::AddrNotAvailable =>
        {
            bind(SocketAddr::new(
                std::net::Ipv4Addr::UNSPECIFIED.into(),
                addr.port(),
            ))
        }
        Err(e) => Err(std::io::Error::new(
            e.kind(),
            format!("binding {addr} (UDP, for HTTP/3): {e}"),
        )),
    }
}

fn quic_config(g: &GlobalOptions) -> Result<quinn::ServerConfig, String> {
    let tls = crate::tls::quic_config();
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(128u32.into())
        .max_concurrent_uni_streams(8u32.into())
        // what one client may have us hold in memory
        .stream_receive_window((256u32 << 10).into())
        .receive_window((2u32 << 20).into())
        .send_window(2 << 20)
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(quinn::IdleTimeout::try_from(g.idle_timeout).ok());
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(tls));
    c.transport_config(Arc::new(t));
    Ok(c)
}

/// Serve `sock` until `cancel`, or until the server shuts down.
pub async fn serve(
    server: Arc<Server>,
    key: SocketAddr,
    sock: std::net::UdpSocket,
    cancel: CancellationToken,
) {
    let made = quic_config(&server.current.load().global).and_then(|c| {
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(c),
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| e.to_string())
    });
    let ep = match made {
        Ok(e) => e,
        Err(e) => return tracing::error!(addr = %key, "HTTP/3: {e}"),
    };
    let mut turn = 0usize;
    loop {
        let incoming = tokio::select! {
            i = ep.accept() => match i { Some(i) => i, None => return },
            _ = cancel.cancelled() => break,
            _ = server.shutdown.cancelled() => break,
        };
        let g = &server.current.load().global;
        let ip = incoming.remote_address().ip().to_canonical();
        let per_ip = g.max_connections_per_ip;
        let active = server.active.load(Ordering::Relaxed);
        if g.max_connections > 0 && active >= g.max_connections {
            metrics::CONNECTIONS_SHED.inc();
            incoming.refuse();
            continue;
        }
        // The source of a UDP packet can be forged. Before one is counted against a client,
        // or when there is much to do, it has to answer from that address.
        if !incoming.remote_address_validated()
            && incoming.may_retry()
            && (per_ip > 0 || ep.open_connections() > RETRY_FROM)
        {
            let _ = incoming.retry();
            continue;
        }
        if per_ip > 0 && !server.per_ip.enter(ip, per_ip) {
            metrics::CONNECTIONS_SHED.inc();
            incoming.refuse();
            continue;
        }
        server.active.fetch_add(1, Ordering::Relaxed);
        metrics::CONNECTIONS_ACTIVE.inc();
        metrics::CONNECTIONS_TOTAL.inc();
        let slot = ConnSlot {
            server: server.clone(),
            per_ip: (per_ip > 0).then_some(ip),
            _open: server.conns.token(),
        };
        turn = turn.wrapping_add(1);
        let all = workers::handles();
        all[turn % all.len()].spawn(connection(incoming, key, slot, cancel.clone()));
    }
    // no new connections, and the ones that are open finish first
    ep.set_server_config(None);
    ep.wait_idle().await;
}

async fn connection(
    incoming: quinn::Incoming,
    key: SocketAddr,
    slot: ConnSlot,
    cancel: CancellationToken,
) {
    let me = slot.server.clone();
    let peer = incoming.remote_address();
    let remote = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let local = SocketAddr::new(
        incoming.local_ip().unwrap_or(key.ip()).to_canonical(),
        key.port(),
    );
    let conn = match tokio::time::timeout(HANDSHAKE, incoming).await {
        Ok(Ok(c)) => c,
        r => {
            metrics::TLS_HANDSHAKE_ERRORS.inc();
            if let Ok(Err(e)) = r {
                tracing::debug!(%remote, "QUIC handshake failed: {e}");
            }
            return;
        }
    };
    let quic = conn.clone();
    let mut b = h3::server::builder();
    b.max_field_section_size(MAX_FIELDS);
    let built = b.build::<_, Bytes>(h3_quinn::Connection::new(conn));
    let Ok(Ok(mut h3)) = tokio::time::timeout(HANDSHAKE, built).await else {
        return;
    };
    let mut requests = tokio::task::JoinSet::new();
    let mut leaving = false;
    loop {
        if leaving && requests.is_empty() {
            break;
        }
        let next = tokio::select! {
            r = h3.accept() => r,
            // finished requests are cleaned up as they end
            Some(_) = requests.join_next(), if !requests.is_empty() => continue,
            _ = cancel.cancelled(), if !leaving => {
                leaving = true;
                let _ = h3.shutdown(0).await;
                continue;
            }
            _ = me.shutdown.cancelled(), if !leaving => {
                leaving = true;
                let _ = h3.shutdown(0).await;
                continue;
            }
        };
        let Ok(Some(resolver)) = next else { break };
        let me = me.clone();
        requests.spawn(async move {
            let limit = me.current.load().global.read_header_timeout;
            if let Ok(Ok((req, stream))) =
                tokio::time::timeout(limit, resolver.resolve_request()).await
            {
                request(&me, key, remote, local, req, stream).await;
            }
        });
    }
    if quic.close_reason().is_none() {
        let grace = me.current.load().global.grace_period;
        let _ = tokio::time::timeout(grace, async {
            while requests.join_next().await.is_some() {}
            // closing throws away what the client has not read yet
            let _ = tokio::time::timeout(LAST_READ, quic.closed()).await;
        })
        .await;
        quic.close((Code::H3_NO_ERROR.value() as u32).into(), b"");
    }
    // a client that is gone needs no answers: what is left ends with the set
}

async fn request(
    me: &Arc<Server>,
    key: SocketAddr,
    remote: SocketAddr,
    local: SocketAddr,
    req: Request<()>,
    stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) {
    let (mut tx, rx) = stream.split();
    let head = req.method() == Method::HEAD;
    let resp = match well_formed(&req) {
        Err(()) => crate::http::error_response(StatusCode::BAD_REQUEST),
        Ok(len) => {
            let body = Incoming::new(rx, len, req.method()).await;
            let (mut parts, ()) = req.into_parts();
            parts.version = Version::HTTP_3;
            let req = Request::from_parts(parts, body);
            match handler::handle(req, me.local_runtime(), key, remote, local, true).await {
                Ok(r) => r,
                Err(_) => return tx.stop_stream(Code::H3_REQUEST_REJECTED),
            }
        }
    };
    let stall = me.current.load().global.write_timeout;
    if answer(&mut tx, resp, head, stall).await.is_err() {
        tx.stop_stream(Code::H3_INTERNAL_ERROR);
    }
}

/// What RFC 9114 section 4.2 and 4.1.2 call malformed, as far as the h3 crate lets it
/// through. It matters most for requests that go on to an HTTP/1 upstream. Returns the
/// announced length of the body.
fn well_formed(req: &Request<()>) -> Result<Option<u64>, ()> {
    let h = req.headers();
    let hop = ["keep-alive", "proxy-connection"];
    if [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ]
    .iter()
    .any(|n| h.contains_key(n))
        || hop.iter().any(|n| h.contains_key(*n))
        || h.get(header::TE).is_some_and(|v| v != "trailers")
        || req.method() == Method::CONNECT
    {
        return Err(());
    }
    if let (Some(a), Some(host)) = (req.uri().authority(), h.get(header::HOST))
        && !host.as_bytes().eq_ignore_ascii_case(a.as_str().as_bytes())
    {
        return Err(());
    }
    let mut all = h.get_all(header::CONTENT_LENGTH).iter();
    let Some(v) = all.next() else {
        return Ok(None);
    };
    let s = v.to_str().map_err(|_| ())?;
    if all.next().is_some() || s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    s.parse().map(Some).map_err(|_| ())
}

/// A request body, held to the length it was announced with.
struct Incoming {
    rx: Recv,
    first: Option<Bytes>,
    left: Option<u64>,
    data_done: bool,
    done: bool,
}

impl Incoming {
    async fn new(rx: Recv, len: Option<u64>, method: &Method) -> Incoming {
        let mut b = Incoming {
            rx,
            first: None,
            left: len,
            data_done: false,
            done: len == Some(0),
        };
        if len.is_none() {
            // Whether there is a body shows only when the stream ends or goes on. A request
            // without one ends in the packet that carries it, or right after.
            let wait = match *method {
                Method::GET | Method::HEAD | Method::OPTIONS | Method::DELETE => 100,
                _ => 0,
            };
            let peek = std::future::poll_fn(|cx| b.poll_data(cx));
            match tokio::time::timeout(Duration::from_millis(wait), peek).await {
                Ok(Ok(Some(d))) => b.first = Some(d),
                Ok(Ok(None)) => b.done = true,
                // an error comes up again when the body is read
                _ => {}
            }
        }
        b
    }

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, BoxError>> {
        self.rx.poll_recv_data(cx).map(|r| match r {
            Ok(Some(mut d)) => {
                let d = d.copy_to_bytes(d.remaining());
                if let Some(left) = &mut self.left {
                    *left = left
                        .checked_sub(d.len() as u64)
                        .ok_or("the body is longer than its content-length")?;
                }
                Ok(Some(d))
            }
            Ok(None) if self.left.is_some_and(|l| l > 0) => {
                Err("the body is shorter than its content-length".into())
            }
            Ok(None) => Ok(None),
            Err(e) => Err(Box::new(e) as BoxError),
        })
    }
}

impl Body for Incoming {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let me = &mut *self;
        if let Some(d) = me.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if me.done {
            return Poll::Ready(None);
        }
        if !me.data_done {
            match me.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(d))) => return Poll::Ready(Some(Ok(Frame::data(d)))),
                Poll::Ready(Ok(None)) => me.data_done = true,
                Poll::Ready(Err(e)) => {
                    me.done = true;
                    return Poll::Ready(Some(Err(e)));
                }
            }
        }
        me.rx.poll_recv_trailers(cx).map(|r| {
            me.done = true;
            match r {
                Ok(t) => t.map(|t| Ok(Frame::trailers(t))),
                Err(e) => Some(Err(Box::new(e) as BoxError)),
            }
        })
    }
    fn is_end_stream(&self) -> bool {
        self.done && self.first.is_none()
    }
    fn size_hint(&self) -> SizeHint {
        let first = self.first.as_ref().map_or(0, |f| f.len() as u64);
        match self.left {
            Some(l) => SizeHint::with_exact(l + first),
            None if self.done => SizeHint::with_exact(first),
            None => SizeHint::default(),
        }
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if !self.done {
            // the answer did not need the rest of it
            self.rx.stop_sending(Code::H3_NO_ERROR);
        }
    }
}

/// The fields hyper takes care of for the other versions.
fn finish_head(h: &mut HeaderMap, status: StatusCode, len: Option<u64>) {
    for n in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        h.remove(n);
    }
    h.remove("keep-alive");
    h.remove("proxy-connection");
    if !h.contains_key(header::DATE)
        && let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(std::time::SystemTime::now()))
    {
        h.insert(header::DATE, v);
    }
    let bodiless = status.is_informational()
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    if let Some(n) = len
        && !bodiless
        && !h.contains_key(header::CONTENT_LENGTH)
    {
        h.insert(header::CONTENT_LENGTH, n.into());
    }
}

async fn answer(
    tx: &mut Send_,
    resp: Resp,
    head: bool,
    stall: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (mut parts, mut body) = resp.into_parts();
    let len = (!head).then(|| body.size_hint().exact()).flatten();
    finish_head(&mut parts.headers, parts.status, len);
    let mut r = http::Response::new(());
    *r.status_mut() = parts.status;
    *r.headers_mut() = parts.headers;
    tokio::time::timeout(stall, tx.send_response(r)).await??;
    if !head {
        while let Some(f) = body.frame().await {
            match f?.into_data() {
                Ok(mut d) => {
                    while !d.is_empty() {
                        let piece = d.split_to(d.len().min(PIECE));
                        tokio::time::timeout(stall, tx.send_data(piece)).await??;
                    }
                }
                Err(f) => {
                    if let Ok(t) = f.into_trailers() {
                        tokio::time::timeout(stall, tx.send_trailers(t)).await??;
                    }
                }
            }
        }
    }
    tokio::time::timeout(stall, tx.finish()).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(f: &[(&str, &str)]) -> Request<()> {
        let mut r = Request::builder().method("POST").uri("https://a.test/");
        for (n, v) in f {
            r = r.header(*n, *v);
        }
        r.body(()).unwrap()
    }

    #[test]
    fn malformed_requests() {
        assert_eq!(well_formed(&req(&[])), Ok(None));
        assert_eq!(well_formed(&req(&[("content-length", "7")])), Ok(Some(7)));
        assert!(well_formed(&req(&[("te", "trailers"), ("host", "A.test")])).is_ok());
        for bad in [
            &[("content-length", "7"), ("content-length", "7")][..],
            &[("content-length", "+7")],
            &[("content-length", "")],
            &[("content-length", "99999999999999999999999")],
            &[("transfer-encoding", "chunked")],
            &[("connection", "close")],
            &[("upgrade", "websocket")],
            &[("te", "gzip")],
            &[("host", "b.test")],
        ] {
            assert!(well_formed(&req(bad)).is_err(), "{bad:?}");
        }
    }
}
