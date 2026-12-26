//! Per-worker HTTP/1.1 upstream connection pool for plain `http://` backends.
//!
//! Like Pingora, the proxy owns its connections instead of going through a generic client:
//! no shared pool lock, no absolute-URI rebuild per request and no hash of a client config.
//! Each worker thread keeps idle connections in its own list (nginx `keepalive` is per
//! worker too), so checkout and checkin never touch memory another core writes.

use super::transport::Sock;
use super::upstream::UNIX;
use super::watch::{Mark, WatchIo};
use crate::http::Body;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::{Duration, Instant};

type Sender = SendRequest<Body>;
/// An unused connection, since when, and for how long at most.
type Idle = (Sender, Mark, Instant, Duration);

thread_local! {
    static IDLE: RefCell<HashMap<Box<str>, Vec<Idle>, ahash::RandomState>> = RefCell::new(HashMap::default());
    static SWEEPING: Cell<bool> = const { Cell::new(false) };
}

/// How often a worker closes connections that nobody will use again.
const SWEEP: Duration = Duration::from_secs(5);

/// How long an idle connection may be used. An upstream that announces its own idle timeout
/// closes at that moment, and a request sent then is lost: stop a second early.
pub fn usable_for(idle_timeout: Duration, announced: Option<Duration>) -> Duration {
    announced.map_or(idle_timeout, |k| {
        idle_timeout.min(k.saturating_sub(Duration::from_secs(1)))
    })
}

/// Look after the idle connections of this worker, both here and in the fast lane, for as
/// long as there are any. The next request takes the one used last, so without this the
/// others stay open after a burst, and all of them once an upstream is gone.
pub fn keep_swept() {
    if SWEEPING.replace(true) {
        return;
    }
    tokio::spawn(async {
        loop {
            tokio::time::sleep(SWEEP).await;
            let now = Instant::now();
            let here = IDLE.with(|m| {
                let mut m = m.borrow_mut();
                m.retain(|_, list| {
                    list.retain(|(s, _, t, keep)| !s.is_closed() && now.duration_since(*t) < *keep);
                    !list.is_empty()
                });
                m.is_empty()
            });
            if super::fast::sweep(now) && here {
                SWEEPING.set(false);
                return;
            }
        }
    });
}

pub enum PoolError {
    Connect(String),
    Timeout,
    Upstream(hyper::Error),
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolError::Connect(e) => write!(f, "connect: {e}"),
            PoolError::Timeout => f.write_str("dial timeout"),
            PoolError::Upstream(e) => write!(f, "{e}"),
        }
    }
}

/// An idle connection that is still open, or None.
fn take_idle(hostport: &str, idle_timeout: Duration) -> Option<(Sender, Mark)> {
    IDLE.with(|m| {
        let mut m = m.borrow_mut();
        let list = m.get_mut(hostport)?;
        let now = Instant::now();
        while let Some((s, m, t, keep)) = list.pop() {
            // the pool is shared, and whoever put it there may have had a longer limit
            if !s.is_closed() && now.duration_since(t) < keep.min(idle_timeout) {
                return Some((s, m));
            }
        }
        None
    })
}

pub fn put_idle(hostport: &str, s: Sender, mark: Mark, max_idle: usize, keep: Duration) {
    if s.is_closed() || max_idle == 0 || keep.is_zero() {
        return;
    }
    keep_swept();
    let idle = (s, mark, Instant::now(), keep);
    IDLE.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(list) = m.get_mut(hostport) {
            if list.len() < max_idle {
                list.push(idle);
            }
            return;
        }
        m.insert(hostport.into(), vec![idle]);
    });
}

async fn connect(hostport: &str, dial_timeout: Duration) -> Result<(Sender, Mark), PoolError> {
    let dial = async {
        if let Some(path) = hostport.strip_prefix(UNIX) {
            let s = tokio::net::UnixStream::connect(path).await;
            let s = s.inspect_err(super::dial::note)?;
            return Ok(Sock::Unix(TokioIo::new(s)));
        }
        if let Some(name) = hostport.strip_prefix(super::home::PREFIX) {
            return super::home::sock(name, super::home::Kind::Tcp, dial_timeout).await;
        }
        let s = super::dial::tcp(hostport, dial_timeout).await?;
        Ok::<_, std::io::Error>(Sock::Tcp(TokioIo::new(s)))
    };
    let stream = match tokio::time::timeout(dial_timeout, dial).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(PoolError::Connect(e.to_string())),
        Err(_) => return Err(PoolError::Timeout),
    };
    let io = WatchIo::new(stream);
    let mark = io.mark();
    let (sender, conn) = http1::Builder::new()
        .preserve_header_case(false)
        .max_buf_size(256 * 1024)
        .handshake(io)
        .await
        .map_err(|e| PoolError::Connect(e.to_string()))?;
    // runs on the current worker, next to the requests that use it
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, mark))
}

/// The connection a request is on, for whoever waits for its answer: None while one is
/// still being set up.
pub type InUse = parking_lot::Mutex<Option<Mark>>;

/// Send a request, reusing an idle connection when there is one. A request that never left
/// because the idle connection had just closed is resent once on a fresh connection. So is
/// one that left and got no answer, when it is `idempotent` and has no body.
pub async fn send(
    hostport: &str,
    req: http::Request<Body>,
    dial_timeout: Duration,
    idle_timeout: Duration,
    idempotent: bool,
    in_use: &InUse,
) -> Result<(http::Response<hyper::body::Incoming>, Sender, Mark), PoolError> {
    let mut req = req;
    if let Some((mut s, mark)) = take_idle(hostport, idle_timeout)
        // it is idle, so this is a formality: never wait on it for long
        && (s.is_ready()
            || matches!(
                tokio::time::timeout(Duration::from_millis(250), s.ready()).await,
                Ok(Ok(()))
            ))
    {
        *in_use.lock() = Some(mark.clone());
        let again = (idempotent && hyper::body::Body::is_end_stream(req.body())).then(|| {
            let (method, uri) = (req.method().clone(), req.uri().clone());
            (method, uri, req.version(), req.headers().clone())
        });
        match s.try_send_request(req).await {
            Ok(resp) => return Ok((resp, s, mark)),
            Err(mut e) => match e.take_message() {
                Some(back) => req = back,
                None => {
                    let e = e.into_error();
                    match again {
                        // the upstream closed it at the very moment we used it
                        Some((method, uri, version, headers)) if !e.is_parse() => {
                            req = http::Request::new(crate::http::empty_body());
                            *req.method_mut() = method;
                            *req.uri_mut() = uri;
                            *req.version_mut() = version;
                            *req.headers_mut() = headers;
                        }
                        _ => return Err(PoolError::Upstream(e)),
                    }
                }
            },
        }
        *in_use.lock() = None;
    }
    let (mut s, mark) = connect(hostport, dial_timeout).await?;
    *in_use.lock() = Some(mark.clone());
    s.ready()
        .await
        .map_err(|e| PoolError::Connect(e.to_string()))?;
    match s.send_request(req).await {
        Ok(resp) => Ok((resp, s, mark)),
        Err(e) => Err(PoolError::Upstream(e)),
    }
}
