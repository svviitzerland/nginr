//! HTTP/2 connections to upstreams that are told another name than the address they are
//! reached at. The general client takes both from the same URL, so an app would believe that
//! its site is called `127.0.0.1:3000`. Here the address is dialed and `:authority` says what
//! `Host` said. Each worker has one connection per upstream, which all its requests share.

use super::transport::{self, TransportCfg};
use crate::http::Body;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::client::legacy::connect::Connection;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tower_service::Service;

type Sender = SendRequest<Body>;
type Key = (TransportCfg, String);

#[derive(Default)]
struct Slot {
    /// Held while a connection is set up, so that the others wait for the same one.
    dial: tokio::sync::Mutex<Option<(Instant, String)>>,
    /// The connection, and when it was last used.
    live: parking_lot::Mutex<Option<(Sender, Instant)>>,
}

thread_local! {
    static SLOTS: RefCell<HashMap<Key, Arc<Slot>>> = RefCell::new(HashMap::new());
}

pub enum Error {
    Connect(String),
    Upstream(hyper::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Connect(e) => write!(f, "connect: {e}"),
            Error::Upstream(e) => write!(f, "{e:?}"),
        }
    }
}

impl Slot {
    fn open(&self) -> Option<Sender> {
        let mut live = self.live.lock();
        let (s, used) = live.as_mut().filter(|(s, _)| !s.is_closed())?;
        *used = Instant::now();
        Some(s.clone())
    }

    async fn sender(self: &Arc<Slot>, to: &http::Uri, cfg: &TransportCfg) -> Result<Sender, Error> {
        if let Some(s) = self.open() {
            return Ok(s);
        }
        let came = Instant::now();
        let mut dial = self.dial.lock().await;
        if let Some(s) = self.open() {
            return Ok(s);
        }
        // whoever waited for a dial that failed need not wait for another one
        if let Some((at, e)) = &*dial
            && *at > came
        {
            return Err(Error::Connect(e.clone()));
        }
        match connect(to, cfg).await {
            Ok(s) => {
                *self.live.lock() = Some((s.clone(), Instant::now()));
                self.close_when_idle(cfg.idle_timeout);
                Ok(s)
            }
            Err(e) => {
                *dial = Some((Instant::now(), e.clone()));
                Err(Error::Connect(e))
            }
        }
    }

    /// Let go of the connection when no request has begun on it for `idle`. Those that are
    /// still running keep it until they are done.
    fn close_when_idle(self: &Arc<Slot>, idle: Duration) {
        let slot = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut wait = idle;
            loop {
                tokio::time::sleep(wait.max(Duration::from_millis(100))).await;
                let Some(slot) = slot.upgrade() else { return };
                let mut live = slot.live.lock();
                match live
                    .as_ref()
                    .map(|(s, used)| (s.is_closed(), used.elapsed()))
                {
                    Some((false, unused)) if unused < idle => wait = idle - unused,
                    _ => {
                        *live = None;
                        return;
                    }
                }
            }
        });
    }
}

async fn connect(to: &http::Uri, cfg: &TransportCfg) -> Result<Sender, String> {
    let mut c = transport::connector(cfg);
    let ready = std::future::poll_fn(|cx| c.poll_ready(cx)).await;
    ready.map_err(|e| e.to_string())?;
    let io = c.call(to.clone()).await.map_err(|e| e.to_string())?;
    if !cfg.h2c && !io.connected().is_negotiated_h2() {
        return Err("the app does not speak HTTP/2".into());
    }
    let (sender, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_while_idle(false)
        .handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

/// The address the request is for, and the request as the app is to see it.
fn named(mut req: http::Request<Body>) -> (http::Uri, http::Request<Body>) {
    let to = req.uri().clone();
    let host = req.headers_mut().remove(http::header::HOST);
    let name = host.and_then(|h| http::uri::Authority::try_from(h.as_bytes()).ok());
    if let Some(name) = name {
        let mut p = to.clone().into_parts();
        p.authority = Some(name);
        if let Ok(uri) = http::Uri::from_parts(p) {
            *req.uri_mut() = uri;
        }
    }
    *req.version_mut() = http::Version::HTTP_2;
    (to, req)
}

/// Send a request, with `Host` as its `:authority`. `dialed` is set once there is a
/// connection.
pub async fn send(
    req: http::Request<Body>,
    cfg: &TransportCfg,
    dialed: &AtomicBool,
) -> Result<http::Response<hyper::body::Incoming>, Error> {
    let (to, mut req) = named(req);
    let slot = match cfg.max_idle_per_host {
        // a connection of its own
        0 => Arc::new(Slot::default()),
        _ => SLOTS.with(|m| {
            let key = (
                cfg.clone(),
                format!("{:?}{:?}", to.scheme(), to.authority()),
            );
            m.borrow_mut().entry(key).or_default().clone()
        }),
    };
    let mut again = true;
    loop {
        let mut s = slot.sender(&to, cfg).await?;
        dialed.store(true, Ordering::Relaxed);
        match s.try_send_request(req).await {
            Ok(r) => return Ok(r),
            Err(mut e) => match e.take_message() {
                // it closed before the request was on it
                Some(back) if again => {
                    again = false;
                    req = back;
                    dialed.store(false, Ordering::Relaxed);
                    *slot.live.lock() = None;
                }
                _ => return Err(Error::Upstream(e.into_error())),
            },
        }
    }
}
