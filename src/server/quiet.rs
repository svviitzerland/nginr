//! Tells when an HTTP/2 connection that hyper serves has nothing left to live for. hyper
//! itself only asks whether the client still answers pings, so a client that opens downloads
//! and never reads them, or asks for nothing at all, would stay for as long as it likes.
//! For HTTP/1.1 it tells whether a request is running.

use crate::http::{Body, BoxError, Resp};
use crate::proxy::watch::now_ms;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

pub struct Quiet {
    /// HTTP/1.1 has limits of its own.
    h1: AtomicBool,
    /// The last HTTP/1.1 request came with a body.
    body: AtomicBool,
    /// The connection is a tunnel now.
    tunnel: AtomicBool,
    /// Requests so far.
    count: AtomicUsize,
    /// Requests whose answer is not complete.
    open: AtomicUsize,
    /// Answers with something to send that the client gives no room for.
    stuck: AtomicUsize,
    /// When something last happened.
    moved: AtomicU64,
}

impl Quiet {
    pub fn new() -> Arc<Quiet> {
        Arc::new(Quiet {
            h1: AtomicBool::new(false),
            body: AtomicBool::new(false),
            tunnel: AtomicBool::new(false),
            count: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
            stuck: AtomicUsize::new(0),
            moved: AtomicU64::new(now_ms()),
        })
    }

    pub fn is_h1(&self, body: bool) {
        self.h1.store(true, Relaxed);
        self.body.store(body, Relaxed);
    }

    /// Whether some of a request may still be on its way when its answer is out.
    pub fn had_body(&self) -> bool {
        self.body.load(Relaxed) && !self.tunnel.load(Relaxed)
    }

    fn touch(&self) {
        if !self.h1.load(Relaxed) {
            self.moved.store(now_ms(), Relaxed);
        }
    }

    /// How many requests there were, once all of them are answered. None while one is not.
    pub fn between(&self) -> Option<usize> {
        let busy = self.tunnel.load(Relaxed) || self.open.load(Relaxed) > 0;
        (!busy).then(|| self.count.load(Relaxed))
    }

    /// A request came in.
    pub fn open(self: &Arc<Self>) -> Open {
        self.count.fetch_add(1, Relaxed);
        self.open.fetch_add(1, Relaxed);
        self.touch();
        Open(self.clone())
    }

    /// Returns once nothing has happened for `limit` and the client is the reason.
    pub async fn wait(&self, limit: impl Fn() -> Duration) {
        loop {
            let ms = limit().as_millis() as u64;
            let since = now_ms().saturating_sub(self.moved.load(Relaxed));
            // one that the client does not read says nothing about the others
            let ours = self.open.load(Relaxed) > self.stuck.load(Relaxed);
            if self.h1.load(Relaxed) {
                return std::future::pending().await;
            }
            if !ours && since >= ms {
                return;
            }
            // an answer that waits for its app may get stuck only later
            let left = if ours { ms } else { ms - since };
            tokio::time::sleep(Duration::from_millis(left.clamp(10, 10_000))).await;
        }
    }
}

/// One request, until its answer is complete or given up.
pub struct Open(Arc<Quiet>);

impl Open {
    pub fn is_tunnel(&self) {
        self.0.tunnel.store(true, Relaxed);
    }

    pub fn watch(self, r: Resp) -> Resp {
        // hyper asks a body for data only when the client has room for it
        self.0.stuck.fetch_add(1, Relaxed);
        r.map(|body| {
            let b = Watched {
                body,
                rest: Bytes::new(),
                open: self,
                stuck: true,
            };
            b.boxed_unsync()
        })
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Relaxed);
        self.0.touch();
    }
}

/// The most of an answer that is handed on at once. hyper forgets an answer when it has the
/// last of it, however long the client takes to read that.
const PIECE: usize = 64 * 1024;

struct Watched {
    body: Body,
    rest: Bytes,
    open: Open,
    stuck: bool,
}

impl Watched {
    fn turn(&mut self, stuck: bool) {
        if self.stuck != stuck {
            self.stuck = stuck;
            match stuck {
                true => self.open.0.stuck.fetch_add(1, Relaxed),
                false => self.open.0.stuck.fetch_sub(1, Relaxed),
            };
        }
    }
}

impl http_body::Body for Watched {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = match self.rest.is_empty() {
            true => Pin::new(&mut self.body).poll_frame(cx),
            false => Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut self.rest))))),
        };
        let r = r.map_ok(|f| match f.into_data() {
            Ok(mut b) if b.len() > PIECE && !self.open.0.h1.load(Relaxed) => {
                self.rest = b.split_off(PIECE);
                Frame::data(b)
            }
            Ok(b) => Frame::data(b),
            Err(f) => f,
        });
        self.open.0.touch();
        // with data in hand it is the client's turn, without it is the app's
        self.turn(r.is_ready());
        r
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let (mut h, more) = (self.body.size_hint(), self.rest.len() as u64);
        if let Some(most) = h.upper() {
            h.set_upper(most + more);
        }
        h.set_lower(h.lower() + more);
        h
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.turn(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body::Body as _;

    #[tokio::test]
    async fn a_large_answer_goes_on_in_pieces() {
        let q = Quiet::new();
        let all = Bytes::from((0..200_000u32).map(|i| i as u8).collect::<Vec<_>>());
        let r = hyper::Response::new(crate::http::full_body(all.clone()));
        let mut b = q.open().watch(r).into_body();
        let mut got = Vec::new();
        while !b.is_end_stream() {
            assert_eq!(b.size_hint().exact(), Some((all.len() - got.len()) as u64));
            assert!(q.between().is_none());
            let f = b.frame().await.unwrap().unwrap().into_data().unwrap();
            assert!(f.len() <= PIECE);
            got.extend_from_slice(&f);
        }
        assert!(got == all);
        drop(b);
        assert!(q.between().is_some());
    }
}
