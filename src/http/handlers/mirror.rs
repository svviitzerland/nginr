//! `mirror`: a copy of each request goes to a second app, to try it with real traffic. Its
//! answer is thrown away, and it never holds up the first one.
//!
//! ```text
//! mirror app-new:80 {
//!     percent 10
//! }
//! ```
//!
//! Everything else in the block is an option of `reverse_proxy`.

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};
use crate::proxy::ReverseProxy;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{BodyExt, StreamBody};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

/// Copies under way at once. The second app may be slow, and then copies are left out.
const MOST: usize = 1000;
/// Parts of a body that wait for the second app. If there are more, its copy ends there.
const WAITING: usize = 64;
/// Bytes of one copy that wait, and of all copies of one `mirror`.
const WAITING_BYTES: usize = 1 << 20;
const ALL_BYTES: usize = 64 << 20;
/// How long one copy may take.
const LONGEST: Duration = Duration::from_secs(60);

pub struct Mirror {
    to: Arc<ReverseProxy>,
    /// Of a million.
    share: u32,
    open: Arc<AtomicUsize>,
    waiting: Arc<AtomicUsize>,
}

type Part = Result<Frame<Bytes>, crate::http::BoxError>;

/// A part that waits, and counts until it is taken or thrown away.
struct Waits {
    part: Bytes,
    counts: [Arc<AtomicUsize>; 2],
}

impl Drop for Waits {
    fn drop(&mut self) {
        for c in &self.counts {
            c.fetch_sub(self.part.len(), Relaxed);
        }
    }
}

/// The body of the client, which leaves a copy of each part on its way.
struct Tee {
    inner: crate::http::Body,
    copy: Option<mpsc::Sender<Waits>>,
    /// Bytes that wait, of this copy and of all.
    waiting: [Arc<AtomicUsize>; 2],
    /// Set when the copy has everything. Otherwise its end is an error.
    whole: Arc<AtomicBool>,
}

impl Tee {
    /// Whether the copy could take this part.
    fn give(&self, to: &mpsc::Sender<Waits>, part: &Bytes) -> bool {
        for c in &self.waiting {
            c.fetch_add(part.len(), Relaxed);
        }
        let one = Waits {
            part: part.clone(),
            counts: self.waiting.clone(),
        };
        self.waiting[0].load(Relaxed) <= WAITING_BYTES
            && self.waiting[1].load(Relaxed) <= ALL_BYTES
            && to.try_send(one).is_ok()
    }

    fn end(&mut self) {
        if self.copy.is_some() {
            self.whole.store(true, Release);
            self.copy = None;
        }
    }
}

impl HttpBody for Tee {
    type Data = Bytes;
    type Error = crate::http::BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Part>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        match &r {
            Poll::Ready(Some(Ok(f))) => {
                if let (Some(d), Some(to)) = (f.data_ref(), &self.copy)
                    && !self.give(to, d)
                {
                    self.copy = None;
                }
            }
            Poll::Ready(Some(Err(_))) => self.copy = None,
            Poll::Ready(None) => self.end(),
            Poll::Pending => {}
        }
        // nobody asks for more after the last part of a body with a length
        if r.is_ready() && self.inner.is_end_stream() {
            self.end();
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Mirror {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Mirror, String> {
        let mut share = 1_000_000;
        let mut rest = Vec::new();
        for c in n.children() {
            match c.name.as_str() {
                "percent" => {
                    let p: f64 = c.number()?;
                    if !(0.0..=100.0).contains(&p) {
                        return Err(format!("{}: percent is from 0 to 100", c.loc()));
                    }
                    share = (p * 10_000.0).round() as u32;
                }
                _ => rest.push(c.clone()),
            }
        }
        let mut p = n.clone();
        p.block = Some(rest);
        Ok(Mirror {
            to: Arc::new(ReverseProxy::build(&p, b)?),
            share,
            open: Arc::default(),
            waiting: Arc::default(),
        })
    }

    /// The request as it goes on, and its copy. None if there is none.
    fn copy(&self, req: Req) -> (Req, Option<Req>) {
        let upgrade = req.headers().contains_key(http::header::UPGRADE)
            || *req.method() == http::Method::CONNECT;
        if upgrade || fastrand::u32(..1_000_000) >= self.share {
            return (req, None);
        }
        if self.open.load(Relaxed) >= MOST {
            return (req, None);
        }
        let mut copy = crate::http::handlers::headers::snapshot(&req);
        if req.body().is_end_stream() {
            return (req, Some(copy));
        }
        let (tx, rx) = mpsc::channel::<Waits>(WAITING);
        let (parts, inner) = req.into_parts();
        let whole = Arc::new(AtomicBool::new(false));
        let parts_of = futures_util::stream::unfold(Some((rx, whole.clone())), |s| async {
            let (mut rx, whole) = s?;
            match rx.recv().await {
                Some(one) => Some((Ok(Frame::data(one.part.clone())), Some((rx, whole)))),
                None if whole.load(Acquire) => None,
                // half a request must not look like a whole one
                None => Some((Err("the copy is not complete".into()), None)),
            }
        });
        *copy.body_mut() = StreamBody::new(parts_of).boxed_unsync();
        let tee = Tee {
            inner,
            copy: Some(tx),
            waiting: [Arc::default(), self.waiting.clone()],
            whole,
        };
        let req = http::Request::from_parts(parts, tee.boxed_unsync());
        (req, Some(copy))
    }
}

struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Handler for Mirror {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let (req, copy) = self.copy(req);
        if let Some(copy) = copy {
            self.open.fetch_add(1, Relaxed);
            let place = Place(self.open.clone());
            let to = self.to.clone();
            let mut own = Ctx::new(ctx.remote, ctx.local, ctx.tls, ctx.original_uri.clone());
            own.client = ctx.client;
            own.user = ctx.user.clone();
            own.request_id = ctx.request_id;
            tokio::spawn(async move {
                let _place = place;
                let all = async {
                    if let Ok(mut r) = to.handle(copy, &mut own, Next::empty()).await {
                        while let Some(Ok(_)) = r.body_mut().frame().await {}
                    }
                };
                let _ = tokio::time::timeout(LONGEST, all).await;
            });
        }
        next.run(req, ctx)
    }
}
