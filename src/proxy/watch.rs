//! Tells when an upstream connection last delivered bytes, so that waiting for a response
//! head can tell a slow upstream from a silent one.

use hyper_util::client::legacy::connect::{Connected, Connection};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Milliseconds on a clock shared by every mark in the process.
pub fn now_ms() -> u64 {
    EPOCH.elapsed().as_millis() as u64
}

/// The instant a reading of [`now_ms`] stands for.
pub fn at(ms: u64) -> Instant {
    EPOCH
        .checked_add(Duration::from_millis(ms))
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(30 * 86400))
}

/// When a connection last delivered bytes, as a [`now_ms`] reading.
#[derive(Clone)]
pub struct Mark(pub Arc<AtomicU64>);

impl Mark {
    fn new() -> Mark {
        Mark(Arc::new(AtomicU64::new(now_ms())))
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A connection that notes every read on its mark. The mark starts at the moment the
/// connection is ready, so time spent setting it up is never taken for silence.
pub struct WatchIo<T> {
    io: T,
    mark: Mark,
    /// When the upstream was found to take nothing more, as a [`now_ms`] reading.
    deaf: Option<u64>,
}

/// How long writes to an upstream that hung up seem to work.
const DEAF: u64 = 1000;

impl<T> WatchIo<T> {
    pub fn new(io: T) -> WatchIo<T> {
        WatchIo {
            io,
            mark: Mark::new(),
            deaf: None,
        }
    }

    /// An app that says no to an upload closes without reading the rest. Its answer is there
    /// to be read, but hyper gives up at the first write that fails. So for a moment writes
    /// go nowhere without an error, and reading finds the answer, or that there is none.
    fn wrote(&mut self, r: Poll<io::Result<usize>>, all: usize) -> Poll<io::Result<usize>> {
        use io::ErrorKind::{BrokenPipe, ConnectionReset};
        match r {
            Poll::Ready(Err(e)) if matches!(e.kind(), BrokenPipe | ConnectionReset) => {
                let since = *self.deaf.get_or_insert_with(now_ms);
                match now_ms().saturating_sub(since) < DEAF {
                    true => Poll::Ready(Ok(all)),
                    false => Poll::Ready(Err(e)),
                }
            }
            r => r,
        }
    }

    pub fn mark(&self) -> Mark {
        self.mark.clone()
    }
}

impl<T: hyper::rt::Read + Unpin> hyper::rt::Read for WatchIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let r = match Pin::new(&mut self.io).poll_read(cx, buf) {
            // Many apps close TLS without saying so. Whether an answer is complete is for its
            // length or its chunks to tell, and one without either ends here.
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => Poll::Ready(Ok(())),
            r => r,
        };
        if let Poll::Ready(Ok(())) = r {
            self.mark.0.store(now_ms(), Ordering::Relaxed);
        }
        r
    }
}

impl<T: hyper::rt::Write + Unpin> hyper::rt::Write for WatchIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        self.wrote(r, buf.len())
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.wrote(r, bufs.iter().map(|b| b.len()).sum())
    }
}

impl<T: Connection> Connection for WatchIo<T> {
    fn connected(&self) -> Connected {
        self.io.connected().extra(self.mark.clone())
    }
}

/// A connector whose connections carry a [`Mark`], readable from the connection metadata.
#[derive(Clone)]
pub struct Watch<C> {
    pub inner: C,
    /// For all of it: a TLS handshake that hangs is an upstream that is not there.
    pub limit: Duration,
}

impl<C> tower_service::Service<http::Uri> for Watch<C>
where
    C: tower_service::Service<http::Uri>,
    C::Future: Send + 'static,
    C::Error: Into<crate::http::BoxError>,
{
    type Response = WatchIo<C::Response>;
    type Error = crate::http::BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, dst: http::Uri) -> Self::Future {
        let f = self.inner.call(dst);
        let limit = self.limit;
        Box::pin(async move {
            let late = |_| io::Error::new(io::ErrorKind::TimedOut, "connecting took too long");
            let r = tokio::time::timeout(limit, f).await.map_err(late)?;
            Ok(WatchIo::new(r.map_err(Into::into)?))
        })
    }
}
