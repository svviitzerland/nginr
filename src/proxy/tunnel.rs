//! Copies bytes both ways between two connections: a WebSocket, or a proxied TCP connection.
//!
//! An open tunnel may be silent for as long as it likes. What it may not do is stay for good
//! after one side has ended.

use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long one side may do nothing after the other has ended.
const HALF_CLOSED: Duration = Duration::from_secs(60);

/// Whether one direction has ended, and a way to tell the other one.
#[derive(Default)]
struct End {
    over: AtomicBool,
    told: Notify,
}

impl End {
    fn over(&self) -> bool {
        self.over.load(Ordering::Relaxed)
    }

    /// Wait for `step`, for at most `limit`, or `half` from when the other direction ended.
    async fn within<T>(
        &self,
        limit: Option<Duration>,
        half: Duration,
        step: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        tokio::pin!(step);
        let mut due = limit.map(|l| Instant::now() + l);
        loop {
            let over = self.over();
            if over {
                let end = Instant::now() + half;
                due = Some(due.map_or(end, |d| d.min(end)));
            }
            tokio::select! {
                biased;
                r = &mut step => return r,
                _ = self.told.notified(), if !over => {}
                _ = async { tokio::time::sleep_until(due.unwrap()).await }, if due.is_some() => {
                    return Err(ErrorKind::TimedOut.into());
                }
            }
        }
    }
}

/// `other` is about the opposite direction, `own` about this one.
async fn pump(
    mut r: impl AsyncRead + Unpin,
    mut w: impl AsyncWrite + Unpin,
    own: &End,
    other: &End,
    chunk: usize,
    stall: Option<Duration>,
    half: Duration,
) -> Result<()> {
    let mut buf = vec![0; chunk];
    loop {
        let n = other.within(None, half, r.read(&mut buf)).await?;
        if n == 0 {
            break;
        }
        let mut sent = 0;
        while sent < n {
            match other.within(stall, half, w.write(&buf[sent..n])).await? {
                0 => return Err(Error::from(ErrorKind::WriteZero)),
                more => sent += more,
            }
        }
        other.within(stall, half, w.flush()).await?;
    }
    other.within(stall, half, w.shutdown()).await?;
    own.over.store(true, Ordering::Relaxed);
    own.told.notify_one();
    Ok(())
}

/// Run until both sides have ended, or one of them broke off. `stall`: how long `b` may
/// refuse to take what `a` sends. `chunk`: the size of its two buffers, which a silent
/// tunnel has as well.
pub async fn run<A, B>(a: A, b: B, chunk: usize, stall: Option<Duration>) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    run_for(a, b, chunk, stall, HALF_CLOSED).await
}

async fn run_for<A, B>(
    a: A,
    b: B,
    chunk: usize,
    stall: Option<Duration>,
    half: Duration,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (up, down) = (End::default(), End::default());
    tokio::try_join!(
        pump(ar, bw, &up, &down, chunk, stall, half),
        pump(br, aw, &down, &up, chunk, None, half),
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    const HALF: Duration = Duration::from_millis(300);
    const LONG: Duration = Duration::from_secs(5);

    fn tunnel(stall: Option<Duration>) -> (DuplexStream, DuplexStream, JoinHandle<Result<()>>) {
        let (a, a2) = duplex(1024);
        let (b, b2) = duplex(1024);
        (a, b, tokio::spawn(run_for(a2, b2, 4096, stall, HALF)))
    }

    #[tokio::test]
    async fn carries_both_ways_and_ends_with_both() {
        let (mut a, mut b, t) = tunnel(None);
        let mut got = [0; 4];
        a.write_all(b"ping").await.unwrap();
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        // silence is fine while both are there
        tokio::time::sleep(HALF * 3).await;
        a.shutdown().await.unwrap();
        // the other side still gets to finish
        b.write_all(b"last").await.unwrap();
        a.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"last");
        b.shutdown().await.unwrap();
        timeout(LONG, t).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn one_side_can_not_hold_it_alone() {
        for first in [true, false] {
            let (mut a, mut b, t) = tunnel(None);
            let one = if first { &mut a } else { &mut b };
            one.shutdown().await.unwrap();
            assert!(timeout(LONG, t).await.unwrap().unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn a_reader_that_stopped_does_not_hold_it_either() {
        let (mut a, mut b, t) = tunnel(None);
        // `a` takes nothing, so the tunnel is stuck in a write when `a` ends
        let flood = tokio::spawn(async move { while b.write_all(&[0; 4096]).await.is_ok() {} });
        tokio::time::sleep(Duration::from_millis(50)).await;
        a.shutdown().await.unwrap();
        assert!(timeout(LONG, t).await.unwrap().unwrap().is_err());
        flood.await.unwrap();
    }

    #[tokio::test]
    async fn an_app_that_stops_reading_is_given_up_on() {
        let (mut a, _b, t) = tunnel(Some(HALF));
        let flood = tokio::spawn(async move { while a.write_all(&[0; 4096]).await.is_ok() {} });
        assert!(timeout(LONG, t).await.unwrap().unwrap().is_err());
        flood.await.unwrap();
    }
}
