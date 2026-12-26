//! Opens a TCP connection to `host:port`.

use super::watch::now_ms;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;

/// How long one address may take before the next one is tried beside it.
const NEXT: Duration = Duration::from_millis(250);

/// When this machine was last unable to open a connection, in [`now_ms`].
static STUCK: AtomicU64 = AtomicU64::new(0);

/// Out of files, ports or memory: that is about us and not about the upstream.
fn ours(e: &Error) -> bool {
    let codes = [
        libc::EMFILE,
        libc::ENFILE,
        libc::EADDRNOTAVAIL,
        libc::ENOBUFS,
        libc::ENOMEM,
    ];
    e.raw_os_error().is_some_and(|c| codes.contains(&c))
}

pub fn note(e: &Error) {
    if ours(e) {
        STUCK.store(now_ms().max(1), Ordering::Relaxed);
    }
}

/// Whether that was just now, so that a failure says nothing about an upstream.
pub fn stuck() -> bool {
    let at = STUCK.load(Ordering::Relaxed);
    at != 0 && now_ms().saturating_sub(at) < 1000
}

/// Connect within `limit`. A name can stand for several addresses, and one that swallows
/// packets must not use up the time of the others.
pub async fn tcp(hostport: &str, limit: Duration) -> Result<TcpStream> {
    let dial = async {
        if let Ok(a) = hostport.parse::<SocketAddr>() {
            return TcpStream::connect(a).await;
        }
        first(tokio::net::lookup_host(hostport).await?).await
    };
    let s = tokio::time::timeout(limit, dial)
        .await
        .map_err(|_| Error::from(ErrorKind::TimedOut))?
        .inspect_err(note)?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// The first address that answers.
pub(super) async fn first(mut addrs: impl Iterator<Item = SocketAddr>) -> Result<TcpStream> {
    let mut tries = FuturesUnordered::new();
    let mut failed = Error::new(ErrorKind::NotFound, "the name has no address");
    let mut more = true;
    loop {
        if more {
            match addrs.next() {
                Some(a) => tries.push(TcpStream::connect(a)),
                None => more = false,
            }
        }
        tokio::select! {
            r = tries.next() => match r {
                Some(Ok(s)) => return Ok(s),
                Some(Err(e)) => failed = e,
                None if !more => return Err(failed),
                None => {}
            },
            _ = tokio::time::sleep(NEXT), if more => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whose_fault_it_is() {
        assert!(!ours(&Error::from_raw_os_error(libc::ECONNREFUSED)));
        assert!(!ours(&Error::from(ErrorKind::TimedOut)));
        assert!(ours(&Error::from_raw_os_error(libc::EMFILE)));
    }

    #[tokio::test]
    async fn a_dead_address_does_not_stop_the_others() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = l.local_addr().unwrap();
        // nobody answers there (RFC 5737), and at the other nobody listens
        let silent: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
        for list in [vec![silent, good], vec![closed, good], vec![good]] {
            let s = tokio::time::timeout(Duration::from_secs(3), first(list.into_iter()));
            assert_eq!(s.await.unwrap().unwrap().peer_addr().unwrap(), good);
        }
        assert!(first([closed].into_iter()).await.is_err());
        assert!(first([].into_iter()).await.is_err());
        assert!(tcp("127.0.0.1:1", NEXT).await.is_err());
        let name = format!("localhost:{}", good.port());
        assert!(tcp(&name, Duration::from_secs(3)).await.is_ok());
    }
}
