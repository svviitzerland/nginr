//! Opens a TCP connection to `host:port`.

use futures_util::stream::{FuturesUnordered, StreamExt};
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;

/// How long one address may take before the next one is tried beside it.
const NEXT: Duration = Duration::from_millis(250);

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
        .map_err(|_| Error::from(ErrorKind::TimedOut))??;
    let _ = s.set_nodelay(true);
    Ok(s)
}

/// The first address that answers.
async fn first(mut addrs: impl Iterator<Item = SocketAddr>) -> Result<TcpStream> {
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
