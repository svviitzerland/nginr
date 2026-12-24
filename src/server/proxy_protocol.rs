//! The PROXY protocol, versions 1 and 2: a TCP load balancer (HAProxy, AWS NLB, Traefik)
//! says in front of the connection which client it is for.

use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

const V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

fn bad(why: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, why)
}

/// Read the header. None: the balancer speaks for itself (a health check).
pub async fn read(s: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<SocketAddr>> {
    let mut start = [0u8; 12];
    s.read_exact(&mut start).await?;
    if start == *V2 {
        let mut h = [0u8; 4];
        s.read_exact(&mut h).await?;
        let len = u16::from_be_bytes([h[2], h[3]]) as usize;
        if h[0] >> 4 != 2 || len > 4096 {
            return Err(bad("unknown PROXY version"));
        }
        let mut d = vec![0u8; len];
        s.read_exact(&mut d).await?;
        return match (h[0] & 15, h[1]) {
            (0, _) => Ok(None),
            (1, 0x11) if len >= 12 => {
                let ip = Ipv4Addr::new(d[0], d[1], d[2], d[3]);
                let port = u16::from_be_bytes([d[8], d[9]]);
                Ok(Some(SocketAddr::new(ip.into(), port)))
            }
            (1, 0x21) if len >= 36 => {
                let ip: [u8; 16] = d[..16].try_into().map_err(|_| bad("address"))?;
                let port = u16::from_be_bytes([d[32], d[33]]);
                let ip = IpAddr::V6(Ipv6Addr::from(ip)).to_canonical();
                Ok(Some(SocketAddr::new(ip, port)))
            }
            (1, _) => Ok(None),
            _ => Err(bad("unknown PROXY command")),
        };
    }
    if !start.starts_with(b"PROXY ") {
        return Err(bad("no PROXY header"));
    }
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= 107 {
            return Err(bad("PROXY header too long"));
        }
        line.push(s.read_u8().await?);
    }
    let line = std::str::from_utf8(&line).map_err(|_| bad("PROXY header"))?;
    let f: Vec<&str> = line.trim_end().split(' ').collect();
    match f.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", kind @ ("TCP4" | "TCP6"), src, _, port, _] => {
            let ip: IpAddr = src.parse().map_err(|_| bad("PROXY address"))?;
            if ip.is_ipv4() != (*kind == "TCP4") {
                return Err(bad("PROXY address"));
            }
            let port = port.parse().map_err(|_| bad("PROXY port"))?;
            Ok(Some(SocketAddr::new(ip.to_canonical(), port)))
        }
        _ => Err(bad("PROXY header")),
    }
}

/// The header to send for a client.
pub fn header(v2: bool, src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let (v4, a, b) = match (src.ip().to_canonical(), dst.ip().to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (true, a.to_ipv6_mapped(), b.to_ipv6_mapped()),
        (a, b) => {
            let six = |ip| match ip {
                IpAddr::V4(i) => i.to_ipv6_mapped(),
                IpAddr::V6(i) => i,
            };
            (false, six(a), six(b))
        }
    };
    let skip = if v4 { 12 } else { 0 };
    if !v2 {
        let show = |i: Ipv6Addr| match i.to_ipv4_mapped() {
            Some(x) if v4 => x.to_string(),
            _ => i.to_string(),
        };
        let kind = if v4 { "TCP4" } else { "TCP6" };
        return format!(
            "PROXY {kind} {} {} {} {}\r\n",
            show(a),
            show(b),
            src.port(),
            dst.port()
        )
        .into_bytes();
    }
    let mut out = V2.to_vec();
    out.extend([0x21, if v4 { 0x11 } else { 0x21 }]);
    out.extend((2 * (16 - skip as u16) + 4).to_be_bytes());
    out.extend(&a.octets()[skip..]);
    out.extend(&b.octets()[skip..]);
    out.extend(src.port().to_be_bytes());
    out.extend(dst.port().to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trip() {
        for src in ["203.0.113.9:4711", "[2001:db8::7]:99"] {
            let src: SocketAddr = src.parse().unwrap();
            for v2 in [false, true] {
                let mut b = header(v2, src, "10.0.0.1:443".parse().unwrap());
                b.extend(b"GET /");
                let mut r = b.as_slice();
                assert_eq!(read(&mut r).await.unwrap(), Some(src));
                assert_eq!(r, b"GET /");
            }
        }
    }

    #[tokio::test]
    async fn random_input_never_panics() {
        let mut r = fastrand::Rng::with_seed(7);
        let src = "203.0.113.9:4711".parse().unwrap();
        for i in 0..20_000 {
            let mut b = header(i % 2 == 0, src, src);
            for _ in 0..r.usize(1..4) {
                let at = r.usize(..b.len());
                b[at] = r.u8(..);
            }
            b.truncate(r.usize(..=b.len()));
            let _ = read(&mut b.as_slice()).await;
        }
    }

    #[tokio::test]
    async fn nonsense() {
        for b in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"PROXY TCP4 ::1 ::1 1 2\r\n",
            b"PROXY TCP4 1.2.3.4\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.4 99999 2\r\n",
            b"\r\n\r\n\0\r\nQUIT\n\x31\x11\0\x0c0123456789ab",
            &[b"PROXY TCP4 ".as_slice(), &[b'1'; 200]].concat(),
        ] {
            assert!(read(&mut &b[..]).await.is_err(), "{b:?}");
        }
        let mut local = b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0".as_slice();
        assert_eq!(read(&mut local).await.unwrap(), None);
        assert_eq!(read(&mut &b"PROXY UNKNOWN\r\n"[..]).await.unwrap(), None);
    }
}
