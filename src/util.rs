use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct Cidr {
    pub(crate) net: IpAddr,
    pub(crate) bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, bits) = match s.split_once('/') {
            Some((ip, b)) => (ip.parse::<IpAddr>().ok()?, Some(b.parse::<u8>().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        if bits > max {
            return None;
        }
        Some(Cidr { net: ip, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.bits as u32);
                (u32::from(n) & mask) == (u32::from(i) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.bits as u32);
                (u128::from(n) & mask) == (u128::from(i) & mask)
            }
            _ => false,
        }
    }

    pub fn private_ranges() -> Vec<Cidr> {
        [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
            "fc00::/7",
        ]
        .iter()
        .filter_map(|s| Cidr::parse(s))
        .collect()
    }
}

/// Whether an address can be reached from the internet.
pub fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(i) => {
            let o = i.octets();
            !(i.is_private()
                || i.is_loopback()
                || i.is_link_local()
                || i.is_unspecified()
                || i.is_multicast()
                || i.is_broadcast()
                || i.is_documentation()
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || o[0] == 0
                // for tests of networks, and for protocols
                || (o[0] == 198 && o[1] & 0xfe == 18)
                || o[..3] == [192, 0, 0]
                || o[0] >= 240)
        }
        // 2000::/3 without the range for documentation, and without 6to4 and Teredo, which
        // carry an IPv4 address that can be any
        IpAddr::V6(i) => {
            let s = i.segments();
            s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !matches!(s[..2], [0x2001, 0xdb8 | 0])
        }
    }
}

/// How many letters have to change to get from one word to the other.
pub fn distance(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.bytes().enumerate() {
        let mut corner = std::mem::replace(&mut row[0], i + 1);
        for (j, y) in b.bytes().enumerate() {
            let change = corner + (x != y) as usize;
            corner = row[j + 1];
            row[j + 1] = change.min(corner + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

/// A set of addresses that stays fast with a hundred thousand entries: sorted ranges that
/// do not overlap, found by binary search. IPv4 and IPv6 are kept apart.
#[derive(Debug, Default, Clone)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Ord + Copy>(mut v: Vec<(T, T)>) -> Vec<(T, T)> {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if a <= l.1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out.shrink_to_fit();
    out
}

fn within<T: Ord + Copy>(v: &[(T, T)], x: T) -> bool {
    let i = v.partition_point(|r| r.0 <= x);
    i > 0 && x <= v[i - 1].1
}

impl IpSet {
    pub fn new(nets: &[Cidr]) -> IpSet {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for c in nets {
            match c.net {
                IpAddr::V4(n) => {
                    let host = u32::MAX.checked_shr(c.bits as u32).unwrap_or(0);
                    v4.push((u32::from(n) & !host, u32::from(n) | host));
                }
                IpAddr::V6(n) => {
                    let host = u128::MAX.checked_shr(c.bits as u32).unwrap_or(0);
                    v6.push((u128::from(n) & !host, u128::from(n) | host));
                }
            }
        }
        IpSet {
            v4: merge(v4),
            v6: merge(v6),
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => within(&self.v4, u32::from(a)),
            IpAddr::V6(a) => within(&self.v6, u128::from(a)),
        }
    }
}

/// The client behind `peer`. When the peer is a trusted proxy, X-Forwarded-For is read
/// from the right and the first address that is not itself a trusted proxy is the client.
/// Everything left of that was written by the client and proves nothing.
pub fn client_ip<'a>(
    trusted: &[Cidr],
    peer: IpAddr,
    forwarded: impl DoubleEndedIterator<Item = &'a [u8]>,
) -> IpAddr {
    let known = |ip: IpAddr| trusted.iter().any(|c| c.contains(ip));
    if trusted.is_empty() || !known(peer) {
        return peer;
    }
    let mut client = peer;
    for line in forwarded.rev() {
        for item in line.rsplit(|b| *b == b',') {
            let text = std::str::from_utf8(item).unwrap_or("").trim();
            let ip = text.parse::<IpAddr>().ok().or_else(|| {
                // some proxies add the port
                text.parse::<std::net::SocketAddr>().ok().map(|a| a.ip())
            });
            let Some(ip) = ip.map(|i| i.to_canonical()) else {
                return client;
            };
            client = ip;
            if !known(ip) {
                return client;
            }
        }
    }
    client
}

/// Longer than any timeout means anything, and short enough to add to a clock.
const MAX_DURATION: Duration = Duration::from_secs(100 * 365 * 86400);

/// What this machine is called.
pub fn hostname() -> String {
    let mut b = [0u8; 256];
    // SAFETY: the buffer is as long as we say, and its last byte stays zero.
    unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len() - 1) };
    let end = b.iter().position(|c| *c == 0).unwrap_or(0);
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Parse durations like `500ms`, `30s`, `5m`, `1h`, `1d`, `1h30m`, or a bare number of
/// seconds. More than a hundred years is refused.
pub fn parse_duration(s: &str) -> Option<Duration> {
    if let Ok(n) = s.parse::<u64>() {
        return Some(Duration::from_secs(n)).filter(|d| *d <= MAX_DURATION);
    }
    let mut total = Duration::ZERO;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphabetic() {
                unit.push(n);
                chars.next();
            } else {
                break;
            }
        }
        let v: f64 = num.parse().ok()?;
        num.clear();
        let secs = match unit.as_str() {
            "ns" => v / 1e9,
            "us" | "µs" => v / 1e6,
            "ms" => v / 1e3,
            "s" => v,
            "m" => v * 60.0,
            "h" => v * 3600.0,
            "d" => v * 86400.0,
            _ => return None,
        };
        total = total
            .checked_add(Duration::try_from_secs_f64(secs).ok()?)
            .filter(|d| *d <= MAX_DURATION)?;
        any = true;
    }
    if !num.is_empty() {
        return None;
    }
    any.then_some(total)
}

/// Parse sizes like `10MB`, `512k`, `1GiB`, `100`.
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (n, unit) = s.split_at(idx);
    let n: f64 = n.parse().ok()?;
    let mult: f64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((n * mult) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.1.2.3".parse().unwrap()));
        assert!(c.contains("::ffff:10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("::1").unwrap().contains("::1".parse().unwrap()));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
    }

    #[test]
    fn ip_sets() {
        let nets: Vec<Cidr> = [
            "10.0.0.0/8",
            "10.2.0.0/16",
            "1.2.3.4",
            "2001:db8::/32",
            "192.168.1.0/24",
        ]
        .iter()
        .map(|s| Cidr::parse(s).unwrap())
        .collect();
        let s = IpSet::new(&nets);
        for (ip, want) in [
            ("10.255.0.1", true),
            ("1.2.3.4", true),
            ("1.2.3.5", false),
            ("::ffff:192.168.1.255", true),
            ("192.168.2.0", false),
            ("2001:db8:1::1", true),
            ("2001:db9::1", false),
        ] {
            assert_eq!(s.contains(ip.parse().unwrap()), want, "{ip}");
        }
        let all = IpSet::new(&[Cidr::parse("0.0.0.0/0").unwrap()]);
        assert!(all.contains("255.255.255.255".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()));
    }

    #[test]
    fn client_behind_proxies() {
        let t = [Cidr::parse("10.0.0.0/8").unwrap()];
        let ask = |peer: &str, xff: &[&str]| {
            client_ip(&t, peer.parse().unwrap(), xff.iter().map(|s| s.as_bytes())).to_string()
        };
        // an untrusted peer can write what it likes
        assert_eq!(ask("9.9.9.9", &["1.1.1.1"]), "9.9.9.9");
        assert_eq!(ask("10.0.0.1", &["1.1.1.1"]), "1.1.1.1");
        // the left part is what the client sent
        assert_eq!(ask("10.0.0.1", &["6.6.6.6, 1.1.1.1, 10.0.0.2"]), "1.1.1.1");
        assert_eq!(ask("10.0.0.1", &["6.6.6.6", "1.1.1.1"]), "1.1.1.1");
        assert_eq!(ask("10.0.0.1", &["junk"]), "10.0.0.1");
        assert_eq!(ask("10.0.0.1", &["1.1.1.1:5000"]), "1.1.1.1");
        assert_eq!(ask("10.0.0.1", &[]), "10.0.0.1");
    }

    #[test]
    fn durations_sizes() {
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("10"), Some(Duration::from_secs(10)));
        assert_eq!(parse_duration("x"), None);
        assert_eq!(parse_duration("99999999999999999999999s"), None);
        assert_eq!(parse_duration("18446744073709551615"), None);
        assert_eq!(parse_size("10MB"), Some(10 * 1024 * 1024));
        assert_eq!(parse_size("512k"), Some(512 * 1024));
    }
}
