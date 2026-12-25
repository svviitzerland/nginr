//! `dynamic_dns`: point names at this machine when its address changes, for a server at home.
//!
//! ```text
//! {
//!     dynamic_dns cloudflare {$CF_TOKEN} {
//!         domains home.example.com
//!     }
//! }
//! ```

use crate::config::parser::Node;
use crate::fetch::fetch;
use crate::tls::dns::Dns;
use http::Method;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct Cfg {
    dns: Arc<Dns>,
    domains: Vec<String>,
    /// Who to ask for our address, by family. The first that answers is believed.
    v4: Vec<String>,
    v6: Vec<String>,
    every: Duration,
}

/// Whether an address can be reached from the internet.
fn public(ip: IpAddr) -> bool {
    match ip {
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
                || o[0] >= 240)
        }
        // 2000::/3 without the range for documentation
        IpAddr::V6(i) => i.segments()[0] & 0xe000 == 0x2000 && i.segments()[..2] != [0x2001, 0xdb8],
    }
}

impl Cfg {
    pub fn build(n: &Node) -> Result<Cfg, String> {
        let mut domains = Vec::new();
        let mut every = Duration::from_secs(300);
        let urls = |v: &[&str]| v.iter().map(|u| u.to_string()).collect::<Vec<_>>();
        let mut v4 = urls(&["https://ipv4.icanhazip.com", "https://api4.ipify.org"]);
        let mut v6 = Vec::new();
        let mut rest = Vec::new();
        for c in n.children() {
            match c.name.as_str() {
                "domains" => {
                    for d in &c.args {
                        let name = d.strip_prefix("*.").unwrap_or(d);
                        let ok = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
                        if !name.contains('.') || !name.chars().all(ok) {
                            return Err(format!("{}: '{d}' is not a domain", c.loc()));
                        }
                        domains.push(d.to_ascii_lowercase());
                    }
                }
                "every" => every = c.duration()?.max(Duration::from_secs(60)),
                "ipv6" => v6 = urls(&["https://ipv6.icanhazip.com", "https://api6.ipify.org"]),
                "ask" => match c.args.as_slice() {
                    [u] if u.starts_with("http") => v4 = vec![u.clone()],
                    _ => return Err(format!("{}: ask needs an address with https://", c.loc())),
                },
                _ => rest.push(c.clone()),
            }
        }
        if domains.is_empty() {
            return Err(format!(
                "{}: dynamic_dns needs `domains`, the names to point here",
                n.loc()
            ));
        }
        let mut p = n.clone();
        p.block = Some(rest);
        let dns = Dns::build(&p)?;
        dns.can_address().map_err(|e| format!("{}: {e}", n.loc()))?;
        Ok(Cfg {
            dns: Arc::new(dns),
            domains,
            v4,
            v6,
            every,
        })
    }

    async fn ours(&self, ask: &[String], v4: bool) -> Result<IpAddr, String> {
        let mut last = String::new();
        for u in ask {
            let r = fetch(Method::GET, u, &[], "", LIMIT).await;
            let text = r.map(|(_, b)| String::from_utf8_lossy(&b).trim().to_string());
            match text.map(|t| t.parse::<IpAddr>()) {
                Ok(Ok(ip)) if ip.is_ipv4() == v4 && public(ip) => return Ok(ip),
                Ok(_) => last = format!("{u} did not answer with a public address"),
                Err(e) => last = format!("{u}: {e}"),
            }
        }
        Err(last)
    }

    /// Look at the address again and again. After a start it is always set once, in case it
    /// changed while nginr was off.
    pub async fn follow(self) {
        let mut set: std::collections::HashMap<(String, bool), IpAddr> = Default::default();
        let mut told = std::collections::HashSet::new();
        loop {
            for (ask, v4) in [(&self.v4, true), (&self.v6, false)] {
                if ask.is_empty() {
                    continue;
                }
                let ip = match self.ours(ask, v4).await {
                    Ok(ip) => ip,
                    Err(e) => {
                        if told.insert(String::new()) {
                            tracing::error!("dynamic_dns: what is our address? {e}");
                        }
                        continue;
                    }
                };
                told.remove("");
                for d in &self.domains {
                    if set.get(&(d.clone(), v4)) == Some(&ip) {
                        continue;
                    }
                    match self.dns.address(d, ip).await {
                        Ok(()) => {
                            tracing::info!("dynamic_dns: {d} points to {ip}");
                            set.insert((d.clone(), v4), ip);
                            told.remove(d);
                        }
                        Err(e) => {
                            if told.insert(d.clone()) {
                                tracing::error!("dynamic_dns: {d}: {e}. Trying again");
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(self.every).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "2606:4700::1111"] {
            assert!(super::public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "100.64.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(!super::public(ip.parse().unwrap()), "{ip}");
        }
    }
}
