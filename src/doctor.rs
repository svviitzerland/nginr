//! `nginr doctor`: what a config that is valid may still get wrong on this machine.

use crate::config::build::{AutoHttps, ListenerKind, Runtime};
use crate::config::parser::Node;
use crate::proxy::upstream::Upstream;
use std::net::ToSocketAddrs;
use std::path::Path;
use std::time::Duration;

const REACH: Duration = Duration::from_secs(2);
const DAY: i64 = 86400;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Ok,
    /// Works, but there is something to know.
    Hint,
    /// Will not work.
    Bad,
}

pub type Finding = (Level, String);

fn walk<'a>(nodes: &'a [Node], out: &mut Vec<&'a Node>) {
    for n in nodes {
        out.push(n);
        walk(n.children(), out);
    }
}

pub async fn check(rt: &Runtime) -> Vec<Finding> {
    let mut out = Vec::new();
    system(rt, &mut out);
    certificates(rt, &mut out).await;
    for s in &rt.doc.sites {
        let name = s.addresses.join(", ");
        let mut all = Vec::new();
        walk(&s.directives, &mut all);
        files(&name, &all, &mut out);
    }
    upstreams(rt, &mut out).await;
    out
}

fn system(rt: &Runtime, out: &mut Vec<Finding>) {
    let g = &rt.global;
    if let Some(a) = &g.admin {
        let host = crate::http::strip_port(a);
        let ip = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>();
        if host != "localhost" && !ip.is_ok_and(|i| i.is_loopback()) && !a.starts_with("unix/") {
            out.push((
                Level::Hint,
                format!("the admin API on {a} has no password. Keep it on localhost, or make sure that only you can reach it"),
            ));
        }
    }
    #[cfg(unix)]
    {
        let mut l = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the kernel fills the struct, which lives on this stack frame.
        let known = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) } == 0;
        if known && l.rlim_cur < 10_000 {
            out.push((
                Level::Hint,
                format!(
                    "only {} files and connections may be open at once. Raise it with `ulimit -n` or `LimitNOFILE=` in the systemd unit",
                    l.rlim_cur
                ),
            ));
        }
    }
    if !rt.certs.acme.is_empty() || !rt.certs.internal.is_empty() {
        match writable(&g.storage) {
            Ok(()) => out.push((
                Level::Ok,
                format!("certificates can be stored in {}", g.storage.display()),
            )),
            Err(e) => out.push((
                Level::Bad,
                format!(
                    "certificates can not be stored in {}: {e}",
                    g.storage.display()
                ),
            )),
        }
    }
    if let Some(geo) = &g.geoip {
        out.push(match (geo.built(), geo.downloads(), writable(&g.storage)) {
            (Some(t), ..) => {
                let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
                let days = now.saturating_sub(t) / DAY as u64;
                match days {
                    0..=60 => (Level::Ok, format!("the country database is {days} days old")),
                    _ => (Level::Hint, format!("the country database is {days} days old. Addresses move, so get a newer one")),
                }
            }
            (None, true, Err(e)) => (
                Level::Hint,
                format!("the country database can not be stored in {}: {e}. Each start downloads it again", g.storage.display()),
            ),
            (None, ..) => (
                Level::Hint,
                "the country database is downloaded when nginr starts. Until then no client is in any country".into(),
            ),
        });
    }
    let mut ports: Vec<String> = rt
        .listeners
        .iter()
        .filter(|(_, l)| g.h3 && l.tls && matches!(l.kind, ListenerKind::Http(_)))
        .map(|(a, _)| a.port().to_string())
        .collect();
    ports.sort();
    ports.dedup();
    if !ports.is_empty() {
        out.push((
            Level::Hint,
            format!(
                "HTTP/3 uses UDP. Open UDP port {} in the firewall and publish it from a container",
                ports.join(" and ")
            ),
        ));
    }
}

/// Only looks: a missing directory is made by nginr when it starts.
fn writable(dir: &Path) -> std::io::Result<()> {
    let mut d = dir;
    while !d.exists() {
        match d.parent() {
            Some(p) if !p.as_os_str().is_empty() => d = p,
            _ => {
                d = Path::new(".");
                break;
            }
        }
    }
    if !d.is_dir() {
        return Err(std::io::Error::other(format!(
            "{} is not a directory",
            d.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(d.as_os_str().as_bytes())?;
        // SAFETY: a valid C string that outlives the call.
        if unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

async fn certificates(rt: &Runtime, out: &mut Vec<Finding>) {
    let g = &rt.global;
    if g.auto_https == AutoHttps::Off {
        out.push((Level::Hint, "automatic HTTPS is off".into()));
    }
    // with a DNS provider the CA looks at a TXT record and not at the address
    let by_address = |d: &&String| !d.starts_with("*.") && !rt.certs.dns.contains_key(*d);
    for d in rt.certs.acme.iter().filter(by_address) {
        let host = d.clone();
        let look = tokio::task::spawn_blocking(move || {
            let found = (host.as_str(), 443).to_socket_addrs();
            found.map(|a| a.map(|a| a.ip().to_string()).collect::<Vec<_>>())
        });
        match look.await {
            Ok(Ok(ips)) if !ips.is_empty() => out.push((
                Level::Ok,
                format!(
                    "{d} points to {}. That has to be this server",
                    ips.join(", ")
                ),
            )),
            _ => out.push((
                Level::Bad,
                format!("{d} has no address in DNS, so it can not get a certificate"),
            )),
        }
    }
    for (names, cert, _) in &rt.certs.manual {
        let left = std::fs::read(cert)
            .ok()
            .and_then(|p| crate::tls::seconds_until_expiry(&p));
        let name = names.join(", ");
        match left {
            Some(s) if s <= 0 => {
                out.push((Level::Bad, format!("the certificate of {name} has expired")))
            }
            Some(s) if s < 14 * DAY => out.push((
                Level::Hint,
                format!(
                    "the certificate of {name} expires in {} days, and nginr does not renew it",
                    s / DAY
                ),
            )),
            Some(_) => {}
            None => out.push((
                Level::Bad,
                format!("the certificate {} can not be read", cert.display()),
            )),
        }
    }
}

fn files(site: &str, all: &[&Node], out: &mut Vec<Finding>) {
    for n in all {
        match n.name.as_str() {
            "root" => {
                let Some(p) = n.args.last().filter(|p| !p.contains('{')) else {
                    continue;
                };
                if !Path::new(p).is_dir() {
                    out.push((Level::Bad, format!("{site}: root {p} is not a directory")));
                }
            }
            "output" if n.children().is_empty() && n.args.first().is_some_and(|a| a == "file") => {
                out.push((
                    Level::Hint,
                    format!("{site}: the access log grows without end. Add `roll_size 100MiB`, or use logrotate"),
                ));
            }
            _ => {}
        }
    }
}

/// The upstreams of the sites, and whether TLS is the default for them.
fn targets(sites: &[crate::config::parser::SiteBlock]) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    for s in sites {
        let mut all = Vec::new();
        walk(&s.directives, &mut all);
        for n in all {
            if n.name == "provider" {
                // Upstream has no paths
                for u in n.args.iter().filter_map(|a| a.parse::<http::Uri>().ok()) {
                    if let (Some(s), Some(a)) = (u.scheme_str(), u.authority()) {
                        found.push((format!("{s}://{a}"), false));
                    }
                }
                continue;
            }
            if !matches!(n.name.as_str(), "reverse_proxy" | "proxy") {
                continue;
            }
            let own = n.args.iter().filter(|a| !a.starts_with(['/', '@', '*']));
            let to = n.children().iter().filter(|c| c.name == "to");
            let transport = n.children().iter().filter(|c| c.name == "transport");
            let tls = transport
                .flat_map(|t| t.children())
                .any(|o| o.name.starts_with("tls"));
            // `weight=2` says something about the one before it
            for a in own.chain(to.flat_map(|t| &t.args)) {
                let up = (a.clone(), tls);
                if !a.contains('=') && !found.contains(&up) {
                    found.push(up);
                }
            }
        }
    }
    found
}

async fn upstreams(rt: &Runtime, out: &mut Vec<Finding>) {
    let checks = targets(&rt.doc.sites)
        .into_iter()
        .map(|(a, tls)| async move {
            let up = Upstream::parse(&crate::config::lexer::expand_env(&a), tls).ok()?;
            if up.tunnel().is_some() {
                // only the nginr that runs knows
                return None;
            }
            let dial = async {
                if up.is_unix() {
                    let path = up.hostport.trim_start_matches("unix/");
                    tokio::net::UnixStream::connect(path).await.map(drop)
                } else {
                    tokio::net::TcpStream::connect(&*up.hostport)
                        .await
                        .map(drop)
                }
            };
            let r = match tokio::time::timeout(REACH, dial).await {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("no answer in 2s".into()),
            };
            Some(match r {
                Ok(()) => (Level::Ok, format!("upstream {a} answers")),
                Err(e) => (Level::Bad, format!("upstream {a} can not be reached: {e}")),
            })
        });
    out.extend(
        futures_util::future::join_all(checks)
            .await
            .into_iter()
            .flatten(),
    );
    let plain =
        |l: &crate::config::build::ListenerCfg| !l.tls && matches!(l.kind, ListenerKind::Http(_));
    if rt.listeners.values().all(plain) && !rt.listeners.is_empty() {
        out.push((
            Level::Hint,
            "no site uses HTTPS. Give a site a public name to get it, unless something in front of nginr does it".into(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_what_the_proxy_would_dial() {
        let src = "a.test {\n\treverse_proxy /x one:1 weight=2 {\n\t\tto two:2 max_conns=3\n\t}\n\treverse_proxy three {\n\t\ttransport http {\n\t\t\ttls\n\t\t}\n\t}\n}\n";
        let doc = crate::config::parser::parse_str(src, "t", Path::new(".")).unwrap();
        let want = [("one:1", false), ("two:2", false), ("three", true)];
        assert_eq!(targets(&doc.sites), want.map(|(a, t)| (a.to_string(), t)));
    }

    #[test]
    fn a_file_is_no_place_for_certificates() {
        let d = tempfile::tempdir().unwrap();
        assert!(writable(&d.path().join("not/yet")).is_ok());
        let f = d.path().join("f");
        std::fs::write(&f, "").unwrap();
        assert!(writable(&f).is_err() && writable(&f.join("below")).is_err());
    }
}
