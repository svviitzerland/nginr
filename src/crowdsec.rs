//! Addresses that CrowdSec has decided to block. nginr asks the local CrowdSec for changes
//! every few seconds and refuses those clients on every site and TCP server.
//!
//! ```text
//! {
//!     crowdsec http://localhost:8080 {$CROWDSEC_KEY}
//! }
//! ```

use crate::config::parser::Node;
use crate::util::{Cidr, IpSet};
use arc_swap::ArcSwap;
use http::Method;
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Cfg {
    url: String,
    key: String,
    every: Duration,
    /// Never blocked: a proxy in front of us would take all its clients with it.
    spare: Vec<Cidr>,
}

/// Never shows the key.
impl std::fmt::Debug for Cfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "crowdsec {}", self.url)
    }
}

struct List {
    bad: IpSet,
    spare: IpSet,
}

static ON: AtomicBool = AtomicBool::new(false);
static LIST: LazyLock<ArcSwap<List>> = LazyLock::new(|| {
    ArcSwap::from_pointee(List {
        bad: IpSet::default(),
        spare: IpSet::default(),
    })
});
static SIZE: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn blocks(ip: IpAddr) -> bool {
    ON.load(Ordering::Relaxed) && {
        let l = LIST.load();
        l.bad.contains(ip) && !l.spare.contains(ip) && !ip.to_canonical().is_loopback()
    }
}

/// How many addresses and networks are on the list.
pub fn size() -> usize {
    SIZE.load(Ordering::Relaxed)
}

fn publish(all: &HashSet<String>, spare: &[Cidr]) {
    let nets: Vec<Cidr> = all.iter().filter_map(|s| Cidr::parse(s)).collect();
    LIST.store(std::sync::Arc::new(List {
        bad: IpSet::new(&nets),
        spare: IpSet::new(spare),
    }));
    SIZE.store(nets.len(), Ordering::Relaxed);
    ON.store(!nets.is_empty(), Ordering::Relaxed);
}

/// The config has no `crowdsec` any more.
pub fn clear() {
    publish(&HashSet::new(), &[]);
}

/// Apply an answer of `/v1/decisions/stream`.
fn update(all: &mut HashSet<String>, v: &Value) {
    let values = |k: &str| {
        v[k].as_array()
            .into_iter()
            .flatten()
            .filter(|d| {
                let s = d["scope"].as_str().unwrap_or("");
                s.eq_ignore_ascii_case("ip") || s.eq_ignore_ascii_case("range")
            })
            .filter_map(|d| d["value"].as_str().map(str::to_string))
            .collect::<Vec<_>>()
    };
    // an address can be in both: one decision ran out, another one still holds
    for d in values("deleted") {
        all.remove(&d);
    }
    all.extend(values("new"));
}

impl Cfg {
    /// `crowdsec <url> <key> { interval 10s }`
    pub fn build(n: &Node) -> Result<Cfg, String> {
        let [url, key] = n.args.as_slice() else {
            return Err(format!("{}: usage: crowdsec <url> <bouncer key>", n.loc()));
        };
        if key.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(format!(
                "{}: crowdsec needs a URL and a key. Is the environment variable set?",
                n.loc()
            ));
        }
        let mut every = Duration::from_secs(10);
        for c in n.children() {
            match (c.name.as_str(), c.args.first()) {
                ("interval", Some(v)) => {
                    every = crate::util::parse_duration(v)
                        .filter(|d| *d >= Duration::from_secs(1))
                        .ok_or_else(|| format!("{}: interval needs at least 1s", c.loc()))?
                }
                _ => return Err(format!("{}: unknown crowdsec option '{}'", c.loc(), c.name)),
            }
        }
        Ok(Cfg {
            url: url.trim_end_matches('/').to_string(),
            key: key.clone(),
            every,
            spare: Vec::new(),
        })
    }

    pub fn sparing(mut self, spare: &[Cidr]) -> Cfg {
        self.spare = spare.to_vec();
        self
    }

    async fn ask(&self, all: bool) -> Result<Value, String> {
        let url = format!("{}/v1/decisions/stream?startup={all}", self.url);
        let h = [("x-api-key", self.key.as_str())];
        let (status, b) =
            crate::fetch::fetch(Method::GET, &url, &h, "", Duration::from_secs(30)).await?;
        if !status.is_success() {
            return Err(format!("answered {status}"));
        }
        serde_json::from_slice(&b).map_err(|e| e.to_string())
    }

    /// Follow the list. While CrowdSec can not be reached the last one stays in force.
    pub async fn follow(self) {
        let mut all = HashSet::new();
        let mut synced: Option<Instant> = None;
        let mut down = false;
        loop {
            // the whole list now and then, in case a change went missing
            let start = synced.is_none_or(|t| t.elapsed() > Duration::from_secs(3600));
            match self.ask(start).await {
                Ok(v) => {
                    let before = all.len();
                    if start {
                        all.clear();
                        synced = Some(Instant::now());
                    }
                    update(&mut all, &v);
                    let changed = ["new", "deleted"]
                        .iter()
                        .any(|k| v[k].as_array().is_some_and(|a| !a.is_empty()));
                    if start || changed {
                        publish(&all, &self.spare);
                    }
                    if down || before == 0 && !all.is_empty() {
                        tracing::info!("crowdsec: {} addresses blocked", size());
                    }
                    down = false;
                }
                Err(e) if !down => {
                    down = true;
                    tracing::error!(
                        "crowdsec: {}: {e}. Trying again, the last list stays in force",
                        self.url
                    );
                }
                Err(_) => {}
            }
            tokio::time::sleep(self.every).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions() {
        let mut all = HashSet::new();
        let d = |s: &str, v: &str| serde_json::json!({"scope": s, "value": v, "type": "ban"});
        update(
            &mut all,
            &serde_json::json!({"new": [d("Ip", "192.0.2.1"), d("Range", "198.51.100.0/24"), d("Country", "XX")], "deleted": null}),
        );
        assert_eq!(all.len(), 2);
        update(
            &mut all,
            &serde_json::json!({"new": [d("Ip", "192.0.2.1")], "deleted": [d("ip", "192.0.2.1"), d("Range", "198.51.100.0/24")]}),
        );
        assert_eq!(all.into_iter().collect::<Vec<_>>(), ["192.0.2.1"]);
    }
}
