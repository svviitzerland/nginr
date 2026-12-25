//! Lists of addresses from plugins, such as those of a CDN or a block list.
//!
//! ```text
//! { trusted_proxies cloudflare-ips }
//! example.com { deny spamhaus-drop }
//! ```
//!
//! The config is built with the list as it is. When it changes, the config is built again.

use super::*;
use crate::config::parser::{Document, Node};
use crate::server::Server;
use crate::util::Cidr;
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;
use std::time::SystemTime;

const EVERY: Duration = Duration::from_secs(12 * 3600);
const MOST: usize = 200_000;

struct List {
    at: SystemTime,
    nets: Vec<Cidr>,
}

static LISTS: LazyLock<Mutex<HashMap<String, List>>> = LazyLock::new(Default::default);

fn file(name: &str) -> PathBuf {
    let dir = crate::config::build::default_storage().join("lists");
    dir.join(format!("{name}.txt"))
}

/// One network. A range so wide that it has to be a mistake is none.
fn net(s: &str) -> Option<Cidr> {
    let c = Cidr::parse(s)?;
    let least = if c.net.is_ipv4() { 8 } else { 16 };
    (c.bits >= least).then_some(c)
}

/// What the plugin `name` says, from memory or from an earlier run. Empty before the first
/// download.
pub fn get(name: &str) -> Result<Vec<Cidr>, String> {
    need(name, "addresses")?;
    let mut all = LISTS.lock();
    if let Some(l) = all.get(name) {
        return Ok(l.nets.clone());
    }
    let p = file(name);
    let Ok(text) = std::fs::read_to_string(&p) else {
        return Ok(Vec::new());
    };
    let at = std::fs::metadata(&p).and_then(|m| m.modified());
    let nets: Vec<Cidr> = text.lines().filter_map(net).collect();
    let l = List {
        at: at.unwrap_or(SystemTime::UNIX_EPOCH),
        nets: nets.clone(),
    };
    all.insert(name.into(), l);
    Ok(nets)
}

/// What people know from Caddy.
pub fn alias(name: &str) -> &str {
    match name {
        "cloudflare" => "cloudflare-ips",
        o => o,
    }
}

/// The names of the lists that a config uses.
fn used(doc: &Document) -> BTreeSet<String> {
    fn walk(nodes: &[Node], out: &mut BTreeSet<String>) {
        for n in nodes {
            for a in &n.args {
                let a = alias(a);
                let word = a.contains(|c: char| c.is_ascii_lowercase()) && good_name(a);
                if word && !out.contains(a) && LISTS.lock().contains_key(a) {
                    out.insert(a.to_string());
                }
            }
            walk(n.children(), out);
        }
    }
    let mut out = BTreeSet::new();
    walk(&doc.global, &mut out);
    for s in &doc.sites {
        walk(&s.directives, &mut out);
    }
    out
}

/// Remember that a list is wanted, even though there is nothing in it yet.
pub fn want(name: &str) {
    LISTS.lock().entry(name.into()).or_insert(List {
        at: SystemTime::UNIX_EPOCH,
        nets: Vec::new(),
    });
}

async fn fetch_list(name: &str) -> Result<Vec<Cidr>, String> {
    let p = Arc::new(need(name, "addresses")?);
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    // for tests
    let base = std::env::var("NGINR_LIST_API").ok();
    let v = p.call("addresses", json!({"now": now}), base).await?;
    let v = v.as_array().ok_or("its answer is not a list")?;
    if v.is_empty() || v.len() > MOST {
        return Err(format!("a list of {} can not be right", v.len()));
    }
    let one = |a: &Value| {
        let a = a.as_str().unwrap_or("");
        net(a).ok_or_else(|| {
            let a: String = a.chars().take(50).collect();
            format!("'{a}' can not be right")
        })
    };
    v.iter().map(one).collect()
}

fn text_of(nets: &[Cidr]) -> String {
    nets.iter()
        .map(|c| format!("{}/{}\n", c.net, c.bits))
        .collect()
}

/// Keep the lists of this config up to date.
pub async fn follow(server: Arc<Server>, doc: Document) {
    let names = used(&doc);
    let mut down = BTreeSet::new();
    while !names.is_empty() {
        let mut news = false;
        for n in &names {
            let age = LISTS.lock().get(n).and_then(|l| l.at.elapsed().ok());
            if age.is_some_and(|a| a < EVERY) {
                continue;
            }
            match fetch_list(n).await {
                Ok(nets) => {
                    down.remove(n);
                    let text = text_of(&nets);
                    let count = nets.len();
                    let at = SystemTime::now();
                    let old = LISTS.lock().insert(n.clone(), List { at, nets });
                    let p = file(n);
                    let dir = p.parent().map_or(Ok(()), std::fs::create_dir_all);
                    let kept = dir.map_err(|e| e.to_string());
                    let kept =
                        kept.and_then(|_| crate::tls::internal::write_atomic(&p, &text, 0o644));
                    if let Err(e) = kept {
                        tracing::warn!("plugin {n}: the list is not kept: {e}");
                    }
                    if old.is_none_or(|o| text_of(&o.nets) != text) {
                        tracing::info!("plugin {n}: {count} networks");
                        news = true;
                    }
                }
                Err(e) if down.insert(n.clone()) => {
                    tracing::error!("plugin {n}: {e}. Trying again, the last list stays in force");
                }
                Err(_) => {}
            }
        }
        if news {
            // on its own: building the config ends this task
            let s = server.clone();
            tokio::spawn(async move {
                if let Err(e) = s.rebuild().await {
                    tracing::error!("using a new list of addresses: {e}");
                }
            });
        }
        let wait = if down.is_empty() { 3600 } else { 60 };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}
