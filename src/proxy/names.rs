//! Names that stand for all copies of an app.
//!
//! `reverse_proxy app:3000 { resolve }` looks the name up every few seconds, and every address
//! behind it is an upstream of its own: it gets its turn, and one that is dead is left out.
//! That works wherever a name leads to all copies: a scaled service of Compose, `tasks.app` in
//! Swarm, a headless Service, ECS, Fly. Requests do not wait for any of it, since the config is
//! only built again when the addresses change.

use super::upstream::Upstream;
use crate::server::Server;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::task::JoinHandle;

/// The names of a config, and how often each is looked up.
pub type Names = BTreeMap<String, Duration>;

/// What was found last.
static KNOWN: LazyLock<Mutex<BTreeMap<String, Vec<SocketAddr>>>> = LazyLock::new(Default::default);
static RUNNING: LazyLock<Mutex<BTreeMap<String, Task>>> = LazyLock::new(Default::default);
type Task = (Duration, JoinHandle<()>);

/// These upstreams with all their addresses. A name that nobody has looked up yet stays as it
/// is, and is used like any other.
pub fn all(ups: Vec<Upstream>, every: Duration, names: &mut Names) -> Vec<Upstream> {
    let known = KNOWN.lock();
    let mut out: Vec<Upstream> = Vec::new();
    for u in ups {
        if u.is_unix() || u.hostport.parse::<SocketAddr>().is_ok() {
            out.push(u);
            continue;
        }
        let name = u.hostport.to_string();
        let often = names.entry(name.clone()).or_insert(every);
        *often = every.min(*often);
        match known.get(&name) {
            None => out.push(u),
            Some(a) => out.extend(a.iter().map(|a| u.at(*a))),
        }
    }
    out
}

/// Look up the names of the config that is in use now.
pub fn start(server: &Arc<Server>, names: &Names) {
    let mut all = RUNNING.lock();
    all.retain(|n, (every, task)| {
        let keep = names.get(n) == Some(every) && !task.is_finished();
        if !keep {
            task.abort();
        }
        keep
    });
    KNOWN.lock().retain(|n, _| names.contains_key(n));
    for (n, every) in names {
        if !all.contains_key(n) {
            let task = tokio::spawn(follow(server.clone(), n.clone(), *every));
            all.insert(n.clone(), (*every, task));
        }
    }
}

async fn follow(server: Arc<Server>, name: String, every: Duration) {
    let mut wrong = false;
    // found, and not in use yet
    let mut waits = false;
    loop {
        match look(&name).await {
            Ok(now) => {
                if std::mem::take(&mut wrong) {
                    tracing::info!("{name} can be looked up again");
                }
                let old = KNOWN.lock().insert(name.clone(), now.clone());
                let new = old.as_ref() != Some(&now);
                if new {
                    tracing::info!("{name} has {} addresses", now.len());
                    crate::apps::changed();
                }
                if new || waits {
                    // not from here: a new config may end this task
                    let server = server.clone();
                    let built = tokio::spawn(async move { server.rebuild().await }).await;
                    let before = std::mem::replace(&mut waits, matches!(built, Ok(Err(_))));
                    if let Ok(Err(e)) = built
                        && !before
                    {
                        tracing::error!("the new addresses of {name} are not used yet: {e}");
                    }
                }
            }
            // the last addresses stay: a name server that is away is no reason to stop
            Err(e) if !std::mem::replace(&mut wrong, true) => {
                tracing::warn!("{name} can not be looked up: {e}. What was known stays in use");
            }
            Err(_) => {}
        }
        tokio::time::sleep(every).await;
    }
}

async fn look(name: &str) -> Result<Vec<SocketAddr>, String> {
    let all = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(name)).await;
    let all = all.map_err(|_| "no answer in time")?;
    let mut all: Vec<_> = all.map_err(|e| e.to_string())?.collect();
    all.sort();
    all.dedup();
    match all.is_empty() {
        true => Err("it has no address".into()),
        false => Ok(all),
    }
}
