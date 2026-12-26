//! Services of Nomad. Experimental.
//!
//! ```text
//! {
//!     nomad
//! }
//! ```
//!
//! ```text
//! service {
//!   provider = "nomad"
//!   port     = "http"
//!   tags     = ["nginr=app.example.com", "nginr.limit-rps=10"]
//! }
//! ```
//!
//! Nomad names an instance as soon as it starts. nginr asks whether it is healthy too, so that
//! a new version gets no requests before it can answer.

use super::api::{Api, At, whole};
use super::labels::{App, serve};
use super::{By, items};
use crate::config::parser::Node;
use crate::server::Server;
use http::Method;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Cfg {
    at: At,
    namespace: String,
    token: Option<PathBuf>,
    ca: Option<PathBuf>,
}

impl Cfg {
    /// `nomad [http://127.0.0.1:4646 | unix:///path] { namespace web  token_file /path  ca_file /path }`
    pub fn build(n: &Node) -> Result<Cfg, String> {
        // in a job, Nomad puts a socket and a token here
        let own = std::env::var_os("NOMAD_SECRETS_DIR").map(PathBuf::from);
        let own = own.filter(|d| d.join("api.sock").exists());
        let mut token = None;
        let at = match (n.args.as_slice(), own) {
            ([], Some(d)) => {
                token = Some(d.join("nomad_token")).filter(|t| t.exists());
                At::Unix(d.join("api.sock").to_string_lossy().into())
            }
            ([], None) => At::Url("http://127.0.0.1:4646".into()),
            ([a], _) => At::parse(a).map_err(|e| format!("{}: {e}", n.loc()))?,
            _ => return Err(format!("{}: nomad takes one address", n.loc())),
        };
        let mut cfg = Cfg {
            at,
            namespace: "*".into(),
            token,
            ca: None,
        };
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("namespace", [v]) if plain(v) => cfg.namespace = v.clone(),
                ("token_file", [v]) => cfg.token = Some(v.into()),
                ("ca_file", [v]) => cfg.ca = Some(v.into()),
                _ => return Err(format!("{}: unknown nomad option '{}'", c.loc(), c.name)),
            }
        }
        Ok(cfg)
    }
}

/// Fit for a URL as it is.
fn plain(s: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"-_.*~".contains(&b);
    !s.is_empty() && s.bytes().all(ok)
}

pub(super) async fn follow(server: Arc<Server>, cfg: Cfg) {
    let mut w = Watch {
        server,
        cfg,
        index: 0,
        healthy: HashMap::new(),
        told: Vec::new(),
    };
    let mut down = false;
    loop {
        match w.look().await {
            Ok(()) => {
                if std::mem::take(&mut down) {
                    tracing::info!("nomad: connected again");
                }
            }
            Err(e) => {
                if !std::mem::replace(&mut down, true) {
                    tracing::error!("nomad: {e}. Trying again");
                }
                w.index = 0;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// How long Nomad may hold a question until something changes.
const HOLD: u64 = 60;

struct Watch {
    server: Arc<Server>,
    cfg: Cfg,
    /// Of the state that was read last.
    index: u64,
    /// The allocations that have been healthy once. After that nginr sees for itself.
    healthy: HashMap<String, ()>,
    told: Vec<String>,
}

impl Watch {
    async fn get(&self, path: &str) -> Result<(Value, u64), String> {
        let api = Api {
            at: self.cfg.at.clone(),
            token: self.cfg.token.clone(),
            ca: self.cfg.ca.clone(),
            // Nomad adds up to a sixteenth
            limit: Duration::from_secs(HOLD + HOLD / 16 + 10),
        };
        let r = api.call(Method::GET, path, None).await?;
        let index = r.headers().get("x-nomad-index");
        let index = index.and_then(|v| v.to_str().ok()?.parse().ok());
        Ok((whole(r.into_body()).await?, index.unwrap_or(0)))
    }

    /// Read everything, serve it, and come back when it is time to look again.
    async fn look(&mut self) -> Result<(), String> {
        let list = format!("/v1/services?namespace={}", self.cfg.namespace);
        let (all, index) = self.get(&list).await?;
        let (mut read, mut notes) = (Vec::new(), Vec::new());
        let mut seen = Vec::new();
        let mut wait = false;
        for ns in items(&all) {
            let name = ns["Namespace"].as_str().unwrap_or("default");
            for s in items(&ns["Services"]) {
                if !items(&s["Tags"]).any(|t| t.as_str().is_some_and(|t| t.starts_with("nginr"))) {
                    continue;
                }
                let service = s["ServiceName"].as_str().unwrap_or("");
                if !plain(service) || !plain(name) {
                    continue;
                }
                let path = format!("/v1/service/{service}?namespace={name}");
                let (instances, _) = self.get(&path).await?;
                let mut ready = Vec::new();
                let mut not = Vec::new();
                for i in items(&instances) {
                    let id = i["AllocID"].as_str().unwrap_or("").to_string();
                    let state = self.state(&id, name).await;
                    seen.push(id);
                    match state {
                        Ok(State::Healthy) => ready.push(i),
                        Ok(State::Starting) => {
                            wait = true;
                            not.push(i);
                        }
                        Ok(State::Gone) => {}
                        Err(e) => {
                            ready.push(i);
                            notes.push(format!(
                                "new instances get requests before they are healthy, since nginr may not ask Nomad about them. Its token needs read-job ({e})"
                            ));
                        }
                    }
                }
                // one that says it is not well is better than nobody
                if ready.is_empty() {
                    ready = not;
                }
                read.extend(ready.into_iter().flat_map(instance));
            }
        }
        self.healthy.retain(|id, _| seen.contains(id));
        notes.dedup();
        serve(&self.server, By::Nomad, read, notes, &mut self.told).await;
        self.index = index;
        // health is not a change of the services, so nobody would tell
        if wait || index == 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            return Ok(());
        }
        let held = format!("{list}&index={index}&wait={HOLD}s");
        self.get(&held).await?;
        // a deployment registers many at once
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(())
    }

    async fn state(&mut self, id: &str, ns: &str) -> Result<State, String> {
        if self.healthy.contains_key(id) || !plain(id) {
            return Ok(State::Healthy);
        }
        let path = format!("/v1/allocation/{id}?namespace={ns}");
        let s = state(&self.get(&path).await?.0);
        if s == State::Healthy {
            self.healthy.insert(id.to_string(), ());
        }
        Ok(s)
    }
}

#[derive(Debug, PartialEq)]
enum State {
    Healthy,
    Starting,
    Gone,
}

fn state(alloc: &Value) -> State {
    let is = |k: &str, v: &str| alloc[k] == v;
    if !is("DesiredStatus", "run") || is("ClientStatus", "failed") || is("ClientStatus", "lost") {
        return State::Gone;
    }
    match alloc["DeploymentStatus"]["Healthy"].as_bool() {
        Some(true) => State::Healthy,
        Some(false) => State::Starting,
        // only a deployment waits for health, and a system job has none
        None if alloc["DeploymentID"].as_str().unwrap_or("").is_empty() => {
            match is("ClientStatus", "running") {
                true => State::Healthy,
                false => State::Starting,
            }
        }
        None => State::Starting,
    }
}

/// The apps that the tags of one instance ask for.
fn instance(v: &Value) -> Vec<Result<App, String>> {
    let name = v["ServiceName"].as_str().unwrap_or("?");
    let tags = items(&v["Tags"]).filter_map(|t| t.as_str()?.split_once('='));
    let all = App::read(name, tags.map(|(k, v)| (k.trim(), v))).into_iter();
    all.map(|mut a| {
        let bad = |e: String| format!("{name} is not served: {e}");
        let known = v["Port"].as_u64().and_then(|p| u16::try_from(p).ok());
        let port = a.port(known.into_iter()).map_err(bad)?;
        let ip = v["Address"].as_str().unwrap_or("");
        let ip = match ip.parse::<std::net::IpAddr>() {
            Ok(ip) if ip.is_ipv6() => format!("[{ip}]"),
            _ if crate::http::valid_host(ip.as_bytes()) && !ip.is_empty() => ip.to_string(),
            _ => return Err(bad("it has no address".into())),
        };
        a.ups = vec![format!("{ip}:{port}")];
        Ok(a)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn who_is_ready() {
        let is = |want: State, more: Value| {
            let mut v = json!({"DesiredStatus": "run", "ClientStatus": "running"});
            let more = more.as_object().unwrap().clone();
            v.as_object_mut().unwrap().extend(more);
            assert_eq!(state(&v), want, "{v}");
        };
        is(State::Healthy, json!({}));
        is(State::Starting, json!({"ClientStatus": "pending"}));
        is(
            State::Starting,
            json!({"DeploymentID": "d", "DeploymentStatus": null}),
        );
        let s = |h: bool| json!({"DeploymentID": "d", "DeploymentStatus": {"Healthy": h}});
        is(State::Healthy, s(true));
        is(State::Starting, s(false));
        is(State::Gone, json!({"DesiredStatus": "stop"}));
        is(State::Gone, json!({"ClientStatus": "lost"}));
    }

    #[test]
    fn instances() {
        let v = |ip: &str| {
            json!({"ServiceName": "web", "Address": ip, "Port": 23456,
                "Tags": ["blue", "nginr=a.com", "nginr.limit-rps=5"]})
        };
        let ups = |ip: &str| instance(&v(ip)).remove(0).map(|a| a.ups.concat());
        assert_eq!(ups("10.0.0.1").unwrap(), "10.0.0.1:23456");
        assert_eq!(ups("fd00::1").unwrap(), "[fd00::1]:23456");
        assert!(ups("").is_err() && ups("{env.X}").is_err());
    }
}
