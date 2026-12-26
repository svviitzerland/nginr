//! Apps from a file or an address, for everything that nginr has no word for: a script, an
//! autoscaling group, an own control plane.
//!
//! ```text
//! {
//!     apps /etc/nginr/apps.json
//! }
//! ```
//!
//! ```json
//! [{"host": "app.example.com", "to": ["10.0.0.5:3000"], "limit-rps": 10}]
//! ```
//!
//! The options are those of the labels.

use super::api::{Api, At};
use super::labels::{App, serve};
use super::{By, items};
use crate::config::build::parse_address;
use crate::config::parser::Node;
use crate::server::Server;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
enum From {
    File(PathBuf),
    /// The server and what to ask it for.
    Url(At, String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cfg {
    from: From,
    every: Duration,
    token: Option<PathBuf>,
    ca: Option<PathBuf>,
}

impl Cfg {
    /// `apps <file | https://…> { every 10s  token_file /path  ca_file /path }`
    pub fn build(n: &Node) -> Result<Cfg, String> {
        let [a] = n.args.as_slice() else {
            return Err(format!("{}: apps takes one file or address", n.loc()));
        };
        let (from, every) = match a.contains("://") {
            true => {
                let bad = || format!("{}: '{a}' is not an address", n.loc());
                let u: http::Uri = a.parse().map_err(|_| bad())?;
                let (scheme, at) = u.scheme_str().zip(u.authority()).ok_or_else(bad)?;
                let at = At::parse(&format!("{scheme}://{at}"));
                let at = at.map_err(|e| format!("{}: {e}", n.loc()))?;
                let path = u.path_and_query().map_or("/", |p| p.as_str());
                (From::Url(at, path.to_string()), 10)
            }
            false => (From::File(a.into()), 1),
        };
        let mut cfg = Cfg {
            from,
            every: Duration::from_secs(every),
            token: None,
            ca: None,
        };
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("every", [_]) => cfg.every = c.duration()?.max(Duration::from_secs(1)),
                ("token_file", [v]) => cfg.token = Some(v.into()),
                ("ca_file", [v]) => cfg.ca = Some(v.into()),
                _ => return Err(format!("{}: unknown apps option '{}'", c.loc(), c.name)),
            }
        }
        Ok(cfg)
    }

    async fn read(&self) -> Result<Value, String> {
        match &self.from {
            From::File(p) => {
                let at = |e: String| format!("{}: {e}", p.display());
                let s = tokio::fs::read(p).await.map_err(|e| at(e.to_string()))?;
                serde_json::from_slice(&s).map_err(|e| at(e.to_string()))
            }
            From::Url(at, path) => {
                let api = Api {
                    at: at.clone(),
                    token: self.token.clone(),
                    ca: self.ca.clone(),
                    limit: Duration::from_secs(20),
                };
                api.get(path).await
            }
        }
    }
}

pub(super) async fn follow(server: Arc<Server>, cfg: Cfg) {
    let (mut last, mut told, mut wrong) = (None, Vec::new(), String::new());
    loop {
        let now = cfg.read().await.and_then(|v| match v.is_array() {
            true => Ok(v),
            false => Err("this is not a list of apps".into()),
        });
        match now {
            // the Nginrfile may have changed too, and then a site that it had is free
            Ok(v) => {
                wrong.clear();
                let version = super::version();
                if last.as_ref() != Some(&(v.clone(), version)) {
                    let read = items(&v).enumerate().map(|(i, a)| app(i, a)).collect();
                    let done = serve(&server, By::List, read, Vec::new(), &mut told).await;
                    last = done.then(|| (v, super::version()));
                }
            }
            // what was there stays: a half written file is no reason to take sites down
            Err(e) => {
                if wrong != e {
                    tracing::error!("apps: {e}. The last good list stays in use");
                }
                wrong = e;
            }
        }
        tokio::time::sleep(cfg.every).await;
    }
}

fn app(i: usize, v: &Value) -> Result<App, String> {
    let host = v["host"].as_str().unwrap_or("");
    let name = match v["name"].as_str() {
        Some(n) => n.to_string(),
        None if host.is_empty() => format!("number {}", i + 1),
        // two entries can be about two paths of a host
        None => format!("{host}{}", v["path"].as_str().unwrap_or("")),
    };
    let bad = |e: String| format!("{name} is not served: {e}");
    let all = v.as_object().into_iter().flatten();
    let mut labels = Vec::new();
    for (k, v) in all.filter(|(k, _)| !["host", "to", "name"].contains(&k.as_str())) {
        let v = match v {
            Value::String(s) => s.clone(),
            Value::Number(_) | Value::Bool(_) => v.to_string(),
            _ => return Err(bad(format!("{k} has to be one word or number"))),
        };
        labels.push((format!("nginr.{k}"), v));
    }
    labels.push(("nginr".into(), host.to_string()));
    let labels = labels.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    let mut a = App::read(&name, labels).remove(0);
    let one = v["to"].is_string().then_some(&v["to"]);
    if one.is_none() && !v["to"].is_array() && !v["to"].is_null() {
        return Err(bad("to is a list of addresses such as 10.0.0.5:3000".into()));
    }
    for to in items(&v["to"]).chain(one) {
        let to = to.as_str().unwrap_or("");
        let p = parse_address(to).ok().filter(|p| {
            let host = !p.host.is_empty() && crate::http::valid_host(p.host.as_bytes());
            host && p.port.is_some() && !p.tcp && !p.udp && !to.contains("://")
        });
        p.ok_or_else(|| bad(format!("'{to}' is not an address such as 10.0.0.5:3000")))?;
        a.ups.push(to.to_string());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn one_of_the_list() {
        let ok = |v: Value| app(0, &v).unwrap();
        let a = ok(
            json!({"host": "a.com", "to": ["10.0.0.5:3000", "app:80", "[::1]:80"], "limit-rps": 10, "waf": true}),
        );
        assert_eq!(a.ups.len(), 3);
        assert_eq!(
            (a.get("limit-rps"), a.get("waf")),
            (Some("10"), Some("true"))
        );
        for to in [
            "",
            "app",
            "{env.X}:80",
            "https://a.com:443",
            "a.com:80/x",
            "unix//run/x:1",
        ] {
            let v = json!({"host": "a.com", "to": [to]});
            assert!(app(0, &v).is_err(), "{to}");
        }
        assert!(app(0, &json!({"host": "a.com", "cors": {}})).is_err());
    }
}
