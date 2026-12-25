//! DNS-01: prove control of a domain with a TXT record. Works without a port that is open
//! to the internet, and is the only way to a wildcard certificate.
//!
//! ```text
//! tls {
//!     dns cloudflare {$CF_TOKEN}
//! }
//! ```
//!
//! Providers other than the ones below come as [plugins](crate::plugins).

use crate::config::parser::Node;
use crate::fetch::fetch;
use crate::plugins::Plugin;
use base64::Engine;
use http::Method;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(30);

enum Provider {
    Cloudflare {
        api: String,
        token: String,
    },
    /// The `httpreq` protocol of lego: POST {fqdn, value} to /present and /cleanup.
    HttpReq {
        url: String,
        auth: Option<String>,
    },
    Plugin {
        plugin: Arc<Plugin>,
        args: Vec<String>,
        api: Option<String>,
    },
}

pub struct Dns {
    provider: Provider,
    /// How long a new record gets to reach every name server.
    pub wait: Duration,
}

/// Never shows the token.
impl std::fmt::Debug for Dns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match &self.provider {
            Provider::Cloudflare { .. } => "cloudflare",
            Provider::HttpReq { .. } => "httpreq",
            Provider::Plugin { plugin, .. } => &plugin.about.name,
        };
        write!(f, "Dns({name})")
    }
}

/// What `present` made, for `cleanup`.
pub struct Record {
    zone: String,
    id: String,
}

impl Dns {
    /// `dns <provider> <argument>... { wait 20s }`
    pub fn build(n: &Node) -> Result<Dns, String> {
        let usage = || {
            format!(
                "{}: usage: {} cloudflare <api token> | httpreq <url> [<user> <password>] | <plugin> <its arguments>",
                n.loc(),
                n.name
            )
        };
        let mut wait = None;
        let mut api = None;
        for c in n.children() {
            let v = c
                .args
                .first()
                .ok_or_else(|| format!("{}: {} needs a value", c.loc(), c.name))?;
            match c.name.as_str() {
                "wait" => {
                    let d = crate::util::parse_duration(v);
                    wait = Some(d.ok_or_else(|| format!("{}: bad duration", c.loc()))?)
                }
                "api" => api = Some(v.trim_end_matches('/').to_string()),
                o => return Err(format!("{}: unknown {} option '{o}'", c.loc(), n.name)),
            }
        }
        if n.args.iter().any(String::is_empty) {
            return Err(format!(
                "{}: {} got an empty value. Is the environment variable set?",
                n.loc(),
                n.name
            ));
        }
        let args: Vec<&str> = n.args.iter().map(String::as_str).collect();
        let provider = match args.as_slice() {
            ["cloudflare", token] => Provider::Cloudflare {
                api: api.unwrap_or_else(|| "https://api.cloudflare.com/client/v4".into()),
                token: token.to_string(),
            },
            ["httpreq", url] => Provider::HttpReq {
                url: url.trim_end_matches('/').to_string(),
                auth: None,
            },
            ["httpreq", url, user, pass] => Provider::HttpReq {
                url: url.trim_end_matches('/').to_string(),
                auth: Some(format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
                )),
            },
            ["cloudflare" | "httpreq", ..] | [] => return Err(usage()),
            [name, args @ ..] => {
                // `dynamic_dns` looks for its function itself
                let f = if n.name == "dynamic_dns" {
                    "address"
                } else {
                    "present"
                };
                let plugin =
                    crate::plugins::need(name, f).map_err(|e| format!("{}: {e}", n.loc()))?;
                if args.len() != plugin.about.args.len() {
                    return Err(format!(
                        "{}: usage: {} {}",
                        n.loc(),
                        n.name,
                        plugin.about.usage()
                    ));
                }
                if let Some(w) = plugin.about.wait {
                    wait = wait.or(Some(Duration::from_secs(w.min(3600))));
                }
                Provider::Plugin {
                    plugin: Arc::new(plugin),
                    args: args.iter().map(|a| a.to_string()).collect(),
                    api,
                }
            }
        };
        Ok(Dns {
            provider,
            wait: wait.unwrap_or(Duration::from_secs(20)),
        })
    }

    pub async fn present(&self, name: &str, value: &str) -> Result<Record, String> {
        match &self.provider {
            Provider::Cloudflare { api, token } => {
                let zone = zone(api, token, name).await?;
                let url = format!("{api}/zones/{zone}/dns_records");
                let rec = json!({"type": "TXT", "name": name, "content": format!("\"{value}\""), "ttl": 60});
                let v = cloudflare(Method::POST, &url, token, Some(rec)).await?;
                let id = v["id"].as_str().ok_or("cloudflare: no record id")?;
                Ok(Record {
                    zone,
                    id: id.to_string(),
                })
            }
            Provider::HttpReq { url, auth } => {
                httpreq(&format!("{url}/present"), auth, name, value).await?;
                Ok(Record {
                    zone: name.to_string(),
                    id: value.to_string(),
                })
            }
            Provider::Plugin { plugin, args, api } => {
                let mut input = task(name, value, args);
                let state = plugin.call("present", input.clone(), api.clone()).await?;
                input["state"] = state;
                input["args"] = Value::Null;
                Ok(Record {
                    zone: String::new(),
                    id: input.to_string(),
                })
            }
        }
    }

    /// Whether this provider can point a name somewhere.
    pub fn can_address(&self) -> Result<(), String> {
        match &self.provider {
            Provider::HttpReq { .. } => Err("httpreq can only set TXT records".into()),
            _ => Ok(()),
        }
    }

    /// Point `name` to `ip` and nowhere else of that family.
    pub async fn address(&self, name: &str, ip: std::net::IpAddr) -> Result<(), String> {
        let kind = if ip.is_ipv4() { "A" } else { "AAAA" };
        match &self.provider {
            Provider::Cloudflare { api, token } => {
                // the name can be a zone itself
                let zone = zone(api, token, &format!("x.{name}")).await?;
                let url = format!("{api}/zones/{zone}/dns_records");
                let find = format!("{url}?type={kind}&name={name}");
                let have = cloudflare(Method::GET, &find, token, None).await?;
                let have = have.as_array().map(Vec::as_slice).unwrap_or_default();
                let ip = ip.to_string();
                match have {
                    [] => {
                        let rec = json!({"type": kind, "name": name, "content": ip, "ttl": 60});
                        cloudflare(Method::POST, &url, token, Some(rec)).await?;
                    }
                    [r] if r["content"] == ip.as_str() => {}
                    // only the address, so that it stays proxied if it is
                    [r] => {
                        let id = r["id"].as_str().ok_or("cloudflare: no record id")?;
                        let to = format!("{url}/{id}");
                        let new = json!({"content": ip});
                        cloudflare(Method::PATCH, &to, token, Some(new)).await?;
                    }
                    _ => {
                        return Err(format!(
                            "cloudflare: there are {} {kind} records with this name, delete all but one",
                            have.len()
                        ));
                    }
                }
                Ok(())
            }
            Provider::HttpReq { .. } => self.can_address(),
            Provider::Plugin { plugin, args, api } => {
                let mut input = task(name, "", args);
                input["type"] = json!(kind);
                input["ip"] = json!(ip.to_string());
                plugin.call("address", input, api.clone()).await.map(|_| ())
            }
        }
    }

    pub async fn cleanup(&self, r: Record) -> Result<(), String> {
        match &self.provider {
            Provider::Cloudflare { api, token } => {
                let url = format!("{api}/zones/{}/dns_records/{}", r.zone, r.id);
                cloudflare(Method::DELETE, &url, token, None)
                    .await
                    .map(|_| ())
            }
            Provider::HttpReq { url, auth } => {
                httpreq(&format!("{url}/cleanup"), auth, &r.zone, &r.id).await
            }
            Provider::Plugin { plugin, args, api } => {
                let old: Value = serde_json::from_str(&r.id).map_err(|e| e.to_string())?;
                let text = |k: &str| old[k].as_str().unwrap_or("").to_string();
                let mut input = task(&text("name"), &text("value"), args);
                input["state"] = old["state"].clone();
                let done = plugin.call("cleanup", input, api.clone()).await;
                done.map(|_| ())
            }
        }
    }
}

/// What a plugin is told. It has no clock of its own.
fn task(name: &str, value: &str, args: &[String]) -> Value {
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    json!({"name": name, "value": value, "args": args, "now": now})
}

async fn httpreq(url: &str, auth: &Option<String>, name: &str, value: &str) -> Result<(), String> {
    let mut h = vec![("content-type", "application/json")];
    if let Some(a) = auth {
        h.push(("authorization", a));
    }
    let body = json!({"fqdn": format!("{name}."), "value": value}).to_string();
    let (status, _) = fetch(Method::POST, url, &h, body, LIMIT).await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("httpreq: {url} answered {status}"))
    }
}

async fn cloudflare(
    method: Method,
    url: &str,
    token: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let auth = format!("Bearer {token}");
    let h = [
        ("authorization", auth.as_str()),
        ("content-type", "application/json"),
    ];
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let (status, b) = fetch(method, url, &h, body, LIMIT)
        .await
        .map_err(|e| format!("cloudflare: {e}"))?;
    let mut v: Value = serde_json::from_slice(&b).unwrap_or_default();
    if status.is_success() && v["success"] == json!(true) {
        return Ok(v["result"].take());
    }
    let why = v["errors"][0]["message"]
        .as_str()
        .unwrap_or("no reason given");
    Err(format!("cloudflare: {status}: {why}"))
}

/// The zone a name is in: the longest suffix the account has.
async fn zone(api: &str, token: &str, name: &str) -> Result<String, String> {
    let mut rest = name;
    while let Some((_, up)) = rest.split_once('.') {
        rest = up;
        if !rest.contains('.') {
            break;
        }
        let v = cloudflare(
            Method::GET,
            &format!("{api}/zones?name={rest}"),
            token,
            None,
        )
        .await?;
        if let Some(id) = v[0]["id"].as_str() {
            return Ok(id.to_string());
        }
    }
    Err(format!("cloudflare: the token has no zone for {name}"))
}
