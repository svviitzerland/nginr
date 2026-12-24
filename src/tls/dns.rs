//! DNS-01: prove control of a domain with a TXT record. Works without a port that is open
//! to the internet, and is the only way to a wildcard certificate.
//!
//! ```text
//! tls {
//!     dns cloudflare {$CF_TOKEN}
//! }
//! ```

use crate::config::parser::Node;
use crate::fetch::fetch;
use base64::Engine;
use http::Method;
use serde_json::{Value, json};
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
}

pub struct Dns {
    provider: Provider,
    /// How long a new record gets to reach every name server.
    pub wait: Duration,
}

/// Never shows the token.
impl std::fmt::Debug for Dns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.provider {
            Provider::Cloudflare { .. } => "Dns(cloudflare)",
            Provider::HttpReq { .. } => "Dns(httpreq)",
        })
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
                "{}: usage: {} cloudflare <api token> | httpreq <url> [<user> <password>]",
                n.loc(),
                n.name
            )
        };
        let mut wait = Duration::from_secs(20);
        let mut api = "https://api.cloudflare.com/client/v4".to_string();
        for c in n.children() {
            let v = c
                .args
                .first()
                .ok_or_else(|| format!("{}: {} needs a value", c.loc(), c.name))?;
            match c.name.as_str() {
                "wait" => {
                    wait = crate::util::parse_duration(v)
                        .ok_or_else(|| format!("{}: bad duration", c.loc()))?
                }
                "api" => api = v.trim_end_matches('/').to_string(),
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
                api,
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
            _ => return Err(usage()),
        };
        Ok(Dns { provider, wait })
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
        }
    }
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
