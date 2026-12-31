//! `nginr ai …`: what the admin API can change while the server runs.
//!
//! A change is saved, and the config is built again with it. If that fails nothing is changed.

use super::keys::{self, good_name};
use super::provider::{self, Provider, Said};
use crate::saved::{self, Saved, change};
use crate::server::Server;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Everything there is, without a single secret.
pub fn show(server: &Server) -> Value {
    let rt = server.current.load();
    let (mut providers, mut keys, mut models) = (vec![], vec![], vec![]);
    let add = |to: &mut Vec<Value>, v: Value| {
        if !to.iter().any(|o| o["name"] == v["name"]) {
            to.push(v);
        }
    };
    for ai in &rt.ai {
        ai.providers
            .iter()
            .for_each(|p| add(&mut providers, p.show()));
        ai.keys.all().for_each(|k| add(&mut keys, k.show()));
        for m in &ai.models {
            let names: Vec<_> = m.targets.iter().map(|t| &*t.label).collect();
            let mut why = m.targets.iter().filter_map(|t| t.provider.trouble.as_ref());
            // those that stand for a whole provider say nothing new
            if m.name != names[0] {
                let v = json!({"name": m.name, "targets": names, "trouble": why.next(),
                    "from": super::from(m.saved)});
                add(&mut models, v);
            }
        }
    }
    for l in [&mut providers, &mut keys, &mut models] {
        l.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    }
    let known: Vec<_> = provider::names()
        .map(|(n, key)| json!({"name": n, "needs_key": key}))
        .collect();
    json!({
        "sites": sites(&rt), "public": rt.ai.iter().any(|a| a.public),
        "providers": providers, "keys": keys, "models": models, "known": known,
    })
}

/// Where clients find it.
pub fn sites(rt: &crate::config::build::Runtime) -> Vec<String> {
    use crate::config::parser::Node;
    fn has(n: &Node) -> bool {
        n.name == "ai" || n.children().iter().any(has)
    }
    let with = rt.doc.sites.iter().filter(|s| s.directives.iter().any(has));
    with.flat_map(|s| &s.addresses)
        .map(|a| url(rt, a))
        .collect()
}

/// The address of a site as a browser takes it.
pub fn url(rt: &crate::config::build::Runtime, a: &str) -> String {
    match a {
        a if a.contains("://") || ["tcp/", "udp/", "mail/"].iter().any(|k| a.starts_with(k)) => {
            a.to_string()
        }
        a if a.starts_with(':') => format!("http://localhost{a}"),
        a => match crate::config::build::parse_address(a) {
            Ok(p) if p.port == Some(rt.global.http_port) => format!("http://{a}"),
            _ => format!("https://{a}"),
        },
    }
}

fn read<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    // the message of serde can repeat a value, and that may be a key
    serde_json::from_slice(body)
        .map_err(|e| format!("the request is not valid, at column {}", e.column()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProvider {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    format: Vec<String>,
    #[serde(default)]
    key: String,
    /// It is there already and goes on with the key it has.
    #[serde(default)]
    keep: bool,
}

/// Add a provider or replace it. A key it refuses is not saved. One that can not be checked
/// now is.
pub async fn add_provider(server: &Arc<Server>, body: &[u8]) -> Result<Value, String> {
    let n: NewProvider = read(body)?;
    good_name(&n.name)?;
    let known = provider::names().find(|(k, _)| Some(*k) == n.kind.as_deref());
    let key = n.key.trim().to_string();
    let storage = server.current.load().global.storage.clone();
    let old = match n.keep && key.is_empty() {
        true => {
            let mut all = Saved::load(&storage)?.providers.into_iter();
            all.find(|p| p.name == n.name && p.has_key())
        }
        false => None,
    };
    if old.is_none() && key.is_empty() && n.urls.is_empty() && known.is_some_and(|(_, needs)| needs)
    {
        return Err(format!("{} needs a key", n.name));
    }
    let mut p = saved::Provider::new(&n.name, n.kind, n.urls, n.format);
    // whether all but the key is right, before the secret is made
    Provider::saved(&p, &storage)?;
    if !key.is_empty() {
        p.seal(&storage, &key)?;
    } else if let Some(old) = &old {
        // what is shown is `…/v1`, and what was typed may have been without it
        let (now, before) = (live_at(&p, &storage)?, live_at(old, &storage)?);
        if now == before {
            p.urls = old.urls.clone();
        }
        p.keep_key(old);
        // whoever changes the address must have the key, or it could be sent anywhere
        p.open(&storage)
            .map_err(|_| "with another address the key is needed again".to_string())?;
    }
    let live = Provider::saved(&p, &storage)?;
    let said = live.check().await;
    if said == Said::No {
        return Err(format!(
            "{} does not accept this key. Nothing was saved",
            n.name
        ));
    }
    let open = !key.is_empty() && live.places.iter().any(|p| in_the_open(&p.base));
    change(server, |s, _| {
        s.providers.retain(|o| o.name != p.name);
        s.providers.push(p);
        s.providers.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(())
    })
    .await?;
    let mut out = told(&said);
    out["sites"] = json!(sites(&server.current.load()));
    if open {
        out["note"] = "its key goes there without encryption, use https if you can".into();
    }
    Ok(out)
}

fn live_at(p: &saved::Provider, storage: &std::path::Path) -> Result<Vec<String>, String> {
    let p = Provider::saved(p, storage)?;
    Ok(p.places.iter().map(|p| p.base.to_string()).collect())
}

/// Plain HTTP to somewhere that is not this machine or a private network.
fn in_the_open(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("http://") else {
        return false;
    };
    let host = crate::http::strip_port(rest.split('/').next().unwrap_or(""));
    match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => !(ip.is_loopback() || ip.is_private()),
        Ok(std::net::IpAddr::V6(ip)) => !(ip.is_loopback() || ip.is_unique_local()),
        // a name without a dot is one of a container or this network
        Err(_) => host.contains('.'),
    }
}

fn told(s: &Said) -> Value {
    match s {
        Said::Yes(m) => json!({"works": true, "models": m}),
        Said::No => json!({"works": false, "why": "it does not accept the key"}),
        Said::Nothing(e) => json!({"works": null, "why": e}),
    }
}

/// Ask a provider whether it is there and takes the key.
pub async fn check(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    let rt = server.current.load_full();
    let mut all = rt.ai.iter().flat_map(|a| &a.providers);
    let p = all.find(|p| *p.name == *name).cloned();
    let p = p.ok_or_else(|| format!("there is no provider {name}"))?;
    Ok(told(&p.check().await))
}

pub async fn remove_provider(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    remove(server, "provider", name, |s| {
        let n = s.providers.len();
        s.providers.retain(|p| p.name != name);
        n != s.providers.len()
    })
    .await
}

async fn remove(
    server: &Arc<Server>,
    what: &str,
    name: &str,
    f: impl FnOnce(&mut Saved) -> bool,
) -> Result<Value, String> {
    change(server, |s, _| match f(s) {
        true => Ok(json!({"removed": name})),
        false => Err(format!(
            "there is no {what} {name} that was added by a command. What the Nginrfile has is changed there"
        )),
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    limits: Vec<String>,
    /// It is there already: only what it may do changes.
    #[serde(default)]
    change: bool,
}

/// Make a key for a client. This is the only time it can be seen.
pub async fn add_key(server: &Arc<Server>, body: &[u8]) -> Result<Value, String> {
    let n: NewKey = read(body)?;
    if n.change {
        return change_key(server, n).await;
    }
    let taken = |name: &str| {
        let rt = server.current.load();
        rt.ai.iter().any(|a| a.keys.all().any(|k| *k.name == *name))
    };
    if taken(&n.name) {
        return Err(format!(
            "there is a key {} already. Take another name, or remove it first with `nginr ai key {} --remove`",
            n.name, n.name
        ));
    }
    let (key, hash) = keys::create()?;
    let k = saved::Key {
        hint: saved::hint(&key),
        hash,
        name: n.name,
        models: n.models,
        limits: n.limits,
        created: keys::now(),
    };
    // says what is wrong with a name or a limit
    keys::Keys::default().add_saved(&k)?;
    change(server, |s, _| {
        if s.keys.iter().any(|o| o.name == k.name) {
            return Err(format!("there is a key {} already", k.name));
        }
        s.keys.push(k);
        Ok(())
    })
    .await?;
    let rt = server.current.load();
    Ok(json!({"key": key, "sites": sites(&rt), "public": rt.ai.iter().any(|a| a.public)}))
}

async fn change_key(server: &Arc<Server>, n: NewKey) -> Result<Value, String> {
    change(server, |s, _| {
        let k = s.keys.iter_mut().find(|k| k.name == n.name);
        let k = k.ok_or_else(|| format!("there is no key {} that can be changed here", n.name))?;
        (k.models, k.limits) = (n.models, n.limits);
        keys::Keys::default().add_saved(k)
    })
    .await?;
    Ok(json!({"status": "saved"}))
}

pub async fn remove_key(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    remove(server, "key", name, |s| {
        let n = s.keys.len();
        s.keys.retain(|p| p.name != name);
        n != s.keys.len()
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewModel {
    name: String,
    targets: Vec<String>,
}

/// Give a model a name, or change where it goes.
pub async fn add_model(server: &Arc<Server>, body: &[u8]) -> Result<Value, String> {
    let n: NewModel = read(body)?;
    good_name(&n.name)?;
    if n.targets.is_empty() || n.targets.len() > super::TRIES {
        return Err(format!("a model takes 1 to {} targets", super::TRIES));
    }
    let rt = server.current.load_full();
    let mut in_config = rt.ai.iter().flat_map(|a| &a.models);
    if in_config.any(|m| m.name == n.name && !m.saved) {
        return Err(format!(
            "the model {} is in the Nginrfile, change it there",
            n.name
        ));
    }
    for t in &n.targets {
        let p = t
            .split_once('/')
            .filter(|(_, m)| !m.is_empty() && !m.contains('*'));
        let Some((p, _)) = p else {
            return Err(format!(
                "'{t}' is not <provider>/<model>, such as anthropic/claude-opus-5-6"
            ));
        };
        let known = |a: &Arc<super::Ai>| a.providers.iter().any(|o| *o.name == *p);
        if !rt.ai.is_empty() && !rt.ai.iter().any(known) && Provider::named(p).trouble.is_some() {
            return Err(format!(
                "there is no provider {p} yet. Add it with `nginr ai add {p}`"
            ));
        }
    }
    change(server, |s, _| {
        s.models.retain(|m| m.name != n.name);
        s.models.push(saved::Model {
            name: n.name,
            targets: n.targets,
        });
        Ok(())
    })
    .await?;
    Ok(json!({"status": "saved"}))
}

pub async fn remove_model(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    remove(server, "model", name, |s| {
        let n = s.models.len();
        s.models.retain(|p| p.name != name);
        n != s.models.len()
    })
    .await
}

/// What the admin API has under `/ai`. None for a path that is not there.
pub async fn route(
    server: &Arc<Server>,
    method: &http::Method,
    path: &str,
    name: Option<&str>,
    body: &[u8],
) -> Option<Result<Value, String>> {
    let named = name.ok_or_else(|| "which one? Say ?name=".to_string());
    Some(match (method.as_str(), path) {
        ("GET", "/ai") => Ok(show(server)),
        ("POST", "/ai/providers") => add_provider(server, body).await,
        ("POST", "/ai/keys") => add_key(server, body).await,
        ("POST", "/ai/models") => add_model(server, body).await,
        ("POST", "/ai/check") => match named {
            Ok(n) => check(server, n).await,
            Err(e) => Err(e),
        },
        ("DELETE", what @ ("/ai/providers" | "/ai/keys" | "/ai/models")) => match (named, what) {
            (Err(e), _) => Err(e),
            (Ok(n), "/ai/providers") => remove_provider(server, n).await,
            (Ok(n), "/ai/keys") => remove_key(server, n).await,
            (Ok(n), _) => remove_model(server, n).await,
        },
        _ => return None,
    })
}
