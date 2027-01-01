//! Commands that change a running server: `nginr ai …`. They talk to its admin API, so what
//! they change is there at once, and the server is the one who writes the files.

use clap::Subcommand;
use serde_json::{Value, json};
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::time::Duration;

const ADDRESS: &str = "localhost:2019";

#[derive(Subcommand)]
pub enum Ai {
    /// Add a provider: `nginr ai add anthropic`. It asks for the key and keeps it encrypted
    ///
    /// The ones nginr knows are anthropic, openai, openrouter, gemini, groq, mistral, deepseek,
    /// xai, together and ollama. Others need an address: `nginr ai add gpu http://10.0.0.5:8000`
    Add {
        provider: String,
        /// Its address, if it is not the usual one. Several share the work
        urls: Vec<String>,
        /// Call it something else, for a second account at the same provider
        #[arg(long)]
        name: Option<String>,
        /// What a server of your own speaks: openai, anthropic or both
        #[arg(long, value_delimiter = ',')]
        format: Vec<String>,
        /// Admin API of the server
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Remove a provider
    Remove {
        provider: String,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Generate a key for an app: `nginr ai key web --limit 1M/day`
    Key {
        /// What the key is for, shown in logs and metrics
        name: String,
        /// The only models it may use, such as `smart` or `openai/*`
        #[arg(long, value_delimiter = ',')]
        models: Vec<String>,
        /// Tokens such as 1M/day, or requests such as 60r/m
        #[arg(long, value_delimiter = ',')]
        limit: Vec<String>,
        /// The app can not use it any more
        #[arg(long, conflicts_with_all = ["models", "limit", "offline"])]
        remove: bool,
        /// Only print a key and its line for the Nginrfile, without a server
        #[arg(long, conflicts_with_all = ["models", "limit"])]
        offline: bool,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Open an address for your apps: `nginr ai open ai.example.com`
    Open {
        site: String,
        /// Close it again
        #[arg(long)]
        remove: bool,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Name a model, with others that take over: `nginr ai model smart anthropic/… openai/…`
    Model {
        name: String,
        /// <provider>/<model>, tried in this order
        #[arg(required_unless_present = "remove")]
        targets: Vec<String>,
        #[arg(long, conflicts_with = "targets")]
        remove: bool,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Show providers, models and keys, and whether the providers answer
    List {
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
}

#[derive(Subcommand)]
pub enum Site {
    /// Put an app or a folder on the internet: `nginr site add app.example.com localhost:3000`
    ///
    /// The certificate comes by itself. Several apps share the work.
    /// For an app behind a router there is `nginr tunnel add`.
    Add {
        site: String,
        /// Where the app is, or a folder such as /srv/www
        #[arg(required = true)]
        to: Vec<String>,
        /// Send visitors to a URL instead: `nginr site add old.com https://new.com --redirect`
        #[arg(long)]
        redirect: bool,
        /// The folder is an app with one page, such as React or Vue
        #[arg(long)]
        spa: bool,
        /// The folder has PHP in it. Say --php=127.0.0.1:9000 if nginr does not find it
        #[arg(long, num_args = 0..=1, require_equals = true, value_name = "WHERE")]
        php: Option<Option<String>>,
        /// A path that leads to another app, which sees what comes after it
        #[arg(long, num_args = 2, value_names = ["PATH", "APP"], action = clap::ArgAction::Append)]
        path: Vec<String>,
        /// How several apps share the visitors: round_robin, smart or sticky
        #[arg(long)]
        balance: Option<String>,
        /// Ask every app here whether it is well, such as /health
        #[arg(long)]
        health: Option<String>,
        /// Only let in who knows the password of this user, which is asked for
        #[arg(long, value_name = "USER")]
        login: Option<String>,
        /// Look for attacks in requests
        #[arg(long)]
        waf: bool,
        /// Only let these addresses or networks in
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,
        /// How much one visitor may ask for, such as 20r/s
        #[arg(long)]
        rate: Option<String>,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Remove a site that was added by a command
    Remove {
        site: String,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Show all sites
    List {
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
}

#[derive(Subcommand)]
pub enum Tunnel {
    /// On the server: add a tunnel, `nginr tunnel add app.example.com`
    ///
    /// It makes a key and says what to run on the machine with the app. Add ports for what is
    /// not a website: `nginr tunnel add app.example.com tcp/:2222 udp/:51820`
    Add {
        #[arg(required = true, value_name = "ADDRESS")]
        site: Vec<String>,
        /// The name of the tunnel. Without it the first part of the address. With one that is
        /// there already, this is one more app in it
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// On the server: take addresses away, and the key with the last one
    Remove {
        #[arg(required = true, value_name = "ADDRESS")]
        site: Vec<String>,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
}

#[derive(Subcommand)]
pub enum Notify {
    /// Add somebody who hears when an app is down: `nginr notify add telegram`
    ///
    /// It asks for what is missing, sends a first message and keeps the rest encrypted.
    Add {
        /// telegram, discord, slack, ntfy or webhook
        kind: String,
        /// The address, or the token and the chat for Telegram. Better leave them out and be
        /// asked, or they stay in the history of your shell
        to: Vec<String>,
        /// Call it something else, for a second one of the same kind
        #[arg(long)]
        name: Option<String>,
        /// What to hear of: app, certificate, tunnel, or "errors 20 in 5m". Also bans and waf
        #[arg(long)]
        on: Vec<String>,
        /// How long something has to be down first, such as 3m
        #[arg(long)]
        after: Option<String>,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Take one out
    Remove {
        name: String,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Show who hears of what
    List {
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Send a test message to all of them, also to those in the Nginrfile
    Test {
        #[arg(default_value = "This is a test. Messages from nginr arrive here.")]
        text: String,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
}

#[derive(Subcommand)]
pub enum Ui {
    /// Open the web interface at an address: `nginr ui open admin.example.com`
    Open {
        site: String,
        /// Close it again
        #[arg(long)]
        remove: bool,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Set the password of somebody, who is added if not there yet
    Password {
        /// Their name
        #[arg(default_value = "admin")]
        name: String,
        /// They may look and change nothing
        #[arg(long)]
        look: bool,
        /// Only take their authenticator app away, for a lost phone. The password stays
        #[arg(long, conflicts_with = "look")]
        no_app: bool,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Show who may use the web interface
    List {
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
    /// Take somebody out, which ends what they have open
    Remove {
        name: String,
        #[arg(long, default_value = ADDRESS)]
        address: String,
    },
}

pub const UNREACHABLE: &str = "cannot reach admin API";

/// Minimal blocking HTTP/1.1 client for the admin API (keeps the CLI dependency-free).
pub fn admin(address: &str, method: &str, path: &str, body: &str) -> Result<String, String> {
    let addr = if address.starts_with("localhost:") {
        address.replacen("localhost", "127.0.0.1", 1)
    } else {
        address.to_string()
    };
    let mut s = std::net::TcpStream::connect(&addr)
        .map_err(|e| format!("{UNREACHABLE} at {address}: {e} (is nginr running?)"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    let (head, payload) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let text = payload.trim().to_string();
    match head.starts_with("HTTP/1.1 2") {
        true => Ok(text),
        false => Err(text),
    }
}

/// The same with JSON in both directions, and errors as they are meant to be read.
pub fn ask(address: &str, method: &str, path: &str, body: Value) -> Result<Value, String> {
    let body = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    let r = admin(address, method, path, &body);
    let r = r.map_err(|e| match serde_json::from_str::<Value>(&e) {
        Ok(v) if v["error"] == "not found" => {
            "the running nginr is older than this command. Restart it first".into()
        }
        Ok(v) => v["error"].as_str().unwrap_or(&e).to_string(),
        Err(_) if e.is_empty() => "nginr did not answer".into(),
        Err(_) => e,
    })?;
    serde_json::from_str(&r).map_err(|e| e.to_string())
}

/// Ask for something that nobody should see. From a pipe it is the first line.
pub fn hidden(what: &str) -> Result<String, String> {
    let input = std::io::stdin();
    let mut s = String::new();
    if !input.is_terminal() {
        input.read_line(&mut s).map_err(|e| e.to_string())?;
        return Ok(s.trim().to_string());
    }
    eprint!("{what}: ");
    let _ = std::io::stderr().flush();
    let _quiet = Quiet::new();
    input.read_line(&mut s).map_err(|e| e.to_string())?;
    eprintln!();
    Ok(s.trim().to_string())
}

/// The terminal does not show what is typed for as long as this lives.
struct Quiet {
    #[cfg(unix)]
    old: Option<libc::termios>,
}

impl Quiet {
    #[cfg(unix)]
    fn new() -> Quiet {
        // SAFETY: termios is plain data, and it is only used if tcgetattr has filled it.
        let old = unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            (libc::tcgetattr(0, &mut t) == 0).then_some(t)
        };
        if let Some(mut t) = old {
            t.c_lflag &= !libc::ECHO;
            // SAFETY: `t` came from tcgetattr on the same terminal.
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &t) };
        }
        Quiet { old }
    }
    #[cfg(not(unix))]
    fn new() -> Quiet {
        Quiet {}
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(t) = &self.old {
            // SAFETY: puts back what tcgetattr said.
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, t) };
        }
    }
}

pub fn encoded(name: &str) -> String {
    percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn list(v: &Value) -> Vec<&str> {
    let all = v.as_array().into_iter().flatten();
    all.filter_map(Value::as_str).collect()
}

pub fn ai(c: Ai) -> i32 {
    let r = match c {
        Ai::Add {
            provider,
            urls,
            name,
            format,
            address,
        } => add(&address, provider, urls, name, format),
        Ai::Remove { provider, address } => {
            let path = format!("/ai/providers?name={}", encoded(&provider));
            ask(&address, "DELETE", &path, Value::Null).map(|_| println!("✓ {provider} is removed"))
        }
        Ai::Key {
            name,
            remove: true,
            address,
            ..
        } => {
            let path = format!("/ai/keys?name={}", encoded(&name));
            ask(&address, "DELETE", &path, Value::Null)
                .map(|_| println!("✓ {name} is removed, the key does not work any more"))
        }
        Ai::Key {
            name,
            offline: true,
            ..
        } => nginr::ai::keys::create().map(|(key, hash)| {
            println!("For the app, shown only now:\n\n    {key}\n");
            println!("For the ai block of the Nginrfile:\n\n    key {name} {hash}");
        }),
        Ai::Key {
            name,
            models,
            limit,
            address,
            ..
        } => key(&address, name, models, limit),
        Ai::Model {
            name,
            remove: true,
            address,
            ..
        } => {
            let path = format!("/ai/models?name={}", encoded(&name));
            ask(&address, "DELETE", &path, Value::Null).map(|_| println!("✓ {name} is removed"))
        }
        Ai::Model {
            name,
            targets,
            address,
            ..
        } => {
            let body = json!({"name": name, "targets": targets});
            ask(&address, "POST", "/ai/models", body)
                .map(|_| println!("✓ {name} is {}", targets.join(", then ")))
        }
        Ai::Open {
            site,
            remove: true,
            address,
        } => gone(&address, &site),
        Ai::Open { site, address, .. } => {
            let body = json!({"address": site, "kind": "ai"});
            ask(&address, "POST", "/sites", body)
                .map(|v| println!("✓ {}", v["url"].as_str().unwrap_or("")))
        }
        Ai::List { address } => show(&address),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("✗ {e}");
            1
        }
    }
}

fn add(
    address: &str,
    provider: String,
    urls: Vec<String>,
    name: Option<String>,
    format: Vec<String>,
) -> Result<(), String> {
    // also tells whether there is a server before somebody looks for his key
    let have = ask(address, "GET", "/ai", Value::Null)?;
    let known = have["known"].as_array().into_iter().flatten();
    let known = known.into_iter().find(|k| k["name"] == *provider);
    if known.is_none() && urls.is_empty() {
        let all = have["known"].as_array().into_iter().flatten();
        let all: Vec<_> = all.filter_map(|k| k["name"].as_str()).collect();
        return Err(format!(
            "nginr does not know {provider}. It knows {}. For another one add its address, such as `nginr ai add {provider} http://10.0.0.5:8000`",
            all.join(", ")
        ));
    }
    let name = name.unwrap_or_else(|| provider.clone());
    let key = match known {
        Some(k) if k["needs_key"] == true => hidden(&format!("Key of {name} (stays hidden)"))?,
        Some(_) if urls.is_empty() => String::new(),
        _ => hidden(&format!("Key of {name} (stays hidden, empty for none)"))?,
    };
    let body = json!({
        "name": name, "kind": known.map(|k| &k["name"]), "urls": urls, "format": format, "key": key,
    });
    let r = ask(address, "POST", "/ai/providers", body)?;
    let models = list(&r["models"]);
    match r["why"].as_str() {
        None => println!("✓ {name} works, with {} models", models.len()),
        Some(why) => println!("! {name} is saved, but it could not be checked: {why}"),
    }
    if let Some(n) = r["note"].as_str() {
        println!("! {n}");
    }
    if let Some(m) = models.first() {
        println!("  Use them as {name}/<model>, such as {name}/{m}");
    }
    if list(&r["sites"]).is_empty() {
        println!("! No site has `ai` yet. Open one with `nginr ai open ai.example.com`");
    } else if have["keys"].as_array().is_none_or(Vec::is_empty) && have["public"] != true {
        println!("\nNow generate a key for your app with `nginr ai key web`");
    }
    Ok(())
}

fn key(address: &str, name: String, models: Vec<String>, limit: Vec<String>) -> Result<(), String> {
    let body = json!({"name": name, "models": models, "limits": limit});
    let r = ask(address, "POST", "/ai/keys", body)?;
    let key = r["key"].as_str().unwrap_or("");
    println!("Key for {name}, shown only now:\n\n    {key}\n");
    if r["public"] == true {
        println!("! A site has `public`, there it works without a key too\n");
    }
    let sites = list(&r["sites"]);
    let site = sites.first().copied().unwrap_or("https://ai.example.com");
    println!("An app that uses OpenAI:\n");
    println!("    OPENAI_BASE_URL={site}/v1\n    OPENAI_API_KEY={key}\n");
    println!("An app that uses Anthropic, such as Claude Code:\n");
    println!("    ANTHROPIC_BASE_URL={site}\n    ANTHROPIC_API_KEY={key}");
    if sites.is_empty() {
        println!("\n! No site has `ai` yet. Open one with `nginr ai open ai.example.com`");
    }
    Ok(())
}

fn short(n: u64) -> String {
    match n {
        1_000_000.. => format!("{:.1}M", n as f64 / 1e6),
        10_000.. => format!("{}k", n / 1000),
        _ => n.to_string(),
    }
}

fn show(address: &str) -> Result<(), String> {
    let v = ask(address, "GET", "/ai", Value::Null)?;
    let all = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    let here = |x: &Value| match x["from"] == "config" {
        true => "  (Nginrfile)",
        false => "",
    };
    match list(&v["sites"]).as_slice() {
        [] => println!("No site has `ai` yet. Open one with `nginr ai open ai.example.com`"),
        s => println!("Address    {}", s.join(", ")),
    }
    println!("\nProviders");
    let providers = all("providers");
    // each may take seconds, so all at once
    let checks: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> = providers
            .iter()
            .map(|p| {
                let path = format!(
                    "/ai/check?name={}",
                    encoded(p["name"].as_str().unwrap_or(""))
                );
                s.spawn(move || ask(address, "POST", &path, Value::Null))
            })
            .collect();
        runs.into_iter()
            .map(|r| r.join().unwrap_or(Err("the check failed".into())))
            .collect()
    });
    for (p, c) in providers.iter().zip(checks) {
        let (sign, text) = match c {
            Ok(c) if c["works"] == true => ("✓", format!("{} models", list(&c["models"]).len())),
            Ok(c) if c["works"] == false => ("✗", c["why"].as_str().unwrap_or("").to_string()),
            Ok(c) => ("!", c["why"].as_str().unwrap_or("").to_string()),
            Err(e) => ("!", e),
        };
        let hint = match p["hint"].as_str() {
            Some(h) if !h.is_empty() => format!("key …{h}"),
            _ if p["key"] == true => "key".into(),
            _ => String::new(),
        };
        let name = p["name"].as_str().unwrap_or("");
        println!("  {sign} {name:<14} {hint:<10} {text}{}", here(p));
    }
    if providers.is_empty() {
        println!("  none, add one with `nginr ai add anthropic`");
    }
    if !all("models").is_empty() {
        println!("\nModels");
    }
    for m in all("models") {
        let sign = if m["trouble"].is_null() { "✓" } else { "!" };
        let name = m["name"].as_str().unwrap_or("");
        let to = list(&m["targets"]).join(", then ");
        println!("  {sign} {name:<14} {to}{}", here(&m));
    }
    println!("\nKeys");
    let keys = all("keys");
    for k in &keys {
        let hint = match k["hint"].as_str() {
            Some(h) if !h.is_empty() => format!("…{h}"),
            _ => String::new(),
        };
        let limits = k["limits"].as_array().into_iter().flatten();
        let limits: Vec<_> = limits
            .map(|l| {
                let used = short(l["used"].as_u64().unwrap_or(0));
                format!("{used} of {}", l["limit"].as_str().unwrap_or(""))
            })
            .collect();
        let limits = match limits.is_empty() {
            true => "no limit".to_string(),
            false => limits.join(", "),
        };
        let models = match list(&k["models"]).as_slice() {
            [] => "all models".to_string(),
            m => m.join(", "),
        };
        let name = k["name"].as_str().unwrap_or("");
        println!("    {name:<14} {hint:<10} {limits}, {models}{}", here(k));
    }
    if keys.is_empty() {
        match v["public"] == true {
            true => println!("  none needed, the site is `public`"),
            false => println!("  none, generate one with `nginr ai key web`"),
        }
    }
    Ok(())
}

fn done(r: Result<(), String>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("✗ {e}");
            1
        }
    }
}

/// What a site that is there already looks like, so that adding it again changes it. One that was
/// made by `nginr ai open` or `nginr ui open` is not a site that this command may replace.
fn saved(address: &str, site: &str) -> Result<Option<Value>, String> {
    let site = site.trim().trim_end_matches('/').to_ascii_lowercase();
    let have = ask(address, "GET", "/sites", Value::Null)?;
    let mut all = have["sites"].as_array().into_iter().flatten();
    let old = all.find(|s| s["address"] == site && s["kind"] != "ai" && s["kind"] != "ui");
    Ok(old.cloned())
}

/// What kept people out of the site until now and is not in the new command. Nobody should open
/// a site without noticing.
fn lost(old: &Value, new: &Value) -> Vec<&'static str> {
    let has = |v: &Value| match v {
        Value::Array(a) => !a.is_empty(),
        v => !v.is_null() && *v != false,
    };
    let all = [
        ("login", "--login"),
        ("allow", "--allow"),
        ("firewall", "--waf"),
        ("rate", "--rate"),
    ];
    let gone = all.iter().filter(|(k, _)| has(&old[*k]) && !has(&new[*k]));
    gone.map(|(_, option)| *option).collect()
}

pub fn site(c: Site) -> i32 {
    done(match c {
        Site::Add {
            site,
            to,
            redirect,
            spa,
            php,
            path,
            balance,
            health,
            login,
            waf,
            allow,
            rate,
            address,
        } => {
            let folder = match to.as_slice() {
                [f] if !redirect && !port(&site) && !mail(&site) => folder(f),
                _ => None,
            };
            let (kind, to) = match folder {
                Some(f) => ("files", vec![f]),
                None if redirect => ("redirect", to),
                None if port(&site) => ("stream", to),
                None if mail(&site) => ("mail", to),
                None => ("proxy", to),
            };
            let php = match php.map(|p| p.map_or_else(find_php, Ok)).transpose() {
                Ok(p) => p,
                Err(e) => return done(Err(e)),
            };
            let paths: Vec<Value> = path
                .chunks(2)
                .map(|p| json!({"path": p[0], "to": p[1]}))
                .collect();
            let login = match login.map(|user| {
                let what = format!("Password for {user} (stays hidden)");
                hidden(&what).map(|p| json!({"user": user, "password": p}))
            }) {
                Some(Err(e)) => return done(Err(e)),
                l => l.and_then(Result::ok),
            };
            let more = json!({"health": health, "spa": spa, "php": php, "paths": paths});
            let old = match saved(&address, &site) {
                Ok(old) => old,
                Err(e) => return done(Err(e)),
            };
            let body = json!({"address": site, "kind": kind, "to": to, "firewall": waf, "balance": balance, "login": login, "more": more,
                "allow": allow, "rate": rate, "shows_key": true, "was": old.as_ref().map(|o| &o["address"])});
            let lost = old.map_or(Vec::new(), |o| lost(&o, &body));
            ask(&address, "POST", "/sites", body).map(|v| {
                let url = v["url"].as_str().unwrap_or("");
                println!("✓ {url}");
                if !lost.is_empty() {
                    let lost = lost.join(", ");
                    println!("! It no longer has {lost}. Run this again with it to have it back");
                }
                for t in v["tunnels"].as_array().into_iter().flatten() {
                    at_home(url, t, "--to localhost:3000");
                }
            })
        }
        Site::Remove { site, address } => gone(&address, &site),
        Site::List { address } => ask(&address, "GET", "/sites", Value::Null).map(|v| {
            for s in v["sites"].as_array().into_iter().flatten() {
                let to = match s["kind"].as_str() {
                    Some(k @ ("ai" | "ui")) => k.into(),
                    _ => list(&s["to"]).join(", "),
                };
                let off = if s["off"] == true { "  (off)" } else { "" };
                println!("  {:<32} {to}{off}", s["url"].as_str().unwrap_or(""));
            }
            for s in v["others"].as_array().into_iter().flatten() {
                let from = match s["from"].as_str() {
                    Some("docker") => "(container)",
                    Some("kubernetes") => "(Ingress)",
                    Some("apps") => "(found)",
                    _ => "(Nginrfile)",
                };
                println!("  {:<32} {from}", s["url"].as_str().unwrap_or(""));
            }
        }),
    })
}

fn gone(address: &str, site: &str) -> Result<(), String> {
    let path = format!("/sites?name={}", encoded(site));
    ask(address, "DELETE", &path, Value::Null).map(|_| println!("✓ {site} is removed"))
}

/// The folder that is meant, seen from where the command runs. None if this is an app.
fn folder(to: &str) -> Option<String> {
    let looks = to.starts_with(['/', '.']) || (!to.contains(':') && Path::new(to).is_dir());
    if !looks {
        return None;
    }
    // `..` is taken out here, and a symbolic link stays one: it may lead somewhere else tomorrow
    let mut p = std::path::PathBuf::new();
    for c in std::path::absolute(to).ok()?.components() {
        match c {
            std::path::Component::ParentDir => {
                p.pop();
            }
            c => p.push(c),
        }
    }
    Some(p.display().to_string())
}

/// The socket of PHP-FPM where the packages of the distributions put it.
fn find_php() -> Result<String, String> {
    let mut all: Vec<_> = ["/run/php", "/run/php-fpm", "/var/run/php"]
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|d| d.flatten().map(|f| f.path()))
        .filter(|f| f.extension().is_some_and(|e| e == "sock"))
        .collect();
    all.sort();
    // the one without a version leads to the one that is in use
    let plain = all.iter().find(|f| f.ends_with("php-fpm.sock"));
    let found = plain.or(all.last()).ok_or(
        "there is no PHP-FPM here that nginr finds. Say where it is, such as --php=127.0.0.1:9000 or --php=unix//run/php/php-fpm.sock",
    )?;
    println!("PHP is at {}", found.display());
    Ok(format!("unix/{}", found.display()))
}

/// Whether this is a port for TCP or UDP, and not a site.
fn port(site: &str) -> bool {
    site.starts_with("tcp/") || site.starts_with("udp/")
}

/// Whether this is a mail server.
fn mail(site: &str) -> bool {
    site.starts_with("mail/")
}

pub fn tunnel(c: Tunnel) -> i32 {
    done(match c {
        Tunnel::Remove { site, address } => site.iter().try_for_each(|s| gone(&address, s)),
        Tunnel::Add {
            site,
            name,
            address,
        } => tunnel_add(&address, site, name),
    })
}

fn tunnel_add(address: &str, all: Vec<String>, name: Option<String>) -> Result<(), String> {
    let (ports, sites): (Vec<_>, Vec<_>) = all.into_iter().partition(|s| port(s));
    let site = match sites.as_slice() {
        [] => None,
        [s] => Some(s.as_str()),
        [_, more, ..] => {
            return Err(format!(
                "one address at a time. Add {more} after it, with --name if it is in the same tunnel"
            ));
        }
    };
    let Some(name) = name.or_else(|| site.map(first_part)) else {
        return Err(format!(
            "say with --name which tunnel, or make one: `nginr tunnel add app.example.com {}`",
            ports.join(" ")
        ));
    };
    let route = format!("{}{name}", nginr::proxy::home::PREFIX);
    let have = ask(address, "GET", "/sites", Value::Null)?;
    let mut used = have["sites"].as_array().into_iter().flatten();
    let used = used.any(|s| list(&s["to"]).contains(&route.as_str()));
    let (mut url, mut made, mut apps) = (String::new(), Value::Null, Vec::new());
    if let Some(s) = site {
        // one more site in a tunnel is another app, so it needs a name
        let app = Some(first_part(s)).filter(|a| used && *a != name);
        let to = app
            .as_ref()
            .map_or(route.clone(), |a| format!("{route}/{a}"));
        let body = json!({"address": s, "kind": "proxy", "to": [to], "shows_key": true});
        let v = ask(address, "POST", "/sites", body)?;
        url = v["url"].as_str().unwrap_or("").to_string();
        println!("✓ {url}");
        made = v["tunnels"].get(0).cloned().unwrap_or_default();
        match app {
            Some(a) => apps.push(format!("--to {a}=localhost:3000")),
            None if used => println!(
                "It uses the tunnel {name}, which is there already. For another app add --name with another tunnel, or take an address that begins differently"
            ),
            None => apps.push("--to localhost:3000".into()),
        }
    }
    let mut bad = Ok(());
    for p in &ports {
        let n = p.rsplit(':').next().unwrap_or("");
        let body = json!({"address": p, "kind": "stream", "to": [format!("{route}/{n}")]});
        if let Err(e) = ask(address, "POST", "/sites", body) {
            // what is there already still needs its key shown
            bad = Err(format!("{p}: {e}"));
            break;
        }
        println!("✓ {p}");
        let how = if p.starts_with("udp/") {
            "--udp"
        } else {
            "--to"
        };
        apps.push(format!("{how} {n}=localhost:{n}"));
    }
    match (made.is_object(), apps.is_empty()) {
        (true, _) => at_home(&url, &made, &apps.join(" ")),
        (false, false) => println!(
            "\nAdd this to `nginr tunnel` on the machine with your app, and start it again.\n\n  {}\n",
            apps.join(" ")
        ),
        _ => {}
    }
    bad
}

/// `app` of `https://app.example.com:8443`.
pub fn first_part(site: &str) -> String {
    let host = site.split_once("://").map_or(site, |(_, h)| h);
    let first = host.split(['.', ':']).next().unwrap_or("").to_lowercase();
    match nginr::proxy::home::good_name(&first) {
        true => first,
        false => "home".into(),
    }
}

/// What to run where the app is.
fn at_home(url: &str, t: &Value, apps: &str) {
    let [name, key] = ["name", "key"].map(|k| t[k].as_str().unwrap_or(""));
    // it calls over HTTPS, and a name for many is none to call
    let server = url.strip_prefix("https://").filter(|h| !h.contains('*'));
    let server = server.unwrap_or("<a name of this server>");
    // what `nginr tunnel` takes by itself
    let name = match first_part(server) == name {
        true => String::new(),
        false => format!(" --name {name}"),
    };
    println!(
        "\nRun this on the machine with your app. The key is only shown now.\n\n  \
         export NGINR_TUNNEL_KEY={key}\n  nginr tunnel {server}{name} {apps}\n"
    );
}

pub fn notify(c: Notify) -> i32 {
    done(match c {
        Notify::Add {
            kind,
            mut to,
            name,
            on,
            after,
            address,
        } => {
            let name = name.unwrap_or_else(|| kind.clone());
            // also tells whether there is a server before somebody looks for a token
            let asked = ask(&address, "GET", "/notify", Value::Null).and_then(|_| {
                let missing: &[&str] = match (kind.as_str(), to.len()) {
                    ("telegram", 0) => &["Token of the bot, from @BotFather", "Number of the chat"],
                    ("telegram", 1) => &["Number of the chat"],
                    ("discord" | "slack" | "webhook", 0) => &["Address of the webhook"],
                    ("ntfy", 0) => &["Address, such as https://ntfy.sh/my-topic"],
                    _ => &[],
                };
                for m in missing {
                    to.push(hidden(&format!("{m} (stays hidden)"))?);
                }
                Ok(())
            });
            let body = json!({"name": name, "kind": kind, "to": to, "on": on, "after": after});
            asked
                .and_then(|()| ask(&address, "POST", "/notify", body))
                .map(|_| println!("✓ {name} works, a first message is on its way to you"))
        }
        Notify::Remove { name, address } => {
            let path = format!("/notify?name={}", encoded(&name));
            ask(&address, "DELETE", &path, Value::Null).map(|_| println!("✓ {name} is removed"))
        }
        Notify::List { address } => ask(&address, "GET", "/notify", Value::Null).map(|v| {
            let all = v["notify"].as_array().cloned().unwrap_or_default();
            if all.is_empty() {
                println!("Nobody hears of anything yet. Add one with `nginr notify add telegram`");
            }
            for n in all {
                let from = if n["from"] == "config" {
                    "  (Nginrfile)"
                } else {
                    ""
                };
                let name = n["name"].as_str().unwrap_or("");
                println!("  {name:<16} {}{from}", list(&n["on"]).join(", "));
            }
        }),
        Notify::Test { text, address } => {
            ask(&address, "POST", "/notify/test", json!({"text": text})).and_then(|v| {
                let all = v["sent"].as_array().cloned().unwrap_or_default();
                if all.is_empty() {
                    return Err(
                        "nobody is there to hear it. Add one with `nginr notify add telegram`"
                            .into(),
                    );
                }
                let mut bad = 0;
                for n in &all {
                    let name = n["name"].as_str().unwrap_or("");
                    match n["error"].as_str() {
                        None => println!("✓ {name}"),
                        Some(e) => {
                            bad += 1;
                            eprintln!("✗ {name}: {e}");
                        }
                    }
                }
                match bad {
                    0 => Ok(()),
                    n => Err(format!("{n} of {} did not arrive", all.len())),
                }
            })
        }
    })
}

pub fn ui(c: Ui) -> i32 {
    done(match c {
        Ui::Open {
            site,
            remove: true,
            address,
        } => gone(&address, &site),
        Ui::Open { site, address, .. } => {
            let body = json!({"address": site, "kind": "ui"});
            ask(&address, "POST", "/sites", body).map(|v| {
                println!("✓ {}", v["url"].as_str().unwrap_or(""));
                println!("Set your password with `nginr ui password`");
            })
        }
        Ui::Password {
            name,
            no_app: true,
            address,
            ..
        } => {
            let v = json!({"name": name, "second": false});
            ask(&address, "POST", "/ui/people", v)
                .map(|_| println!("✓ {name} signs in with the password only"))
        }
        Ui::Password {
            name,
            look,
            address,
            ..
        } => password(&address, &name, look),
        Ui::List { address } => ask(&address, "GET", "/ui/people", Value::Null).map(|v| {
            for p in v["people"].as_array().into_iter().flatten() {
                let look = if p["look"] == true { "  may look" } else { "" };
                let app = if p["second"] == true {
                    "  with a code"
                } else {
                    ""
                };
                println!("  {}{look}{app}", p["name"].as_str().unwrap_or(""));
            }
        }),
        Ui::Remove { name, address } => {
            let path = format!("/ui/people?name={}", encoded(&name));
            ask(&address, "DELETE", &path, Value::Null).map(|_| println!("✓ {name} is out"))
        }
    })
}

fn password(address: &str, name: &str, look: bool) -> Result<(), String> {
    let mut p = hidden("New password (stays hidden, empty for a random one)")?;
    let made = p.is_empty();
    if made {
        // 24 letters out of 32 random bytes
        p = nginr::ai::keys::create()?
            .0
            .chars()
            .skip(6)
            .take(24)
            .collect();
    } else if std::io::stdin().is_terminal() && hidden("Again")? != p {
        return Err("these were not the same, nothing has changed".into());
    }
    let look = look.then_some(true);
    let v = json!({"name": name, "password": p, "look": look});
    let r = ask(address, "POST", "/ui/people", v)?;
    println!("✓ the password of {name} is set");
    if made {
        println!("\n    {p}\n");
    }
    match list(&r["urls"]).as_slice() {
        [] => println!(
            "! No site has `ui` yet. After `sudo nginr add ui` open one with `nginr ui open admin.example.com`"
        ),
        all => println!("  {}", all.join("\n  ")),
    }
    Ok(())
}
