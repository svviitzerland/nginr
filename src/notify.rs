//! Tells somebody when something needs a person: an app is down, a certificate runs out, a
//! tunnel is lost.
//!
//! ```text
//! {
//!     notify telegram {$BOT_TOKEN} {$CHAT_ID}
//!     notify webhook https://example.com/hook {
//!         on app certificate
//!         on errors 20 in 5m
//!     }
//! }
//! ```
//!
//! What was said is kept over a reload, so nobody hears the same thing twice. Several things
//! at once are one message.

use crate::config::parser::Node;
use crate::proxy::home;
use crate::proxy::upstream::{UNIX, UpstreamState};
use crate::saved::{Notify, change};
use crate::server::Server;
use crate::tls::acme;
use futures_util::StreamExt;
use http::Method;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::time::Instant;

const DAY: i64 = 86400;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    App,
    Certificate,
    Tunnel,
    Errors,
    Bans,
    Waf,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::Certificate => "certificate",
            Kind::Tunnel => "tunnel",
            Kind::Errors => "errors",
            Kind::Bans => "bans",
            Kind::Waf => "waf",
        }
    }

    /// How often it has happened, for what is counted.
    fn count(self) -> u64 {
        match self {
            Kind::Errors => crate::metrics::STATUS[5].get(),
            Kind::Bans => crate::metrics::BANS.get(),
            Kind::Waf => crate::metrics::WAF_BLOCKED.get(),
            _ => 0,
        }
    }

    fn told(self, n: u64, within: Duration) -> String {
        let t = span(within);
        match self {
            Kind::Errors => format!("{n} requests ended with a server error (5xx) within {t}"),
            Kind::Bans => format!("{n} visitors were shut out by ban within {t}"),
            _ => format!("waf refused {n} requests within {t}"),
        }
    }
}

/// `on errors 20 in 5m`
#[derive(Clone, PartialEq, Debug)]
struct Often {
    kind: Kind,
    n: u64,
    within: Duration,
}

#[derive(Clone, PartialEq)]
enum To {
    Telegram { token: String, chat: String },
    Discord(String),
    Slack(String),
    Ntfy(String, Option<String>),
    Webhook(String, Option<String>),
}

#[derive(Clone, PartialEq)]
pub struct Target {
    to: To,
    on: Vec<Kind>,
    often: Vec<Often>,
    /// How long something has to be down before it is said.
    after: Duration,
    /// The name it was added with by a command. None if it is in the file.
    label: Option<String>,
}

/// Never shows the address: for most of them it is the password.
impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "notify {}", self.name())
    }
}

const USAGE: &str = "usage: notify telegram <token> <chat>, or notify discord|slack <url>, or notify ntfy|webhook <url> [token]";

impl Target {
    pub fn build(n: &Node) -> Result<Target, String> {
        let at = |m: String| format!("{}: {m}", n.loc());
        let args: Vec<&str> = n.args.iter().map(String::as_str).collect();
        // an empty one is a variable that is not set
        if args.iter().any(|a| a.trim().is_empty()) {
            return Err(at(
                "notify has an empty value, is a variable not set?".into()
            ));
        }
        let url = |u: &str| match u.parse::<http::Uri>() {
            Ok(p) if matches!(p.scheme_str(), Some("http" | "https")) && p.host().is_some() => {
                Ok(u.to_string())
            }
            _ => Err(at(format!(
                "notify {} needs an address that starts with https://",
                args[0]
            ))),
        };
        let more = |t: Option<&&str>| t.map(|t| t.to_string());
        let to = match args[..] {
            ["telegram", token, chat] => {
                let fits = |c: char| c.is_ascii_alphanumeric() || ":_-".contains(c);
                if !token.contains(':') || !token.chars().all(fits) {
                    return Err(at(
                        "this is not a token of a Telegram bot, which looks like 123456:ABC..."
                            .into(),
                    ));
                }
                To::Telegram {
                    token: token.into(),
                    chat: chat.into(),
                }
            }
            ["discord", u] => To::Discord(url(u)?),
            ["slack", u] => To::Slack(url(u)?),
            ["ntfy", u] | ["ntfy", u, _] => To::Ntfy(url(u)?, more(args.get(2))),
            ["webhook", u] | ["webhook", u, _] => To::Webhook(url(u)?, more(args.get(2))),
            _ => return Err(at(USAGE.into())),
        };
        let mut t = Target {
            to,
            on: vec![],
            often: vec![],
            after: Duration::from_secs(60),
            label: None,
        };
        for c in n.children() {
            match c.name.as_str() {
                "on" => t.rule(c)?,
                "after" => t.after = c.duration()?.max(Duration::from_secs(1)),
                o => {
                    return Err(format!(
                        "{}: notify has no option {o}, only on and after",
                        c.loc()
                    ));
                }
            }
        }
        if t.on.is_empty() && t.often.is_empty() {
            t.on = vec![Kind::App, Kind::Certificate, Kind::Tunnel];
        }
        Ok(t)
    }

    /// One that was added by a command. The parts are never read as text.
    fn made(
        name: &str,
        kind: &str,
        to: &[String],
        on: &[String],
        after: Option<&String>,
    ) -> Result<Target, String> {
        let node = |name: &str, args: Vec<String>, block| Node {
            name: name.into(),
            args,
            block,
            line: 0,
            file: "<saved>".into(),
        };
        let words = |l: &String| l.split_whitespace().map(str::to_string).collect();
        let mut how: Vec<Node> = on.iter().map(|l| node("on", words(l), None)).collect();
        how.extend(after.map(|a| node("after", vec![a.clone()], None)));
        let args = std::iter::once(kind.to_string()).chain(to.iter().cloned());
        let n = node("notify", args.collect(), Some(how));
        let mut t = Target::build(&n).map_err(|e| e.replace("<saved>:0: ", ""))?;
        t.label = Some(name.to_string());
        Ok(t)
    }

    pub fn saved(n: &Notify, storage: &std::path::Path) -> Result<Target, String> {
        let to = n.open(storage)?;
        Target::made(&n.name, &n.kind, &to, &n.on, n.after.as_ref())
    }

    fn rule(&mut self, c: &Node) -> Result<(), String> {
        c.no_block()?;
        let at = |m: String| format!("{}: {m}", c.loc());
        let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
        let counted = |k: &str| match k {
            "errors" => Some(Kind::Errors),
            "bans" => Some(Kind::Bans),
            "waf" => Some(Kind::Waf),
            _ => None,
        };
        if let [k, rest @ ..] = &args[..]
            && let Some(kind) = counted(k)
        {
            let how = || {
                at(format!(
                    "on {k} needs a number and a time, as `on {k} 20 in 5m`"
                ))
            };
            let [n, "in", t] = rest else {
                return Err(how());
            };
            let n = n.parse().ok().filter(|n| *n > 0).ok_or_else(how)?;
            let within = crate::util::parse_duration(t).ok_or_else(how)?;
            if within < Duration::from_secs(1) || within > Duration::from_secs(86400) {
                return Err(at("the time has to be between 1s and 1d".into()));
            }
            self.often.push(Often { kind, n, within });
            return Ok(());
        }
        if args.is_empty() {
            return Err(at("on needs to know what, as `on app certificate`".into()));
        }
        for a in args {
            self.on.push(match a {
                "app" => Kind::App,
                "certificate" => Kind::Certificate,
                "tunnel" => Kind::Tunnel,
                _ => {
                    return Err(at(format!(
                        "there is no '{a}' to notify about, only app, certificate, tunnel, errors, bans and waf"
                    )));
                }
            });
        }
        Ok(())
    }

    pub fn name(&self) -> &'static str {
        match self.to {
            To::Telegram { .. } => "telegram",
            To::Discord(_) => "discord",
            To::Slack(_) => "slack",
            To::Ntfy(..) => "ntfy",
            To::Webhook(..) => "webhook",
        }
    }

    /// Address, content type, token and body.
    fn request(&self, text: &str, news: &[News]) -> (String, &'static str, Option<&str>, String) {
        const JSON: &str = "application/json";
        match &self.to {
            To::Telegram { token, chat } => {
                let v = json!({
                    "chat_id": chat,
                    "text": cut(text, 4000),
                    "link_preview_options": {"is_disabled": true},
                });
                let url = format!("https://api.telegram.org/bot{token}/sendMessage");
                (url, JSON, None, v.to_string())
            }
            To::Discord(u) => {
                // a name in it must not call anybody
                let v = json!({"content": cut(text, 1900), "allowed_mentions": {"parse": []}});
                (u.clone(), JSON, None, v.to_string())
            }
            To::Slack(u) => {
                let t = cut(text, 4000)
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                (u.clone(), JSON, None, json!({ "text": t }).to_string())
            }
            To::Ntfy(u, t) => (u.clone(), "text/plain", t.as_deref(), cut(text, 3900)),
            To::Webhook(u, t) => {
                let all: Vec<_> = news
                    .iter()
                    .map(|n| {
                        json!({"kind": n.kind.name(), "name": n.name, "ok": n.ok, "text": n.text})
                    })
                    .collect();
                let v = json!({"host": crate::util::hostname(), "text": text, "events": all});
                (u.clone(), JSON, t.as_deref(), v.to_string())
            }
        }
    }

    /// Send it once. The second value says whether another try could help.
    async fn send(&self, text: &str, news: &[News]) -> Result<(), (String, bool)> {
        let (url, kind, token, body) = self.request(text, news);
        let bearer = token.map(|t| format!("Bearer {t}"));
        let mut headers = vec![("content-type", kind)];
        if let Some(b) = &bearer {
            headers.push(("authorization", b));
        }
        let limit = Duration::from_secs(15);
        let r = crate::fetch::fetch(Method::POST, &url, &headers, body, limit).await;
        // the address is a secret
        let (status, body) = r.map_err(|e| (without(&e, &url), true))?;
        if status.is_success() {
            return Ok(());
        }
        let said = String::from_utf8_lossy(&body);
        let said = cut(&without(said.trim(), &url), 200);
        let again = status.is_server_error() || status.as_u16() == 429;
        Err((format!("it answers {status}: {said}"), again))
    }

    /// A message to see whether it works.
    pub async fn test(&self, text: &str) -> Result<(), String> {
        let text = format!("nginr on {}\n{text}", crate::util::hostname());
        self.send(&text, &[]).await.map_err(|(e, _)| e)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    name: String,
    kind: String,
    to: Vec<String>,
    #[serde(default)]
    on: Vec<String>,
    #[serde(default)]
    after: Option<String>,
}

/// Who hears, without the addresses.
pub fn show(server: &Server) -> Value {
    let rt = server.current.load();
    let all = rt.global.notify.iter().map(|t| {
        let mut on: Vec<String> = t.on.iter().map(|k| k.name().into()).collect();
        let often = t.often.iter();
        on.extend(often.map(|o| format!("{} {} in {}", o.kind.name(), o.n, span(o.within))));
        json!({"name": t.label.as_deref().unwrap_or(t.name()), "kind": t.name(), "on": on,
            "after": span(t.after), "from": if t.label.is_some() { "command" } else { "config" }})
    });
    json!({"notify": all.collect::<Vec<_>>()})
}

/// Saved only once a message has arrived there.
pub async fn add(server: &Arc<Server>, body: &[u8]) -> Result<Value, String> {
    // the message of serde can repeat a value, and that may be a token
    let n: New = serde_json::from_slice(body)
        .map_err(|e| format!("the request is not valid, at column {}", e.column()))?;
    crate::sites::good_user(&n.name)?;
    let to: Vec<String> = n.to.iter().map(|t| t.trim().to_string()).collect();
    let t = Target::made(&n.name, &n.kind, &to, &n.on, n.after.as_ref())?;
    let taken = |s: &crate::saved::Saved| match s.notify.iter().any(|o| o.name == n.name) {
        true => Err(format!(
            "there is a {} already. Take another --name, or remove that one first",
            n.name
        )),
        false => Ok(()),
    };
    taken(&crate::saved::Saved::load(
        &server.current.load().global.storage,
    )?)?;
    t.test("Messages from nginr arrive here.")
        .await
        .map_err(|e| format!("the first message did not arrive, so nothing is saved: {e}"))?;
    change(server, |s, storage| {
        taken(s)?;
        let (on, after) = (n.on.clone(), n.after.clone());
        s.notify
            .push(Notify::new(storage, &n.name, &n.kind, &to, on, after)?);
        Ok(json!({"name": n.name}))
    })
    .await
}

pub async fn remove(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    change(server, |s, _| {
        let n = s.notify.len();
        s.notify.retain(|o| o.name != name);
        match n != s.notify.len() {
            true => Ok(json!({"removed": name})),
            false => Err(format!(
                "there is no {} that was added by a command. What the Nginrfile has is changed there",
                name.escape_debug()
            )),
        }
    })
    .await
}

/// A message to everybody, and what became of each.
pub async fn test_all(server: &Arc<Server>, body: &[u8]) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let text = v["text"].as_str().unwrap_or("This is a test.");
    let rt = server.current.load_full();
    let all = rt.global.notify.iter().map(async |t| {
        let error = t.test(text).await.err();
        json!({"name": t.label.as_deref().unwrap_or(t.name()), "error": error})
    });
    Ok(json!({"sent": futures_util::future::join_all(all).await}))
}

fn cut(s: &str, most: usize) -> String {
    match s.char_indices().nth(most) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// `3 minutes`
fn span(d: Duration) -> String {
    let s = d.as_secs();
    let (n, unit) = match s {
        0..120 => (s, "second"),
        120..7200 => (s / 60, "minute"),
        7200..172_800 => (s / 3600, "hour"),
        _ => (s / 86400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// Something to tell.
#[derive(Clone, Debug, PartialEq)]
struct News {
    kind: Kind,
    name: String,
    /// It is well again.
    ok: bool,
    text: String,
}

/// What is known, and who has heard of it.
#[derive(Default)]
struct Known {
    /// When it was seen to be down first. Those who were told, by how they are reached.
    down: HashMap<(Kind, String), (Instant, HashSet<u64>)>,
    /// How near its end each certificate was when somebody was told.
    ends: HashMap<(u64, String), u8>,
    /// Certificates that could not be had.
    failed: HashSet<(u64, String)>,
    /// What was counted when.
    counts: HashMap<(u64, usize), Window>,
}

#[derive(Default)]
struct Window {
    seen: VecDeque<(Instant, u64)>,
    quiet_until: Option<Instant>,
}

impl Window {
    /// Note how many there are by now. Some is how many came within the time, once that is
    /// too many. Then it is quiet for as long, and until there were fewer.
    fn add(&mut self, now: Instant, total: u64, rule: &Often) -> Option<u64> {
        // the newest one from before the time is what the others are compared to
        while (self.seen.get(1)).is_some_and(|(t, _)| now.duration_since(*t) >= rule.within) {
            self.seen.pop_front();
        }
        self.seen.push_back((now, total));
        let n = total.saturating_sub(self.seen[0].1);
        if n < rule.n {
            if self.quiet_until.is_some_and(|t| t <= now) {
                self.quiet_until = None;
            }
            return None;
        }
        self.quiet_until.is_none().then(|| {
            self.quiet_until = Some(now + rule.within);
            n
        })
    }
}

static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Default::default);

fn id(t: &Target) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    t.request("", &[]).0.hash(&mut h);
    if let To::Telegram { chat, .. } = &t.to {
        chat.hash(&mut h);
    }
    t.after.hash(&mut h);
    // one address can be there twice, for different things
    t.on.iter().for_each(|k| k.name().hash(&mut h));
    for o in &t.often {
        (o.kind.name(), o.n, o.within).hash(&mut h);
    }
    h.finish()
}

/// An answer often repeats what was asked for, and the address is a secret.
fn without(said: &str, url: &str) -> String {
    let said = said.replace(url, "it");
    let path = url.split_once("://").and_then(|(_, r)| r.split_once('/'));
    let Some((_, path)) = path else { return said };
    // also without what comes after the `?`, or only its last part
    let short = path.split('?').next().unwrap_or("");
    let last = short.rsplit('/').next().unwrap_or("");
    let parts = [path, short, last].into_iter().filter(|p| p.len() > 5);
    parts.fold(said, |s, p| s.replace(p, "..."))
}

/// How near its end a certificate is: 0 is far, 3 is over.
fn stage(from: i64, until: i64, now: i64) -> u8 {
    let (life, left) = ((until - from).max(0), until - now);
    match () {
        _ if left <= 0 => 3,
        _ if left < (2 * DAY).min(life / 20) => 2,
        // it is renewed with a third left, so by then that has failed for a while
        _ if left < (14 * DAY).min(life / 5) => 1,
        _ => 0,
    }
}

impl Known {
    /// What to tell `t` about things that are there or not.
    fn presence(
        &mut self,
        kind: Kind,
        now: Instant,
        seen: &[(String, Option<String>)],
        to: &[(u64, Duration)],
    ) -> Vec<(u64, News)> {
        let mut out = Vec::new();
        // what left the config is not down, it is gone
        self.down
            .retain(|(k, n), _| *k != kind || seen.iter().any(|(s, _)| s == n));
        for (name, why) in seen {
            let key = (kind, name.clone());
            let Some(why) = why else {
                let Some((since, told)) = self.down.remove(&key) else {
                    continue;
                };
                let t = span(now.duration_since(since));
                let text = format!("{} {name} is back after {t}", kind.name());
                out.extend(told.into_iter().map(|id| {
                    let (name, text) = (name.clone(), text.clone());
                    (
                        id,
                        News {
                            kind,
                            name,
                            ok: true,
                            text,
                        },
                    )
                }));
                continue;
            };
            let (since, told) = self.down.entry(key).or_insert((now, HashSet::new()));
            for (id, after) in to {
                if now.duration_since(*since) >= *after && told.insert(*id) {
                    let text = format!("{} {name} is down: {why}", kind.name());
                    let name = name.clone();
                    out.push((
                        *id,
                        News {
                            kind,
                            name,
                            ok: false,
                            text,
                        },
                    ));
                }
            }
        }
        out
    }

    fn certificates(
        &mut self,
        id: u64,
        now: i64,
        certs: &[(String, i64, i64)],
        failing: &[(String, String)],
    ) -> Vec<News> {
        let kind = Kind::Certificate;
        let mut out = Vec::new();
        let mut say = |name: &str, ok, text| {
            let name = name.to_string();
            out.push(News {
                kind,
                name,
                ok,
                text,
            })
        };
        self.ends
            .retain(|(i, n), _| *i != id || certs.iter().any(|c| c.0 == *n));
        for (name, from, until) in certs {
            let key = (id, name.clone());
            let (is, was) = (stage(*from, *until, now), self.ends.get(&key).copied());
            let left = span(Duration::from_secs((until - now).max(0) as u64));
            match is {
                0 => {
                    if self.ends.remove(&key).is_some() {
                        say(
                            name,
                            true,
                            format!("certificate {name} is new and good for {left}"),
                        );
                    }
                }
                _ if was.is_some_and(|w| w >= is) => {}
                _ => {
                    self.ends.insert(key, is);
                    say(
                        name,
                        false,
                        match is {
                            3 => {
                                format!("certificate {name} has run out, browsers refuse the site")
                            }
                            _ => format!("certificate {name} runs out in {left}"),
                        },
                    );
                }
            }
        }
        for (name, why) in failing {
            if self.failed.insert((id, name.clone())) {
                let left = certs.iter().find(|c| c.0 == *name).map(|c| c.2 - now);
                let rest = match left {
                    Some(l) if l > 0 => {
                        let l = span(Duration::from_secs(l as u64));
                        format!(". The one in use is good for another {l}")
                    }
                    _ => String::new(),
                };
                let text = format!("certificate {name} can not be had: {why}{rest}");
                say(name, false, text);
            }
        }
        self.failed.retain(|(i, name)| {
            let still = *i != id || failing.iter().any(|(n, _)| n == name);
            // it may also have left the config
            if !still && certs.iter().any(|c| c.0 == *name) {
                say(name, true, format!("certificate {name} is there now"));
            }
            still
        });
        out
    }
}

/// Why an app can not be reached. None: it can, or nobody can say.
async fn unreachable(u: Arc<UpstreamState>) -> (String, Option<String>) {
    const LIMIT: Duration = Duration::from_secs(5);
    let name = u.addr.clone();
    if !u.healthy.load(Ordering::Relaxed) {
        return (name, Some("its health check fails".into()));
    }
    let (scheme, at) = name.split_once("://").unwrap_or(("", &name));
    if scheme == "udp" || at.contains('{') {
        return (name, None);
    }
    let r = if let Some(path) = at.strip_prefix(UNIX) {
        match tokio::time::timeout(LIMIT, tokio::net::UnixStream::connect(path)).await {
            Ok(r) => r.map(drop),
            Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
        }
    } else if let Some(t) = at.strip_prefix(home::PREFIX) {
        // a tunnel that is not there is news of its own
        match home::connected(home::split(t).0) {
            true => home::sock(t, home::Kind::Tcp, LIMIT).await.map(drop),
            false => Ok(()),
        }
    } else {
        crate::proxy::dial::tcp(at, LIMIT).await.map(drop)
    };
    match r {
        // out of files or ports: that says nothing about the app
        Err(e) if !crate::proxy::dial::stuck() => (name, Some(e.to_string())),
        _ => (name, None),
    }
}

/// Watch for as long as the config is in use.
pub async fn follow(server: Arc<Server>, targets: Vec<Target>) {
    let ids: Vec<(u64, Duration)> = targets.iter().map(|t| (id(t), t.after)).collect();
    let wants = |k: Kind| -> Vec<(u64, Duration)> {
        let all = targets.iter().zip(&ids);
        all.filter(|(t, _)| t.on.contains(&k))
            .map(|(_, i)| *i)
            .collect()
    };
    let soonest = targets.iter().map(|t| t.after / 2);
    let windows = targets.iter().flat_map(|t| &t.often).map(|o| o.within / 10);
    let every = soonest.chain(windows).min().unwrap_or(Duration::MAX);
    let every = every.clamp(Duration::from_secs(1), Duration::from_secs(30));
    {
        // of targets that are not in the config anymore
        let mut k = KNOWN.lock();
        let has = |i: &u64| ids.iter().any(|(id, _)| id == i);
        k.ends.retain(|(i, _), _| has(i));
        k.failed.retain(|(i, _)| has(i));
        k.counts.retain(|(i, _), _| has(i));
        k.down.values_mut().for_each(|(_, told)| told.retain(has));
    }
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // Several of us in a cluster see the same, and one of them is enough. The others keep
        // in mind what is down, but not that they told somebody.
        let ours = crate::kubernetes::share::ours();
        let tell = |to: &[(u64, Duration)]| if ours { to.to_vec() } else { vec![] };
        let (apps, tunnels) = (wants(Kind::App), wants(Kind::Tunnel));
        let mut news: Vec<(u64, News)> = Vec::new();
        if !apps.is_empty() {
            let all = futures_util::stream::iter(UpstreamState::all());
            let seen: Vec<_> = all.map(unreachable).buffer_unordered(32).collect().await;
            news.extend(
                KNOWN
                    .lock()
                    .presence(Kind::App, Instant::now(), &seen, &tell(&apps)),
            );
        }
        if !tunnels.is_empty() {
            let seen: Vec<_> = home::status()
                .into_iter()
                .map(|(n, is)| (n, (!is).then(|| "the other side is not connected".into())))
                .collect();
            news.extend(KNOWN.lock().presence(
                Kind::Tunnel,
                Instant::now(),
                &seen,
                &tell(&tunnels),
            ));
        }
        let certs = tell(&wants(Kind::Certificate));
        if !certs.is_empty() {
            let all = crate::tls::STORE.lives();
            let failing = acme::failing(&server.current.load_full().certs.acme);
            for (id, _) in certs {
                let n = KNOWN.lock().certificates(id, acme::now(), &all, &failing);
                news.extend(n.into_iter().map(|n| (id, n)));
            }
        }
        if !ours {
            news.clear();
        }
        for (t, (id, _)) in targets.iter().zip(&ids) {
            for (i, rule) in t.often.iter().enumerate() {
                let mut k = KNOWN.lock();
                let w = k.counts.entry((*id, i)).or_default();
                if let Some(n) = w.add(Instant::now(), rule.kind.count(), rule) {
                    let text = rule.kind.told(n, rule.within);
                    let kind = rule.kind;
                    let name = kind.name().into();
                    news.push((
                        *id,
                        News {
                            kind,
                            name,
                            ok: false,
                            text,
                        },
                    ));
                }
            }
        }
        for (t, (id, _)) in targets.iter().zip(&ids) {
            let mine = news.iter().filter(|(i, _)| i == id);
            let mine: Vec<News> = mine.map(|(_, n)| n.clone()).collect();
            if !mine.is_empty() {
                // a reload does not stop what is on its way
                tokio::spawn(deliver(t.clone(), mine));
            }
        }
    }
}

async fn deliver(t: Target, news: Vec<News>) {
    let mut text = format!("nginr on {}", crate::util::hostname());
    for n in &news {
        text.push_str(if n.ok { "\n✅ " } else { "\n🔴 " });
        text.push_str(&n.text);
    }
    let waits = [5, 30, 120, 600].map(Duration::from_secs);
    let mut waits = waits.into_iter();
    loop {
        let (e, again) = match t.send(&text, &news).await {
            Ok(()) => return,
            Err(e) => e,
        };
        match waits.next().filter(|_| again) {
            Some(w) => {
                tracing::warn!("notify {}: {e}. Trying again in {w:?}", t.name());
                tokio::time::sleep(w).await;
            }
            None => return tracing::error!("notify {}: {e}. Given up", t.name()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(s: &str) -> Result<Vec<Target>, String> {
        let rt =
            crate::config::build::load_str(&format!("{{\n{s}\n}}\n:0 {{\nrespond hi\n}}"), "t");
        rt.map(|r| r.global.notify.clone())
    }

    #[test]
    fn what_it_takes() {
        let t = build("notify telegram 12:ab 34").unwrap();
        assert_eq!(t[0].on, [Kind::App, Kind::Certificate, Kind::Tunnel]);
        assert_eq!(format!("{t:?}"), "[notify telegram]");
        let t =
            build("notify webhook https://a.test/x {\non app\non errors 20 in 5m\nafter 10s\n}");
        let t = &t.unwrap()[0];
        assert_eq!(t.on, [Kind::App]);
        let within = Duration::from_secs(300);
        assert_eq!(
            t.often,
            [Often {
                kind: Kind::Errors,
                n: 20,
                within
            }]
        );
        assert_eq!(t.after, Duration::from_secs(10));
        for bad in [
            "notify",
            "notify telegram 12:ab",
            "notify telegram a/b:c 1",
            "notify pager https://a.test",
            "notify slack a.test/x",
            "notify webhook \"\"",
            "notify webhook https://a.test {\non everything\n}",
            "notify webhook https://a.test {\non errors\n}",
            "notify webhook https://a.test {\non errors 0 in 5m\n}",
            "notify webhook https://a.test {\non errors 5 in 5x\n}",
            "notify webhook https://a.test {\non\n}",
            "notify webhook https://a.test {\nto me\n}",
        ] {
            assert!(build(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_each_service_gets() {
        let body = |s: &str, text: &str| {
            let t = build(s).unwrap().remove(0);
            let (url, _, token, body) = t.request(text, &[]);
            (url, token.map(String::from), body)
        };
        let (url, _, b) = body("notify telegram 12:ab -34", "hi");
        assert_eq!(url, "https://api.telegram.org/bot12:ab/sendMessage");
        assert!(b.contains(r#""chat_id":"-34","text":"hi""#), "{b}");
        let (_, _, b) = body("notify discord https://a.test/x", &"é".repeat(3000));
        assert!(b.contains(r#""allowed_mentions":{"parse":[]}"#));
        assert!(b.chars().count() < 2000);
        let (_, _, b) = body("notify slack https://a.test/x", "<!channel>");
        assert_eq!(b, r#"{"text":"&lt;!channel&gt;"}"#);
        let (_, t, b) = body("notify ntfy https://a.test/x secret", "hi");
        assert_eq!((t.as_deref(), b.as_str()), (Some("secret"), "hi"));
    }

    #[test]
    fn no_secret_in_the_log() {
        let u = "https://a.test/hook/s3cretpart?x=1";
        for said in [
            "Cannot POST /hook/s3cretpart",
            "no hook/s3cretpart?x=1",
            "s3cretpart is gone",
            u,
        ] {
            assert!(!without(said, u).contains("s3cret"), "{said}");
        }
        assert_eq!(without("Not Found", u), "Not Found");
        assert_eq!(without("Not Found", "https://a.test"), "Not Found");
        // the same address for two things
        let t = build("notify slack https://a.test/x {\non app\n}\nnotify slack https://a.test/x {\non certificate\n}").unwrap();
        assert_ne!(id(&t[0]), id(&t[1]));
    }

    #[test]
    fn down_is_told_once_and_back_too() {
        let mut k = Known::default();
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let to = [(1, Duration::from_secs(60)), (2, Duration::from_secs(600))];
        let mut see = |s, why: Option<&str>| {
            let seen = [("a:1".to_string(), why.map(String::from))];
            let n = k.presence(Kind::App, at(s), &seen, &to);
            n.into_iter().map(|(i, n)| (i, n.ok)).collect::<Vec<_>>()
        };
        assert_eq!(see(0, Some("refused")), []);
        assert_eq!(see(30, None), []);
        assert_eq!(see(40, Some("refused")), []);
        assert_eq!(see(99, Some("refused")), []);
        assert_eq!(see(100, Some("refused")), [(1, false)]);
        assert_eq!(see(130, Some("refused")), []);
        // only those who heard of it hear that it is over
        assert_eq!(see(160, None), [(1, true)]);
        assert_eq!(see(190, None), []);
        see(200, Some("refused"));
        assert_eq!(see(300, Some("refused")), [(1, false)]);
        // gone from the config
        assert!(k.presence(Kind::App, at(400), &[], &to).is_empty());
        assert!(k.down.is_empty());
    }

    #[test]
    fn a_certificate_near_its_end() {
        for life in [6, 45, 64, 90, 365] {
            let l = life * DAY;
            // while it is renewed on time nobody hears a thing
            assert_eq!(stage(0, l, l - l / 3), 0, "{life}");
            assert_eq!(stage(0, l, l - (l / 5).min(14 * DAY) + 1), 1, "{life}");
            assert_eq!(stage(0, l, l - 3600), 2, "{life}");
            assert_eq!(stage(0, l, l), 3, "{life}");
        }
        let mut k = Known::default();
        let mut see = |now, until, failing: &[(String, String)]| {
            let c = [("a.test".to_string(), 0, until)];
            let n = k.certificates(1, now * DAY, &c, failing);
            n.into_iter().map(|n| n.text).collect::<Vec<_>>()
        };
        let bad = [("a.test".to_string(), "port 80 is closed".to_string())];
        assert!(see(50, 90 * DAY, &[]).is_empty());
        let t = see(62, 90 * DAY, &bad);
        assert_eq!(
            t,
            [
                "certificate a.test can not be had: port 80 is closed. The one in use is good for another 28 days"
            ]
        );
        assert!(see(63, 90 * DAY, &bad).is_empty());
        assert_eq!(
            see(77, 90 * DAY, &bad),
            ["certificate a.test runs out in 13 days"]
        );
        assert!(see(78, 90 * DAY, &bad).is_empty());
        assert_eq!(
            see(89, 90 * DAY, &bad),
            ["certificate a.test runs out in 24 hours"]
        );
        assert_eq!(see(91, 90 * DAY, &bad).len(), 1);
        assert_eq!(see(92, 182 * DAY, &[]).len(), 2);
        assert!(see(93, 182 * DAY, &[]).is_empty());
    }

    #[test]
    fn too_many_within_a_time() {
        let rule = Often {
            kind: Kind::Errors,
            n: 10,
            within: Duration::from_secs(60),
        };
        let (mut w, t0) = (Window::default(), Instant::now());
        let mut add = |s, n| w.add(t0 + Duration::from_secs(s), n, &rule);
        // what there was before does not count
        assert_eq!(add(0, 5000), None);
        assert_eq!(add(30, 5009), None);
        assert_eq!(add(60, 5012), Some(12));
        assert_eq!(add(70, 5100), None);
        // it goes on, and that is known
        assert_eq!(add(130, 5200), None);
        assert_eq!(add(200, 5200), None);
        assert_eq!(add(260, 5201), None);
        assert_eq!(add(290, 5215), Some(15));
        // slowly does not count
        for i in 0..50 {
            assert_eq!(add(1000 + i * 60, 5215 + i * 9), None);
        }
    }
}
