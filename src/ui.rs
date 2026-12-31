//! `ui`: a site with the web interface.
//!
//! ```text
//! nginr add ui
//! admin.example.com {
//!     ui
//! }
//! ```
//!
//! The pages come with the plugin `ui`. It has only files: what a browser runs, and nothing
//! that runs here. Without `ui` in the config nothing of this can be reached.
//!
//! What keeps it safe:
//! - There is no password to begin with and no page that takes the first one. It is set on
//!   the server, with `nginr ui password`.
//! - Everybody has a login of their own, and some may only look. The log says who changed what.
//! - Only over HTTPS, or on the machine itself.
//! - Whoever is in can do what the forms do and no more. The config, files and commands are
//!   out of reach, and no saved key can be read again.
//! - A browser that is signed in does nothing for another page: the cookie is
//!   `SameSite=Strict`, and a change needs a header that other pages can not send.
//! - Guessing is slow, and stops after a few times.
//! - Whoever wants needs a code of an authenticator app too. Only somebody who may change
//!   things, or is on the server, can take that away from another one.

use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, full_body};
use crate::saved::{Person, Saved};
use crate::server::Server;
use aws_lc_rs::digest;
use base64::Engine;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

/// A session ends this long after it was last used, and after this long in any case.
const IDLE: Duration = Duration::from_secs(2 * 3600);
const LONGEST: Duration = Duration::from_secs(24 * 3600);
const SESSIONS: usize = 100;
/// Wrong passwords from one address, and how long they count.
const GUESSES: u32 = 5;
const WINDOW: Duration = Duration::from_secs(15 * 60);
const SHORTEST: usize = 12;
/// Wrong codes for one user in a `WINDOW`, from wherever. Only somebody with the password
/// gets that far.
const CODES: u32 = 10;

struct Session {
    /// As they signed in. With another password or app since then it is over.
    who: Person,
    made: Instant,
    used: Instant,
}

/// By the hash of the token. They are in memory only: a restart signs everybody out.
static SESSIONS_NOW: LazyLock<Mutex<HashMap<[u8; 32], Session>>> = LazyLock::new(Default::default);
static WRONG: LazyLock<Mutex<HashMap<IpAddr, (Instant, u32)>>> = LazyLock::new(Default::default);
/// The step of the last code each user came with, and the wrong ones.
static USED: LazyLock<Mutex<HashMap<String, Codes>>> = LazyLock::new(Default::default);
/// Secrets that wait for their first code.
static NEW: LazyLock<Mutex<HashMap<String, (Instant, String)>>> = LazyLock::new(Default::default);

struct Codes {
    last: u64,
    since: Instant,
    wrong: u32,
}

const CHANGED: &str = "Something has changed. Sign in again.";
/// The steps in `USED`, so that a code does not count again after a restart.
const STEPS: &str = "codes.json";

/// None: they are lost.
fn steps(storage: &Path) -> Option<HashMap<String, u64>> {
    match std::fs::read(storage.join(STEPS)) {
        Ok(text) => serde_json::from_slice(&text).ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(HashMap::new()),
        Err(_) => None,
    }
}

/// The last step that counted for `name` before this process. If that is lost, no code from
/// until now counts.
fn last_step(storage: &Path, name: &str, time: u64) -> u64 {
    match steps(storage) {
        Some(all) => ([name, ""].iter())
            .filter_map(|n| all.get(*n).copied())
            .max()
            .unwrap_or(0),
        None => time / crate::totp::STEP + 1,
    }
}

/// Is this the code of the app of `name` now? It counts once. An error: too many were wrong.
fn code(storage: &Path, name: &str, secret: &str, given: &str) -> Result<bool, Duration> {
    let now = Instant::now();
    let time = crate::tls::acme::now().max(0) as u64;
    let mut all = USED.lock();
    let c = all.entry(name.to_string()).or_insert_with(|| Codes {
        last: last_step(storage, name, time),
        since: now,
        wrong: 0,
    });
    if now - c.since >= WINDOW {
        (c.since, c.wrong) = (now, 0);
    }
    if c.wrong >= CODES {
        return Err(WINDOW - (now - c.since));
    }
    match crate::totp::check(secret, given, time, c.last) {
        Some(step) => {
            (c.last, c.wrong) = (step, 0);
            // no user has an empty name: this one is for all whose steps are lost
            let lost = || HashMap::from([(String::new(), time / crate::totp::STEP + 1)]);
            let mut kept = steps(storage).unwrap_or_else(lost);
            // one that is long gone can not come again
            kept.retain(|_, s| *s + 10 > step);
            kept.insert(name.to_string(), step);
            let text = json!(kept).to_string();
            let file = storage.join(STEPS);
            if let Err(e) = crate::tls::internal::write_private(&file, &text) {
                tracing::warn!("ui: the used codes can not be saved: {e}");
                // an empty one says that they are lost, and that fits on a full disk
                if let Err(e) = std::fs::File::create(&file) {
                    tracing::warn!("ui: a code may count again after a restart: {e}");
                }
            }
            Ok(true)
        }
        None => {
            c.wrong += 1;
            Ok(false)
        }
    }
}

/// Each check takes a CPU for a while.
static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

fn sha(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    d.as_ref().try_into().expect("SHA-256 has 32 bytes")
}

fn begin(who: &Person) -> Result<String, String> {
    let mut b = [0u8; 32];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "no random numbers")?;
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let now = Instant::now();
    let mut all = SESSIONS_NOW.lock();
    all.retain(|_, s| alive(s, now));
    if all.len() >= SESSIONS {
        let oldest = all.iter().min_by_key(|(_, s)| s.used).map(|(k, _)| *k);
        oldest.map(|k| all.remove(&k));
    }
    all.insert(
        sha(token.as_bytes()),
        Session {
            who: who.clone(),
            made: now,
            used: now,
        },
    );
    Ok(token)
}

fn alive(s: &Session, now: Instant) -> bool {
    now - s.used < IDLE && now - s.made < LONGEST
}

/// The one who signed in with this.
fn known(token: &str) -> Option<Person> {
    let now = Instant::now();
    let mut all = SESSIONS_NOW.lock();
    match all.get_mut(&sha(token.as_bytes())) {
        Some(s) if alive(s, now) => {
            s.used = now;
            Some(s.who.clone())
        }
        _ => None,
    }
}

/// An IPv6 client has a whole /64.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => {
            let mut s = v.segments();
            s[4..].fill(0);
            IpAddr::V6(s.into())
        }
        v => v,
    }
}

/// Count a try. Or how long to wait until the next one.
fn may_try(ip: IpAddr) -> Result<(), Duration> {
    let now = Instant::now();
    let mut all = WRONG.lock();
    if all.len() > 10_000 {
        all.retain(|_, (at, _)| now - *at < WINDOW);
    }
    let e = all.entry(network(ip)).or_insert((now, 0));
    if now - e.0 >= WINDOW {
        *e = (now, 0);
    }
    if e.1 >= GUESSES {
        return Err(WINDOW - (now - e.0));
    }
    e.1 += 1;
    Ok(())
}

/// Whether what `p` signs in with is as it was.
fn still(storage: &Path, p: &Person) -> bool {
    let all = Saved::load(storage).map(|s| s.people).unwrap_or_default();
    all.iter().any(|n| n.name == p.name && n.same_login(p))
}

/// Where this one is signed in, that ends.
fn sign_out(name: &str) {
    SESSIONS_NOW.lock().retain(|_, s| !same(&s.who.name, name));
}

/// What the admin API and those who may change things have under `/people`.
pub async fn people(
    server: &Arc<Server>,
    method: &Method,
    name: Option<&str>,
    body: &[u8],
) -> Option<Result<Value, String>> {
    Some(match (method.as_str(), name) {
        ("GET", _) => all_people(server),
        ("POST", _) => match put_person(server, body, None).await {
            Ok(_) => Ok(json!({"urls": urls(server)})),
            Err(e) => Err(e),
        },
        ("DELETE", Some(n)) => remove_person(server, n).await,
        ("DELETE", None) => Err("which one? Say ?name=".into()),
        _ => return None,
    })
}

fn all_people(server: &Server) -> Result<Value, String> {
    let s = Saved::load(&server.current.load().global.storage)?;
    let all = s.people.iter();
    let all: Vec<_> = all
        .map(|p| json!({"name": p.name, "look": p.look, "second": p.has_second()}))
        .collect();
    Ok(json!({"people": all, "urls": urls(server)}))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPerson {
    name: String,
    /// Empty: as it was.
    #[serde(default)]
    password: String,
    /// Left out: as it was, and for a new one everything.
    #[serde(default)]
    look: Option<bool>,
    /// `false` takes the authenticator app away. Only they themselves can add one.
    #[serde(default)]
    second: Option<bool>,
    /// It must not be there yet.
    #[serde(default)]
    new: bool,
}

/// Somebody who can change things has to stay.
fn somebody_left(s: &Saved) -> Result<(), String> {
    match s.people.iter().any(|p| !p.look) {
        true => Ok(()),
        false => Err("somebody who can change things has to stay".into()),
    }
}

/// `was`: only if they still sign in like that. Returns them as they are now.
async fn put_person(
    server: &Arc<Server>,
    body: &[u8],
    was: Option<&Person>,
) -> Result<Person, String> {
    let n: NewPerson = serde_json::from_slice(body)
        .map_err(|e| format!("the request is not valid, at column {}", e.column()))?;
    crate::sites::good_user(&n.name)?;
    if n.second == Some(true) {
        return Err("only they themselves can add an authenticator app".into());
    }
    let hash = match n.password.as_str() {
        "" => None,
        p if p.chars().count() < SHORTEST => {
            return Err(format!("the password needs at least {SHORTEST} letters"));
        }
        p => Some(crate::sites::hash(p.to_string()).await?),
    };
    let name = n.name.clone();
    let now = crate::saved::change(server, |s, storage| {
        let full = s.people.len() >= 200;
        let old = s.people.iter_mut().find(|p| same(&p.name, &n.name));
        if was.is_some_and(|w| old.as_ref().is_none_or(|p| !p.same_login(w))) {
            return Err(CHANGED.into());
        }
        match (old, hash) {
            (Some(_), _) if n.new => return Err(format!("there is a {} already", n.name)),
            (Some(p), hash) => {
                p.hash = hash.unwrap_or(std::mem::take(&mut p.hash));
                p.look = n.look.unwrap_or(p.look);
                if n.second == Some(false) {
                    p.set_second(storage, None)?;
                }
            }
            (None, _) if n.second.is_some() => {
                return Err(format!("there is nobody called {}", n.name));
            }
            (None, None) => return Err("a password is needed".into()),
            (None, Some(_)) if full => return Err("that are too many".into()),
            (None, Some(hash)) => {
                let look = n.look.unwrap_or(false);
                s.people.push(Person::new(n.name, hash, look))
            }
        }
        somebody_left(s)?;
        let now = s.people.iter().find(|p| same(&p.name, &name));
        now.cloned().ok_or_else(|| CHANGED.into())
    })
    .await?;
    sign_out(&name);
    WRONG.lock().clear();
    Ok(now)
}

/// Their own authenticator app. None takes it away.
async fn put_second(
    server: &Arc<Server>,
    me: &Person,
    with: Option<String>,
) -> Result<Person, String> {
    let now = crate::saved::change(server, |s, storage| {
        let p = s.people.iter_mut().find(|p| p.name == me.name);
        // the password was looked at a while ago
        let p = p.filter(|p| p.same_login(me)).ok_or(CHANGED)?;
        p.set_second(storage, with.as_deref())?;
        Ok(p.clone())
    })
    .await?;
    sign_out(&me.name);
    Ok(now)
}

async fn remove_person(server: &Arc<Server>, name: &str) -> Result<Value, String> {
    crate::saved::change(server, |s, _| {
        let n = s.people.len();
        s.people.retain(|p| p.name != name);
        if n == s.people.len() {
            return Err(format!("there is nobody called {}", name.escape_debug()));
        }
        somebody_left(s)
    })
    .await?;
    sign_out(name);
    Ok(json!({"removed": name}))
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Where the interface is.
fn urls(server: &Server) -> Vec<String> {
    let rt = server.current.load();
    let has = |n: &Node| n.name == "ui";
    let with = rt.doc.sites.iter();
    let with = with.filter(|s| s.directives.iter().any(has));
    with.flat_map(|s| s.addresses.iter().map(|a| crate::ai::manage::url(&rt, a)))
        .collect()
}

pub struct Ui {
    files: HashMap<String, (Bytes, &'static str)>,
    version: String,
}

impl Ui {
    pub fn build(n: &Node) -> Result<Ui, String> {
        if let Some(a) = n.args.first() {
            return Err(format!("{}: ui takes nothing, not '{a}'", n.loc()));
        }
        if let Some(c) = n.children().first() {
            return Err(format!("{}: unknown ui option '{}'", c.loc(), c.name));
        }
        let (version, files) =
            crate::plugins::pages("ui").map_err(|e| format!("{}: {e}", n.loc()))?;
        let mut all = HashMap::new();
        for (name, b) in files {
            let kind = match name.rsplit('.').next() {
                Some("html") => "text/html; charset=utf-8",
                Some("js") => "text/javascript; charset=utf-8",
                Some("css") => "text/css; charset=utf-8",
                Some("svg") => "image/svg+xml",
                Some("woff2") => "font/woff2",
                _ => continue,
            };
            all.insert(format!("/{name}"), (Bytes::from(b), kind));
        }
        let Some(index) = all.remove("/index.html") else {
            return Err(format!("{}: the plugin ui has no page", n.loc()));
        };
        all.insert("/".into(), index);
        Ok(Ui {
            files: all,
            version,
        })
    }

    fn file(&self, path: &str) -> Resp {
        let Some((b, kind)) = self.files.get(path) else {
            return say(StatusCode::NOT_FOUND, json!({"error": "not found"}));
        };
        let mut r = http::Response::new(full_body(b.clone()));
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        r
    }

    async fn api(&self, req: Req, ctx: &mut Ctx) -> Resp {
        let no = |s: StatusCode, m: &str| say(s, json!({"error": m}));
        let host = host(&req);
        // Without HTTPS the password could be read on the way. On this machine there is none.
        let name = crate::http::strip_port(&host).to_ascii_lowercase();
        let here = matches!(name.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        if !ctx.tls && !here {
            return no(StatusCode::FORBIDDEN, "This page needs https.");
        }
        if !own_page(&req, &host) {
            return no(StatusCode::FORBIDDEN, "This came from another page.");
        }
        let Some((server, control)) = crate::admin::server() else {
            return no(StatusCode::SERVICE_UNAVAILABLE, "nginr is stopping.");
        };
        let cookie = if ctx.tls { "__Host-nginr" } else { "nginr" };
        let token = crate::http::placeholder::cookie(&req, cookie).unwrap_or_default();
        let (head, body) = req.into_parts();
        let path = head
            .uri
            .path()
            .strip_prefix("/api")
            .unwrap_or("")
            .to_string();
        let get = head.method == Method::GET;
        let storage = server.current.load().global.storage.clone();
        let all = Saved::load(&storage).map(|s| s.people).unwrap_or_default();
        // what somebody may do is looked up each time, so taking it away counts at once
        let me = known(&token).and_then(|w| {
            let mut all = all.iter();
            all.find(|p| p.name == w.name && p.same_login(&w)).cloned()
        });
        if get && path == "/session" {
            let v = json!({"in": me.is_some(), "ready": !all.is_empty(),
                "name": me.as_ref().map(|p| &p.name), "look": me.as_ref().map(|p| p.look),
                "second": me.as_ref().map(|p| p.has_second())});
            return say(StatusCode::OK, v);
        }
        let login = head.method == Method::POST && path == "/login";
        // nothing of a stranger is read but a password
        if me.is_none() && !login {
            return no(StatusCode::UNAUTHORIZED, "Sign in first.");
        }
        let may = match &me {
            // asking a provider whether it is there changes nothing
            Some(p) if p.look => {
                get || matches!(&*path, "/logout" | "/password" | "/second" | "/ai/check")
            }
            _ => true,
        };
        if !may || (path == "/people" && me.as_ref().is_some_and(|p| p.look)) {
            return no(StatusCode::FORBIDDEN, "You may look, but not change this.");
        }
        let max = if login { 4096 } else { 1 << 20 };
        let body = match crate::http::read_body(body, max).await {
            Ok(Some(b)) => b,
            _ => return no(StatusCode::BAD_REQUEST, "The request could not be read."),
        };
        let field = |k: &str| {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            v[k].as_str().unwrap_or("").to_string()
        };
        match (head.method.as_str(), path.as_str()) {
            ("POST", "/login") => {
                if all.is_empty() {
                    return no(
                        StatusCode::BAD_REQUEST,
                        "There is no password yet. Run `nginr ui password` on the server.",
                    );
                }
                let name = field("user");
                let p = all.into_iter().find(|p| same(&p.name, name.trim()));
                // the log does not say which name: people type a password there by mistake
                match check(ctx.client, p.as_ref(), field("password")).await {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::warn!("ui: a wrong password from {}", ctx.client);
                        return no(
                            StatusCode::UNAUTHORIZED,
                            "The name or the password is wrong.",
                        );
                    }
                    Err(r) => return r,
                }
                let Some(p) = p else {
                    return no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.");
                };
                match p.second(&storage) {
                    Ok(None) => {}
                    Ok(Some(_)) if field("code").trim().is_empty() => {
                        let v =
                            json!({"error": "The code of your app is needed too.", "code": true});
                        return say(StatusCode::UNAUTHORIZED, v);
                    }
                    Ok(Some(s)) => match code(&storage, &p.name, &s, &field("code")) {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!("ui: a wrong code for {} from {}", p.name, ctx.client);
                            let v = json!({"error": "That code is wrong or was used already.", "code": true});
                            return say(StatusCode::UNAUTHORIZED, v);
                        }
                        Err(w) => return wait(w, "codes"),
                    },
                    Err(e) => {
                        tracing::error!("ui: the authenticator app of {}: {e}", p.name);
                        return no(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!(
                                "Your app can not be checked. Run `nginr ui password {} --no-app` on the server.",
                                p.name
                            ),
                        );
                    }
                }
                WRONG.lock().remove(&network(ctx.client));
                let Ok(token) = begin(&p) else {
                    return no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.");
                };
                // checking takes a while. Who has a new password or an app since then was
                // signed out before this session began, so it is looked at once more
                if !still(&storage, &p) {
                    SESSIONS_NOW.lock().remove(&sha(token.as_bytes()));
                    return no(StatusCode::UNAUTHORIZED, CHANGED);
                }
                let name = p.name;
                tracing::info!("ui: {name} signed in from {}", ctx.client);
                with_cookie(cookie, &token, ctx.tls)
            }
            ("POST", "/logout") => {
                SESSIONS_NOW.lock().remove(&sha(token.as_bytes()));
                with_cookie(cookie, "", ctx.tls)
            }
            ("POST", "/password") => {
                match check(ctx.client, me.as_ref(), field("old")).await {
                    Ok(true) => {}
                    Ok(false) => {
                        return no(StatusCode::BAD_REQUEST, "That is not the old password.");
                    }
                    Err(r) => return r,
                }
                WRONG.lock().remove(&network(ctx.client));
                let Some(me) = me else {
                    return no(StatusCode::UNAUTHORIZED, "Sign in first.");
                };
                let name = me.name.clone();
                let new = json!({"name": name, "password": field("new")}).to_string();
                if field("new").is_empty() {
                    return no(StatusCode::BAD_REQUEST, "A new password is needed.");
                }
                let work = async move { put_person(&server, new.as_bytes(), Some(&me)).await };
                match control.spawn(work).await {
                    // elsewhere it is over, here it goes on
                    Ok(Ok(now)) => match begin(&now) {
                        Ok(t) => {
                            tracing::info!("ui: {name} has a new password");
                            with_cookie(cookie, &t, ctx.tls)
                        }
                        Err(e) => no(StatusCode::INTERNAL_SERVER_ERROR, &e),
                    },
                    Ok(Err(e)) => no(StatusCode::BAD_REQUEST, &e),
                    Err(_) => no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong."),
                }
            }
            ("POST", "/second") => {
                let Some(me) = me else {
                    return no(StatusCode::UNAUTHORIZED, "Sign in first.");
                };
                let (has, name) = (me.has_second(), me.name.clone());
                let given = field("code");
                let with = if given.is_empty() {
                    match check(ctx.client, Some(&me), field("password")).await {
                        Ok(true) => {}
                        Ok(false) => {
                            return no(StatusCode::BAD_REQUEST, "That is not your password.");
                        }
                        Err(r) => return r,
                    }
                    WRONG.lock().remove(&network(ctx.client));
                    if !has {
                        let Ok(s) = crate::totp::create() else {
                            return no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong.");
                        };
                        let uri = crate::totp::uri(&name, &s);
                        let v = json!({"secret": s, "uri": uri});
                        NEW.lock().insert(name, (Instant::now(), s));
                        return say(StatusCode::OK, v);
                    }
                    None
                } else {
                    let s = NEW.lock().get(&name).cloned();
                    let s = s.filter(|(at, _)| !has && at.elapsed() < WINDOW);
                    let Some((_, s)) = s else {
                        return no(StatusCode::BAD_REQUEST, "That took too long. Begin again.");
                    };
                    match code(&storage, &name, &s, &given) {
                        Ok(true) => {}
                        Ok(false) => {
                            return no(
                                StatusCode::BAD_REQUEST,
                                "That code is wrong. Is the clock of your phone right?",
                            );
                        }
                        Err(w) => return wait(w, "codes"),
                    }
                    NEW.lock().remove(&name);
                    Some(s)
                };
                let on = with.is_some();
                let work = async move { put_second(&server, &me, with).await };
                match control.spawn(work).await {
                    Ok(Ok(now)) => match begin(&now) {
                        Ok(t) => {
                            let what = if on {
                                "needs a code now"
                            } else {
                                "needs no code any more"
                            };
                            tracing::info!("ui: {name} {what}, from {}", ctx.client);
                            with_cookie(cookie, &t, ctx.tls)
                        }
                        Err(e) => no(StatusCode::INTERNAL_SERVER_ERROR, &e),
                    },
                    Ok(Err(e)) => no(StatusCode::BAD_REQUEST, &e),
                    Err(_) => no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong."),
                }
            }
            ("GET", "/state") => {
                let mut v = state(&server);
                v["ui"] = self.version.as_str().into();
                say(StatusCode::OK, v)
            }
            _ => {
                let q = head.uri.query().unwrap_or("");
                let name = crate::http::placeholder::query_param(q, "name");
                let me = me.map(|p| p.name).unwrap_or_default();
                if path == "/people" && name.as_deref() == Some(&me) {
                    return no(StatusCode::BAD_REQUEST, "You can not remove yourself.");
                }
                let from = ctx.client;
                // a change starts listeners and tasks, which belong to the control threads and
                // not to the one that serves this
                let work = async move {
                    let name = name.as_deref();
                    let r = match path.as_str() {
                        "/people" => people(&server, &head.method, name, &body).await,
                        _ => {
                            crate::manage::route(
                                &server,
                                crate::manage::By::Page,
                                &head.method,
                                &path,
                                name,
                                &body,
                            )
                            .await
                        }
                    };
                    // what was sent can have a key in it and is not for the log
                    if !get && path != "/ai/check" && matches!(r, Some(Ok(_))) {
                        let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                        let what = name.or(v["name"].as_str()).or(v["address"].as_str());
                        let what = what.unwrap_or("").escape_debug();
                        tracing::info!("ui: {me} from {from}: {} {path} {what}", head.method);
                    }
                    r
                };
                match control.spawn(work).await {
                    Ok(Some(Ok(v))) => say(StatusCode::OK, v),
                    Ok(Some(Err(e))) => no(StatusCode::BAD_REQUEST, &e),
                    Ok(None) => no(StatusCode::NOT_FOUND, "not found"),
                    Err(_) => no(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong."),
                }
            }
        }
    }
}

fn host(req: &Req) -> String {
    let h = req.uri().authority().map(|a| a.as_str());
    let h = h.or_else(|| req.headers().get(header::HOST)?.to_str().ok());
    h.unwrap_or("").to_string()
}

/// A page of another site can make a browser send requests, but not with this header, and the
/// browser says where they come from.
fn own_page(req: &Req, host: &str) -> bool {
    let get = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok());
    let site = get("sec-fetch-site").is_none_or(|s| s == "same-origin" || s == "none");
    let origin = get("origin").is_none_or(|o| {
        o.split_once("://")
            .is_some_and(|(_, o)| o.eq_ignore_ascii_case(host))
    });
    site && origin && (req.method() == Method::GET || get("x-nginr") == Some("ui"))
}

/// Is it the password of this one? An error says to wait.
async fn check(ip: IpAddr, who: Option<&Person>, given: String) -> Result<bool, Resp> {
    if let Err(w) = may_try(ip) {
        return Err(wait(w, "passwords"));
    }
    let turn = CHECKS.acquire().await;
    let hash = who.map(|p| p.hash.clone());
    let run = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        // for a name that is not there it takes as long, so nobody learns the names
        static NOBODY: LazyLock<String> =
            LazyLock::new(|| bcrypt::hash("nobody", 12).unwrap_or_default());
        let there = hash.is_some();
        let hash = hash.unwrap_or_else(|| NOBODY.clone());
        bcrypt::verify(given, &hash).unwrap_or(false) && there
    });
    // the one who asks forgets the tries, and not before a code was right as well
    Ok(run.await.unwrap_or(false))
}

fn wait(left: Duration, what: &str) -> Resp {
    let m = left.as_secs().div_ceil(60);
    let e = json!({"error": format!("Too many wrong {what}. Try again in {m} minutes.")});
    let mut r = say(StatusCode::TOO_MANY_REQUESTS, e);
    let v = HeaderValue::from(left.as_secs().max(1));
    r.headers_mut().insert(header::RETRY_AFTER, v);
    r
}

fn with_cookie(name: &str, token: &str, tls: bool) -> Resp {
    let mut r = say(StatusCode::OK, json!({"in": !token.is_empty()}));
    let age = if token.is_empty() {
        0
    } else {
        LONGEST.as_secs()
    };
    let secure = if tls { "; Secure" } else { "" };
    let v = format!("{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{secure}");
    if let Ok(v) = HeaderValue::from_str(&v) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

fn say(status: StatusCode, v: Value) -> Resp {
    let mut r = http::Response::new(full_body(v.to_string()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The numbers of the first page.
fn state(server: &Server) -> Value {
    use crate::metrics::*;
    let bans: Vec<_> = crate::http::handlers::ban::list()
        .into_iter()
        .take(500)
        .map(|(ip, left)| json!({"client": ip, "seconds_left": left}))
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "active": server.active_connections(),
        "requests": REQUESTS.get(),
        "status": STATUS.iter().map(|c| c.get()).collect::<Vec<_>>(),
        "blocked": {
            "firewall": WAF_BLOCKED.get(), "rate": RATE_LIMITED.get(),
            "bans": BANS.get(), "crowdsec": CROWDSEC_BLOCKED.get(),
        },
        "cache": {"hits": CACHE_HITS.get(), "misses": CACHE_MISSES.get()},
        "sites": crate::metrics::sites(),
        "upstreams": crate::proxy::upstream::status_all(),
        "certificates": crate::tls::STORE.names(),
        "bans": bans,
        "tokens": crate::ai::stats::all(),
    })
}

const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
     font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

impl Handler for Ui {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        _next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        Box::pin(async move {
            let path = req.uri().path().to_string();
            let mut r = if path.starts_with("/api/") {
                self.api(req, ctx).await
            } else if matches!(*req.method(), Method::GET | Method::HEAD) {
                self.file(&path)
            } else {
                say(
                    StatusCode::METHOD_NOT_ALLOWED,
                    json!({"error": "not allowed"}),
                )
            };
            let h = r.headers_mut();
            for (k, v) in [
                ("content-security-policy", POLICY),
                ("x-content-type-options", "nosniff"),
                ("x-frame-options", "DENY"),
                ("referrer-policy", "no-referrer"),
                ("cross-origin-opener-policy", "same-origin"),
                ("cross-origin-resource-policy", "same-origin"),
                ("x-robots-tag", "noindex"),
            ] {
                h.insert(k, HeaderValue::from_static(v));
            }
            Ok(r)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guessing_stops() {
        let ip: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        for _ in 0..GUESSES {
            may_try(ip).unwrap();
        }
        // the same network with another address
        assert!(may_try("2001:db8:1:2:9::9".parse().unwrap()).is_err());
        assert!(may_try("2001:db8:1:3::1".parse().unwrap()).is_ok());
        assert!(may_try("192.0.2.1".parse().unwrap()).is_ok());
    }

    #[test]
    fn a_code_counts_once() {
        let dir = tempfile::tempdir().unwrap();
        let (secret, time) = (
            crate::totp::create().unwrap(),
            crate::tls::acme::now() as u64,
        );
        let given = crate::totp::show(&secret, time).unwrap();
        let ask = || code(dir.path(), "once", &secret, &given).unwrap();
        let restart = || USED.lock().remove("once");
        assert!(ask());
        assert!(!ask());
        restart();
        assert!(!ask(), "kept");
        // nobody knows which ones were used
        std::fs::write(dir.path().join(STEPS), "").unwrap();
        restart();
        assert!(!ask(), "lost");
    }

    #[test]
    fn a_session_is_only_its_token() {
        let t = begin(&Person::new("a".into(), String::new(), false)).unwrap();
        assert_eq!(known(&t).unwrap().name, "a");
        for bad in ["", &t[1..], &t.to_lowercase()] {
            assert!(known(bad).is_none());
        }
        SESSIONS_NOW.lock().remove(&sha(t.as_bytes()));
        assert!(known(&t).is_none());
    }
}
