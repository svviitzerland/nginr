//! `basic_auth [<matcher>] [bcrypt] [<realm>] { <user> <hash> }`
//! Hashes are bcrypt (create with `nginr hash-password`), or what `htpasswd` made before. Successful verifications are
//! memoized so bcrypt's deliberate slowness isn't paid on every request.

use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};
use base64::Engine;
use http::{HeaderValue, Response, StatusCode, header};
use moka::sync::Cache;
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

/// How many password checks may run at once in the whole process: half the CPUs.
static BCRYPT_SLOTS: LazyLock<tokio::sync::Semaphore> = LazyLock::new(|| {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    tokio::sync::Semaphore::new((cpus / 2).max(1))
});

pub struct BasicAuth {
    /// The hash that takes longest to check.
    slowest: String,
    realm: String,
    users: HashMap<String, String>,
    ok_cache: Cache<String, ()>,
}

impl BasicAuth {
    pub fn build(n: &Node) -> Result<BasicAuth, String> {
        let mut realm = "restricted".to_string();
        let mut names = n.args.iter().filter(|a| *a != "bcrypt");
        if let Some(a) = names.next() {
            realm = a.clone();
        }
        if realm.starts_with('/') || realm.contains('*') || names.next().is_some() {
            return Err(format!(
                "{}: basic_auth takes one path and one realm. For several paths use a matcher: `@private path /a /b`",
                n.loc()
            ));
        }
        let mut users = HashMap::new();
        for c in n.children() {
            c.at_most(1)?;
            let hash = c
                .args
                .first()
                .ok_or_else(|| format!("{}: user '{}' needs a bcrypt hash", c.loc(), c.name))?;
            if !super::htpasswd::known(hash) {
                return Err(format!(
                    "{}: password for '{}' must be a hash (make one with `nginr hash-password`)",
                    c.loc(),
                    c.name
                ));
            }
            users.insert(c.name.clone(), hash.clone());
        }
        if users.is_empty() {
            return Err(format!("{}: basic_auth needs at least one user", n.loc()));
        }
        let slowest = users.values().max_by_key(|h| super::htpasswd::effort(h));
        Ok(BasicAuth {
            realm,
            slowest: slowest.cloned().unwrap_or_default(),
            users,
            ok_cache: Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(300))
                .build(),
        })
    }

    /// Returns the user when the credentials are valid. A memo hit answers inline. A miss runs
    /// bcrypt on the blocking pool so a worker never stalls for the ~50ms it costs.
    async fn check(&self, auth: Option<HeaderValue>) -> Option<String> {
        let auth = auth?;
        let h = auth.to_str().ok()?;
        let b64 = h
            .strip_prefix("Basic ")
            .or_else(|| h.strip_prefix("basic "))?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?;
        let s = String::from_utf8(decoded).ok()?;
        let (user, pass) = s.split_once(':')?;
        // An unknown user costs the same bcrypt run as a known one. Answering at once would
        // tell a guesser which names exist.
        let (hash, known) = match self.users.get(user) {
            Some(h) => (h.clone(), true),
            None => (self.slowest.clone(), false),
        };
        // the same for a user whose own hash is quicker than others
        let more = super::htpasswd::effort(&hash) < super::htpasswd::effort(&self.slowest);
        let more = more.then(|| self.slowest.clone());
        let key = cache_key(user, pass);
        if known && self.ok_cache.contains_key(&key) {
            return Some(user.to_string());
        }
        let pass = pass.to_string();
        // a flood of guesses may not take every CPU
        let turn = BCRYPT_SLOTS.acquire().await.ok()?;
        let ok = tokio::task::spawn_blocking(move || {
            // held here, because the run goes on when the client gives up
            let _turn = turn;
            let ok = super::htpasswd::verify(&pass, &hash);
            if let Some(slow) = more.filter(|_| !ok) {
                super::htpasswd::verify(&pass, &slow);
            }
            ok
        })
        .await
        .unwrap_or(false);
        if ok && known {
            self.ok_cache.insert(key, ());
            return Some(user.to_string());
        }
        None
    }
}

impl Handler for BasicAuth {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        Box::pin(async move {
            // bcrypt is CPU heavy: keep it off the async workers.
            let user = if req.headers().contains_key(header::AUTHORIZATION) {
                self.check(req.headers().get(header::AUTHORIZATION).cloned())
                    .await
            } else {
                None
            };
            match user {
                Some(u) => {
                    ctx.user = Some(u);
                    next.run(req, ctx).await
                }
                None => {
                    let mut r = Response::new(crate::http::empty_body());
                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                    let v = format!(
                        "Basic realm=\"{}\", charset=\"UTF-8\"",
                        self.realm.replace('"', "")
                    );
                    if let Ok(v) = HeaderValue::from_str(&v) {
                        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
                    }
                    r.extensions_mut()
                        .insert(crate::http::ErrorMarker(StatusCode::UNAUTHORIZED));
                    Ok(r)
                }
            }
        })
    }
}

/// The memo key is a SHA-256 digest so plaintext passwords are never kept in memory.
fn cache_key(user: &str, pass: &str) -> String {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(user.as_bytes());
    ctx.update(b"\0");
    ctx.update(pass.as_bytes());
    ctx.finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
