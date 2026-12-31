//! `secure_link`: links that work for a while and only as they were given out.
//!
//! ```text
//! secure_link /files/* {$LINK_SECRET}
//! ```
//!
//! A link ends in `?expires=<seconds since 1970>&sig=<signature>`. The signature is the
//! HMAC-SHA256 of the path, a line feed and `expires`, in base64 for URLs without `=`.
//! `nginr sign` makes one.
//!
//! `secure_link { md5 "{query.expires}{path} secret" }` checks links made for nginx.

use crate::config::parser::Node;
use crate::http::placeholder::{Template, query_param};
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, canonical_path, error_response};
use aws_lc_rs::{constant_time, hmac};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;

enum How {
    Hmac(hmac::Key),
    Md5(Template),
}

pub struct SecureLink {
    how: How,
    sig: String,
    expires: String,
    /// The text of an old link may leave the time out, and then it never ends.
    ends: bool,
}

fn key(secret: &str) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())
}

fn text(path: &str, expires: &str) -> String {
    format!("{}\n{expires}", canonical_path(path))
}

/// What to put behind an address, `expires=…&sig=…`.
pub fn sign(secret: &str, path: &str, expires: u64) -> String {
    let expires = expires.to_string();
    let sig = hmac::sign(&key(secret), text(path, &expires).as_bytes());
    format!("expires={expires}&sig={}", URL_SAFE_NO_PAD.encode(sig))
}

impl SecureLink {
    pub fn build(n: &Node) -> Result<SecureLink, String> {
        let mut how = match n.args.as_slice() {
            [] => None,
            [s] if s.len() >= 16 => Some(How::Hmac(key(s))),
            [s] => {
                return Err(format!(
                    "{}: the secret of secure_link is {}. `openssl rand -hex 32` makes one",
                    n.loc(),
                    match s.is_empty() {
                        true => "empty, is the environment variable set?",
                        false => "shorter than 16 characters",
                    }
                ));
            }
            _ => return Err(format!("{}: usage: secure_link <secret>", n.loc())),
        };
        let mut names = None;
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("md5", [t]) if how.is_none() => how = Some(How::Md5(Template::parse(t))),
                ("names", [s, e]) => names = Some((s.clone(), e.clone())),
                _ => {
                    return Err(format!(
                        "{}: secure_link takes a secret or `md5 <text>`, and `names <signature> <expires>`",
                        c.loc()
                    ));
                }
            }
        }
        let how = how.ok_or_else(|| format!("{}: secure_link needs a secret", n.loc()))?;
        let old = matches!(how, How::Md5(_));
        let sig = if old { "md5" } else { "sig" };
        let (sig, expires) = names.unwrap_or((sig.into(), "expires".into()));
        let ends = match &how {
            How::Hmac(_) => true,
            How::Md5(t) => t.raw().contains(&format!("query.{expires}}}")),
        };
        Ok(SecureLink {
            how,
            sig,
            expires,
            ends,
        })
    }

    fn check(&self, req: &Req, ctx: &Ctx) -> Result<(), StatusCode> {
        // as the client asked for it, a rewrite does not change what was signed
        let q = ctx.original_uri.query().unwrap_or("");
        let no = StatusCode::FORBIDDEN;
        let given = query_param(q, &self.sig).ok_or(no)?;
        let given = URL_SAFE_NO_PAD
            .decode(given.trim_end_matches('='))
            .map_err(|_| no)?;
        let expires = query_param(q, &self.expires).unwrap_or_default();
        match &self.how {
            How::Hmac(k) => {
                let text = text(ctx.original_uri.path(), &expires);
                hmac::verify(k, text.as_bytes(), &given).map_err(|_| no)?;
            }
            How::Md5(t) => {
                let text = t.render(req, ctx);
                // nginx has the path decoded in `$uri`, an app may have signed either
                let path = req.uri().path();
                let plain = text.replacen(path, &canonical_path(path), 1);
                let fits = |t: String| {
                    constant_time::verify_slices_are_equal(&md5::compute(t).0, &given).is_ok()
                };
                if !fits(text) && !fits(plain) {
                    return Err(no);
                }
            }
        }
        if self.ends {
            let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
            let until: u64 = expires.parse().map_err(|_| no)?;
            if until < now {
                return Err(StatusCode::GONE);
            }
        }
        Ok(())
    }
}

impl Handler for SecureLink {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        ctx.private = true;
        match self.check(&req, ctx) {
            Ok(()) => next.run(req, ctx),
            Err(s) => {
                ctx.error_status = Some(s);
                Box::pin(async move { Ok(error_response(s)) })
            }
        }
    }
}
