//! `challenge`: a browser has to do a little arithmetic before it gets a page. People do
//! not notice, a scraper that fetches a million pages has to pay for it or run a browser.
//!
//! ```text
//! challenge @pages {
//!     difficulty 16
//!     valid 24h
//!     allow 10.0.0.0/8
//! }
//! ```
//!
//! Nothing is stored. The puzzle is signed and bound to the client's address and the host.
//! The browser keeps puzzle and solution in a cookie, and each request is checked with one
//! HMAC and one SHA-256.

use super::limits::client_key;
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, full_body, request_host};
use crate::util::{Cidr, IpSet, parse_duration};
use aws_lc_rs::{digest, hmac};
use http::{HeaderValue, Response, StatusCode, header};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

const COOKIE: &str = "nginr_pass";
static KEY: OnceLock<hmac::Key> = OnceLock::new();

/// The signing key. Kept on disk, so that a restart does not ask everybody again.
fn key(storage: &Path) -> &'static hmac::Key {
    KEY.get_or_init(|| {
        let file = storage.join("challenge.key");
        let old = std::fs::read_to_string(&file).unwrap_or_default();
        let secret = if old.trim().len() == 64 {
            old.trim().to_string()
        } else {
            let mut b = [0u8; 32];
            aws_lc_rs::rand::fill(&mut b).expect("system random numbers");
            let s = hex(&b);
            let _ = std::fs::create_dir_all(storage);
            if let Err(e) = crate::tls::internal::write_private(&file, &s) {
                tracing::warn!("challenge: solved puzzles will not survive a restart: {e}");
            }
            s
        };
        hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct Challenge {
    /// Leading zero bits a solution has to have.
    bits: u32,
    valid: u64,
    allow: IpSet,
    storage: PathBuf,
}

impl Challenge {
    pub fn build(n: &Node, b: &BuildCtx) -> Result<Challenge, String> {
        let mut c = Challenge {
            bits: 16,
            valid: 24 * 3600,
            allow: IpSet::default(),
            storage: b.global.storage.clone(),
        };
        if !n.args.is_empty() {
            return Err(format!("{}: challenge takes only a matcher", n.loc()));
        }
        for o in n.children() {
            let a0 = o.args.first().map(String::as_str).unwrap_or("");
            match o.name.as_str() {
                "difficulty" => {
                    c.bits = a0
                        .parse()
                        .ok()
                        .filter(|b| (1..=24).contains(b))
                        .ok_or_else(|| format!("{}: difficulty is 1 to 24", o.loc()))?
                }
                "valid" => {
                    c.valid = parse_duration(a0)
                        .filter(|d| *d >= Duration::from_secs(60))
                        .ok_or_else(|| format!("{}: valid needs at least 1m", o.loc()))?
                        .as_secs()
                }
                "allow" => {
                    let nets: Option<Vec<Cidr>> = o.args.iter().map(|a| Cidr::parse(a)).collect();
                    c.allow = IpSet::new(&nets.ok_or_else(|| format!("{}: bad address", o.loc()))?);
                }
                x => return Err(format!("{}: unknown challenge option '{x}'", o.loc())),
            }
        }
        Ok(c)
    }

    fn sign(&self, at: u64, host: &str, ctx: &Ctx) -> hmac::Tag {
        let msg = format!("{at}|{}|{}|{host}", self.bits, client_key(ctx.client));
        hmac::sign(key(&self.storage), msg.as_bytes())
    }

    /// `<time>.<signature>.<solution>`
    fn solved(&self, pass: &str, host: &str, ctx: &Ctx) -> bool {
        let Some((puzzle, n)) = pass.rsplit_once('.') else {
            return false;
        };
        if n.is_empty() || n.len() > 12 || !n.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Some((at, sig)) = puzzle.split_once('.') else {
            return false;
        };
        let Ok(at) = at.parse::<u64>() else {
            return false;
        };
        let now = now();
        if at > now + 60 || now.saturating_sub(at) > self.valid {
            return false;
        }
        let want = hex(self.sign(at, host, ctx).as_ref());
        aws_lc_rs::constant_time::verify_slices_are_equal(want.as_bytes(), sig.as_bytes()).is_ok()
            && zeros(pass) >= self.bits
    }

    fn page(&self, host: &str, ctx: &Ctx) -> crate::http::Resp {
        let at = now();
        let puzzle = format!("{at}.{}", hex(self.sign(at, host, ctx).as_ref()));
        let html = include_str!("challenge.html")
            .replace("{PUZZLE}", &puzzle)
            .replace("{BITS}", &self.bits.to_string())
            .replace("{AGE}", &self.valid.to_string());
        let mut r = Response::new(full_body(html));
        *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        let h = r.headers_mut();
        for (k, v) in [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
            ),
        ] {
            h.insert(k, HeaderValue::from_static(v));
        }
        r
    }
}

fn zeros(s: &str) -> u32 {
    let d = digest::digest(&digest::SHA256, s.as_bytes());
    let d = d.as_ref();
    u32::from_be_bytes([d[0], d[1], d[2], d[3]]).leading_zeros()
}

/// What programs ask for that can not solve anything and are welcome all the same.
fn open(path: &str) -> bool {
    matches!(path, "/robots.txt" | "/favicon.ico" | "/sitemap.xml")
        || path.starts_with("/.well-known/")
}

impl Handler for Challenge {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            if self.allow.contains(ctx.client)
                || open(&crate::http::canonical_path(req.uri().path()))
            {
                return next.run(req, ctx).await;
            }
            let host = request_host(&req);
            let ok = req
                .headers()
                .get_all(header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(';'))
                .filter_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
                .take(4)
                .any(|p| self.solved(p, &host, ctx));
            if ok {
                return next.run(req, ctx).await;
            }
            crate::metrics::CHALLENGED.inc();
            Ok(self.page(&host, ctx))
        })
    }
}
