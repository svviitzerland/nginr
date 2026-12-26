//! `intercept`: another answer in place of one with these statuses. Unlike `handle_errors` it
//! can stand in any block, so different paths can have different ones.
//!
//! ```text
//! intercept 404 5xx {
//!     reverse_proxy error-pages:80
//! }
//! ```
//!
//! The status stays, and is `{err.status_code}` in the block.

use crate::config::build::{BuildCtx, ErrorRoute};
use crate::config::parser::Node;
use crate::http::route::Subroute;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req};
use http::{HeaderMap, Method, header};

/// An error page is a page of its own: it is fetched, whatever was asked for, and what the
/// client said about the first answer or its body does not apply.
pub fn ask_for_page(req: &mut Req) {
    if *req.method() != Method::HEAD {
        *req.method_mut() = Method::GET;
    }
    for h in [
        header::RANGE,
        header::IF_RANGE,
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_UNMODIFIED_SINCE,
        header::CONTENT_LENGTH,
        header::CONTENT_TYPE,
        header::CONTENT_ENCODING,
        header::TRANSFER_ENCODING,
        header::EXPECT,
        header::UPGRADE,
    ] {
        req.headers_mut().remove(h);
    }
}

/// The status means little without these.
pub fn keep_meaning(from: &HeaderMap, to: &mut HeaderMap) {
    for h in [
        header::WWW_AUTHENTICATE,
        header::ALLOW,
        header::RETRY_AFTER,
        header::CONTENT_RANGE,
    ] {
        if !to.contains_key(&h) {
            for v in from.get_all(&h) {
                to.append(&h, v.clone());
            }
        }
    }
}

pub struct Intercept {
    on: ErrorRoute,
}

impl Intercept {
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Intercept, String> {
        if n.children().is_empty() {
            return Err(format!(
                "{}: usage: intercept 404 5xx {{ what to answer }}",
                n.loc()
            ));
        }
        Ok(Intercept {
            on: ErrorRoute::build(n, b)?,
        })
    }
}

impl Handler for Intercept {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let mut again = crate::http::handlers::headers::snapshot(&req);
        Box::pin(async move {
            let decided = ctx.decided;
            let r = next.run(req, ctx).await?;
            let status = r.status();
            if status.as_u16() < 400 || !self.on.covers(status.as_u16()) {
                return Ok(r);
            }
            ctx.error_status = Some(status);
            ask_for_page(&mut again);
            // what a `header` further in has said is gone with its answer
            ctx.decided = decided;
            let upstream = ctx.upstream.clone();
            let mut new = Subroute::run_all(&self.on.entries, again, ctx).await?;
            ctx.upstream = upstream;
            *new.status_mut() = status;
            keep_meaning(r.headers(), new.headers_mut());
            Ok(new)
        })
    }
}
