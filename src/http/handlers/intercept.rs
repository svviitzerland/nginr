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
            let r = next.run(req, ctx).await?;
            let status = r.status();
            if status.as_u16() < 400 || !self.on.covers(status.as_u16()) {
                return Ok(r);
            }
            ctx.error_status = Some(status);
            // it had a body, and that one is gone
            *again.method_mut() = match *again.method() {
                http::Method::HEAD => http::Method::HEAD,
                _ => http::Method::GET,
            };
            for f in ["content-length", "content-type", "transfer-encoding"] {
                again.headers_mut().remove(f);
            }
            let upstream = ctx.upstream.clone();
            let mut new = Subroute::run_all(&self.on.entries, again, ctx).await?;
            ctx.upstream = upstream;
            *new.status_mut() = status;
            Ok(new)
        })
    }
}
