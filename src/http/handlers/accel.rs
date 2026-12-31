//! `accel_redirect`: the app decides, nginr sends the file.
//!
//! ```text
//! accel_redirect /protected/* /srv/files
//! reverse_proxy localhost:3000
//! ```
//!
//! When the app answers with `X-Accel-Redirect: /protected/a.zip`, the client gets
//! `/srv/files/a.zip` instead, with ranges and all. Nobody reaches those files without the
//! app, and the app reaches none but these.

use super::file_server::FileServer;
use super::headers::NoServerHeader;
use crate::config::parser::Node;
use crate::http::{
    BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, canonical_path, encode_path,
    error_response, set_path,
};
use http::{Method, StatusCode, header};

const HEADER: &str = "x-accel-redirect";

pub struct Accel {
    places: Vec<(String, FileServer)>,
}

impl Accel {
    pub fn build(n: &Node) -> Result<Accel, String> {
        let mut rows = Vec::new();
        if !n.args.is_empty() {
            rows.push((n, n.args.iter().collect::<Vec<_>>()));
        }
        for c in n.children() {
            rows.push((c, std::iter::once(&c.name).chain(&c.args).collect()));
        }
        let mut places = Vec::new();
        for (n, row) in rows {
            let [path, dir] = row.as_slice() else {
                return Err(format!(
                    "{}: usage: accel_redirect /protected/* /srv/files",
                    n.loc()
                ));
            };
            let pre = path.trim_end_matches('*');
            if !pre.starts_with('/') || !pre.ends_with('/') || dir.is_empty() {
                return Err(format!(
                    "{}: accel_redirect needs a path like /protected/* and a folder",
                    n.loc()
                ));
            }
            let mut fs = n.clone();
            fs.name = "file_server".into();
            fs.args.clear();
            let mut root = n.clone();
            root.name = "root".into();
            root.args = vec![(*dir).clone()];
            root.block = None;
            fs.block = Some(vec![root]);
            places.push((pre.to_string(), FileServer::build(&fs)?));
        }
        if places.is_empty() {
            return Err(format!(
                "{}: usage: accel_redirect /protected/* /srv/files",
                n.loc()
            ));
        }
        places.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        Ok(Accel { places })
    }
}

/// What the app said about the file stays, what is about its own empty body does not.
fn join(app: Resp, mut file: Resp) -> Resp {
    let gone = [
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::CONTENT_ENCODING,
        header::CONTENT_RANGE,
        header::ACCEPT_RANGES,
        header::ETAG,
        header::LAST_MODIFIED,
    ];
    let app = app.into_parts().0;
    if app.extensions.get::<NoServerHeader>().is_some() {
        file.extensions_mut().insert(NoServerHeader);
    }
    let mut own = app.headers;
    for h in gone {
        own.remove(h);
    }
    let names: Vec<_> = own.keys().cloned().collect();
    for k in names {
        if k.as_str().starts_with("x-accel-") {
            continue;
        }
        file.headers_mut().remove(&k);
        for v in own.get_all(&k) {
            file.headers_mut().append(k.clone(), v.clone());
        }
    }
    file
}

impl Handler for Accel {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let mut again = super::headers::snapshot(&req);
        Box::pin(async move {
            let r = next.run(req, ctx).await?;
            let Some(to) = r.headers().get(HEADER) else {
                return Ok(r);
            };
            let to = String::from_utf8_lossy(to.as_bytes()).into_owned();
            let path = canonical_path(to.split('?').next().unwrap_or("")).into_owned();
            let fail = |ctx: &mut Ctx| {
                ctx.error_status = Some(StatusCode::NOT_FOUND);
                Ok(error_response(StatusCode::NOT_FOUND))
            };
            let place = self
                .places
                .iter()
                .find(|(p, _)| path.starts_with(p.as_str()));
            let Some((pre, files)) = place else {
                tracing::warn!("accel_redirect: the app sent {path:?}, which no folder is for");
                return fail(ctx);
            };
            if *again.method_mut() != Method::HEAD {
                *again.method_mut() = Method::GET;
            }
            set_path(&mut again, &encode_path(&path[pre.len() - 1..]), None);
            let file = files.handle(again, ctx, Next::empty()).await?;
            let ok = file.status().is_success()
                || [
                    StatusCode::NOT_MODIFIED,
                    StatusCode::PRECONDITION_FAILED,
                    StatusCode::RANGE_NOT_SATISFIABLE,
                ]
                .contains(&file.status());
            if !ok {
                tracing::warn!("accel_redirect: there is no file for {path:?}");
                return fail(ctx);
            }
            Ok(join(r, file))
        })
    }
}
