//! `rewrite`, `uri`, `try_files`.

use super::file_server::safe_join;
use crate::config::parser::Node;
use crate::http::placeholder::Template;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response, set_path};
use http::StatusCode;
use regex::Regex;

/// `rewrite [<matcher>] <to>` — internal rewrite; `<to>` may contain a query.
pub struct Rewrite {
    to: Template,
}

impl Rewrite {
    pub fn build(n: &Node) -> Result<Rewrite, String> {
        let to = n
            .args
            .first()
            .ok_or_else(|| format!("{}: rewrite needs a target", n.loc()))?;
        Ok(Rewrite {
            to: Template::parse(to),
        })
    }
}

pub fn apply_rewrite(req: &mut Req, target: &str) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let path = if path.is_empty() {
        req.uri().path().to_string()
    } else {
        path.to_string()
    };
    set_path(req, &path, query);
}

impl Handler for Rewrite {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let t = self.to.render(&req, ctx);
        apply_rewrite(&mut req, &t);
        next.run(req, ctx)
    }
}

enum UriOp {
    StripPrefix(String),
    StripSuffix(String),
    Replace(String, String, Option<usize>),
    PathRegexp(Regex, String),
}

/// `uri [<matcher>] strip_prefix|strip_suffix|replace|path_regexp ...`
pub struct Uri {
    op: UriOp,
}

impl Uri {
    pub fn build(n: &Node) -> Result<Uri, String> {
        let a = &n.args;
        let op = match a.first().map(String::as_str) {
            Some("strip_prefix") if a.len() == 2 => UriOp::StripPrefix(a[1].clone()),
            Some("strip_suffix") if a.len() == 2 => UriOp::StripSuffix(a[1].clone()),
            Some("replace") if a.len() >= 3 => UriOp::Replace(
                a[1].clone(),
                a[2].clone(),
                a.get(3).and_then(|l| l.parse().ok()),
            ),
            Some("path_regexp") if a.len() == 3 => UriOp::PathRegexp(
                Regex::new(&a[1]).map_err(|e| format!("{}: bad regex: {e}", n.loc()))?,
                convert_repl(&a[2]),
            ),
            _ => {
                return Err(format!(
                    "{}: usage: uri strip_prefix|strip_suffix|replace|path_regexp ...",
                    n.loc()
                ));
            }
        };
        Ok(Uri { op })
    }
}

/// Accept both `$1` (regex crate) and nginx-ish `$1` replacements; `${1}` also works.
fn convert_repl(s: &str) -> String {
    s.to_string()
}

impl Handler for Uri {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let path = req.uri().path().to_string();
        let new = match &self.op {
            UriOp::StripPrefix(p) => {
                let p = if p.starts_with('/') {
                    p.clone()
                } else {
                    format!("/{p}")
                };
                // like the matchers, whatever way the prefix is spelled
                crate::http::route::strip_path_prefix(&mut req, &p);
                None
            }
            UriOp::StripSuffix(s) => path.strip_suffix(s.as_str()).map(str::to_string),
            UriOp::Replace(f, r, limit) => Some(match limit {
                Some(l) => path.replacen(f.as_str(), r, *l),
                None => path.replace(f.as_str(), r),
            }),
            UriOp::PathRegexp(re, repl) => Some(re.replace_all(&path, repl.as_str()).into_owned()),
        };
        if let Some(np) = new
            && np != path
        {
            set_path(&mut req, if np.is_empty() { "/" } else { &np }, None);
        }
        next.run(req, ctx)
    }
}

/// `try_files <files...>` — rewrite to the first file that exists under root.
/// The last item may be `=404` (nginx style) to respond with that status.
pub struct TryFiles {
    files: Vec<Template>,
    fallback_status: Option<StatusCode>,
    in_location: bool,
}

impl TryFiles {
    pub fn build(n: &Node, in_location: bool) -> Result<TryFiles, String> {
        if n.args.is_empty() {
            return Err(format!("{}: try_files needs at least one file", n.loc()));
        }
        let mut files: Vec<Template> = Vec::new();
        let mut fallback_status = None;
        for (i, a) in n.args.iter().enumerate() {
            if let Some(code) = a.strip_prefix('=') {
                if i != n.args.len() - 1 {
                    return Err(format!(
                        "{}: =<status> must be the last try_files item",
                        n.loc()
                    ));
                }
                fallback_status = Some(super::parse_status(code, n)?);
            } else {
                // nginx syntax `$uri` → `{path}`
                files.push(Template::parse(
                    &a.replace("$uri", "{path}").replace("$args", "{query}"),
                ));
            }
        }
        Ok(TryFiles {
            files,
            fallback_status,
            in_location,
        })
    }
}

impl Handler for TryFiles {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let root = ctx.root.clone().unwrap_or_else(|| ".".into());
            let n = self.files.len();
            for (i, t) in self.files.iter().enumerate() {
                let cand = t.render(&req, ctx);
                // `{path}/index.php` with the path `/`
                let cand = match cand.split_once('?') {
                    None => cand.replace("//", "/"),
                    Some((p, q)) => format!("{}?{q}", p.replace("//", "/")),
                };
                let (cpath, _) = cand.split_once('?').unwrap_or((&cand, ""));
                let is_last = i == n - 1;
                let Some(fs_path) = safe_join(&root, cpath) else {
                    continue;
                };
                let exists = match super::file_server::stat(&fs_path) {
                    Some(m) => {
                        if cpath.ends_with('/') {
                            m.is_dir
                        } else {
                            m.is_file
                        }
                    }
                    None => false,
                };
                // Caddy semantics: the last entry is used as a fallback even if missing,
                // unless an explicit =status follows.
                if exists || (is_last && self.fallback_status.is_none()) {
                    apply_rewrite(&mut req, &cand);
                    // The file may be for another `location`: a script is run there, and
                    // would be sent as text from here.
                    if self.in_location
                        && let Some((all, here)) = ctx.location.clone()
                    {
                        let path = crate::http::canonical_path(req.uri().path()).into_owned();
                        if all.select(&path, ctx) != Some(here) {
                            ctx.moved = Some(Box::new(req));
                            return Ok(error_response(StatusCode::INTERNAL_SERVER_ERROR));
                        }
                    }
                    return next.run(req, ctx).await;
                }
            }
            match self.fallback_status {
                Some(s) => Ok(error_response(s)),
                None => next.run(req, ctx).await,
            }
        })
    }
}
