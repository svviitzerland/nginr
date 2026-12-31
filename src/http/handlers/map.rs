//! `map`: a value that depends on another one.
//!
//! ```text
//! map {host} {backend} {
//!     a.example.com   app1:3000
//!     ~^(.+)\.b\.com$ app2:3000
//!     default         app3:3000
//! }
//! reverse_proxy {backend}
//! ```
//!
//! With `any_case` in the block large and small letters are the same for what has to fit exactly.
//! What fits exactly counts first, then the first expression. `{backend}` works wherever a
//! placeholder does, and in the matcher `vars`. As the address of an app it can only be one
//! of those written here, so nobody can send nginr somewhere else.

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::placeholder::{self, Template};
use crate::http::route::first_arg_is_matcher;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, SharedHandler, error_response};
use http::StatusCode;
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Map {
    from: Template,
    to: Vec<String>,
    exact: HashMap<String, Vec<Option<Template>>>,
    patterns: Vec<(Regex, Vec<Option<Template>>)>,
    default: Vec<Option<Template>>,
    any_case: bool,
}

/// `{name}`
pub fn name(a: &str) -> Option<&str> {
    let n = a.strip_prefix('{')?.strip_suffix('}')?;
    let n = n.strip_prefix("vars.").unwrap_or(n);
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
    (!n.is_empty() && n.bytes().all(ok)).then_some(n)
}

/// The names each `map` in here sets, with all they can be.
pub fn names(nodes: &[Node], out: &mut HashMap<String, Vec<String>>) {
    for n in nodes {
        if n.name == "map" {
            let from = 1 + first_arg_is_matcher(n) as usize;
            for (i, a) in n.args.iter().skip(from).enumerate() {
                let Some(k) = name(a) else { continue };
                let all = out.entry(k.to_string()).or_default();
                let rows = n.children().iter().filter_map(|c| c.args.get(i));
                all.extend(rows.filter(|v| *v != "-").cloned());
            }
        }
        names(n.children(), out);
    }
}

/// The option, which has no value as a row has.
fn any_case(n: &Node) -> bool {
    n.name == "any_case" && n.args.is_empty() && n.block.is_none()
}

impl Map {
    pub fn build(n: &Node) -> Result<Map, String> {
        let e = |n: &Node, m: String| Err(format!("{}: {m}", n.loc()));
        let [from, to @ ..] = n.args.as_slice() else {
            return e(n, "usage: map {host} {name} { … }".into());
        };
        let mut m = Map {
            from: Template::parse(from),
            to: Vec::new(),
            exact: HashMap::new(),
            patterns: Vec::new(),
            default: vec![None; to.len()],
            any_case: n.children().iter().any(any_case),
        };
        for a in to {
            let Some(k) = name(a) else {
                return e(n, format!("map sets names such as {{backend}}, not '{a}'"));
            };
            if placeholder::built_in(k) {
                return e(n, format!("{{{k}}} is taken, choose another name"));
            }
            m.to.push(k.to_string());
        }
        if to.is_empty() || n.children().is_empty() {
            return e(n, "usage: map {host} {name} { … }".into());
        }
        let groups = Regex::new(r"\$\{(\w+)\}|\$(\d+)").expect("a constant");
        for c in n.children().iter().filter(|c| !any_case(c)) {
            if c.args.len() > to.len() || c.args.is_empty() || c.block.is_some() {
                let s = if to.len() == 1 { "" } else { "s" };
                return e(c, format!("'{}' needs {} value{s}", c.name, to.len()));
            }
            let pattern = c.name.strip_prefix('~');
            let mut row: Vec<Option<Template>> = (c.args.iter())
                .map(|a| {
                    let text = match pattern {
                        // what a group caught is where `path_regexp` puts it too
                        Some(_) => groups.replace_all(a, "{re.$1$2}"),
                        None => a.as_str().into(),
                    };
                    (a != "-").then(|| Template::parse(&text))
                })
                .collect();
            row.resize(to.len(), None);
            if let Some(p) = pattern {
                let re = Regex::new(p).map_err(|x| format!("{}: bad regex: {x}", c.loc()))?;
                m.patterns.push((re, row));
            } else if c.name == "default" {
                m.default = row;
            } else if m.exact.insert(m.key(&c.name).into_owned(), row).is_some() {
                return e(c, format!("'{}' is there twice", c.name));
            }
        }
        Ok(m)
    }

    fn key<'a>(&self, v: &'a str) -> Cow<'a, str> {
        match self.any_case {
            true => v.to_lowercase().into(),
            false => v.into(),
        }
    }

    fn row(&self, v: &str, own: bool, ctx: &mut Ctx) -> &[Option<Template>] {
        if let Some(r) = self.exact.get(&*self.key(v)) {
            return r;
        }
        for (re, row) in &self.patterns {
            let Some(caps) = re.captures(v) else { continue };
            for (i, name) in re.capture_names().enumerate() {
                let text = caps.get(i).map_or("", |m| m.as_str());
                ctx.set_var(&format!("re.{i}"), text.into(), own);
                if let Some(name) = name {
                    ctx.set_var(&format!("re.{name}"), text.into(), own);
                }
            }
            return row;
        }
        &self.default
    }
}

impl Handler for Map {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        // before a text counts too
        let by = ctx.by_visitor();
        let v = self.from.render(&req, ctx);
        let from = by || self.from.personal(ctx);
        let row = self.row(&v, from, ctx);
        for (i, k) in self.to.iter().enumerate() {
            let t = row[i].as_ref().or(self.default[i].as_ref());
            let v = t.map_or(String::new(), |t| t.render(&req, ctx));
            let own = from || t.is_some_and(|t| t.personal(ctx));
            ctx.set_var(k, v, own);
            if by {
                ctx.choose_var(k);
            }
        }
        next.run(req, ctx)
    }
    fn skipped(&self, ctx: &mut Ctx) {
        self.to.iter().for_each(|k| ctx.choose_var(k));
    }
}

/// `reverse_proxy {backend}` with a name from a `map`: one proxy for each thing it can be.
pub struct Chosen {
    name: String,
    all: HashMap<String, SharedHandler>,
}

impl Chosen {
    /// None if no address in there is a name from a `map`.
    pub fn build(n: &Node, b: &mut BuildCtx) -> Result<Option<Chosen>, String> {
        let Some((at, name, all)) = n.args.iter().enumerate().find_map(|(i, a)| {
            let k = name(a)?;
            Some((i, k.to_string(), placeholder::declared(k)?))
        }) else {
            let part = |a: &&String| {
                let t = Template::parse(a);
                t.names().any(|n| placeholder::declared(n).is_some())
            };
            return match n.args.iter().find(part) {
                Some(a) => Err(format!(
                    "{}: '{a}' is more than a name from a `map`. Write the whole address, with its port, into the `map`",
                    n.loc()
                )),
                None => Ok(None),
            };
        };
        let mut out: HashMap<String, SharedHandler> = HashMap::new();
        for v in all {
            if v.is_empty() || out.contains_key(&v) {
                continue;
            }
            if !Template::parse(&v).is_static() || v.contains('$') {
                return Err(format!(
                    "{}: {{{name}}} can be '{v}'. As the address of an app only fixed values work",
                    n.loc()
                ));
            }
            let mut one = n.clone();
            one.args[at] = v.clone();
            let p = crate::proxy::ReverseProxy::build(&one, b)?;
            out.insert(v, Arc::new(p));
        }
        Ok(Some(Chosen { name, all: out }))
    }
}

impl Handler for Chosen {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let v = ctx.var(&self.name).unwrap_or_default();
        match self.all.get(&v) {
            Some(p) => p.handle(req, ctx, next),
            None => {
                tracing::warn!("reverse_proxy: {{{}}} is empty for this request", self.name);
                ctx.error_status = Some(StatusCode::BAD_GATEWAY);
                Box::pin(async { Ok(error_response(StatusCode::BAD_GATEWAY)) })
            }
        }
    }
    fn is_terminal(&self) -> bool {
        true
    }
}
