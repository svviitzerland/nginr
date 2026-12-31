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
//! What fits exactly counts first, then the first expression. `{backend}` works wherever a
//! placeholder does, and in the matcher `vars`. As the address of an app it can only be one
//! of those written here, so nobody can send nginr somewhere else.

use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use crate::http::placeholder::{self, Template};
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, SharedHandler, error_response};
use http::StatusCode;
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Map {
    from: Template,
    to: Vec<String>,
    exact: HashMap<String, Vec<Option<Template>>>,
    patterns: Vec<(Regex, Vec<Option<Template>>)>,
    default: Vec<Option<Template>>,
}

/// `{name}`
fn name(a: &str) -> Option<&str> {
    let n = a.strip_prefix('{')?.strip_suffix('}')?;
    let n = n.strip_prefix("vars.").unwrap_or(n);
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
    (!n.is_empty() && n.bytes().all(ok)).then_some(n)
}

/// The names each `map` in here sets, with all they can be.
pub fn names(nodes: &[Node], out: &mut HashMap<String, Vec<String>>) {
    for n in nodes {
        if n.name == "map" {
            for (i, a) in n.args.iter().skip(1).enumerate() {
                let Some(k) = name(a) else { continue };
                let all = out.entry(k.to_string()).or_default();
                let rows = n.children().iter().filter_map(|c| c.args.get(i));
                all.extend(rows.filter(|v| *v != "-").cloned());
            }
        }
        names(n.children(), out);
    }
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
        for c in n.children() {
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
            } else if m.exact.insert(c.name.clone(), row).is_some() {
                return e(c, format!("'{}' is there twice", c.name));
            }
        }
        Ok(m)
    }

    fn row(&self, v: &str, ctx: &mut Ctx) -> &[Option<Template>] {
        if let Some(r) = self.exact.get(v) {
            return r;
        }
        for (re, row) in &self.patterns {
            let Some(caps) = re.captures(v) else { continue };
            for (i, name) in re.capture_names().enumerate() {
                let text = caps.get(i).map_or("", |m| m.as_str());
                ctx.vars.insert(format!("re.{i}"), text.into());
                if let Some(name) = name {
                    ctx.vars.insert(format!("re.{name}"), text.into());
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
        let v = self.from.render(&req, ctx);
        let row = self.row(&v, ctx);
        for (i, k) in self.to.iter().enumerate() {
            let t = row[i].as_ref().or(self.default[i].as_ref());
            let v = t.map_or(String::new(), |t| t.render(&req, ctx));
            let own = self.from.personal() || t.is_some_and(Template::personal);
            ctx.set_var(k, v, own);
        }
        next.run(req, ctx)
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
            return Ok(None);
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
            let to = v.split_whitespace().map(str::to_string);
            one.args.splice(at..=at, to);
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
