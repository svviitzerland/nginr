//! Compiles directive blocks into handler chains, including Caddy's directive ordering,
//! mutually-exclusive `handle` groups and nginx's `location` selection algorithm.

use super::handlers::limits::Access;
use super::matcher::{Cond, MatcherSet, PathPattern};
use super::placeholder::Template;
use super::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, SharedHandler};
use crate::config::build::BuildCtx;
use crate::config::parser::Node;
use regex::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::sync::Arc;

pub struct Entry {
    pub matcher: Option<Arc<MatcherSet>>,
    pub handler: SharedHandler,
}

/// Directive execution order inside a site (or handle) block. Mirrors Caddy so existing
/// Caddyfile intuition carries over; nginx-inspired directives slot in sensibly.
pub const ORDER: &[&str] = &[
    "root",
    "map",
    "vars",
    "skip_log",
    "allow",
    "deny",
    "header",
    "request_body",
    "ban",
    "waf",
    "challenge",
    "redir",
    "rewrite",
    "uri",
    "try_files",
    // before basic_auth, so that guessing passwords is limited too
    "rate_limit",
    "limit_conn",
    "basic_auth",
    "forward_auth",
    "secure_link",
    "plugin",
    "request_header",
    "encode",
    "replace",
    "intercept",
    "accel_redirect",
    "cache",
    "circuit_breaker",
    "mirror",
    "handle",
    "location",
    "route",
    "split",
    "abort",
    "error",
    "respond",
    "metrics",
    "status",
    // takes its own paths only, the rest goes on
    "ai",
    "ui",
    "reverse_proxy",
    "php_fastcgi",
    "uwsgi",
    "scgi",
    "file_server",
];

/// Directives handled elsewhere (site-level) and skipped in routes.
pub const SITE_LEVEL: &[&str] = &["tls", "log", "handle_errors", "bind"];

fn order_of(n: &Node) -> usize {
    // a limit per user can only run once the user is known
    if n.name == "rate_limit"
        && n.children()
            .iter()
            .any(|c| c.name == "key" && Template::parse(&c.args.join(" ")).uses_user())
    {
        return order_of_name("basic_auth") + 1;
    }
    order_of_name(&n.name)
}

/// The places of all directives of a block. What takes a value from `map` or `vars` comes after
/// the one that sets it, also when its own place is before that.
fn in_order(items: Vec<&Node>) -> Vec<&Node> {
    use crate::http::handlers::map::name;
    fn own(n: &Node) -> impl Iterator<Item = String> + '_ {
        n.args
            .iter()
            .skip(first_arg_is_matcher(n) as usize)
            .cloned()
    }
    let sets = |n: &Node| -> Vec<String> {
        match n.name.as_str() {
            "map" => (own(n).skip(1))
                .filter_map(|a| name(&a).map(str::to_string))
                .collect(),
            "vars" => (own(n).take(1))
                .chain(n.children().iter().map(|c| c.name.clone()))
                .collect(),
            _ => Vec::new(),
        }
    };
    let sets: Vec<_> = items.iter().map(|n| sets(n)).collect();
    if sets.iter().all(Vec::is_empty) && !items.iter().any(|n| n.name == "map") {
        let mut items = items;
        items.sort_by_key(|n| order_of(n)); // stable: keeps relative order
        return items;
    }
    // which of the others each one waits for, and whether for the user
    let waits = |i: usize| -> (Vec<usize>, bool) {
        let n = items[i];
        let texts: Vec<String> = match n.name.as_str() {
            "map" => (own(n).take(1))
                .chain(n.children().iter().flat_map(|c| c.args.clone()))
                .collect(),
            "root" => own(n).collect(),
            "vars" => (own(n).skip(1))
                .chain(n.children().iter().flat_map(|c| c.args.clone()))
                .collect(),
            "rate_limit" => (n.children().iter().filter(|c| c.name == "key"))
                .flat_map(|c| c.args.clone())
                .collect(),
            _ => Vec::new(),
        };
        let texts: Vec<_> = texts.iter().map(|t| Template::parse(t)).collect();
        let used = |name: &String| texts.iter().any(|t| t.names().any(|n| n == name));
        // several `vars` run as they are written
        let fits = |j: &usize| *j != i && !(n.name == "vars" && items[*j].name == "vars");
        let on = (0..items.len()).filter(|j| fits(j) && sets[*j].iter().any(used));
        let user = n.name == "map" && texts.iter().any(Template::uses_user);
        (on.collect(), user)
    };
    let waits: Vec<_> = (0..items.len()).map(waits).collect();
    let n = items.len();
    // Of two that need each other the one written first comes first
    let mut on: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut group: Vec<usize> = (0..n).collect();
    fn needs(on: &[Vec<usize>], group: &[usize], from: usize, to: usize) -> bool {
        let (mut seen, mut todo) = (vec![false; on.len()], vec![group[from]]);
        while let Some(g) = todo.pop() {
            if g == group[to] {
                return true;
            }
            if !std::mem::replace(&mut seen[g], true) {
                let all = (0..on.len()).filter(|i| group[*i] == g);
                todo.extend(all.flat_map(|i| on[i].iter().map(|j| group[*j])));
            }
        }
        false
    }
    for (i, (all, _)) in waits.iter().enumerate() {
        for j in all {
            if !needs(&on, &group, *j, i) {
                on[i].push(*j);
            }
        }
    }
    // Of two `vars` for the same name the last one counts, so they stay together. Unless one
    // is needed for the other.
    for i in (0..n).filter(|i| items[*i].name == "vars") {
        for j in (0..i).filter(|j| items[*j].name == "vars") {
            if sets[i].iter().any(|n| sets[j].contains(n))
                && !needs(&on, &group, i, j)
                && !needs(&on, &group, j, i)
            {
                let (a, b) = (group[i], group[j]);
                group.iter_mut().filter(|g| **g == a).for_each(|g| *g = b);
            }
        }
    }
    // The place, and how many others there it comes after. Nothing goes round in a circle, so
    // this ends.
    let mut at: Vec<_> = items.iter().map(|n| (order_of(n), 0)).collect();
    loop {
        let before = at.clone();
        for i in 0..n {
            if waits[i].1 {
                at[i] = at[i].max((order_of_name("basic_auth") + 1, 0));
            }
            for j in &on[i] {
                at[i] = at[i].max((at[*j].0, at[*j].1 + 1));
            }
            let same = (0..n).filter(|j| group[*j] == group[i]);
            at[i] = same.map(|j| at[j]).max().unwrap_or(at[i]);
        }
        if at == before {
            break;
        }
    }
    // those of one kind stay together
    let kind = |n: &Node| ["map", "vars", "root"].iter().position(|k| n.name == *k);
    let mut all: Vec<_> = at.into_iter().zip(items).collect();
    all.sort_by_key(|(at, n)| (*at, kind(n))); // stable: keeps relative order
    all.into_iter().map(|(_, n)| n).collect()
}

fn order_of_name(name: &str) -> usize {
    let n = match name {
        // one list, checked in the order it is written
        "deny" => "allow",
        "handle_path" => "handle",
        "basicauth" => "basic_auth",
        other => other,
    };
    // steps of two leave room for what has to come right after another directive
    2 * ORDER.iter().position(|o| *o == n).unwrap_or(ORDER.len())
}

/// Whether args[0] should be read as a matcher for this directive.
pub fn first_arg_is_matcher(n: &Node) -> bool {
    let Some(a) = n.args.first() else {
        return false;
    };
    // two texts, whatever they look like
    if n.name == "replace" && n.args.len() == 2 {
        return false;
    }
    if a.starts_with('@') || a == "*" {
        return true;
    }
    if !a.starts_with('/') {
        return false;
    }
    // Directives whose single positional argument is itself a path.
    let code = |a: &String| a.len() == 3 && a.starts_with('3') && a.parse::<u16>().is_ok();
    match n.name.as_str() {
        // `redir /new 301`
        "redir" if n.args.len() == 2 && code(&n.args[1]) => false,
        // `try_files /maintenance.html {path}` names two files
        "try_files" => n.args.len() > 1 && a.contains('*'),
        "redir" | "rewrite" | "root" => n.args.len() > 1,
        // `/protected/*` belongs to the directive
        "location" | "accel_redirect" => false,
        _ => true,
    }
}

/// Split off an inline matcher token, returning (matcher, remaining node).
pub fn take_matcher(n: &Node, b: &BuildCtx) -> Result<(Option<Arc<MatcherSet>>, Node), String> {
    if !first_arg_is_matcher(n) {
        return Ok((None, n.clone()));
    }
    let tok = &n.args[0];
    let m = if tok == "*" {
        None
    } else if let Some(name) = tok.strip_prefix('@') {
        Some(
            b.matchers
                .get(name)
                .cloned()
                .ok_or_else(|| format!("{}: undefined matcher @{name}", n.loc()))?,
        )
    } else {
        Some(Arc::new(MatcherSet::path(tok)))
    };
    let mut rest = n.clone();
    rest.args.remove(0);
    Ok((m, rest))
}

/// The path a directive is for, when that is all its matcher asks about.
fn only_path<'a>(n: &Node, b: &'a BuildCtx, inline: &'a mut Option<PathPattern>) -> Option<usize> {
    if !first_arg_is_matcher(n) || n.args[0] == "*" {
        return None;
    }
    let p = match n.args[0].strip_prefix('@') {
        Some(name) => match b.matchers.get(name)?.conds.as_slice() {
            [Cond::Path(ps)] if ps.len() == 1 => &ps[0],
            _ => return None,
        },
        None => &*inline.insert(PathPattern::parse(&n.args[0])),
    };
    Some(p.specificity())
}

/// Of these only the first that fits counts, and of `root` and `vars` the last. So one for
/// some paths comes before one for all, and the longer path before the shorter, wherever they
/// are written. Otherwise `reverse_proxy app` hides a `reverse_proxy /api/* api` below it.
fn first_that_fits(items: &mut [&Node], b: &BuildCtx) {
    const NAMES: &[&str] = &[
        "root",
        "vars",
        "redir",
        "rewrite",
        "handle",
        "abort",
        "error",
        "respond",
        "reverse_proxy",
        "php_fastcgi",
        "uwsgi",
        "scgi",
        "file_server",
    ];
    let is = |n: &Node, name: &str| n.name == name || (name == "handle" && n.name == "handle_path");
    for name in NAMES {
        let Some(from) = items.iter().position(|n| is(n, name)) else {
            continue;
        };
        let len = items[from..].iter().take_while(|n| is(n, name)).count();
        let run = &mut items[from..from + len];
        // of two that are for the same the last one written counts here
        let last = matches!(*name, "root" | "vars");
        if last {
            run.reverse();
        }
        run.sort_by_key(|n| !first_arg_is_matcher(n) || n.args[0] == "*");
        // the places of those with a path stay where they are among those with a name
        let path = |n: &Node| only_path(n, b, &mut None);
        let at: Vec<usize> = (0..len).filter(|i| path(run[*i]).is_some()).collect();
        let mut paths: Vec<&Node> = at.iter().map(|i| run[*i]).collect();
        paths.sort_by_key(|n| std::cmp::Reverse(path(n)));
        for (i, n) in at.into_iter().zip(paths) {
            run[i] = n;
        }
        if last {
            run.reverse();
        }
    }
}

/// Several `rewrite` in a row: the first that fits is the only one, or its result would be
/// rewritten again.
struct FirstOf(Vec<Entry>);

impl Handler for FirstOf {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let fits = |e: &&Entry| e.matcher.as_ref().is_none_or(|m| m.matches(&req, ctx));
        match self.0.iter().find(fits) {
            Some(e) => e.handler.handle(req, ctx, next),
            None => next.run(req, ctx),
        }
    }
}

/// Compile a block of directives. `sorted` applies the directive ORDER (site/handle blocks);
/// `route` blocks keep the written order.
pub fn compile_block(nodes: &[Node], b: &mut BuildCtx, sorted: bool) -> Result<Vec<Entry>, String> {
    // Named matchers are scoped to the block they are defined in (and children).
    let saved = b.matchers.clone();
    for n in nodes.iter().filter(|n| n.name.starts_with('@')) {
        // a snippet may well come in twice, but of two different ones only one would count
        let before = nodes.iter().take_while(|o| !std::ptr::eq(*o, n));
        if let Some(o) = before.into_iter().find(|o| o.name == n.name && !o.same(n)) {
            b.matchers = saved;
            return Err(format!(
                "{}: {} is something else in line {} already",
                n.loc(),
                n.name,
                o.line
            ));
        }
        let set = MatcherSet::from_def(n)?;
        b.matchers.insert(n.name[1..].to_string(), Arc::new(set));
    }

    let mut items: Vec<&Node> = nodes
        .iter()
        .filter(|n| !n.name.starts_with('@') && !SITE_LEVEL.contains(&n.name.as_str()))
        .collect();
    let is_root = |n: &Node| n.name == "root";
    let mut roots: Vec<&Node> = Vec::new();
    if sorted {
        for n in &items {
            if order_of(n) == 2 * ORDER.len() && !crate::http::handlers::is_known(&n.name) {
                b.matchers = saved;
                return Err(crate::http::handlers::unknown(n));
            }
        }
        roots = items.iter().copied().filter(|n| is_root(n)).collect();
        items = in_order(items);
        // only those that are apart, or in another order, have to know their place
        let first = items.iter().position(|n| is_root(n)).unwrap_or(0);
        let mut run = items[first..].iter().zip(&roots);
        if run.all(|(a, b)| std::ptr::eq(*a, *b)) {
            roots.clear();
        } else {
            first_that_fits(&mut roots, b);
            b.roots += 1;
        }
        first_that_fits(&mut items, b);
    }
    let block = b.roots;

    let mut out = Vec::new();
    let mut i = 0;
    // Rules about paths are checked again once `rewrite`, `uri` and `try_files` are done:
    // `deny /secret.html` has to hold for `/secret` too when that serves the same file.
    let rewrites = |n: &Node| matches!(n.name.as_str(), "rewrite" | "uri" | "try_files");
    let last_rewrite = items.iter().rposition(|n| sorted && rewrites(n));
    let mut again = None;
    let res: Result<(), String> = (|| {
        while i < items.len() {
            let n = items[i];
            match n.name.as_str() {
                "handle" | "handle_path" => {
                    let mut group = Vec::new();
                    while i < items.len()
                        && matches!(items[i].name.as_str(), "handle" | "handle_path")
                    {
                        group.push(items[i]);
                        i += 1;
                    }
                    out.push(Entry {
                        matcher: None,
                        handler: Arc::new(HandleGroup::build(&group, b)?),
                    });
                }
                "location" => {
                    let mut group = Vec::new();
                    while i < items.len() && items[i].name == "location" {
                        group.push(items[i]);
                        i += 1;
                    }
                    out.push(Entry {
                        matcher: None,
                        handler: Arc::new(LocationGroup::build(&group, b)?),
                    });
                }
                "allow" | "deny" => {
                    // Rules in a row are one list. In a `route` something between two of
                    // them may change the request, so the list is checked again there, with
                    // the rules written so far.
                    let rule = |n: &&Node| matches!(n.name.as_str(), "allow" | "deny");
                    while i < items.len() && rule(&items[i]) {
                        i += 1;
                    }
                    let list = || items[..i].iter().copied().filter(rule);
                    // `allow /admin/* 10.0.0.0/8` keeps everyone else out of /admin, also
                    // when a `deny` for something else is in the same block
                    let place = |n: &Node| {
                        let own = first_arg_is_matcher(n) && n.args[0] != "*";
                        own.then(|| n.args[0].clone())
                    };
                    let only: Vec<bool> = list()
                        .map(|n| {
                            let at = place(n);
                            !items
                                .iter()
                                .any(|d| d.name == "deny" && (at.is_none() || place(d) == at))
                        })
                        .collect();
                    let rules = list()
                        .map(|n| n.no_block().and_then(|()| take_matcher(n, b)))
                        .collect::<Result<Vec<_>, _>>()?;
                    let by_path = rules.iter().any(|(m, _)| m.is_some());
                    let handler: SharedHandler = Arc::new(Access::build(&rules, |i| only[i])?);
                    if by_path && last_rewrite.is_some() {
                        again = Some(handler.clone());
                    }
                    out.push(Entry {
                        matcher: None,
                        handler,
                    });
                }
                "route" => {
                    let (m, rest) = take_matcher(n, b)?;
                    Node {
                        block: None,
                        ..rest.clone()
                    }
                    .at_most(0)?;
                    let entries = compile_block(rest.children(), b, false)?;
                    out.push(Entry {
                        matcher: m,
                        handler: Arc::new(Subroute {
                            entries,
                            strip_prefix: None,
                        }),
                    });
                    i += 1;
                }
                "rewrite" if sorted && items.get(i + 1).is_some_and(|n| n.name == "rewrite") => {
                    let mut group = Vec::new();
                    while i < items.len() && items[i].name == "rewrite" {
                        let (matcher, rest) = take_matcher(items[i], b)?;
                        let handler = crate::http::handlers::build(&rest, b)?;
                        group.push(Entry { matcher, handler });
                        i += 1;
                    }
                    out.push(Entry {
                        matcher: None,
                        handler: Arc::new(FirstOf(group)),
                    });
                    if last_rewrite.is_some_and(|l| l < i)
                        && let Some(handler) = again.take()
                    {
                        out.push(Entry {
                            matcher: None,
                            handler,
                        });
                    }
                }
                _ => {
                    let (m, rest) = take_matcher(n, b)?;
                    let at = roots.iter().position(|r| std::ptr::eq(*r, n));
                    b.root_at = at.map(|i| (block, i as u32));
                    let h = crate::http::handlers::build(&rest, b)?;
                    if n.name == "plugin" && m.is_some() {
                        let own = crate::plugins::paths(&rest)?;
                        out.push(Entry {
                            matcher: None,
                            handler: Arc::new(crate::http::handlers::plugin::Own::new(&own, &h)),
                        });
                    }
                    out.push(Entry {
                        matcher: m,
                        handler: h,
                    });
                    if last_rewrite == Some(i)
                        && let Some(handler) = again.take()
                    {
                        out.push(Entry {
                            matcher: None,
                            handler,
                        });
                    }
                    i += 1;
                }
            }
        }
        Ok(())
    })();
    b.matchers = saved;
    res.map(|_| out)
}

/// A nested chain; falls through to the parent chain when it ends without a response.
pub struct Subroute {
    pub entries: Vec<Entry>,
    pub strip_prefix: Option<String>,
}

impl Handler for Subroute {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        let by = ctx.by_visitor();
        Box::pin(async move {
            if let Some(pre) = &self.strip_prefix {
                strip_path_prefix(&mut req, pre);
            }
            let parent = next;
            let sub = Next {
                chain: &self.entries,
                parent: Some(&parent),
                by,
            };
            sub.run(req, ctx).await
        })
    }
    fn skipped(&self, ctx: &mut Ctx) {
        ctx.about().chosen_by = true;
    }
}

impl Subroute {
    /// Only these, with nothing after them.
    pub async fn run_all(entries: &[Entry], req: Req, ctx: &mut Ctx) -> HandlerResult {
        let all = Next {
            chain: entries,
            parent: None,
            by: false,
        };
        all.run(req, ctx).await
    }
}

pub fn strip_path_prefix(req: &mut Req, pre: &str) {
    let starts = |p: &str| {
        p.len() >= pre.len() && p.as_bytes()[..pre.len()].eq_ignore_ascii_case(pre.as_bytes())
    };
    let raw = req.uri().path();
    let mut np = if starts(raw) {
        raw[pre.len()..].to_string()
    } else {
        // the block matched another spelling of the prefix
        let path = super::canonical_path(raw);
        match path.get(pre.len()..) {
            Some(rest) if starts(&path) => super::encode_path(rest).to_string(),
            _ => return,
        }
    };
    if !np.starts_with('/') {
        np.insert(0, '/');
    }
    super::set_path(req, &np, None);
}

/// Caddy `handle`: the first matching block runs, the rest are skipped. The blocks come in the
/// order of [`first_that_fits`].
pub struct HandleGroup {
    arms: Vec<(Option<Arc<MatcherSet>>, Subroute)>,
}

impl HandleGroup {
    fn build(nodes: &[&Node], b: &mut BuildCtx) -> Result<HandleGroup, String> {
        let mut arms = Vec::new();
        for n in nodes {
            let (m, rest) = take_matcher(n, b)?;
            if !rest.args.is_empty() {
                return Err(format!(
                    "{}: unexpected arguments to {}: {:?}",
                    n.loc(),
                    n.name,
                    rest.args
                ));
            }
            let strip_prefix = if n.name == "handle_path" {
                let tok = n
                    .args
                    .first()
                    .ok_or_else(|| format!("{}: handle_path needs a path", n.loc()))?;
                if !tok.starts_with('/') {
                    return Err(format!(
                        "{}: handle_path needs a path prefix like /api/*",
                        n.loc()
                    ));
                }
                Some(tok.trim_end_matches('*').trim_end_matches('/').to_string())
            } else {
                None
            };
            let entries = compile_block(rest.children(), b, true)?;
            arms.push((
                m,
                Subroute {
                    entries,
                    strip_prefix,
                },
            ));
        }
        Ok(HandleGroup { arms })
    }
}

impl Handler for HandleGroup {
    fn handle<'a>(
        &'a self,
        mut req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            // not to be in one block is a choice too
            let mut by = false;
            for (m, sub) in &self.arms {
                let fits = ctx.asks(m.as_ref(), &req);
                by |= ctx.by_visitor();
                if fits {
                    let next = Next {
                        chain: &sub.entries,
                        parent: Some(&next),
                        by,
                    };
                    if let Some(pre) = &sub.strip_prefix {
                        strip_path_prefix(&mut req, pre);
                    }
                    return next.run(req, ctx).await;
                }
            }
            if by {
                ctx.about().chosen_by = true;
            }
            next.run(req, ctx).await
        })
    }
}

enum LocKind {
    Exact(String),
    Prefix { path: String, stop_regex: bool },
    Regex(Regex),
}

/// nginx `location` selection: exact `=` → longest prefix (`^~` stops) → first regex → longest prefix.
pub struct LocationGroup {
    pick: Arc<Selector>,
    blocks: Vec<Subroute>,
}

pub struct Selector {
    locs: Vec<LocKind>,
    exact: HashMap<String, usize>,
}

/// How often a request may move from one `location` to another, as in nginx.
const MOVES: usize = 10;

impl LocationGroup {
    fn build(nodes: &[&Node], b: &mut BuildCtx) -> Result<LocationGroup, String> {
        let mut locs = Vec::new();
        let mut blocks = Vec::new();
        let mut exact = HashMap::new();
        for n in nodes {
            let (kind, rest_args) = match n.args.as_slice() {
                [m, p, ..] if m == "=" => (LocKind::Exact(p.clone()), 2),
                [m, p, ..] if m == "^~" => (
                    LocKind::Prefix {
                        path: p.clone(),
                        stop_regex: true,
                    },
                    2,
                ),
                [m, p, ..] if m == "~" || m == "~*" => {
                    let re = RegexBuilder::new(p)
                        .case_insensitive(m == "~*")
                        .build()
                        .map_err(|e| format!("{}: bad location regex: {e}", n.loc()))?;
                    (LocKind::Regex(re), 2)
                }
                [p, ..] => match PathPattern::parse(p) {
                    // allow Caddy-style `/api/*` too
                    PathPattern::Prefix(pre) => (
                        LocKind::Prefix {
                            path: pre,
                            stop_regex: false,
                        },
                        1,
                    ),
                    _ => (
                        LocKind::Prefix {
                            path: p.clone(),
                            stop_regex: false,
                        },
                        1,
                    ),
                },
                [] => return Err(format!("{}: location needs a path", n.loc())),
            };
            if n.args.len() > rest_args {
                return Err(format!(
                    "{}: unexpected arguments after location path",
                    n.loc()
                ));
            }
            if n.block.is_none() {
                return Err(format!("{}: location needs a block", n.loc()));
            }
            let outer = std::mem::replace(&mut b.in_location, true);
            let entries = compile_block(n.children(), b, true);
            b.in_location = outer;
            let entries = entries?;
            if let LocKind::Exact(p) = &kind {
                exact.insert(p.clone(), locs.len());
            }
            locs.push(kind);
            blocks.push(Subroute {
                entries,
                strip_prefix: None,
            });
        }
        Ok(LocationGroup {
            pick: Arc::new(Selector { locs, exact }),
            blocks,
        })
    }
}

impl Selector {
    pub fn select(&self, path: &str, ctx: &mut Ctx) -> Option<usize> {
        if let Some(&i) = self.exact.get(path) {
            return Some(i);
        }
        let mut best: Option<(usize, usize, bool)> = None; // (idx, len, stop)
        for (i, k) in self.locs.iter().enumerate() {
            if let LocKind::Prefix {
                path: p,
                stop_regex,
            } = k
                && path.starts_with(p.as_str())
                && best.is_none_or(|(_, l, _)| p.len() > l)
            {
                best = Some((i, p.len(), *stop_regex));
            }
        }
        if let Some((i, _, true)) = best {
            return Some(i);
        }
        for (i, k) in self.locs.iter().enumerate() {
            if let LocKind::Regex(re) = k
                && let Some(caps) = re.captures(path)
            {
                for (ci, m) in caps.iter().enumerate().skip(1) {
                    if let Some(m) = m {
                        ctx.vars.insert(ci.to_string(), m.as_str().to_string());
                    }
                }
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        ctx.vars.insert(name.to_string(), m.as_str().to_string());
                    }
                }
                return Some(i);
            }
        }
        best.map(|(i, _, _)| i)
    }
}

impl Handler for LocationGroup {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            // a location in another one: the outer one is asked when the path changes
            let outer = ctx.location.is_none();
            let mut req = req;
            for _ in 0..MOVES {
                // nginx selects on the decoded, normalised path
                let path = super::canonical_path(req.uri().path()).into_owned();
                let Some(i) = self.pick.select(&path, ctx) else {
                    return next.run(req, ctx).await;
                };
                if !outer {
                    return self.blocks[i].handle(req, ctx, next).await;
                }
                ctx.asks(None, &req);
                let (root, decided) = (ctx.root.clone(), ctx.decided);
                ctx.location = Some((self.pick.clone(), i));
                let r = self.blocks[i].handle(req, ctx, next).await;
                ctx.location = None;
                let Some(moved) = ctx.moved.take() else {
                    return r;
                };
                req = *moved;
                ctx.root = root;
                // that answer is not sent
                ctx.decided = decided;
            }
            Ok(super::error_response(
                http::StatusCode::INTERNAL_SERVER_ERROR,
            ))
        })
    }
}
