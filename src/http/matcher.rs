//! Request matchers (Caddy-style) — all conditions in a set must match (AND),
//! multiple values of one condition are OR-ed.

use super::{Ctx, Req};
use crate::config::parser::Node;
use crate::util::Cidr;
use http::{HeaderName, Method};
use regex::Regex;

#[derive(Debug, Clone)]
pub enum PathPattern {
    Any,
    Exact(String),
    Prefix(String),
    Suffix(String),
    /// prefix*suffix (or more stars: falls back to glob regex)
    Glob(Regex),
}

impl PathPattern {
    pub fn parse(p: &str) -> PathPattern {
        // requests are compared decoded, so `/a%20b` has to be too
        let p = match p.starts_with('/') && p.contains('%') {
            true => &*super::canonical_path(p),
            false => p,
        };
        if p == "*" || p == "/*" {
            return PathPattern::Any;
        }
        let stars = p.matches('*').count();
        if stars == 0 {
            return PathPattern::Exact(p.to_string());
        }
        if stars == 1 && p.ends_with('*') {
            return PathPattern::Prefix(p[..p.len() - 1].to_string());
        }
        if stars == 1 && p.starts_with('*') {
            return PathPattern::Suffix(p[1..].to_string());
        }
        let re = format!("(?is)^{}$", regex::escape(p).replace("\\*", ".*"));
        PathPattern::Glob(Regex::new(&re).expect("escaped glob is valid regex"))
    }

    pub fn matches(&self, path: &str) -> bool {
        match self {
            PathPattern::Any => true,
            PathPattern::Exact(e) => eq_path(path, e),
            PathPattern::Prefix(pre) => starts_with_ci(path, pre),
            PathPattern::Suffix(s) => {
                // bytes: a decoded path may have a longer character where the suffix starts
                path.len() >= s.len()
                    && path.as_bytes()[path.len() - s.len()..].eq_ignore_ascii_case(s.as_bytes())
            }
            PathPattern::Glob(r) => r.is_match(path),
        }
    }

    /// Specificity used to order `handle` blocks: longer literal paths first.
    pub fn specificity(&self) -> usize {
        match self {
            PathPattern::Any => 0,
            PathPattern::Exact(e) => 10_000 + e.len(),
            PathPattern::Prefix(p) => p.len() * 2,
            PathPattern::Suffix(s) => s.len(),
            PathPattern::Glob(r) => r.as_str().len() / 2,
        }
    }
}

fn eq_path(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn starts_with_ci(s: &str, pre: &str) -> bool {
    s.len() >= pre.len() && s.as_bytes()[..pre.len()].eq_ignore_ascii_case(pre.as_bytes())
}

#[derive(Debug, Clone)]
pub enum HostPattern {
    Exact(String),
    /// `*.example.com` stored as `.example.com`
    Wildcard(String),
    /// `**.example.com`, of any depth, stored in the same way.
    Deep(String),
}

impl HostPattern {
    /// As it is written in a config.
    pub fn name(&self) -> String {
        match self {
            HostPattern::Exact(e) => e.clone(),
            HostPattern::Wildcard(w) => format!("*{w}"),
            HostPattern::Deep(w) => format!("**{w}"),
        }
    }
    /// Whether there can be a host like that.
    pub fn fits(h: &str) -> bool {
        let rest = h.strip_prefix("*.").unwrap_or(h);
        let port = !h.contains('[') && h.matches(':').count() == 1;
        h == "*" || !port && !rest.contains(['*', '/', ' '])
    }
    pub fn parse(h: &str) -> HostPattern {
        let h = h.to_ascii_lowercase();
        match h.strip_prefix('*') {
            Some(rest) => HostPattern::Wildcard(rest.to_string()),
            None => HostPattern::Exact(h),
        }
    }
    pub fn matches(&self, host: &str) -> bool {
        match self {
            HostPattern::Exact(e) => e == host,
            HostPattern::Wildcard(suf) => {
                host.ends_with(suf.as_str())
                    && !host[..host.len() - suf.len()].contains('.')
                    && host.len() > suf.len()
            }
            HostPattern::Deep(suf) => host.len() > suf.len() && host.ends_with(suf.as_str()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Cond {
    Path(Vec<PathPattern>),
    /// Paths as they are written, large and small letters are not the same. With `*` at the
    /// end what is below too.
    PathCase(Vec<String>),
    /// The names its captures go by, as in `{re.name.1}`.
    PathRegexp(Vec<String>, Regex),
    Host(Vec<HostPattern>),
    Method(Vec<Method>),
    /// header must be present (value None) or equal one of values (`*` globs allowed)
    Header(HeaderName, Vec<String>),
    HeaderRegexp(Vec<String>, HeaderName, Regex),
    /// What `vars` or `map` has set, one of these values.
    Vars(String, Vec<String>),
    VarsRegexp(Vec<String>, String, Regex),
    Query(Vec<(String, String)>),
    QueryRegexp(String, Regex),
    /// The name in the certificate that the client has shown.
    ClientName(Regex),
    /// The peer of the connection.
    RemoteIp(Vec<Cidr>),
    /// The client, seen through trusted proxies.
    ClientIp(Vec<Cidr>),
    /// Where the client is.
    Country(crate::geoip::Countries),
    Protocol(Protocol),
    Not(Box<MatcherSet>),
}

#[derive(Debug, Clone, Default)]
pub struct MatcherSet {
    pub conds: Vec<Cond>,
}

impl MatcherSet {
    pub fn path(p: &str) -> MatcherSet {
        MatcherSet {
            conds: vec![Cond::Path(vec![PathPattern::parse(p)])],
        }
    }

    pub fn matches(&self, req: &Req, ctx: &mut Ctx) -> bool {
        self.conds.iter().all(|c| cond_matches(c, req, ctx))
    }

    pub fn specificity(&self) -> usize {
        self.conds
            .iter()
            .map(|c| match c {
                Cond::Path(ps) => ps.iter().map(|p| p.specificity()).max().unwrap_or(0),
                _ => 1,
            })
            .sum()
    }

    /// Several lines of one kind are alternatives, lines of different kinds all have to fit.
    fn add(&mut self, c: Cond) {
        for old in &mut self.conds {
            match (old, &c) {
                (Cond::Path(a), Cond::Path(b)) => return a.extend(b.iter().cloned()),
                (Cond::PathCase(a), Cond::PathCase(b)) => return a.extend(b.iter().cloned()),
                (Cond::Host(a), Cond::Host(b)) => return a.extend(b.iter().cloned()),
                (Cond::Method(a), Cond::Method(b)) => return a.extend(b.iter().cloned()),
                (Cond::Query(a), Cond::Query(b)) => return a.extend(b.iter().cloned()),
                (Cond::RemoteIp(a), Cond::RemoteIp(b)) | (Cond::ClientIp(a), Cond::ClientIp(b)) => {
                    return a.extend(b.iter().cloned());
                }
                (Cond::Vars(n, a), Cond::Vars(m, b)) if n == m => {
                    return a.extend(b.iter().cloned());
                }
                (Cond::Header(n, a), Cond::Header(m, b))
                    if n == m && !a.is_empty() && !b.is_empty() =>
                {
                    return a.extend(b.iter().cloned());
                }
                _ => {}
            }
        }
        self.conds.push(c);
    }

    /// Parse matcher conditions from `@name` definition lines.
    /// Either `@name <cond> <args...>` or `@name { <cond> <args> ... }`.
    pub fn from_def(n: &Node) -> Result<MatcherSet, String> {
        let mut set = MatcherSet::default();
        if !n.args.is_empty() {
            set.add(parse_cond(&n.args[0], &n.args[1..], n)?);
        }
        // the block of `@name not { ... }` is the one of `not`
        if n.args.first().is_none_or(|a| a != "not") {
            for c in n.children() {
                set.add(parse_cond(&c.name, &c.args, c)?);
            }
        }
        // without a name of its own a pattern goes by the one of the matcher
        for c in &mut set.conds {
            if let Cond::PathRegexp(names, _)
            | Cond::HeaderRegexp(names, _, _)
            | Cond::VarsRegexp(names, _, _) = c
                && names[0] == "0"
            {
                names.push(n.name.trim_start_matches('@').into());
            }
        }
        if set.conds.is_empty() {
            return Err(format!("{}: matcher {} has no conditions", n.loc(), n.name));
        }
        Ok(set)
    }
}

fn parse_cond(name: &str, args: &[String], n: &Node) -> Result<Cond, String> {
    let need = |k: usize| -> Result<(), String> {
        if args.len() < k {
            Err(format!(
                "{}: matcher '{}' needs at least {} argument(s)",
                n.loc(),
                name,
                k
            ))
        } else {
            Ok(())
        }
    };
    Ok(match name {
        "path" => {
            need(1)?;
            if let Some(a) = args.iter().find(|a| !a.starts_with(['/', '*'])) {
                return Err(format!(
                    "{}: no path is like '{a}', they all start with /",
                    n.loc()
                ));
            }
            Cond::Path(args.iter().map(|a| PathPattern::parse(a)).collect())
        }
        "path_case" => {
            need(1)?;
            let odd = |a: &&String| {
                let plain = a.strip_suffix('*').unwrap_or(a);
                !a.starts_with('/') || plain.contains('*')
            };
            if let Some(a) = args.iter().find(odd) {
                return Err(format!(
                    "{}: '{a}' does not start with /, or has a * before its end",
                    n.loc()
                ));
            }
            let plain = |a: &String| super::canonical_path(a).into_owned();
            Cond::PathCase(args.iter().map(plain).collect())
        }
        "path_regexp" => {
            need(1)?;
            let (cap, re) = if args.len() >= 2 {
                (vec![args[0].clone()], &args[1])
            } else {
                (vec!["0".into()], &args[0])
            };
            Cond::PathRegexp(
                cap,
                Regex::new(re).map_err(|e| format!("{}: bad regex: {e}", n.loc()))?,
            )
        }
        "host" => {
            need(1)?;
            if let Some(a) = args.iter().find(|a| !HostPattern::fits(a)) {
                return Err(format!(
                    "{}: no host is like '{a}'. It is a name without port and path, and only its first part can be *",
                    n.loc()
                ));
            }
            Cond::Host(args.iter().map(|a| HostPattern::parse(a)).collect())
        }
        "method" => {
            need(1)?;
            let mut ms = Vec::new();
            for a in args {
                ms.push(
                    Method::from_bytes(a.to_ascii_uppercase().as_bytes())
                        .map_err(|_| format!("{}: bad method {a}", n.loc()))?,
                );
            }
            Cond::Method(ms)
        }
        "header" => {
            need(1)?;
            let absent = args[0].strip_prefix('!');
            let h = HeaderName::from_bytes(absent.unwrap_or(&args[0]).as_bytes())
                .map_err(|_| format!("{}: bad header name", n.loc()))?;
            match absent {
                Some(_) => Cond::Not(Box::new(MatcherSet {
                    conds: vec![Cond::Header(h, vec![])],
                })),
                None => Cond::Header(h, args[1..].to_vec()),
            }
        }
        "header_regexp" => {
            need(2)?;
            let (cap, h, re) = if args.len() >= 3 {
                (args[0].as_str(), &args[1], &args[2])
            } else {
                ("0", &args[0], &args[1])
            };
            let h = HeaderName::from_bytes(h.as_bytes())
                .map_err(|_| format!("{}: bad header name", n.loc()))?;
            Cond::HeaderRegexp(
                vec![cap.into()],
                h,
                Regex::new(re).map_err(|e| format!("{}: bad regex: {e}", n.loc()))?,
            )
        }
        "vars" | "vars_regexp" => {
            need(2)?;
            let (cap, args) = match args {
                [cap, k, re] if name == "vars_regexp" => (cap.clone(), vec![k, re]),
                all => ("0".to_string(), all.iter().collect()),
            };
            let k = args[0].trim_start_matches('{').trim_end_matches('}');
            let k = k.strip_prefix("vars.").unwrap_or(k).to_string();
            if name == "vars" {
                return Ok(Cond::Vars(
                    k,
                    args[1..].iter().map(|a| a.to_string()).collect(),
                ));
            }
            let re = Regex::new(args[1]).map_err(|e| format!("{}: bad regex: {e}", n.loc()))?;
            Cond::VarsRegexp(vec![cap], k, re)
        }
        "query" => {
            need(1)?;
            Cond::Query(
                args.iter()
                    .map(|a| {
                        let (k, v) = a.split_once('=').unwrap_or((a, "*"));
                        (k.to_string(), v.to_string())
                    })
                    .collect(),
            )
        }
        "query_regexp" | "tls_client_subject" => {
            let query = name == "query_regexp";
            need(1 + query as usize)?;
            let [first @ .., re] = args else {
                unreachable!("there is one")
            };
            if first.len() != query as usize {
                return Err(format!("{}: {name} takes one pattern", n.loc()));
            }
            let re = Regex::new(re).map_err(|e| format!("{}: bad regex: {e}", n.loc()))?;
            match first {
                [k] => Cond::QueryRegexp(k.clone(), re),
                _ => Cond::ClientName(re),
            }
        }
        "remote_ip" | "client_ip" => {
            let cs = Node {
                args: args.to_vec(),
                ..n.clone()
            }
            .networks()?;
            if name == "client_ip" {
                Cond::ClientIp(cs)
            } else {
                Cond::RemoteIp(cs)
            }
        }
        "country" => Cond::Country(crate::geoip::Countries::parse(args, n)?),
        "protocol" => {
            need(1)?;
            Cond::Protocol(Protocol::parse(&args[0]).ok_or_else(|| {
                format!(
                    "{}: unknown protocol '{}'. Use http, https, grpc, http/1.0, http/1.1, http/2 or http/3, or http/2+ for that and later ones",
                    n.loc(), args[0]
                )
            })?)
        }
        "not" => {
            let mut inner = MatcherSet::default();
            if !args.is_empty() {
                inner.add(parse_cond(&args[0], &args[1..], n)?);
            }
            for c in n.children() {
                inner.add(parse_cond(&c.name, &c.args, c)?);
            }
            match inner.conds.as_slice() {
                [Cond::Country(c)] => Cond::Country(c.clone().others()),
                _ => Cond::Not(Box::new(inner)),
            }
        }
        other => return Err(format!("{}: unknown matcher '{other}'", n.loc())),
    })
}

/// What `protocol` asks for.
#[derive(Debug, Clone)]
pub enum Protocol {
    Tls(bool),
    Exactly(http::Version),
    Since(http::Version),
    Grpc,
}

impl Protocol {
    fn parse(s: &str) -> Option<Protocol> {
        let s = s.to_ascii_lowercase();
        let (name, later) = match s.strip_suffix('+') {
            Some(n) => (n, true),
            None => (&*s, false),
        };
        let v = match name {
            "https" if !later => return Some(Protocol::Tls(true)),
            "http" if !later => return Some(Protocol::Tls(false)),
            "grpc" if !later => return Some(Protocol::Grpc),
            "http/1.0" => http::Version::HTTP_10,
            "http/1.1" => http::Version::HTTP_11,
            "http/2" | "h2" => http::Version::HTTP_2,
            "http/3" | "h3" => http::Version::HTTP_3,
            _ => return None,
        };
        Some(match later {
            true => Protocol::Since(v),
            false => Protocol::Exactly(v),
        })
    }
}

fn glob_eq(pat: &str, v: &str) -> bool {
    if pat == "*" {
        return true;
    }
    match (pat.strip_prefix('*'), pat.strip_suffix('*')) {
        (Some(s), _) if !s.ends_with('*') => v.ends_with(s),
        (_, Some(p)) if !p.starts_with('*') => v.starts_with(p),
        _ if pat.starts_with('*') && pat.ends_with('*') && pat.len() >= 2 => {
            v.contains(&pat[1..pat.len() - 1])
        }
        _ => pat == v,
    }
}

/// Remember what the groups of `re` caught, for `{re.name.1}`.
fn keep(
    ctx: &mut Ctx,
    names: &[String],
    re: &Regex,
    caps: &regex::Captures,
    own: bool,
    text: impl Fn(&str) -> String,
) {
    let mut set = |k: String, v: String| match own {
        true => ctx.set_var(&k, v, true),
        false => drop(ctx.vars.insert(k, v)),
    };
    for n in names {
        for (i, m) in caps.iter().enumerate() {
            if let Some(m) = m {
                let v = text(m.as_str());
                // `{re.1}` is short for the last expression that fitted
                set(format!("re.{i}"), v.clone());
                set(format!("re.{n}.{i}"), v);
            }
        }
        for group in re.capture_names().flatten() {
            if let Some(m) = caps.name(group) {
                set(format!("re.{n}.{group}"), text(m.as_str()));
            }
        }
    }
}

fn cond_matches(c: &Cond, req: &Req, ctx: &mut Ctx) -> bool {
    match c {
        Cond::Path(ps) => {
            let path = super::canonical_path(req.uri().path());
            ps.iter().any(|p| p.matches(&path))
        }
        Cond::PathCase(all) => {
            let path = super::canonical_path(req.uri().path());
            all.iter().any(|p| match p.strip_suffix('*') {
                Some(p) => path.starts_with(p),
                None => *path == **p,
            })
        }
        Cond::PathRegexp(cap, re) => {
            let raw = req.uri().path();
            let path = super::canonical_path(raw);
            // the canonical path decides, the captures keep the client's spelling if they can
            let Some(canonical) = re.captures(&path) else {
                return false;
            };
            let spelled = re.captures(raw);
            // a capture of the decoded path is encoded again, with what separates a query
            let decoded = spelled.is_none();
            let caps = spelled.unwrap_or(canonical);
            let text = |m: &str| {
                if !decoded {
                    return m.to_string();
                }
                super::encode_path(m)
                    .replace('&', "%26")
                    .replace('+', "%2B")
                    .replace('=', "%3D")
            };
            keep(ctx, cap, re, &caps, false, text);
            true
        }
        Cond::Host(hs) => {
            let host = super::request_host(req);
            hs.iter().any(|h| h.matches(&host))
        }
        Cond::Method(ms) => ms.iter().any(|m| m == req.method()),
        Cond::Header(h, vals) => {
            let present: Vec<_> = req
                .headers()
                .get_all(h)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()))
                .collect();
            let hit = if vals.is_empty() {
                !present.is_empty()
            } else {
                vals.iter().any(|want| {
                    if let Some(neg) = want.strip_prefix('!') {
                        return present.is_empty() || present.iter().all(|p| !glob_eq(neg, p));
                    }
                    present.iter().any(|p| glob_eq(want, p))
                })
            };
            // the host is a part of the address
            ctx.private |= hit && *h != http::header::HOST;
            hit
        }
        Cond::HeaderRegexp(names, h, re) => {
            let own = *h != http::header::HOST;
            for v in req.headers().get_all(h) {
                let v = String::from_utf8_lossy(v.as_bytes());
                if let Some(caps) = re.captures(&v) {
                    keep(ctx, names, re, &caps, own, str::to_string);
                    ctx.private |= own;
                    return true;
                }
            }
            false
        }
        Cond::Vars(k, vals) => {
            let v = ctx.var(k).unwrap_or_default();
            vals.iter().any(|want| glob_eq(want, &v))
        }
        Cond::VarsRegexp(names, k, re) => {
            let v = ctx.var(k).unwrap_or_default();
            let Some(caps) = re.captures(&v) else {
                return false;
            };
            let own = ctx.is_own(k);
            keep(ctx, names, re, &caps, own, str::to_string);
            true
        }
        Cond::Query(kvs) => {
            let q = req.uri().query().unwrap_or("");
            let has = |k: &str, v: &str| {
                super::placeholder::query_params(q, k).any(|val| glob_eq(v, &val))
            };
            // each name has to be there, with one of the values given for it
            kvs.iter()
                .all(|(k, _)| kvs.iter().any(|(n, v)| n == k && has(n, v)))
        }
        Cond::QueryRegexp(k, re) => {
            let q = req.uri().query().unwrap_or("");
            super::placeholder::query_params(q, k).any(|v| re.is_match(&v))
        }
        Cond::ClientName(re) => {
            ctx.private = true;
            let subject = crate::tls::client_auth::Field::Subject;
            let name = ctx.peer.as_ref().map(|p| p.field(subject));
            name.is_some_and(|n| !n.is_empty() && re.is_match(&n))
        }
        Cond::RemoteIp(cs) => {
            let hit = cs.iter().any(|c| c.contains(ctx.remote.ip()));
            ctx.private |= hit;
            hit
        }
        Cond::ClientIp(cs) => {
            let hit = cs.iter().any(|c| c.contains(ctx.client));
            ctx.private |= hit;
            hit
        }
        Cond::Country(c) => {
            // also when it does not match: the next client may be somewhere else
            ctx.private = true;
            c.contain(ctx.place())
        }
        Cond::Protocol(p) => match p {
            Protocol::Tls(tls) => ctx.tls == *tls,
            Protocol::Exactly(v) => req.version() == *v,
            Protocol::Since(v) => req.version() >= *v,
            Protocol::Grpc => req
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("application/grpc")),
        },
        Cond::Not(inner) => {
            let country = |c: &Cond| matches!(c, Cond::Country(_));
            // Who is nowhere is no reason for a `not` to match either. The other conditions
            // still are.
            if inner.conds.iter().any(country) && ctx.place() == crate::geoip::Place::Nowhere {
                ctx.private = true;
                let mut rest = inner.conds.iter().filter(|c| !country(c));
                return !rest.all(|c| cond_matches(c, req, ctx));
            }
            !inner.matches(req, ctx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(PathPattern::parse("/api/*").matches("/api/v1"));
        assert!(PathPattern::parse("/api*").matches("/api"));
        assert!(!PathPattern::parse("/api/*").matches("/apix"));
        assert!(PathPattern::parse("*.php").matches("/x/index.PHP"));
        assert!(PathPattern::parse("/a/*/c").matches("/a/b/c"));
        assert!(PathPattern::parse("/exact").matches("/exact"));
        assert!(!PathPattern::parse("/exact").matches("/exact/"));
    }

    #[test]
    fn hosts() {
        assert!(HostPattern::parse("*.example.com").matches("a.example.com"));
        assert!(!HostPattern::parse("*.example.com").matches("a.b.example.com"));
        assert!(!HostPattern::parse("*.example.com").matches("example.com"));
        let deep = HostPattern::Deep(".example.com".into());
        assert!(deep.matches("a.example.com") && deep.matches("a.b.example.com"));
        assert!(!deep.matches("example.com") && !deep.matches("aexample.com"));
    }

    #[test]
    fn globs() {
        assert!(glob_eq("*json", "application/json"));
        assert!(glob_eq("text/*", "text/html"));
        assert!(glob_eq("*gzip*", "br, gzip, x"));
    }
}
