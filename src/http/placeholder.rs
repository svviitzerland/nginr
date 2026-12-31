//! Placeholders like `{host}`, `{uri}`, `{header.X-Foo}` compiled once at config load
//! (no per-request parsing — the nginx "compiled variables" approach with Caddy's names).

use super::{Ctx, Req};
use http::HeaderName;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq)]
enum Var {
    Host,
    HostPort,
    Port,
    Path,
    Dir,
    File,
    Query,
    Uri,
    OrigUri,
    OrigUriEscaped,
    OrigPath,
    Method,
    Scheme,
    Proto,
    RemoteHost,
    ClientIp,
    Country,
    RemotePort,
    RemoteAddr,
    Header(HeaderName),
    QueryArg(String),
    Cookie(String),
    Label(usize),
    PathSeg(usize),
    /// Set by `vars` or a regular expression.
    Named(String),
    RequestId,
    UpstreamHostPort,
    ErrStatus,
    TimeUnix,
    TimeRfc3339,
    User,
    /// Of the certificate the client has shown.
    Client(crate::tls::client_auth::Field),
    ErrText,
    FileBase,
    FileExt,
    /// Known when the config is read.
    Fixed(String),
}

#[derive(Debug, Clone)]
enum Part {
    Lit(String),
    Var(Var),
}

#[derive(Debug, Clone)]
pub struct Template {
    parts: Vec<Part>,
    raw: String,
}

impl Template {
    pub fn parse(s: &str) -> Template {
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut chars = s.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                if let Some(&(_, n)) = chars.peek()
                    && (n == '{' || n == '}')
                {
                    lit.push(n);
                    chars.next();
                    continue;
                }
                lit.push(c);
                continue;
            }
            if c == '{'
                && let Some(end) = s[i + 1..].find('}')
            {
                let name = &s[i + 1..i + 1 + end];
                if let Some(v) = parse_var(name) {
                    if !lit.is_empty() {
                        parts.push(Part::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Var(v));
                    // skip consumed chars
                    while let Some(&(j, _)) = chars.peek() {
                        if j <= i + 1 + end {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
            }
            lit.push(c);
        }
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Template {
            parts,
            raw: s.to_string(),
        }
    }

    /// The text of a template without placeholders.
    pub fn literal(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [] => Some(""),
            [Part::Lit(s)] => Some(s),
            _ => None,
        }
    }

    pub fn is_static(&self) -> bool {
        self.parts.iter().all(|p| matches!(p, Part::Lit(_)))
    }

    /// Whether this asks where the client is.
    pub fn uses_country(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, Part::Var(Var::Country)))
    }

    /// Whether this names the logged in user, which only exists after `basic_auth`.
    pub fn uses_user(&self) -> bool {
        self.parts.iter().any(|p| matches!(p, Part::Var(Var::User)))
    }

    /// Whether this tells visitors apart by a cookie.
    pub fn uses_cookie(&self) -> bool {
        self.parts.iter().any(|p| match p {
            Part::Var(Var::Cookie(_)) => true,
            Part::Var(Var::Header(h)) => *h == http::header::COOKIE,
            _ => false,
        })
    }

    /// Whether this is about who asks and not only what is asked for.
    pub fn personal(&self, ctx: &Ctx) -> bool {
        self.direct() || self.names().any(|n| ctx.is_own(n))
    }

    /// The same, without what variables of the config hold.
    pub fn direct(&self) -> bool {
        self.about().next().is_some()
    }

    fn about(&self) -> impl Iterator<Item = &Var> {
        use Var::*;
        self.parts.iter().filter_map(|p| match p {
            // the host is a part of the address
            Part::Var(Header(h)) if *h == http::header::HOST => None,
            Part::Var(
                v @ (Cookie(_) | Header(_) | User | Client(_) | RemoteHost | RemotePort
                | RemoteAddr | ClientIp | Country),
            ) => Some(v),
            _ => None,
        })
    }

    /// Whether this has all that `other` asks about who asks.
    pub fn has_all_of(&self, other: &Template) -> bool {
        other.about().all(|v| self.about().any(|o| o == v))
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Whether the same address always gives the same text.
    pub fn by_address(&self) -> bool {
        self.parts.iter().all(|p| {
            use Var::*;
            matches!(
                p,
                Part::Lit(_) | Part::Var(Host | HostPort | Port | Scheme | Path | Uri)
            )
        })
    }

    /// Whether this takes `name` from the query.
    pub fn uses_query(&self, name: &str) -> bool {
        let is = |p: &Part| matches!(p, Part::Var(Var::QueryArg(q)) if q == name);
        self.parts.iter().any(is)
    }

    /// The names from `vars`, `map` and expressions in here.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Var(Var::Named(n)) => Some(n.as_str()),
            _ => None,
        })
    }

    pub fn render(&self, req: &Req, ctx: &Ctx) -> String {
        if let [Part::Lit(s)] = self.parts.as_slice() {
            return s.clone();
        }
        let mut out = String::with_capacity(self.raw.len() + 16);
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Var(v) => render_var(v, req, ctx, &mut out),
            }
        }
        out
    }
}

thread_local! {
    /// The names that a `map` of the site being read sets, with all they can be.
    static DECLARED: RefCell<HashMap<String, Vec<String>>> = RefCell::default();
}

/// `{name}` stands for these from now on, until the next site is read.
pub fn declare(names: HashMap<String, Vec<String>>) {
    DECLARED.with(|d| *d.borrow_mut() = names);
}

/// All that `{name}` can be, if a `map` sets it.
pub fn declared(name: &str) -> Option<Vec<String>> {
    DECLARED.with(|d| d.borrow().get(name).cloned())
}

/// Whether `{name}` means something already.
pub fn built_in(name: &str) -> bool {
    parse_built_in(name).is_some()
}

fn parse_var(name: &str) -> Option<Var> {
    parse_built_in(name).or_else(|| declared(name).map(|_| Var::Named(name.to_string())))
}

fn parse_built_in(name: &str) -> Option<Var> {
    let n = name.strip_prefix("http.request.").unwrap_or(name);
    Some(match n {
        "host" => Var::Host,
        "hostport" => Var::HostPort,
        "port" => Var::Port,
        "path" | "uri.path" => Var::Path,
        "dir" | "uri.path.dir" => Var::Dir,
        "file" | "uri.path.file" => Var::File,
        "file.base" | "uri.path.file.base" => Var::FileBase,
        "file.ext" | "uri.path.file.ext" => Var::FileExt,
        "query" | "uri.query" => Var::Query,
        "uri" => Var::Uri,
        "orig_uri" | "http.request.orig_uri" | "request_uri" => Var::OrigUri,
        "orig_uri_escaped" => Var::OrigUriEscaped,
        "orig_path" | "orig_uri.path" => Var::OrigPath,
        "method" => Var::Method,
        "scheme" => Var::Scheme,
        "proto" => Var::Proto,
        "remote_host" | "remote.host" => Var::RemoteHost,
        "client_ip" => Var::ClientIp,
        "country" | "geoip.country_code" => Var::Country,
        "remote_port" | "remote.port" => Var::RemotePort,
        "remote" | "remote_addr" => Var::RemoteAddr,
        "request_id" | "uuid" => Var::RequestId,
        "upstream_hostport" | "http.reverse_proxy.upstream.hostport" => Var::UpstreamHostPort,
        "err.status_code" | "http.error.status_code" | "status" => Var::ErrStatus,
        "err.status_text" | "http.error.status_text" => Var::ErrText,
        "err.message" | "http.error.message" => Var::Named("err.message".into()),
        "local.port" => Var::Port,
        "system.hostname" => Var::Fixed(crate::util::hostname()),
        "time.now.unix" => Var::TimeUnix,
        "time.now" | "time.now.rfc3339" => Var::TimeRfc3339,
        "user" | "http.auth.user.id" => Var::User,
        _ => {
            if let Some(f) = n
                .strip_prefix("tls_client_")
                .or_else(|| n.strip_prefix("tls.client."))
            {
                return crate::tls::client_auth::Field::parse(f).map(Var::Client);
            }
            if let Some(h) = n.strip_prefix("header.").or_else(|| n.strip_prefix(">")) {
                return HeaderName::from_bytes(h.as_bytes()).ok().map(Var::Header);
            }
            if let Some(q) = n
                .strip_prefix("query.")
                .or_else(|| n.strip_prefix("uri.query."))
                .or_else(|| n.strip_prefix("?"))
            {
                return Some(Var::QueryArg(q.to_string()));
            }
            if let Some(c) = n.strip_prefix("cookie.") {
                return Some(Var::Cookie(c.to_string()));
            }
            if let Some(l) = n
                .strip_prefix("labels.")
                .or_else(|| n.strip_prefix("host.labels."))
            {
                return l.parse().ok().map(Var::Label);
            }
            if let Some(l) = n.strip_prefix("uri.path.").or(n.strip_prefix("path.")) {
                return l.parse().ok().map(Var::PathSeg);
            }
            if let Some(e) = n.strip_prefix("env.") {
                return Some(Var::Fixed(std::env::var(e).unwrap_or_default()));
            }
            if let Some(l) = n.strip_prefix("vars.").or(n.strip_prefix("http.vars.")) {
                return Some(Var::Named(l.to_string()));
            }
            if n.starts_with("re.") || n.starts_with("http.regexp.") {
                // regex captures from path_regexp matchers: {re.name.1}
                return Some(Var::Named(n.replacen("http.regexp.", "re.", 1)));
            }
            return None;
        }
    })
}

fn render_var(v: &Var, req: &Req, ctx: &Ctx, out: &mut String) {
    match v {
        Var::Host => out.push_str(&super::request_host(req)),
        Var::HostPort => {
            let h = req
                .headers()
                .get(http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_string);
            out.push_str(
                &h.or_else(|| req.uri().authority().map(|a| a.to_string()))
                    .unwrap_or_default(),
            )
        }
        Var::Port => {
            let _ = write!(out, "{}", ctx.local.port());
        }
        Var::Path => out.push_str(req.uri().path()),
        Var::Dir => {
            let p = req.uri().path();
            out.push_str(&p[..p.rfind('/').map(|i| i + 1).unwrap_or(0)]);
        }
        Var::File => {
            let p = req.uri().path();
            out.push_str(&p[p.rfind('/').map(|i| i + 1).unwrap_or(0)..]);
        }
        Var::FileBase | Var::FileExt => {
            let p = req.uri().path();
            let file = &p[p.rfind('/').map_or(0, |i| i + 1)..];
            let (base, ext) = file.split_at(file.rfind('.').unwrap_or(file.len()));
            out.push_str(if matches!(v, Var::FileBase) {
                base
            } else {
                ext
            });
        }
        Var::Query => out.push_str(req.uri().query().unwrap_or("")),
        Var::Uri => out.push_str(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        ),
        Var::OrigUri => out.push_str(
            ctx.original_uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        ),
        // for the query of another address
        Var::OrigUriEscaped => {
            let u = ctx
                .original_uri
                .path_and_query()
                .map_or("/", |p| p.as_str());
            let all = percent_encoding::NON_ALPHANUMERIC;
            out.extend(percent_encoding::utf8_percent_encode(u, all));
        }
        Var::OrigPath => out.push_str(ctx.original_uri.path()),
        Var::Method => out.push_str(req.method().as_str()),
        Var::Scheme => out.push_str(ctx.scheme()),
        Var::Proto => out.push_str(proto_str(req.version())),
        Var::RemoteHost => {
            let _ = write!(out, "{}", ctx.remote.ip());
        }
        Var::ClientIp => {
            let _ = write!(out, "{}", ctx.client);
        }
        Var::Country => {
            if let crate::geoip::Place::Country(c) = ctx.place() {
                out.extend(c.map(char::from));
            }
        }
        Var::RemotePort => {
            let _ = write!(out, "{}", ctx.remote.port());
        }
        Var::RemoteAddr => {
            let _ = write!(out, "{}", ctx.remote);
        }
        Var::Header(h) => {
            let vals: Vec<&str> = req
                .headers()
                .get_all(h)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            out.push_str(&vals.join(","));
        }
        Var::QueryArg(name) => {
            if let Some(v) = query_param(req.uri().query().unwrap_or(""), name) {
                out.push_str(&v);
            }
        }
        Var::Cookie(name) => {
            if let Some(v) = cookie(req, name) {
                out.push_str(&v);
            }
        }
        Var::Label(i) => {
            // labels are indexed right-to-left like Caddy: {labels.0} is the TLD
            let host = super::request_host(req);
            if let Some(l) = host.rsplit('.').nth(*i) {
                out.push_str(l);
            }
        }
        Var::PathSeg(i) => {
            if let Some(s) = req
                .uri()
                .path()
                .split('/')
                .filter(|s| !s.is_empty())
                .nth(*i)
            {
                out.push_str(s);
            }
        }
        Var::Named(name) => {
            // also one that others have a value for
            if let Some(m) = ctx.mark(name) {
                ctx.shown.lock().push(m);
            }
            if let Some(v) = ctx.vars.get(name) {
                out.push_str(v);
            }
        }
        Var::RequestId => {
            let _ = write!(out, "{:016x}", ctx.request_id);
        }
        Var::UpstreamHostPort => out.push_str(ctx.upstream.as_deref().unwrap_or("")),
        Var::ErrStatus => {
            if let Some(s) = ctx.error_status {
                let _ = write!(out, "{}", s.as_u16());
            }
        }
        Var::ErrText => {
            let text = ctx.error_status.and_then(|s| s.canonical_reason());
            out.push_str(text.unwrap_or(""));
        }
        Var::Fixed(s) => out.push_str(s),
        Var::TimeUnix => {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let _ = write!(out, "{}", t.as_secs());
        }
        Var::TimeRfc3339 => {
            // `Sun, 06 Nov 1994 08:49:37 GMT`
            let t = httpdate::fmt_http_date(std::time::SystemTime::now());
            const MONTHS: &str = "JanFebMarAprMayJunJulAugSepOctNovDec";
            let month = MONTHS.find(&t[8..11]).unwrap_or(0) / 3 + 1;
            let _ = write!(
                out,
                "{}-{month:02}-{}T{}Z",
                &t[12..16],
                &t[5..7],
                &t[17..25]
            );
        }
        Var::User => out.push_str(ctx.user.as_deref().unwrap_or("")),
        Var::Client(f) => {
            if let Some(p) = &ctx.peer {
                out.push_str(&p.field(*f));
            }
        }
    }
}

pub fn proto_str(v: http::Version) -> &'static str {
    match v {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/?",
    }
}

pub fn query_param(query: &str, name: &str) -> Option<String> {
    query_params(query, name).next()
}

/// Every value a name has. Backends disagree on which one counts.
pub fn query_params<'a>(query: &'a str, name: &'a str) -> impl Iterator<Item = String> + 'a {
    query.split('&').filter_map(move |kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let k = percent_encoding::percent_decode_str(k).decode_utf8_lossy();
        (k == name).then(|| {
            percent_encoding::percent_decode_str(&v.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned()
        })
    })
}

pub fn cookie(req: &Req, name: &str) -> Option<String> {
    for h in req.headers().get_all(http::header::COOKIE) {
        let Ok(s) = h.to_str() else { continue };
        for c in s.split(';') {
            if let Some((k, v)) = c.trim().split_once('=')
                && k == name
            {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::empty_body;

    #[test]
    fn render() {
        let req = http::Request::builder()
            .uri("/a/b/c.txt?x=1&name=J%20D")
            .header("host", "Sub.Example.com:8443")
            .header("x-id", "42")
            .body(empty_body())
            .unwrap();
        let ctx = Ctx::new(
            "1.2.3.4:5555".parse().unwrap(),
            "0.0.0.0:80".parse().unwrap(),
            true,
            req.uri().clone(),
        );
        let t = Template::parse(
            "{scheme}://{host}{path}|{query.name}|{header.X-Id}|{labels.2}|{dir}|{file}|{remote_host}|\\{lit}|{unknown}",
        );
        assert_eq!(
            t.render(&req, &ctx),
            "https://sub.example.com/a/b/c.txt|J D|42|sub|/a/b/|c.txt|1.2.3.4|{lit}|{unknown}"
        );
        assert!(Template::parse("plain").is_static());
    }
}
