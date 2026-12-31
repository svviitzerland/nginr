//! `nginr adapt`: best-effort conversion of an nginx.conf into an Nginrfile.
//!
//! The converter tokenizes and parses nginx syntax into a directive tree, collects
//! `upstream` and `limit_req_zone` definitions, then emits one Nginrfile site per
//! `server` block (http and stream). Anything it cannot translate becomes a
//! `# TODO nginx:` comment plus a warning, so nothing is silently lost.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

pub struct Converted {
    pub nginrfile: String,
    pub warnings: Vec<String>,
}

/// A directive that nginx does not have: a pattern for scripts, one for those that may run, and
/// where the others go.
const SCRIPTS: &str = " scripts";

const HEADER: &str = "# Converted from nginx.conf by nginr adapt — review warnings below";

/// http-level directives copied into every server that does not set them itself.
const INHERITED: &[&str] = &[
    "http2",
    "gzip",
    "client_max_body_size",
    "ssl_certificate",
    "ssl_certificate_key",
    "ssl_client_certificate",
    "ssl_verify_client",
    "root",
    "index",
    "autoindex",
    "access_log",
    "proxy_set_header",
    "proxy_connect_timeout",
    "proxy_read_timeout",
    "add_header",
    "limit_req",
    "allow",
    "deny",
    "auth_basic",
    "auth_basic_user_file",
    "error_page",
];

/// Directives with no Nginrfile equivalent (tuning, TLS details handled automatically).
const IGNORED: &[&str] = &[
    "user",
    "worker_processes",
    "worker_connections",
    "worker_rlimit_nofile",
    "pid",
    "events",
    "load_module",
    "env",
    "daemon",
    "master_process",
    "error_log",
    "sendfile",
    "tcp_nopush",
    "tcp_nodelay",
    "keepalive_timeout",
    "keepalive_requests",
    "types_hash_max_size",
    "types_hash_bucket_size",
    "server_names_hash_bucket_size",
    "server_names_hash_max_size",
    "server_tokens",
    "default_type",
    "types",
    "charset",
    "log_format",
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_prefer_server_ciphers",
    "ssl_session_cache",
    "ssl_session_timeout",
    "ssl_session_tickets",
    "ssl_stapling",
    "ssl_stapling_verify",
    "ssl_dhparam",
    "ssl_trusted_certificate",
    "ssl_ecdh_curve",
    "ssl_buffer_size",
    "http2",
    "gzip_vary",
    "gzip_proxied",
    "gzip_comp_level",
    "gzip_buffers",
    "gzip_http_version",
    "gzip_types",
    "gzip_min_length",
    "gzip_disable",
    "proxy_http_version",
    "proxy_buffering",
    "proxy_cache_bypass",
    "proxy_redirect",
    "proxy_request_buffering",
    "proxy_buffers",
    "proxy_buffer_size",
    "proxy_busy_buffers_size",
    "proxy_send_timeout",
    "client_body_buffer_size",
    "client_header_buffer_size",
    "large_client_header_buffers",
    "client_body_timeout",
    "client_header_timeout",
    "send_timeout",
    "reset_timedout_connection",
    "resolver",
    "resolver_timeout",
    "fastcgi_param",
    "fastcgi_index",
    "fastcgi_split_path_info",
    "fastcgi_buffers",
    "fastcgi_buffer_size",
    "fastcgi_read_timeout",
    "fastcgi_intercept_errors",
    "absolute_redirect",
    "port_in_redirect",
    "server_name_in_redirect",
    "merge_slashes",
    "log_not_found",
    "aio",
    "directio",
    "output_buffers",
    "open_file_cache",
    "open_file_cache_valid",
    "open_file_cache_min_uses",
    "open_file_cache_errors",
    "ssl_preread",
    "multi_accept",
    "use",
    // answers are compressed as they go out, and kept as they are on disk
    "brotli",
    "brotli_comp_level",
    "brotli_min_length",
    "brotli_static",
    "brotli_types",
    "gzip_static",
    "zstd",
    "zstd_comp_level",
    "zstd_min_length",
    "zstd_static",
    "zstd_types",
    // `cache` does these by itself, or has no need for them
    "proxy_cache_background_update",
    "proxy_cache_lock",
    "proxy_cache_lock_timeout",
    "proxy_cache_methods",
    "proxy_cache_min_uses",
    "proxy_cache_path",
    "proxy_cache_revalidate",
    "proxy_no_cache",
    "etag",
    "fastcgi_busy_buffers_size",
    "fastcgi_connect_timeout",
    "fastcgi_max_temp_file_size",
    "fastcgi_request_buffering",
    "fastcgi_send_timeout",
    "fastcgi_temp_file_write_size",
    "map_hash_bucket_size",
    "map_hash_max_size",
    "proxy_headers_hash_bucket_size",
    "proxy_headers_hash_max_size",
    "proxy_ignore_client_abort",
    "proxy_max_temp_file_size",
    "proxy_pass_header",
    "proxy_temp_file_write_size",
    "real_ip_header",
    "real_ip_recursive",
    "recursive_error_pages",
    "sendfile_max_chunk",
    "ssl_early_data",
    "underscores_in_headers",
    "variables_hash_bucket_size",
    "variables_hash_max_size",
];

// ───────────────────────────── tokenizer ─────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Open,
    Close,
    Semi,
}

fn tokenize(src: &str) -> Result<Vec<(Tok, usize)>, String> {
    let c: Vec<char> = src.chars().collect();
    let (mut out, mut i, mut line) = (Vec::new(), 0usize, 1usize);
    while i < c.len() {
        match c[i] {
            '\n' => (line, i) = (line + 1, i + 1),
            ch if ch.is_whitespace() => i += 1,
            '#' => {
                i = c[i..]
                    .iter()
                    .position(|&x| x == '\n')
                    .map_or(c.len(), |p| i + p)
            }
            '{' | '}' | ';' => {
                out.push((
                    match c[i] {
                        '{' => Tok::Open,
                        '}' => Tok::Close,
                        _ => Tok::Semi,
                    },
                    line,
                ));
                i += 1;
            }
            q @ ('"' | '\'') => {
                let start = line;
                let mut s = String::new();
                i += 1;
                loop {
                    let Some(&ch) = c.get(i) else {
                        return Err(format!("line {start}: unterminated quoted string"));
                    };
                    if ch == '\\' && i + 1 < c.len() {
                        match c[i + 1] {
                            n @ ('"' | '\'' | '\\') => s.push(n),
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'r' => s.push('\r'),
                            n => s.extend(['\\', n]),
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    if ch == q {
                        break;
                    }
                    if ch == '\n' {
                        line += 1;
                    }
                    s.push(ch);
                }
                out.push((Tok::Word(s), start));
            }
            _ => {
                let mut s = String::new();
                while i < c.len() {
                    let ch = c[i];
                    if ch.is_whitespace() || matches!(ch, ';' | '{' | '}') {
                        break;
                    }
                    if ch == '$' && c.get(i + 1) == Some(&'{') {
                        // ${var} form: braces belong to the word
                        let end = c[i..]
                            .iter()
                            .position(|&x| x == '}')
                            .map_or(c.len(), |p| i + p + 1);
                        s.extend(&c[i..end]);
                        i = end;
                        continue;
                    }
                    let k = if ch == '\\' && i + 1 < c.len() { 2 } else { 1 };
                    s.extend(&c[i..i + k]);
                    i += k;
                }
                out.push((Tok::Word(s), line));
            }
        }
    }
    Ok(out)
}

// ───────────────────────────── parser ─────────────────────────────

#[derive(Debug, Clone)]
struct Dir {
    name: String,
    args: Vec<String>,
    block: Option<Vec<Dir>>,
    line: usize,
}

fn parse(toks: &[(Tok, usize)], pos: &mut usize, nested: bool) -> Result<Vec<Dir>, String> {
    let (mut dirs, mut cur, mut cur_line) = (Vec::new(), Vec::<String>::new(), 0);
    while *pos < toks.len() {
        let (t, line) = &toks[*pos];
        *pos += 1;
        match t {
            Tok::Word(w) => {
                if cur.is_empty() {
                    cur_line = *line;
                }
                cur.push(w.clone());
            }
            Tok::Semi if cur.is_empty() => {}
            Tok::Semi | Tok::Open => {
                if cur.is_empty() {
                    return Err(format!("line {line}: block without a directive name"));
                }
                let block = if *t == Tok::Open {
                    Some(parse(toks, pos, true)?)
                } else {
                    None
                };
                let name = cur.remove(0);
                dirs.push(Dir {
                    name,
                    args: std::mem::take(&mut cur),
                    block,
                    line: cur_line,
                });
            }
            Tok::Close => {
                if !nested {
                    return Err(format!("line {line}: unexpected '}}'"));
                }
                if !cur.is_empty() {
                    return Err(format!("line {cur_line}: missing ';' after `{}`", cur[0]));
                }
                return Ok(dirs);
            }
        }
    }
    if nested {
        return Err("unexpected end of file: missing '}'".into());
    }
    if !cur.is_empty() {
        return Err(format!("line {cur_line}: missing ';' after `{}`", cur[0]));
    }
    Ok(dirs)
}

// ───────────────────────────── context ─────────────────────────────

#[derive(Default, Clone)]
struct Upstream {
    servers: Vec<(String, Vec<String>)>,
    policy: Option<String>,
}

/// How a `map` is used as the address of an app: what comes before the value and its port.
type App = (&'static str, String);

#[derive(Default)]
struct Ctx {
    warnings: Vec<String>,
    ignored: BTreeSet<String>,
    http_ups: HashMap<String, Upstream>,
    stream_ups: HashMap<String, Upstream>,
    /// By the variable that a `map` of TLS names sets: a name and where it goes.
    sni: HashMap<String, Vec<(String, String)>>,
    /// The other `map` blocks of `http`, by the variable they set.
    maps: HashMap<String, Dir>,
    /// Those that can not be the same here.
    no_maps: BTreeSet<String>,
    /// What the server at hand has a `set` for that is still there after `fill`.
    sets: BTreeSet<String>,
    /// `no_maps` and what the server at hand makes of them.
    lost: BTreeSet<String>,
    /// Those the server at hand asks for, and whether as the address of an app and how.
    used: Vec<(String, Option<App>)>,
    zones: HashMap<String, String>,
    matchers: usize,
    servers_seen: usize,
    http_seen: usize,
    ports: HashMap<String, Port>,
    /// `location @name` blocks of the server at hand.
    named: HashMap<String, Vec<Dir>>,
    /// What the server at hand hands down to its locations.
    server: Inh,
    /// A plain listener speaks HTTP/2.
    h2c: bool,
    /// Names that a server with TLS has.
    tls_names: BTreeSet<String>,
    /// Proxies whose word about the client counts.
    trusted: Vec<String>,
}

/// Who answers on a port when no name fits. Servers go by their number.
#[derive(Default)]
struct Port {
    first: usize,
    /// The one with `default_server`.
    default: Option<usize>,
    /// A server without a name answers to all of them already.
    nameless: bool,
}

/// Note the ports of server number `n`.
fn collect_ports(ports: &mut HashMap<String, Port>, n: usize, own: &[Dir]) {
    let named = own
        .iter()
        .filter(|d| d.name == "server_name")
        .flat_map(|d| &d.args)
        .any(|a| a != "_" && !a.is_empty());
    for d in own.iter().filter(|d| d.name == "listen") {
        // warnings come when the server is converted
        let Some(l) = parse_listen(&mut Ctx::default(), d) else {
            continue;
        };
        let p = ports.entry(l.port).or_insert_with(|| Port {
            first: n,
            ..Port::default()
        });
        p.nameless |= !named;
        if d.args.iter().any(|a| a == "default_server") {
            p.default = Some(n);
        }
    }
}

impl Ctx {
    fn trust(&mut self, a: &str) {
        match crate::util::Cidr::parse(a).is_some() {
            true => push_unique(&mut self.trusted, a.to_string()),
            false => self.warn(format!("set_real_ip_from {a} is no address, left out")),
        }
    }
    fn warn(&mut self, s: impl Into<String>) {
        let s = s.into();
        if !self.warnings.contains(&s) {
            self.warnings.push(s);
        }
    }
    fn unsupported(&mut self, d: &Dir) -> String {
        self.warn(format!(
            "line {}: unsupported directive `{}` left as a TODO comment",
            d.line, d.name
        ));
        todo(d)
    }
}

/// What `uwsgi_params` and `scgi_params` hold, which nginr sends too.
const CGI: &[(&str, &[&str])] = &[
    ("QUERY_STRING", &["$query_string", "$args"]),
    ("REQUEST_METHOD", &["$request_method"]),
    ("CONTENT_TYPE", &["$content_type"]),
    ("CONTENT_LENGTH", &["$content_length"]),
    ("REQUEST_URI", &["$request_uri"]),
    ("PATH_INFO", &["$document_uri", "$uri"]),
    ("DOCUMENT_URI", &["$document_uri", "$uri"]),
    ("DOCUMENT_ROOT", &["$document_root"]),
    ("SERVER_PROTOCOL", &["$server_protocol"]),
    ("REQUEST_SCHEME", &["$scheme"]),
    ("HTTPS", &["$https"]),
    ("REMOTE_ADDR", &["$remote_addr"]),
    ("REMOTE_PORT", &["$remote_port"]),
    ("SERVER_PORT", &["$server_port"]),
    ("SERVER_NAME", &["$server_name", "$host"]),
    ("SCGI", &["1"]),
];

/// Inheritable per-block state (server → location → nested location).
#[derive(Default, Clone)]
struct Inh {
    root: Option<String>,
    index: Option<Vec<String>>,
    autoindex: bool,
    headers: Vec<(String, String)>,
    hide: Vec<String>,
    /// client_max_body_size, where the block around had to take a higher one.
    body: Option<String>,
    connect: Option<String>, // proxy_connect_timeout
    read: Option<String>,    // proxy_read_timeout
    /// The server runs PHP, so its scripts must never be sent as text.
    scripts: bool,
    /// sub_filter_types
    sub_types: Vec<String>,
}

struct Loc {
    path: String,
    regex: bool,
    exact: bool,
}

/// How regex captures (`$1`) are rendered.
enum Caps {
    Vars,
    Re(String),
}

// ───────────────────────────── helpers ─────────────────────────────

fn ind(n: usize, s: &str) -> String {
    format!("{}{}", "\t".repeat(n), s)
}

fn needs_quote(s: &str) -> bool {
    if s.is_empty()
        || s.chars().any(|c| c.is_whitespace() || "#\"`".contains(c))
        || s.ends_with('\\')
    {
        return true;
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' => {
                let mut j = i + 1;
                if j < b.len() && b[j].is_ascii_alphabetic() {
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b"_.-".contains(&b[j])) {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'}' {
                        i = j + 1;
                        continue;
                    }
                }
                return true;
            }
            b'}' => return true,
            _ => i += 1,
        }
    }
    false
}

fn qq(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn q(s: &str) -> String {
    if needs_quote(s) { qq(s) } else { s.to_string() }
}

fn quoted(words: &[String]) -> String {
    words.iter().map(|w| q(w)).collect::<Vec<_>>().join(" ")
}

fn title(s: &str) -> String {
    s.split('_')
        .map(|p| {
            let mut c = p.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn render(d: &Dir) -> String {
    let head: String = std::iter::once(d.name.clone())
        .chain(d.args.iter().map(|a| q(a)))
        .collect::<Vec<_>>()
        .join(" ");
    match &d.block {
        // a mark of ours, see `php_site`
        Some(b) if b.is_empty() && d.name == "fastcgi_pass" => format!("{head};"),
        Some(b) => format!(
            "{head} {{{} }}",
            b.iter()
                .map(|x| format!(" {}", render(x)))
                .collect::<String>()
        ),
        None => format!("{head};"),
    }
}

fn todo(d: &Dir) -> String {
    format!("# TODO nginx: {}", render(d).replace('\n', "\\n"))
}

static VAR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)").expect("tested")
});

/// A value for visitors without the variables that nobody knows here, whose names would be
/// sent as they are.
fn known(ctx: &mut Ctx, v: &str) -> String {
    let all = VAR.replace_all(v, |c: &regex::Captures| {
        let name = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
        if placeholder(name).is_some() || ctx.maps.contains_key(name) {
            return c[0].to_string();
        }
        ctx.warn(format!(
            "nothing is known of ${name} here, so it is left out of the value {v:?}"
        ));
        String::new()
    });
    all.into_owned()
}

/// The name of a variable from a `map`. Some mean something else in nginr.
fn map_name(ctx: &Ctx, name: &str) -> String {
    if !crate::http::placeholder::built_in(name) {
        return name.to_string();
    }
    let mut out = format!("map_{name}");
    while ctx.maps.contains_key(&out) {
        out += "_";
    }
    out
}

/// Take the `map` of this variable into the site.
fn use_map(ctx: &mut Ctx, name: &str, app: Option<App>) -> Option<String> {
    let known = ctx.maps.contains_key(name);
    known.then(|| {
        let to = format!("{{{}}}", out_name(ctx, name, app.as_ref()));
        let new = (name.to_string(), app);
        if !ctx.used.contains(&new) {
            ctx.used.push(new);
        }
        to
    })
}

/// What the variable is called here. Each way to use it as an address has a name of its own.
fn out_name(ctx: &Ctx, name: &str, app: Option<&App>) -> String {
    let mut out = map_name(ctx, name);
    let Some((scheme, port)) = app else {
        return out;
    };
    out += "_app";
    if !scheme.is_empty() {
        out += "_tls";
    }
    out += &port.replace(':', "_");
    while ctx.maps.contains_key(&out) {
        out += "_";
    }
    out
}

/// The maps that this server uses. One may ask for another, which has to come before it.
fn all_maps(ctx: &mut Ctx) -> Vec<String> {
    fn visit(
        ctx: &mut Ctx,
        one: (String, Option<App>),
        done: &mut Vec<(String, Option<App>)>,
    ) -> Vec<String> {
        if done.contains(&one) {
            return Vec::new();
        }
        done.push(one.clone());
        let Some(d) = ctx.maps.get(&one.0) else {
            return Vec::new();
        };
        let mut texts = vec![d.args[0].clone()];
        texts.extend(
            d.block
                .iter()
                .flatten()
                .filter_map(|r| r.args.first().cloned()),
        );
        let mut out = Vec::new();
        for c in texts.iter().flat_map(|t| VAR.captures_iter(t)) {
            let name = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
            if placeholder(name).is_none() && ctx.maps.contains_key(name) {
                out.extend(visit(ctx, (name.to_string(), None), done));
            }
        }
        out.extend(map_lines(ctx, &one.0, one.1.as_ref()));
        out
    }
    let (mut out, mut done, mut i) = (Vec::new(), Vec::new(), 0);
    while let Some(one) = ctx.used.get(i).cloned() {
        out.extend(visit(ctx, one, &mut done));
        i += 1;
    }
    out
}

/// A `map` as nginr has it.
fn map_lines(ctx: &mut Ctx, name: &str, app: Option<&App>) -> Vec<String> {
    let Some(d) = ctx.maps.get(name).cloned() else {
        return Vec::new();
    };
    let from = map_vars(ctx, &d.args[0], &Caps::Vars);
    let to = out_name(ctx, name, app);
    let mut out = vec![ind(1, &format!("map {} {{{to}}} {{", q(&from)))];
    let rows = d.block.as_deref().unwrap_or(&[]);
    let hosts = rows.iter().any(|r| r.name == "hostnames");
    // nginx takes large and small letters for the same in what is no expression. `{host}`
    // has small ones only
    let small = from == "{host}";
    let any = if small { "" } else { "(?i)" };
    // what fits exactly counts first, then the longest name with a star in front, then the
    // longest with one at the end, then the expressions as they are written
    let mut anyway = false;
    let mut sorted: Vec<((u8, std::cmp::Reverse<usize>), String)> = Vec::new();
    for r in rows {
        let Some(v) = r.args.first() else { continue };
        let k = r.name.strip_prefix('\\').unwrap_or(&r.name);
        let own = r.name.starts_with('\\');
        let name = |s: &str| match small {
            true => regex::escape(&s.to_lowercase()),
            false => regex::escape(s),
        };
        let len = std::cmp::Reverse(k.trim_matches(['*', '.']).len());
        let first = (0, std::cmp::Reverse(0));
        let (key, re, at) = match k {
            "default" if !own => ("default".to_string(), None, first),
            _ if !own && k.starts_with('~') => {
                let re = match k.strip_prefix("~*") {
                    Some(p) => format!("(?i){p}"),
                    None => k[1..].to_string(),
                };
                match regex::Regex::new(&re) {
                    Ok(x) => (format!("~{re}"), Some(x), (3, std::cmp::Reverse(0))),
                    // see `drop_maps`
                    Err(_) => continue,
                }
            }
            _ if hosts && !own && k.starts_with('.') => {
                (format!("~{any}^(.+\\.)?{}$", name(&k[1..])), None, (1, len))
            }
            _ if hosts && !own && k.starts_with("*.") => {
                (format!("~{any}^.+{}$", name(&k[1..])), None, (1, len))
            }
            _ if hosts && !own && k.ends_with(".*") => (
                format!("~{any}^{}.+$", name(&k[..k.len() - 1])),
                None,
                (2, len),
            ),
            // these would mean something else
            _ if k == "default" || k == "any_case" || k.starts_with('~') => {
                (format!("~(?i)^{}$", regex::escape(k)), None, first)
            }
            _ if small => (k.to_lowercase(), None, first),
            _ => (k.to_string(), None, first),
        };
        let v = match app {
            Some((scheme, port)) if !port.is_empty() => format!("{scheme}{v}{port}"),
            Some((scheme, _)) => match ctx.http_ups.get(v).cloned() {
                Some(u) => expand(ctx, v, &u, scheme).0.join(" "),
                None => format!("{scheme}{v}"),
            },
            None => {
                // `$name` can be a group of the expression, which counts first
                let groups: Vec<_> = re
                    .iter()
                    .flat_map(|x| x.capture_names().flatten())
                    .collect();
                let v = VAR.replace_all(v, |c: &regex::Captures| {
                    let name = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
                    match groups.contains(&name) {
                        true => format!("{{re.{name}}}"),
                        false => c[0].to_string(),
                    }
                });
                map_vars(ctx, &v, &Caps::Vars).replace("{vars.", "{re.")
            }
        };
        let letters =
            !key.starts_with('~') && key != "default" && key.to_lowercase() != key.to_uppercase();
        if letters && !small {
            anyway = true;
        }
        sorted.push((at, ind(2, &format!("{} {}", q(&key), q(&v)))));
    }
    if anyway {
        out.push(ind(2, "any_case"));
    }
    sorted.sort_by_key(|(at, _)| *at);
    out.extend(sorted.into_iter().map(|(_, l)| l));
    out.push(ind(1, "}"));
    out
}

/// `secure_link $arg_md5,$arg_expires;` with its `secure_link_md5`.
fn secure_link(ctx: &mut Ctx, dirs: &[Dir]) -> Option<Vec<String>> {
    let of = |n: &str| dirs.iter().find(|d| d.name == n)?.args.first().cloned();
    let (names, text) = (of("secure_link")?, of("secure_link_md5")?);
    let (sig, expires) = names.split_once(',').unwrap_or((&names, "$arg_expires"));
    let (sig, expires) = (sig.strip_prefix("$arg_")?, expires.strip_prefix("$arg_")?);
    let text = text.replace("$secure_link_expires", &format!("$arg_{expires}"));
    let text = map_vars(ctx, &text, &Caps::Vars);
    Some(vec![
        "secure_link {".into(),
        format!("\tmd5 {}", qq(&text)),
        format!("\tnames {} {}", q(sig), q(expires)),
        "}".into(),
    ])
}

/// The files that an app may send with `X-Accel-Redirect`: locations that are `internal`.
fn accel(ctx: &mut Ctx, dirs: &[Dir]) -> Vec<String> {
    let app = |d: &Dir| {
        ["proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass"].contains(&d.name.as_str())
    };
    if !dirs.iter().any(|d| app(d) || nested(d, &app).is_some()) {
        return Vec::new();
    }
    let mut rows = Vec::new();
    let root = |dirs: &[Dir], n: &str| {
        let d = dirs.iter().find(|d| d.name == n)?;
        d.args.first().filter(|a| !a.contains('$')).cloned()
    };
    for d in dirs.iter().filter(|d| d.name == "location") {
        let path = match d.args.as_slice() {
            [p] => p,
            [m, p] if m == "^~" => p,
            _ => continue,
        };
        let own = d.block.as_deref().unwrap_or(&[]);
        if !path.starts_with('/') || path == "/" || !own.iter().any(|x| x.name == "internal") {
            continue;
        }
        // The files go out without a look at the rules of the location, or of one that nginx
        // would choose for some of them
        let below = format!("{}/", path.trim_end_matches('/'));
        let first = d.args.first().is_some_and(|m| m == "^~");
        let inner = |o: &Dir| match o.args.as_slice() {
            [p] => p.starts_with(&below),
            [m, p] if m == "=" || m == "^~" => p.starts_with(&below),
            // names with a dot in front are not given out anyway
            [m, p] if m.starts_with('~') => !first && !p.starts_with("/\\."),
            _ => false,
        };
        let mut others = dirs.iter().filter(|o| o.name == "location" && inner(o));
        if own.iter().any(keeps_out) || others.any(keeps_out) {
            ctx.warn(format!(
                "line {}: some files in {path} have rules of their own, which accel_redirect does not ask, so the app can not send them. Have the app decide and take the rules out",
                d.line
            ));
            continue;
        }
        let path = path.trim_end_matches('/');
        let dir = match root(own, "alias") {
            Some(a) => a.trim_end_matches('/').to_string(),
            None => match root(own, "root").or_else(|| root(dirs, "root")) {
                Some(r) => format!("{}{path}", r.trim_end_matches('/')),
                None => continue,
            },
        };
        rows.push(format!("{} {}", q(&format!("{path}/*")), q(&dir)));
    }
    if rows.is_empty() {
        return Vec::new();
    }
    let mut out = vec![ind(1, "accel_redirect {")];
    out.extend(rows.iter().map(|r| ind(2, r)));
    out.push(ind(1, "}"));
    out
}

fn var(ctx: &mut Ctx, name: &str) -> String {
    if placeholder(name).is_none()
        && let Some(v) = use_map(ctx, name, None)
    {
        return v;
    }
    placeholder(name).unwrap_or_else(|| {
        ctx.warn(format!(
            "nginx variable ${name} has no nginr placeholder; left as-is"
        ));
        format!("${name}")
    })
}

fn placeholder(name: &str) -> Option<String> {
    Some(match name {
        "host" | "http_host" | "server_name" => "{host}".into(),
        "request_uri" => "{orig_uri}".into(),
        "uri" | "document_uri" => "{path}".into(),
        "args" | "query_string" => "{query}".into(),
        "is_args" => "?".into(),
        "remote_addr" | "binary_remote_addr" => "{remote_host}".into(),
        "scheme" => "{scheme}".into(),
        "request_method" => "{method}".into(),
        "request_id" => "{request_id}".into(),
        "ssl_client_s_dn" => "{tls_client_subject}".into(),
        "ssl_client_i_dn" => "{tls_client_issuer}".into(),
        n if n.starts_with("http_") => format!("{{header.{}}}", title(&n[5..])),
        n if n.starts_with("arg_") => format!("{{query.{}}}", &n[4..]),
        n if n.starts_with("cookie_") => format!("{{cookie.{}}}", &n[7..]),
        _ => return None,
    })
}

/// Put the value of `set $name value` where the name is used, if it is set once and always. That
/// is how people write an upstream that is looked up again, and paths.
fn fill(dirs: &mut Vec<Dir>) {
    fn count(dirs: &[Dir], name: &str) -> usize {
        let is = |d: &Dir| d.name == "set" && d.args.first().is_some_and(|a| a == name);
        let inner = |d: &Dir| count(d.block.as_deref().unwrap_or(&[]), name);
        dirs.iter().map(|d| is(d) as usize + inner(d)).sum()
    }
    fn put(dirs: &mut [Dir], re: &regex::Regex, v: &str) {
        for d in dirs {
            for a in &mut d.args {
                if a.contains('$') {
                    *a = re.replace_all(a, regex::NoExpand(v)).into_owned();
                }
            }
            put(d.block.as_deref_mut().unwrap_or(&mut []), re, v);
        }
    }
    let sets = dirs.iter().filter(|d| d.name == "set" && d.args.len() == 2);
    let sets: Vec<(String, String)> = sets
        .map(|d| (d.args[0].clone(), d.args[1].clone()))
        .collect();
    for (name, v) in sets {
        let bare = name.trim_start_matches('$');
        // `$1` is what the pattern before it has found, and that is another one elsewhere
        let digits = v.split('$').skip(1);
        let digits = digits.filter(|r| r.starts_with(|c: char| c.is_ascii_digit()));
        if count(dirs, &name) != 1 || v.contains(&name) || digits.count() > 0 {
            continue;
        }
        let Ok(re) = regex::Regex::new(&format!(r"\$(?:\{{{0}\}}|{0}\b)", regex::escape(bare)))
        else {
            continue;
        };
        dirs.retain(|d| !(d.name == "set" && d.args.first() == Some(&name)));
        // `set $b $a` may come before the end of the list
        let v = v.clone();
        put(dirs, &re, &v);
    }
    for d in dirs.iter_mut().filter(|d| d.name == "location") {
        if let Some(b) = &mut d.block {
            fill(b);
        }
    }
}

/// `if ($ssl_client_verify != SUCCESS) { return 403; }`
/// `if ($secure_link = "") { return 403; }`, which `secure_link` does itself.
fn refuses_link(d: &Dir) -> bool {
    let all: String = d.args.concat();
    let bad = ["=)", "=0)", "!=1)"];
    let all = all.replace('"', "");
    let first = d.args.first().is_some_and(|a| a == "($secure_link");
    let only = match d.block.as_deref() {
        Some([r]) => r.name == "return" && r.args.first().is_some_and(|c| c.starts_with('4')),
        _ => false,
    };
    first && only && bad.iter().any(|b| all == format!("($secure_link{b}"))
}

fn asks_for_certificate(d: &Dir) -> bool {
    d.name == "if" && d.args == ["($ssl_client_verify", "!=", "SUCCESS)"] && keeps_out(d)
}

/// The condition of an `if` as the lines of a matcher. None if there is no such matcher.
fn condition(ctx: &mut Ctx, args: &[String]) -> Option<String> {
    let all = args.join(" ");
    let all = all.trim().strip_prefix('(')?.strip_suffix(')')?.trim();
    // `if ($bad)`, which is neither empty nor 0
    if let Some(name) = all.strip_prefix('$')
        && ctx.maps.contains_key(name)
    {
        use_map(ctx, name, None);
        return Some(format!("not vars {} 0 \"\"", map_name(ctx, name)));
    }
    let mut words = all.splitn(3, ' ');
    let (var, op, v) = (words.next()?, words.next()?, words.next()?.trim());
    let var = var.strip_prefix('$')?;
    let (not, op) = match op.strip_prefix('!') {
        Some(o) => ("not ", o),
        None => ("", op),
    };
    if v.is_empty() || v.contains(['$', '{', '}']) && op == "=" {
        return None;
    }
    if ctx.maps.contains_key(var) && placeholder(var).is_none() {
        let name = map_name(ctx, var);
        let line = match op {
            "=" if !v.contains('*') => format!("{not}vars {name} {}", q(v)),
            "~" | "~*" => {
                let re = format!("{}{v}", if op == "~*" { "(?i)" } else { "" });
                regex::Regex::new(&re).ok()?;
                format!("{not}vars_regexp {name} {}", q(&re))
            }
            _ => return None,
        };
        use_map(ctx, var, None);
        return Some(line);
    }
    let field = match var {
        "http_cookie" => "Cookie".to_string(),
        "ssl_client_verify" if op == "=" && v == "SUCCESS" => {
            return Some(format!("{not}tls_client_subject ^"));
        }
        "host" | "http_host" if op == "=" => return Some(format!("{not}host {}", q(v))),
        "request_method" if op == "=" => return Some(format!("{not}method {}", q(v))),
        "request_method" => {
            // `^(GET|HEAD|POST)$`
            let all = v.strip_prefix("^(")?.strip_suffix(")$")?;
            let fine = |c: char| c.is_ascii_uppercase() || c == '|';
            return all
                .chars()
                .all(fine)
                .then(|| format!("{not}method {}", all.replace('|', " ")));
        }
        "scheme" if op == "=" => return Some(format!("{not}protocol {}", q(v))),
        "host" | "http_host" => "Host".to_string(),
        n => title(n.strip_prefix("http_")?),
    };
    let re = match op {
        "=" if !v.contains('*') => return Some(format!("{not}header {field} {}", q(v))),
        "~" => v.to_string(),
        "~*" => format!("(?i){v}"),
        _ => return None,
    };
    if let Err(e) = regex::Regex::new(&re) {
        ctx.warn(format!(
            "the expression {v} of an `if` can not be used: {e}"
        ));
        return None;
    }
    Some(format!("{not}header_regexp {field} {}", q(&re)))
}

/// `if (...) { return ...; }` as a matcher and one line. False if it is more than that.
fn emit_if(ctx: &mut Ctx, d: &Dir, n: usize, first: usize, out: &mut Vec<String>) -> bool {
    let Some([one]) = d.block.as_deref() else {
        return false;
    };
    if one.name != "return" {
        return false;
    }
    let Some(cond) = condition(ctx, &d.args) else {
        return false;
    };
    ctx.matchers += 1;
    let name = format!("@if{}", ctx.matchers);
    let code = one.args.first().map_or("", String::as_str);
    let line = return_line(ctx, one);
    if line.starts_with('#') {
        return false;
    }
    let (what, rest) = line.split_once(' ').unwrap_or((&line, ""));
    let (matcher, rest) = (ind(n, &format!("{name} {cond}")), rest.trim());
    if code.starts_with('4') {
        // looked at before everything else, as in nginx, and before any `allow`
        out.insert(first, ind(n, &format!("deny {name} all")));
        out.insert(first, matcher);
        return true;
    }
    out.push(matcher);
    out.push(ind(n, format!("{what} {name} {rest}").trim_end()));
    true
}

/// `ssl_verify_client` with its authority, as the block of `tls`.
fn client_auth(dirs: &[Dir]) -> (String, Option<String>) {
    let of = |n: &str| dirs.iter().find(|d| d.name == n);
    let first = |d: &Dir| d.args.first().cloned().unwrap_or_default();
    let Some(d) = of("ssl_verify_client") else {
        return (String::new(), None);
    };
    let ca = of("ssl_client_certificate").map(first);
    let mode = match first(d).as_str() {
        "off" => return (String::new(), None),
        "optional" if dirs.iter().any(asks_for_certificate) => "require_and_verify",
        "optional" => "verify_if_given",
        // also what nginr has no word for: better too strict than open
        _ => "require_and_verify",
    };
    let problem = (first(d) == "optional_no_ca").then(|| {
        format!(
            "line {}: ssl_verify_client optional_no_ca lets any certificate in, nginr only those of the authority",
            d.line
        )
    });
    let problem = problem.or_else(|| {
        ca.is_none().then(|| {
            format!(
                "line {}: ssl_verify_client without ssl_client_certificate, write the file of the authority into trust_pool",
                d.line
            )
        })
    });
    let ca = ca.unwrap_or_default();
    let block = format!(
        " {{\n\t\tclient_auth {{\n\t\t\tmode {mode}\n\t\t\ttrust_pool file {}\n\t\t}}\n\t}}",
        q(&ca)
    );
    (block, problem)
}

/// Replace nginx `$variables` with nginr placeholders.
fn map_vars(ctx: &mut Ctx, s: &str, caps: &Caps) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (String::new(), 0);
    while let Some(off) = s[i..].find('$') {
        out.push_str(&s[i..i + off]);
        i += off;
        let (name, end) = if b.get(i + 1) == Some(&b'{') {
            match s[i + 2..].find('}') {
                Some(j) => (&s[i + 2..i + 2 + j], i + 3 + j),
                None => ("", i + 1),
            }
        } else {
            let mut j = i + 1;
            let digits = j < b.len() && b[j].is_ascii_digit();
            while j < b.len()
                && (if digits {
                    b[j].is_ascii_digit()
                } else {
                    b[j].is_ascii_alphanumeric() || b[j] == b'_'
                })
            {
                j += 1;
            }
            (&s[i + 1..j], j)
        };
        if name.is_empty() {
            out.push('$');
            i += 1;
            continue;
        }
        out.push_str(&match caps {
            _ if !name.bytes().all(|c| c.is_ascii_digit()) => var(ctx, name),
            Caps::Vars => format!("{{vars.{name}}}"),
            Caps::Re(m) => format!("{{re.{m}.{name}}}"),
        });
        i = end;
    }
    out.push_str(&s[i..]);
    out
}

fn dur(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
        format!("{s}s")
    } else {
        s.to_string()
    }
}

fn size(s: &str) -> Option<String> {
    let l = s.to_ascii_lowercase();
    let (num, unit) = l.split_at(l.find(|c: char| !c.is_ascii_digit()).unwrap_or(l.len()));
    if !num.is_empty() && num.chars().all(|c| c == '0') {
        return None; // 0 = unlimited
    }
    Some(match unit {
        "" if !num.is_empty() => format!("{num}B"),
        "k" | "m" | "g" if !num.is_empty() => format!("{num}{}B", unit.to_ascii_uppercase()),
        _ => s.to_string(),
    })
}

fn secs(s: &str) -> Option<u64> {
    let mul = match s.chars().last()? {
        'w' => 604800,
        'd' => 86400,
        'h' => 3600,
        'm' => 60,
        's' => 1,
        'M' => 30 * 86400,
        'y' => 365 * 86400,
        _ => 0,
    };
    let num = if mul == 0 { s } else { &s[..s.len() - 1] };
    num.parse::<u64>().ok().map(|n| n * mul.max(1))
}

// ───────────────────────────── collection pass ─────────────────────────────

fn collect_upstream(ctx: &mut Ctx, d: &Dir, stream: bool) {
    let Some(b) = &d.block else { return };
    let name = d.args.first().cloned().unwrap_or_default();
    let mut u = Upstream::default();
    for x in b {
        match x.name.as_str() {
            "server" if !x.args.is_empty() => {
                u.servers.push((x.args[0].clone(), x.args[1..].to_vec()))
            }
            "least_time" => u.policy = Some("smart".into()),
            "random" if x.args.first().is_some_and(|a| a == "two") => {
                let time = x.args.iter().any(|a| a.starts_with("least_time"));
                u.policy = Some(if time { "smart" } else { "p2c" }.into());
            }
            "least_conn" | "ip_hash" | "random" => u.policy = Some(x.name.clone()),
            "hash" => {
                let key = x.args.first().map(String::as_str).unwrap_or("");
                let consistent = x.args.iter().any(|a| a == "consistent");
                u.policy = Some(match key {
                    "$remote_addr" | "$binary_remote_addr" => "ip_hash".into(),
                    "$request_uri" | "$uri" if !consistent => "uri_hash".into(),
                    k if !consistent && k.starts_with("$http_") => {
                        format!("header {}", title(&k[6..]))
                    }
                    k => {
                        if !consistent {
                            ctx.warn(format!(
                                "line {}: upstream {name}: `hash {k}` approximated with ketama",
                                x.line
                            ));
                        }
                        format!("ketama {}", q(&map_vars(ctx, k, &Caps::Vars)))
                    }
                });
            }
            "keepalive" | "keepalive_timeout" | "keepalive_requests" | "zone" => {
                ctx.ignored.insert(x.name.clone());
            }
            _ => ctx.warn(format!(
                "line {}: upstream {name}: `{}` not supported",
                x.line, x.name
            )),
        }
    }
    if stream {
        ctx.stream_ups.insert(name, u)
    } else {
        ctx.http_ups.insert(name, u)
    };
}

fn collect_map(ctx: &mut Ctx, d: &Dir) {
    if let [from, to] = d.args.as_slice()
        && from != "$http_upgrade"
        && let Some(name) = to.strip_prefix('$')
    {
        ctx.maps.insert(name.to_string(), d.clone());
    }
}

/// Takes out each `map` with a row that can not be the same here, and those that ask it. With
/// that row left out an `if` that keeps visitors away would let them in.
fn drop_maps(ctx: &mut Ctx) {
    let asks = |d: &Dir, no: &BTreeSet<String>| {
        let rows = d.block.iter().flatten().filter_map(|r| r.args.first());
        let mut texts = d.args.first().into_iter().chain(rows);
        texts.any(|t| uses(t, no))
    };
    loop {
        let bad = ctx.maps.iter().find_map(|(name, d)| {
            let row = d.block.iter().flatten().find(|r| {
                let re = r.name.strip_prefix('~');
                let re = re.map(|p| p.strip_prefix('*').unwrap_or(p));
                // a value of `-` means none here
                re.is_some_and(|p| regex::Regex::new(p).is_err()) || r.args == ["-"]
            });
            let why = match row {
                Some(r) => (r.line, format!("`{}`", render(r))),
                None if asks(d, &ctx.no_maps) => (d.line, "another `map`".into()),
                None => return None,
            };
            Some((name.clone(), why))
        });
        let Some((name, (line, why))) = bad else {
            return;
        };
        ctx.maps.remove(&name);
        ctx.warn(format!(
            "line {line}: the `map` for ${name} is left out, because {why} in it can not be converted"
        ));
        ctx.no_maps.insert(name);
    }
}

/// Whether a text has one of these variables in it.
fn uses(text: &str, names: &BTreeSet<String>) -> bool {
    let mut all = VAR.captures_iter(text);
    all.any(|c| (c.get(1).or(c.get(2))).is_some_and(|m| names.contains(m.as_str())))
}

fn leads(d: &Dir) -> bool {
    let mut all = d.block.iter().flatten();
    all.any(|d| matches!(d.name.as_str(), "return" | "rewrite" | "set") || leads(d))
}

/// The variables that a `set` gives a value from one of `lost`.
fn lose(dirs: &[Dir], lost: &mut BTreeSet<String>) {
    for d in dirs {
        let mut args = d.args.iter();
        let from = args.any(|a| uses(a, lost));
        if let ("set", Some(n), true) = (d.name.as_str(), d.args.first(), from) {
            lost.insert(n.trim_start_matches('$').to_string());
        }
        let inner = d.block.as_deref().unwrap_or(&[]);
        if d.name == "if" && from {
            set_names(inner, lost);
        }
        lose(inner, lost);
    }
}

/// The variables of each `set` in here.
fn set_names(dirs: &[Dir], out: &mut BTreeSet<String>) {
    for d in dirs {
        if let ("set", Some(n)) = (d.name.as_str(), d.args.first()) {
            out.insert(n.trim_start_matches('$').to_string());
        }
        set_names(d.block.as_deref().unwrap_or(&[]), out);
    }
}

/// Whether there is a `rewrite` anywhere in here.
fn rewrites(dirs: &[Dir]) -> bool {
    let mut all = dirs.iter();
    all.any(|d| d.name == "rewrite" || d.block.as_deref().is_some_and(rewrites))
}

fn collect_zone(ctx: &mut Ctx, d: &Dir) {
    let key = d.args.first().map(String::as_str).unwrap_or("");
    if key != "$binary_remote_addr" && key != "$remote_addr" {
        ctx.warn(format!(
            "line {}: limit_req_zone keyed on {key}; nginr rate_limit is per client IP",
            d.line
        ));
    }
    let zone = d
        .args
        .iter()
        .find_map(|a| a.strip_prefix("zone="))
        .and_then(|z| z.split(':').next());
    let rate = d.args.iter().find_map(|a| a.strip_prefix("rate="));
    if let (Some(z), Some(r)) = (zone, rate) {
        ctx.zones.insert(z.to_string(), r.to_string());
    }
}

/// Expand upstream servers: (addresses incl. `weight=N`, max_fails, fail_timeout).
fn expand(
    ctx: &mut Ctx,
    name: &str,
    u: &Upstream,
    prefix: &str,
) -> (Vec<String>, Option<String>, Option<String>) {
    let (mut out, mut mf, mut ft) = (Vec::new(), None, None);
    for (addr, opts) in &u.servers {
        let mut weight = None;
        let mut down = false;
        for o in opts {
            if let Some(w) = o.strip_prefix("weight=") {
                weight = Some(w.to_string());
            } else if let Some(v) = o.strip_prefix("max_fails=") {
                mf.get_or_insert_with(|| v.to_string());
            } else if let Some(v) = o.strip_prefix("fail_timeout=") {
                ft.get_or_insert_with(|| dur(v));
            } else if o == "down" {
                down = true;
            } else {
                ctx.warn(format!(
                    "upstream {name}: server option `{o}` on {addr} ignored"
                ));
            }
        }
        if addr.starts_with("unix:") && prefix == "https://" {
            ctx.warn(format!(
                "upstream {name}: unix socket server {addr} works for plain HTTP only"
            ));
            continue;
        }
        if !down {
            out.push(format!("{prefix}{addr}"));
            if let Some(w) = weight.filter(|w| w != "1") {
                out.push(format!("weight={w}"));
            }
        }
    }
    (out, mf, ft)
}

// ───────────────────────────── http servers ─────────────────────────────

struct Listen {
    ip: Option<String>,
    port: String,
    ssl: bool,
}

fn parse_listen(ctx: &mut Ctx, d: &Dir) -> Option<Listen> {
    let a0 = d.args.first()?;
    if a0.starts_with("unix:") {
        ctx.warn(format!(
            "line {}: unix socket listen {a0} not supported",
            d.line
        ));
        return None;
    }
    let (ip, port) = if let Some(rest) = a0.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (format!("[{h}]"), p.to_string()),
            None => (format!("[{}", rest), "80".to_string()),
        }
    } else if let Some((h, p)) = a0.rsplit_once(':') {
        (h.to_string(), p.to_string())
    } else if a0.chars().all(|c| c.is_ascii_digit()) {
        (String::new(), a0.clone())
    } else {
        (a0.clone(), "80".to_string())
    };
    if port.parse::<u16>().is_err() {
        ctx.warn(format!(
            "line {}: listen {a0}: `{port}` is not one port, left out",
            d.line
        ));
        return None;
    }
    let ip = match ip.as_str() {
        "" | "*" | "0.0.0.0" | "[::]" | "[::0]" => None,
        _ => Some(ip),
    };
    if d.args.iter().any(|a| a == "proxy_protocol") {
        ctx.warn(format!(
            "line {}: listen ... proxy_protocol: add the global option `proxy_protocol <address of the balancer>`",
            d.line
        ));
    }
    Some(Listen {
        ip,
        port,
        ssl: d.args.iter().any(|a| a == "ssl"),
    })
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

fn addresses(listens: &[Listen], names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let any_ssl = listens.iter().any(|l| l.ssl);
    for l in listens {
        if names.is_empty() {
            let plain = any_ssl && !l.ssl && l.port != "80";
            let scheme = if plain { "http://" } else { "" };
            push_unique(&mut out, format!("{scheme}:{}", l.port));
            continue;
        }
        for n in names {
            let a = if l.ssl {
                if l.port == "443" {
                    n.clone()
                } else {
                    format!("{n}:{}", l.port)
                }
            } else if any_ssl && l.port == "80" {
                continue; // nginr redirects HTTP→HTTPS itself
            } else if l.port == "80" {
                format!("http://{n}")
            } else {
                format!("http://{n}:{}", l.port)
            };
            push_unique(&mut out, a);
        }
    }
    out
}

/// A redirect to HTTPS of the same name.
fn https_return(d: &Dir, names: &[String]) -> bool {
    let to = d.args.get(1).and_then(|a| a.strip_prefix("https://"));
    let host = to.map(|t| t.split(['/', '?']).next().unwrap_or(""));
    // a variable can follow the host without a slash
    let host = host.map(|h| h.split("$request_uri").next().unwrap_or(h));
    let same = |h: &str| {
        ["$host", "$server_name", "$http_host"].contains(&h)
            || names.len() == 1 && names[0].eq_ignore_ascii_case(h)
    };
    host.is_some_and(same)
        && d.name == "return"
        && d.args.len() == 2
        && matches!(d.args[0].as_str(), "301" | "302" | "307" | "308")
}

/// A plain-HTTP server whose only job is redirecting to HTTPS (incl. the certbot pattern).
fn is_redirect_only(dirs: &[Dir], names: &[String]) -> bool {
    let https_return = |d: &Dir| https_return(d, names);
    let mut found = false;
    for d in dirs {
        match d.name.as_str() {
            "listen" | "server_name" | "access_log" | "error_log" | "server_tokens" => {}
            "return" => found |= https_return(d),
            "if" | "location" => match &d.block {
                Some(b)
                    if !b.is_empty()
                        && b.iter().all(&https_return)
                        && (d.name == "if" || d.args == ["/"]) =>
                {
                    found = true
                }
                _ => return false,
            },
            _ => return false,
        }
    }
    found
}

/// The line of the first location in `d`, itself included, with a directive that matches.
fn nested(d: &Dir, f: &dyn Fn(&Dir) -> bool) -> Option<usize> {
    if d.name != "location" {
        return None;
    }
    let inner = d.block.as_deref()?;
    inner
        .iter()
        .any(f)
        .then_some(d.line)
        .or_else(|| inner.iter().find_map(|d| nested(d, f)))
}

/// Move these directives into the locations that have none of their own, which is what nginx
/// means with them. One of the locations is `/`, so that none is lost.
fn push_down(dirs: &mut Vec<Dir>, names: &[&str]) {
    let is = |d: &Dir| names.contains(&d.name.as_str());
    let outer: Vec<Dir> = dirs.iter().filter(|d| is(d)).cloned().collect();
    for d in dirs.iter_mut().filter(|d| d.name == "location") {
        let Some(inner) = &mut d.block else { continue };
        let lists = names.contains(&"allow");
        // a list is replaced as a whole, a login one directive at a time
        let more = outer.iter().filter(|o| match lists {
            true => !inner.iter().any(is),
            false => !inner.iter().any(|i| i.name == o.name),
        });
        let more: Vec<Dir> = more.cloned().collect();
        inner.splice(0..0, more);
    }
    dirs.retain(|d| !is(d));
}

/// nginx inherits `auth_basic` and `auth_basic_user_file` each on its own, and asks for a
/// password where both are known. So a location with one of them gets the other from around it.
fn logins(dirs: &mut Vec<Dir>) {
    const PAIR: [&str; 2] = ["auth_basic", "auth_basic_user_file"];
    let find = |dirs: &[Dir], n: &str| dirs.iter().find(|d| d.name == n).cloned();
    let outer = PAIR.map(|n| find(dirs, n));
    let whole = outer.iter().all(Option::is_some);
    let mut used = false;
    for d in dirs.iter_mut().filter(|d| d.name == "location") {
        let Some(inner) = &mut d.block else { continue };
        let own = PAIR.map(|n| find(inner, n));
        let more = match (&own, &outer) {
            // another list of users
            ([None, Some(_)], [Some(realm), _]) => Some(realm),
            // the users are named outside, where nobody is asked
            ([Some(realm), None], [_, Some(file)])
                if !whole && realm.args.first().is_some_and(|a| a != "off") =>
            {
                Some(file)
            }
            _ => None,
        };
        if let Some(m) = more {
            inner.insert(0, m.clone());
            used = true;
        }
        // for the locations in this one, which get theirs from the nearest
        if !whole {
            let lent: Vec<Dir> = (own.iter().zip(&outer))
                .filter(|(own, _)| own.is_none())
                .filter_map(|(_, o)| o.clone())
                .filter(|_| own.iter().all(Option::is_none))
                .collect();
            let n = lent.len();
            inner.splice(0..0, lent);
            logins(inner);
            // half a login that no location in here has used
            let left = PAIR.iter().filter(|n| inner.iter().any(|d| d.name == **n));
            if n == 1 && left.count() == 1 {
                inner.retain(|d| !PAIR.contains(&d.name.as_str()));
            }
        } else {
            logins(inner);
        }
    }
    // alone it asks nobody
    if used && !whole {
        dirs.retain(|d| !PAIR.contains(&d.name.as_str()));
    }
}

fn http_server(ctx: &mut Ctx, own: &[Dir], inherited: &[Dir]) -> Option<String> {
    ctx.servers_seen += 1;
    let me = ctx.http_seen;
    ctx.http_seen += 1;
    // one group: a list of its own takes the place of the outer one
    let group = |n: &str| match n {
        "deny" => "allow".to_string(),
        n => n.to_string(),
    };
    let mut dirs: Vec<Dir> = inherited
        .iter()
        .filter(|i| !own.iter().any(|d| group(&d.name) == group(&i.name)))
        .cloned()
        .collect();
    dirs.extend(own.iter().cloned());
    // nginx answers with it before it looks for a location
    if dirs.iter().any(|d| d.name == "return") && dirs.iter().any(|d| d.name == "location") {
        dirs.retain(|d| d.name != "location");
        ctx.warn("a server with a `return` of its own never gets to its locations, left out");
    }
    logins(&mut dirs);
    for names in [
        &["allow", "deny"][..],
        &["auth_basic", "auth_basic_user_file"],
    ] {
        // only where an inner one lets more people in
        let opens = |d: &Dir| names.contains(&d.name.as_str()) && d.name != "deny";
        let outer = dirs.iter().any(|d| names.contains(&d.name.as_str()));
        let all = dirs.iter().any(|d| d.name == "location" && d.args == ["/"]);
        if outer && all && dirs.iter().any(|d| nested(d, &opens).is_some()) {
            push_down(&mut dirs, names);
        }
    }
    // nginx drops the outer list where an inner one begins, nginr applies both
    for (names, what) in [
        (&["allow", "deny"][..], "allow and deny list"),
        (&["auth_basic", "auth_basic_user_file"][..], "auth_basic"),
        (&["limit_req"][..], "limit_req"),
    ] {
        let rules = |d: &Dir| names.contains(&d.name.as_str());
        if dirs.iter().any(rules)
            && let Some(l) = dirs.iter().find_map(|d| nested(d, &rules))
        {
            ctx.warn(format!(
                "line {l}: this location has its own {what}. nginx uses it instead of the outer one, nginr applies both"
            ));
        }
    }
    fill(&mut dirs);
    let ssl_on = dirs
        .iter()
        .any(|d| d.name == "ssl" && d.args.first().is_some_and(|a| a == "on"));
    ctx.named = dirs
        .iter()
        .filter(|d| d.name == "location" && d.args.len() == 1 && d.args[0].starts_with('@'))
        .map(|d| (d.args[0].clone(), d.block.clone().unwrap_or_default()))
        .collect();
    let mut listens = Vec::new();
    for d in dirs.iter().filter(|d| d.name == "listen") {
        if let Some(mut l) = parse_listen(ctx, d) {
            l.ssl |= ssl_on || l.port == "443";
            ctx.h2c |= !l.ssl && d.args.iter().any(|a| a == "http2");
            listens.push(l);
        }
    }
    let h2_on = |d: &Dir| d.name == "http2" && d.args.first().is_some_and(|a| a == "on");
    ctx.h2c |= dirs.iter().any(h2_on) && listens.iter().all(|l| !l.ssl);
    let mut names = Vec::new();
    let mut patterns = None;
    for d in dirs.iter().filter(|d| d.name == "server_name") {
        for n in &d.args {
            if n == "_" || n.is_empty() {
                continue;
            }
            if n.starts_with('~') || n.contains('$') || n.ends_with(".*") {
                ctx.warn(format!(
                    "line {}: server_name {n} with a pattern or a variable is not supported; skipped",
                    d.line
                ));
                patterns = Some(d.line);
                continue;
            }
            match n.strip_prefix('.') {
                Some(r) => {
                    push_unique(&mut names, r.to_string());
                    push_unique(&mut names, format!("*.{r}"));
                }
                None if n.chars().all(|c| c.is_alphanumeric() || ".-_*".contains(c)) => {
                    push_unique(&mut names, n.clone())
                }
                None => ctx.warn(format!("server_name {n:?} is not a host name, left out")),
            }
        }
    }
    let first = |l: &Listen| {
        let p = ctx.ports.get(&l.port);
        p.is_none_or(|p| p.default.unwrap_or(p.first) == me)
    };
    // without its names it would answer to every other name too
    if let Some(line) = patterns.filter(|_| names.is_empty() && !listens.iter().any(first)) {
        ctx.warn(format!(
            "line {line}: this server has only names that can not be converted, so it is left out"
        ));
        return None;
    }
    let mut all_names: Vec<String> = Vec::new();
    if !names.is_empty() && !listens.iter().any(|l| l.ssl) {
        for l in &listens {
            if (ctx.ports.get(&l.port)).is_some_and(|p| p.default == Some(me) && !p.nameless) {
                push_unique(&mut all_names, format!("http://:{}", l.port));
            }
        }
    }
    let known = |n: &String| {
        ctx.tls_names.iter().any(|t| crate::apps::wildcard(t, n)) || ctx.tls_names.contains("")
    };
    if !listens.iter().any(|l| l.ssl) && is_redirect_only(own, &names) && names.iter().all(known) {
        let label = if names.is_empty() {
            "(default)".to_string()
        } else {
            names.join(" ")
        };
        ctx.warn(format!(
            "dropped HTTP server `{label}` that only redirected to HTTPS — nginr redirects HTTP→HTTPS automatically"
        ));
        return None;
    }
    if listens.is_empty() {
        if dirs.iter().any(|d| d.name == "listen") {
            ctx.warn(format!(
                "server {}: none of its listen lines can be converted, so it is left out",
                names.first().map_or("(default)", String::as_str)
            ));
            return None;
        }
        listens.push(Listen {
            ip: None,
            port: "80".into(),
            ssl: ssl_on,
        });
    }
    let mut body = Vec::new();
    // a server that listened on some addresses only must not be open on all of them now
    let ips = listens
        .iter()
        .map(|l| l.ip.as_deref())
        .collect::<Option<Vec<_>>>();
    if let Some(ips) = ips {
        let mut bind = Vec::new();
        for ip in ips {
            let ip = if ip == "localhost" { "127.0.0.1" } else { ip };
            push_unique(&mut bind, q(ip.trim_matches(['[', ']'])));
        }
        body.push(ind(1, &format!("bind {}", bind.join(" "))));
    } else if listens.iter().any(|l| l.ip.is_some()) {
        ctx.warn(format!(
            "server {}: it listens on one address for some ports and on all for others. nginr has one `bind` per site, so this one listens on all of them",
            names.first().map_or("(default)", String::as_str)
        ));
    }
    let simple = php_site(&dirs);
    let inh = Inh {
        scripts: simple.as_deref().map_or(runs_scripts(&dirs), |d| {
            runs_scripts(d)
                && d.iter()
                    .any(|d| d.name == "location" && runs_scripts(std::slice::from_ref(d)))
        }),
        ..Inh::default()
    };
    let dirs = simple.unwrap_or_else(|| dirs.to_vec());
    if inh.scripts {
        // nginx looks for a location again once it has found the index of a folder
        let index = dirs.iter().find(|d| d.name == "index");
        let all = script_indexes(index.map(|d| &d.args[..]));
        if !all.is_empty() {
            let all: Vec<_> = all.iter().map(|i| q(&format!("{{path}}{i}"))).collect();
            body.push(ind(1, "@folder path */"));
            body.push(ind(
                1,
                &format!("try_files @folder {} {{path}}", all.join(" ")),
            ));
        }
    }
    ctx.used.clear();
    ctx.sets.clear();
    set_names(&dirs, &mut ctx.sets);
    ctx.lost = ctx.no_maps.clone();
    lose(&dirs, &mut ctx.lost);
    emit_block(ctx, &dirs, &inh, None, 1, &mut body);
    let files = accel(ctx, &dirs);
    body.splice(0..0, files);
    let maps = all_maps(ctx);
    let by_path = |l: &String| l.trim_start().starts_with("map ") && l.contains("{path}");
    if maps.iter().any(by_path) && rewrites(&dirs) {
        ctx.warn(format!(
            "line {}: a `map` of $uri sees the path as it was before any `rewrite` here, in nginx it can be the one after it",
            dirs.first().map_or(0, |d| d.line)
        ));
    }
    body.splice(0..0, maps);
    let mut all = addresses(&listens, &names);
    all.extend(all_names);
    Some(site(&all.join(", "), &body))
}

/// The usual PHP setup, `location /` with a `try_files` that ends in index.php and
/// `location ~ \\.php$` with a `fastcgi_pass`, is one directive of the site here. None: the
/// server is not set up like that, or the PHP location holds more than that.
fn php_site(dirs: &[Dir]) -> Option<Vec<Dir>> {
    let plain = |d: &Dir, also: &[&str]| {
        d.block.iter().flatten().all(|c| {
            c.name.starts_with("fastcgi_")
                || matches!(c.name.as_str(), "include" | "try_files" | "index")
                || also.contains(&c.name.as_str())
        })
    };
    let front =
        |d: &Dir| d.name == "try_files" && d.args.last().is_some_and(|a| a.contains("/index.php"));
    let php = dirs.iter().position(|d| {
        d.name == "location"
            && d.args.last().is_some_and(|a| all_scripts(a))
            && plain(d, &["rewrite"])
    })?;
    let pass = dirs[php]
        .block
        .iter()
        .flatten()
        .find(|c| c.name == "fastcgi_pass" && c.args.len() == 1 && !c.args[0].contains('$'))?;
    let mut out = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let b = d.block.as_deref().unwrap_or(&[]);
        if i == php {
            // which scripts may run at all, said in the way Nextcloud does
            for r in b.iter().filter(|c| c.name == "rewrite") {
                let re = r.args.first()?.strip_prefix("^/(?!")?.strip_suffix(')')?;
                let to = r.args.get(1).filter(|t| t.starts_with("/index.php"))?;
                regex::Regex::new(re).ok()?;
                let only = d.args.last()?.clone();
                out.push(Dir {
                    name: SCRIPTS.into(),
                    args: vec![only, format!("^/(?:{re})"), to.clone()],
                    ..r.clone()
                });
            }
            let mut pass = pass.clone();
            // `\.php$` takes no `/a.php/more`
            if d.args
                .last()
                .is_some_and(|a| a.trim_end_matches(')').ends_with("\\.php$"))
            {
                pass.block = Some(vec![]);
            }
            // a pattern comes before a path: `/remote.php` is no part of `location /remote`
            let path = |o: &Dir| o.name == "location" && o.args.len() == 1 && o.args[0] != "/";
            if dirs.iter().any(|o| path(o) && !o.args[0].starts_with('@')) {
                out.push(Dir {
                    block: Some(vec![pass.clone()]),
                    ..d.clone()
                });
            }
            out.push(pass);
        } else if d.name == "index" {
            let mut d = d.clone();
            d.args
                .retain(|a| !a.ends_with(".php") && !a.starts_with('/'));
            out.extend((!d.args.is_empty()).then_some(d));
        } else if !(front(d)
            || d.name == "location" && d.args == ["/"] && b.iter().any(front) && plain(d, &[]))
        {
            out.push(d.clone());
        }
    }
    Some(out)
}

/// Whether the pattern of a location takes every `.php` file, wherever it is.
fn all_scripts(re: &str) -> bool {
    let re = re.trim_start_matches(['^', '(']);
    let any = ["[^/]", ".+?", ".+", ".*?", ".*"];
    let rest = any.iter().find_map(|a| re.strip_prefix(a)).unwrap_or(re);
    rest.starts_with("\\.php")
}

/// The names to look for in a folder, if a script may be among them.
fn script_indexes(index: Option<&[String]>) -> Vec<String> {
    let all = index.unwrap_or(&[]).iter();
    let all: Vec<_> = all.take_while(|i| !i.starts_with('/')).cloned().collect();
    match all.iter().rposition(|i| i.ends_with(".php")) {
        Some(last) => all[..=last].to_vec(),
        None => vec![],
    }
}

fn runs_scripts(dirs: &[Dir]) -> bool {
    dirs.iter()
        .any(|d| d.name == "fastcgi_pass" || runs_scripts(d.block.as_deref().unwrap_or(&[])))
}

fn site(addr: &str, body: &[String]) -> String {
    if body.is_empty() {
        format!("{addr} {{\n}}")
    } else {
        format!("{addr} {{\n{}\n}}", body.join("\n"))
    }
}

fn file_server_lines(inh: &Inh, n: usize) -> Vec<String> {
    let fs = if inh.autoindex {
        "file_server browse"
    } else {
        "file_server"
    };
    let mut inner = Vec::new();
    if let Some(ix) = &inh.index
        && !(ix == &["index.html"] || ix == &["index.html", "index.htm"])
    {
        let ix: Vec<_> = ix.iter().map(|s| q(s)).collect();
        inner.push(ind(n + 1, &format!("index {}", ix.join(" "))));
    }
    if inh.scripts {
        inner.push(ind(n + 1, "hide *.php"));
    }
    if inner.is_empty() {
        return vec![ind(n, fs)];
    }
    let mut out = vec![ind(n, &format!("{fs} {{"))];
    out.extend(inner);
    out.push(ind(n, "}"));
    out
}

/// Emit the directives of a server or location block at indent `n`.
fn emit_block(
    ctx: &mut Ctx,
    dirs: &[Dir],
    parent: &Inh,
    loc: Option<&Loc>,
    n: usize,
    out: &mut Vec<String>,
) {
    let first = out.len();
    // the pages of `error_page`, which nobody can ask for. Those have their files already
    if dirs.iter().any(|d| d.name == "internal") && !dirs.iter().any(|d| d.name == "fastcgi_pass") {
        ctx.ignored.insert("internal".into());
        out.push(ind(n, "respond \"not found\" 404"));
        return;
    }
    let mut secure = secure_link(ctx, dirs);
    let had_secure = secure.is_some();
    let mut inh = parent.clone();
    let (mut hdrs, mut hide) = (None::<Vec<(String, String)>>, Vec::new());
    for d in dirs {
        let a0 = d.args.first().cloned().unwrap_or_default();
        match d.name.as_str() {
            "root" | "alias" => inh.root = Some(a0),
            "sub_filter_types" => inh.sub_types = d.args.clone(),
            // a path is where nginx looks again, which `try_files` and `php_fastcgi` do here
            "index" => {
                let all = d.args.iter().filter(|a| !a.starts_with('/')).cloned();
                inh.index = Some(all.collect::<Vec<_>>()).filter(|a| !a.is_empty());
            }
            "autoindex" => inh.autoindex = a0 == "on",
            "proxy_set_header" if d.args.len() >= 2 => hdrs
                .get_or_insert_with(Vec::new)
                .push((a0, d.args[1].clone())),
            "proxy_hide_header" => hide.push(a0),
            "proxy_connect_timeout" => inh.connect = Some(dur(&a0)),
            "proxy_read_timeout" => inh.read = Some(dur(&a0)),
            _ => {}
        }
    }
    // nginx: proxy_set_header / proxy_hide_header lists are inherited only if the block sets none.
    if let Some(h) = hdrs {
        inh.headers = h;
    }
    if !hide.is_empty() {
        inh.hide = hide;
    }
    // The limit of the outer block is checked first, so it can not be below the inner ones.
    // Those without one of their own get the limit it had.
    let own = dirs.iter().find(|d| d.name == "client_max_body_size");
    let limit = match own {
        Some(d) => Some(size(d.args.first().map_or("", String::as_str))),
        None => inh.body.take().map(Some),
    };
    let mut most = None;
    if let Some(limit) = limit {
        most = limit.clone();
        for v in body_sizes(dirs) {
            let bytes = |s: &str| crate::util::parse_size(s).unwrap_or(0);
            most = match (most, size(&v)) {
                (Some(a), Some(b)) => Some(if bytes(&b) > bytes(&a) { b } else { a }),
                _ => None,
            };
        }
        inh.body = limit.filter(|l| most.as_ref() != Some(l));
        if own.is_none()
            && let Some(s) = &most
        {
            out.push(ind(n, &format!("request_body {s}")));
        }
    } else {
        inh.body = None;
    }
    if loc.is_none() {
        ctx.server = inh.clone();
    }
    // nginx goes on with the next `rewrite` unless there is a flag
    let plain = |d: &&Dir| d.name == "rewrite" && d.args.len() == 2;
    let chain = dirs.iter().filter(plain).count() > 1
        && dirs.iter().filter(|d| d.name == "rewrite").all(|d| {
            plain(&d)
                || matches!(
                    d.args.get(2).map(String::as_str),
                    Some("redirect" | "permanent")
                )
        });
    let (mut strong, mut tried, mut tls) = (false, false, false);
    // something that kept people out could not be converted
    let mut close = false;
    for d in dirs {
        let a = &d.args;
        let a0 = a.first().map(String::as_str).unwrap_or("");
        match d.name.as_str() {
            "listen"
            | "server_name"
            | "ssl"
            | "index"
            | "autoindex"
            | "ssl_certificate_key"
            | "ssl_client_certificate"
            | "proxy_set_header"
            | "proxy_hide_header"
            | "proxy_connect_timeout"
            | "proxy_read_timeout" => {}
            "root" => out.push(ind(n, &format!("root * {}", q(a0)))),
            // one file, or one for each match of the pattern
            "alias" if loc.is_some_and(|l| l.exact || l.regex) => {
                let to = map_vars(ctx, a0, &Caps::Vars);
                let cut = to.find('{').unwrap_or(to.len());
                let cut = to[..cut].rfind('/').unwrap_or(0);
                out.push(ind(n, &format!("root * {}", q(&to[..cut.max(1)]))));
                out.push(ind(n, &format!("rewrite * {}", q(&to[cut..]))));
            }
            "alias" => {
                if let Some(l) = loc.filter(|l| !l.regex) {
                    let pre = l.path.trim_end_matches('/');
                    if !pre.is_empty() {
                        out.push(ind(n, &format!("uri strip_prefix {}", q(pre))));
                    }
                }
                out.push(ind(n, &format!("root * {}", q(a0))));
                ctx.warn(format!(
                    "line {}: alias converted to uri strip_prefix + root (verify)",
                    d.line
                ));
            }
            "location" => emit_location(ctx, d, dirs, &inh, n, out),
            "proxy_pass" => {
                emit_proxy(ctx, d, &inh, loc, n, out);
                strong = true;
            }
            // the locations in here come first
            "return" if loc.is_some() && dirs.iter().any(|x| x.name == "location") => {
                let l = return_line(ctx, d);
                let loc = loc.expect("just looked");
                let how = if loc.regex { "~ " } else { "" };
                out.push(ind(n, &format!("location {how}{} {{", q(&loc.path))));
                out.push(ind(n + 1, &l));
                out.push(ind(n, "}"));
                strong = true;
            }
            "return" => {
                let l = return_line(ctx, d);
                out.push(ind(n, &l));
                strong = true;
            }
            // the usual "a file if there is one, else the app"
            "try_files"
                if file_or_app(d)
                    && ctx.named.contains_key(&a[a.len() - 1])
                    && (inh.root.is_some() || !a.iter().any(|f| f.starts_with("$uri"))) =>
            {
                let files = a.iter().any(|f| f.starts_with("$uri"));
                let to = ctx.named.get(&a[a.len() - 1]).cloned().unwrap_or_default();
                out.push(ind(n, "route {"));
                let mut fs = file_server_lines(&inh, n + 1);
                if fs.len() == 1 {
                    fs[0].push_str(" {");
                    fs.push(ind(n + 1, "}"));
                }
                // `$uri` alone is about files, a directory is for the app
                let dirs = if a.iter().any(|x| x == "$uri/") {
                    "pass_thru"
                } else {
                    "pass_thru dirs"
                };
                fs.insert(1, ind(n + 2, dirs));
                if files {
                    out.extend(fs);
                }
                // a block of its own puts `deny` before `reverse_proxy` again
                out.push(ind(n + 1, "handle {"));
                // a named location cannot name another one, so this ends here
                let names = std::mem::take(&mut ctx.named);
                let at = Loc {
                    path: "/".into(),
                    regex: true,
                    exact: false,
                };
                // it hangs below the server, not below the location that names it
                let server = ctx.server.clone();
                emit_block(ctx, &to, &server, Some(&at), n + 2, out);
                ctx.named = names;
                out.push(ind(n + 1, "}"));
                out.push(ind(n, "}"));
                strong = true;
            }
            SCRIPTS => {
                ctx.matchers += 1;
                let name = format!("@rewrite{}", ctx.matchers);
                out.push(ind(n, &format!("{name} {{")));
                out.push(ind(n + 1, &format!("path_regexp {}", q(a0))));
                out.push(ind(n + 1, &format!("not path_regexp {}", q(&a[1]))));
                out.push(ind(n, "}"));
                let to = map_vars(ctx, &a[2], &Caps::Vars);
                out.push(ind(n, &format!("rewrite {name} {}", q(&to))));
            }
            "fastcgi_hide_header" => out.push(ind(n, &format!("header {}", q(&format!("-{a0}"))))),
            "proxy_cache" if a0 == "off" => {}
            "proxy_cache" => {
                let of = |name: &'static str| dirs.iter().filter(move |x| x.name == name);
                // the time for a good answer. One that says it itself is asked first
                let ttl = of("proxy_cache_valid").find_map(|v| {
                    let (time, codes) = v.args.split_last()?;
                    let good = codes.is_empty() || codes.iter().any(|c| c == "200" || c == "any");
                    good.then(|| dur(time))
                });
                let mut sub: Vec<String> = ttl.map(|t| format!("ttl {t}")).into_iter().collect();
                if of("proxy_cache_use_stale").any(|x| x.args.iter().any(|a| a != "off")) {
                    sub.push("stale 1h".into());
                }
                if sub.is_empty() {
                    out.push(ind(n, "cache"));
                    continue;
                }
                out.push(ind(n, "cache {"));
                out.extend(sub.iter().map(|x| ind(n + 1, x)));
                out.push(ind(n, "}"));
            }
            "proxy_cache_valid" | "proxy_cache_use_stale"
                if dirs.iter().any(|x| x.name == "proxy_cache") => {}
            // that is the key here too
            "proxy_cache_key"
                if a0.ends_with("$request_uri") || a0.ends_with("$uri$is_args$args") => {}
            // see the global options
            "set_real_ip_from" => ctx.trust(a0),
            // php_fastcgi only runs files that exist
            "try_files"
                if dirs.iter().any(|x| x.name == "fastcgi_pass")
                    && a.split_last().is_some_and(|(end, files)| {
                        end.starts_with('=')
                            && files
                                .iter()
                                .all(|f| f == "$uri" || f == "$fastcgi_script_name")
                    }) => {}
            "try_files" => {
                let mut args = Vec::new();
                for x in a {
                    if x.starts_with('@') {
                        ctx.warn(format!(
                            "line {}: try_files fallback to named location {x} not supported",
                            d.line
                        ));
                    }
                    if x == "$uri/" && inh.scripts {
                        let all = script_indexes(inh.index.as_deref());
                        args.extend(all.iter().map(|i| q(&format!("{{path}}/{i}"))));
                    }
                    args.push(q(&map_vars(ctx, x, &Caps::Vars)));
                }
                out.push(ind(n, &format!("try_files {}", args.join(" "))));
                tried = true;
            }
            "rewrite" => emit_rewrite(ctx, d, loc.is_some() || chain, n, out),
            // `cache` says so itself, in X-Cache
            "add_header" if a.get(1).is_some_and(|v| v == "$upstream_cache_status") => {}
            "add_header" if a.len() >= 2 => {
                let v = known(ctx, &a[1]);
                let v = map_vars(ctx, &v, &Caps::Vars);
                if v.is_empty() && !a[1].is_empty() {
                    out.push(ind(n, &todo(d)));
                    continue;
                }
                // the same field again is one more, as for `Link`
                let same = |x: &&Dir| {
                    x.name == d.name && x.args.first().is_some_and(|b| b.eq_ignore_ascii_case(a0))
                };
                let expires =
                    |x: &Dir| x.name == "expires" && x.args.first().is_none_or(|a| a != "off");
                let twice = a0.eq_ignore_ascii_case("cache-control") && dirs.iter().any(expires);
                let more = match dirs.iter().filter(same).count() {
                    1 if !twice => "",
                    _ => "+",
                };
                let field = format!("{more}{}", a[0]);
                out.push(ind(n, &format!("header {} {}", q(&field), q(&v))));
            }
            "expires" if a0 == "off" => {}
            "expires" => {
                let age = match a0 {
                    "max" => Some(315360000),
                    _ => secs(a0),
                };
                // nginx sends both, `expires` and an `add_header Cache-Control`
                let more = dirs.iter().any(|x| {
                    let field = x.args.first().map_or("", String::as_str);
                    x.name == "add_header" && field.eq_ignore_ascii_case("cache-control")
                });
                let more = if more { "+" } else { "" };
                match age {
                    Some(s) => out.push(ind(
                        n,
                        &format!("header {more}Cache-Control \"max-age={s}\""),
                    )),
                    None => out.push(ind(n, &ctx.unsupported(d))),
                }
            }
            "gzip" => {
                if a0 == "on" {
                    out.push(ind(n, "encode gzip zstd"));
                }
            }
            "allow" | "deny" if a0 == "unix:" => out.push(ind(n, &ctx.unsupported(d))),
            "allow" | "deny" => out.push(ind(n, &format!("{} {}", d.name, q(a0)))),
            "auth_basic" => {
                if a0 != "off" && !dirs.iter().any(|x| x.name == "auth_basic_user_file") {
                    ctx.warn(format!(
                        "line {}: auth_basic without auth_basic_user_file ignored",
                        d.line
                    ));
                }
            }
            "auth_basic_user_file" => {
                let realm = dirs
                    .iter()
                    .find(|x| x.name == "auth_basic")
                    .and_then(|x| x.args.first())
                    .cloned();
                // a file alone asks nobody
                if realm.as_deref().is_none_or(|r| r == "off") {
                    continue;
                }
                if let Some(users) = password_file(a0) {
                    let realm = realm.as_deref().unwrap_or("");
                    // a path would be taken for a matcher
                    let realm = realm.trim_start_matches(['/', '@', '*']);
                    out.push(ind(n, &format!("basic_auth * {} {{", q(realm))));
                    for (user, hash) in users {
                        out.push(ind(n, &format!("\t{} {}", q(&user), q(&hash))));
                    }
                    out.push(ind(n, "}"));
                    continue;
                }
                ctx.warn(format!(
                    "line {}: the users of auth_basic_user_file {a0} are not imported, nginr can not read it or a hash in it; add them to the commented basic_auth block",
                    d.line
                ));
                out.push(ind(
                    n,
                    &format!(
                        "# basic_auth {{   # realm {}; users from {a0}",
                        realm.unwrap_or_default()
                    ),
                ));
                out.push(ind(n, "# \tusername $2a$14$<bcrypt-hash>"));
                out.push(ind(n, "# }"));
                close = true;
            }
            "client_max_body_size" => {
                if let Some(s) = &most {
                    out.push(ind(n, &format!("request_body {s}")));
                }
            }
            "limit_req" => {
                let zone = a.iter().find_map(|x| x.strip_prefix("zone="));
                let burst = a.iter().find_map(|x| x.strip_prefix("burst="));
                match zone.and_then(|z| ctx.zones.get(z).cloned()) {
                    Some(rate) => {
                        let b = burst.map(|b| format!(" burst {b}")).unwrap_or_default();
                        out.push(ind(n, &format!("rate_limit {rate}{b}")));
                    }
                    None => {
                        ctx.warn(format!(
                            "line {}: limit_req zone has no matching limit_req_zone",
                            d.line
                        ));
                        out.push(ind(n, &todo(d)));
                    }
                }
            }
            "access_log" if a0 == "off" || a0.is_empty() => {}
            "access_log" if a0.starts_with("syslog:") => out.push(ind(n, &ctx.unsupported(d))),
            "access_log" => {
                out.push(ind(n, "log {"));
                out.push(ind(n + 1, &format!("output file {}", q(a0))));
                out.push(ind(n, "}"));
                if let Some(f) = a
                    .get(1)
                    .filter(|f| !f.contains('=') && *f != "combined" && *f != "main")
                {
                    ctx.warn(format!("line {}: access_log format `{f}` not converted (nginr default format used)", d.line));
                }
            }
            // a part of `tls`, see `client_auth`
            "ssl_verify_client" if dirs.iter().any(|x| x.name == "ssl_certificate") => {}
            "ssl_certificate" if std::mem::replace(&mut tls, true) => ctx.warn(format!(
                "line {}: nginr uses one certificate for a site, so {a0} is left out",
                d.line
            )),
            "ssl_certificate" => match dirs
                .iter()
                .find(|x| x.name == "ssl_certificate_key")
                .and_then(|x| x.args.first())
            {
                Some(k) => {
                    let (auth, problem) = client_auth(dirs);
                    if let Some(p) = problem {
                        ctx.warn(p);
                    }
                    out.push(ind(n, &format!("tls {} {}{auth}", q(a0), q(k))));
                }
                None => ctx.warn(format!(
                    "line {}: ssl_certificate without ssl_certificate_key ignored",
                    d.line
                )),
            },
            "error_page" if loc.is_some() => {
                ctx.warn(format!(
                    "line {}: error_page inside a location not converted, nginr has handle_errors for the whole site",
                    d.line
                ));
                out.push(ind(n, &todo(d)));
            }
            "error_page" => emit_error_page(ctx, d, dirs, &inh, n, out),
            "if" if asks_for_certificate(d)
                && dirs.iter().any(|x| x.name == "ssl_verify_client") => {}
            // what `secure_link` answers itself
            "if" if had_secure && refuses_link(d) => {
                let code = d.block.iter().flatten().find_map(|x| x.args.first());
                if code.is_some_and(|c| c != "403" && c != "410") {
                    ctx.warn(format!(
                        "line {}: a wrong link gets a 403 and an old one a 410",
                        d.line
                    ));
                }
            }
            "if" if emit_if(ctx, d, n, first, out) => {}
            "if" => {
                // it lets in only those that show something
                let lost =
                    |a: &String| a.starts_with('!') || uses(a, &ctx.sets) || uses(a, &ctx.lost);
                close |= keeps_out(d) && d.args.iter().any(lost);
                // it may have led away from here
                let mut args = d.args.iter();
                close |= leads(d) && args.any(|a| uses(a, &ctx.lost));
                ctx.warn(format!(
                    "line {}: `if` blocks are not supported; emitted as a comment",
                    d.line
                ));
                out.push(ind(n, &todo(d)));
            }
            "fastcgi_pass" if a.len() == 1 && !a[0].contains('$') => {
                let ups = match ctx.http_ups.get(&a[0]).cloned() {
                    // weights are for reverse_proxy
                    Some(u) => u
                        .servers
                        .iter()
                        .filter(|(_, opts)| !opts.iter().any(|o| o == "down"))
                        .map(|(addr, _)| addr.clone())
                        .collect(),
                    None => vec![a[0].clone()],
                };
                let fine = |u: &String| u.starts_with("unix:/") || u.contains(':');
                if ups.is_empty() || !ups.iter().all(fine) {
                    out.push(ind(n, &ctx.unsupported(d)));
                    strong = true;
                    continue;
                }
                let all = quoted(&ups);
                match d.block {
                    Some(_) => {
                        out.push(ind(n, &format!("php_fastcgi {all} {{")));
                        out.push(ind(n + 1, "path_info off"));
                        out.push(ind(n, "}"));
                    }
                    None => out.push(ind(n, &format!("php_fastcgi {all}"))),
                }
                // the files next to the scripts are still to be served
                strong |= loc.is_some();
            }
            "uwsgi_pass" | "scgi_pass" | "grpc_pass" if a.len() == 1 && !a[0].contains('$') => {
                let grpc = d.name == "grpc_pass";
                let (scheme, to) = match a[0].split_once("://") {
                    Some(("grpcs", r)) => ("https://", r),
                    Some((_, r)) => ("h2c://", r),
                    None => ("h2c://", a[0].as_str()),
                };
                strong = true;
                // it speaks TLS, and without it nobody would notice what is missing
                if a[0].starts_with("suwsgi://") {
                    out.push(ind(n, &ctx.unsupported(d)));
                    continue;
                }
                let scheme = if grpc { scheme } else { "" };
                let ups = match ctx.http_ups.get(to).cloned() {
                    Some(u) if grpc => expand(ctx, to, &u, scheme).0,
                    // only reverse_proxy has weights
                    Some(mut u) => {
                        let weighs = |o: &String| o.starts_with("weight=") && o != "weight=1";
                        if u.servers.iter().any(|(_, o)| o.iter().any(weighs)) {
                            ctx.warn(format!(
                                "line {}: the servers of {to} take turns here, without their weights",
                                d.line
                            ));
                        }
                        for (_, o) in &mut u.servers {
                            o.retain(|o| !o.starts_with("weight="));
                        }
                        expand(ctx, to, &u, scheme).0
                    }
                    None => vec![format!("{scheme}{to}")],
                };
                if ups.is_empty() {
                    out.push(ind(n, &ctx.unsupported(d)));
                    continue;
                }
                let name = match grpc {
                    true => "reverse_proxy",
                    false => d.name.trim_end_matches("_pass"),
                };
                let mut sub = Vec::new();
                for p in dirs.iter().filter(|p| p.name == format!("{name}_param")) {
                    if let [k, v, ..] = p.args.as_slice() {
                        // the usual ones are there anyway, and the length is what it is
                        let usual = CGI.iter().find(|(n, _)| n == k);
                        if usual.is_some_and(|(_, u)| u.contains(&v.as_str()))
                            || k == "CONTENT_LENGTH"
                        {
                            continue;
                        }
                        let was = v;
                        let v = known(ctx, was);
                        if usual.is_some() && v.is_empty() && !was.is_empty() {
                            continue;
                        }
                        sub.push(format!(
                            "env {} {}",
                            q(k),
                            q(&map_vars(ctx, &v, &Caps::Vars))
                        ));
                    }
                }
                let limit = format!("{name}_read_timeout");
                if let Some(t) = dirs
                    .iter()
                    .find(|x| x.name == limit)
                    .and_then(|x| x.args.first())
                {
                    sub.push(format!("read_timeout {}", dur(t)));
                }
                let head = format!("{name} {}", quoted(&ups));
                if sub.is_empty() {
                    out.push(ind(n, &head));
                } else {
                    out.push(ind(n, &format!("{head} {{")));
                    out.extend(sub.iter().map(|s| ind(n + 1, s)));
                    out.push(ind(n, "}"));
                }
            }
            "uwsgi_param" | "scgi_param" | "uwsgi_read_timeout" | "scgi_read_timeout" => {}
            "stub_status" => {
                ctx.warn(format!(
                    "line {}: stub_status becomes `metrics`, which speaks the language of Prometheus",
                    d.line
                ));
                out.push(ind(n, "metrics"));
                strong = true;
            }
            "sub_filter" if a.len() == 2 => {
                let [old, new] = [&a[0], &a[1]].map(|t| map_vars(ctx, t, &Caps::Vars));
                if a[0].contains('$') {
                    out.push(ind(n, &ctx.unsupported(d)));
                    continue;
                }
                if !dirs
                    .iter()
                    .any(|x| x.name == "sub_filter_once" && x.args == ["off"])
                {
                    ctx.warn(format!(
                        "line {}: sub_filter changes the first place only, `replace` all of them",
                        d.line
                    ));
                }
                // in a block, where a text that starts with a slash is no path
                out.push(ind(n, "replace {"));
                out.push(ind(n + 1, "any_case"));
                let mut types = vec!["text/html".to_string()];
                types.extend(inh.sub_types.iter().filter(|t| *t != "text/html").cloned());
                out.push(ind(n + 1, &format!("types={}", types.join(","))));
                out.push(ind(n + 1, &format!("{} {}", qq(&old), qq(&new))));
                out.push(ind(n, "}"));
            }
            "sub_filter_once" | "sub_filter_types" | "sub_filter_last_modified" => {}
            "secure_link" if secure.is_some() => {
                let lines = secure.take().unwrap_or_default();
                out.extend(lines.iter().map(|l| ind(n, l)));
            }
            "secure_link_md5" => {}
            "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" | "grpc_pass" => {
                ctx.warn(format!(
                    "line {}: {} is not supported by nginr; emitted as a comment",
                    d.line, d.name
                ));
                out.push(ind(n, &todo(d)));
                strong = true;
            }
            // the way to a script is `try_files`, from another location
            "internal" if dirs.iter().any(|x| x.name == "fastcgi_pass") => {}
            "limit_except" => {
                let all = d.block.as_deref().unwrap_or(&[]);
                if all.iter().all(|x| x.name == "deny" && x.args == ["all"]) && !all.is_empty() {
                    ctx.matchers += 1;
                    let name = format!("@except{}", ctx.matchers);
                    let head = match a.iter().any(|m| m == "GET") {
                        true => " HEAD",
                        false => "",
                    };
                    out.insert(first, ind(n, &format!("deny {name} all")));
                    let line = format!("{name} not method {}{head}", a.join(" "));
                    out.insert(first, ind(n, &line));
                    continue;
                }
                out.push(ind(n, &ctx.unsupported(d)));
                close = true;
            }
            "auth_jwt" if a0 == "off" => {}
            "auth_jwt" | "secure_link" => {
                out.push(ind(n, &ctx.unsupported(d)));
                close = true;
            }
            "auth_request" if a0 == "off" => {}
            "auth_request" => {
                out.push(ind(n, &ctx.unsupported(d)));
                close = true;
            }
            "include" => include_warn(ctx, d),
            other if IGNORED.contains(&other) => {
                ctx.ignored.insert(other.to_string());
            }
            _ => out.push(ind(n, &ctx.unsupported(d))),
        }
    }
    if close {
        ctx.warn(format!(
            "line {}: nobody gets in here for now, see `deny all`",
            dirs.first().map_or(0, |d| d.line)
        ));
        out.push(ind(n, "# remove this once the rule above works in nginr"));
        out.push(ind(n, "deny all"));
    }
    let has_files = inh.root.is_some() || inh.autoindex;
    let handled = match loc {
        Some(_) => strong || tried,
        // `try_files` picks a file, sending it is left to the site
        None => {
            let sends = |d: &Dir| !d.block.iter().flatten().any(|c| c.name == "try_files");
            strong
                || dirs
                    .iter()
                    .any(|d| d.name == "location" && d.args == ["/"] && sends(d))
        }
    };
    if has_files && !handled {
        out.extend(file_server_lines(&inh, n));
    }
}

/// Whether not everybody gets what is in there.
fn keeps_out(d: &Dir) -> bool {
    let a = d.args.first().map_or("", String::as_str);
    match d.name.as_str() {
        "deny" | "auth_basic_user_file" | "auth_jwt" | "secure_link" => true,
        "auth_basic" | "auth_request" => a != "off",
        "return" => a.starts_with('4'),
        _ => d.block.iter().flatten().any(keeps_out),
    }
}

/// What the locations in `dirs` say about the size of a body.
fn body_sizes(dirs: &[Dir]) -> Vec<String> {
    let mut out = Vec::new();
    for d in dirs.iter().filter(|d| d.name == "location") {
        let inner = d.block.as_deref().unwrap_or(&[]);
        let own = inner.iter().filter(|x| x.name == "client_max_body_size");
        out.extend(own.filter_map(|x| x.args.first().cloned()));
        out.extend(body_sizes(inner));
    }
    out
}

/// `try_files $uri $uri/ @app`
/// `/dev/null` is written for "never a file".
fn file_or_app(d: &Dir) -> bool {
    d.name == "try_files"
        && d.args.split_last().is_some_and(|(to, files)| {
            to.starts_with('@')
                && !files.is_empty()
                && files
                    .iter()
                    .all(|f| f == "$uri" || f == "$uri/" || f == "/dev/null")
        })
}

fn emit_location(
    ctx: &mut Ctx,
    d: &Dir,
    siblings: &[Dir],
    inh: &Inh,
    n: usize,
    out: &mut Vec<String>,
) {
    let (modi, path) = match d.args.as_slice() {
        [p] => ("", p.as_str()),
        [m, p] => (m.as_str(), p.as_str()),
        _ => {
            out.push(ind(n, &ctx.unsupported(d)));
            return;
        }
    };
    if path.starts_with('@') {
        // written where try_files names it
        let names = |t: &Dir| file_or_app(t) && t.args.last().is_some_and(|a| a == path);
        let used = |x: &Dir| names(x) || x.block.iter().flatten().any(names);
        let files = |t: &Dir| t.args.iter().any(|f| f.starts_with("$uri"));
        let null = |x: &Dir| {
            let all = std::iter::once(x).chain(x.block.iter().flatten());
            all.filter(|t| names(t)).any(|t| !files(t))
        };
        if siblings.iter().any(used) && (inh.root.is_some() || siblings.iter().any(null)) {
            return;
        }
        ctx.warn(format!(
            "line {}: named location {path} not supported; emitted as a comment",
            d.line
        ));
        out.push(ind(n, &todo(d)));
        return;
    }
    if !["", "=", "^~", "~", "~*"].contains(&modi) {
        out.push(ind(n, &ctx.unsupported(d)));
        return;
    }
    if modi.starts_with('~')
        && let Err(e) = regex::Regex::new(path)
    {
        let dots = path.trim_start_matches('^').starts_with("/\\.");
        if !dots && keeps_out(d) {
            // without it everybody could read what is in there
            ctx.warn(format!(
                "line {}: location {path} keeps people out and can not be converted. nginr does not start until you have changed the expression, or removed it",
                d.line
            ));
            out.push(ind(n, &format!("location {modi} {} {{", q(path))));
            out.push(ind(n + 1, "respond 403"));
            out.push(ind(n, "}"));
            return;
        }
        ctx.warn(format!(
            "line {}: location {path} can not be converted ({}), left out. Files and folders that start with a dot are never sent by nginr",
            d.line,
            e.to_string().lines().last().unwrap_or("").trim_start_matches("error: ")
        ));
        out.push(ind(n, &todo(d)));
        return;
    }
    let head = if modi.is_empty() {
        format!("location {} {{", q(path))
    } else {
        format!("location {modi} {} {{", q(path))
    };
    out.push(ind(n, &head));
    let loc = Loc {
        path: path.to_string(),
        regex: modi.starts_with('~'),
        exact: modi == "=",
    };
    emit_block(
        ctx,
        d.block.as_deref().unwrap_or(&[]),
        inh,
        Some(&loc),
        n + 1,
        out,
    );
    out.push(ind(n, "}"));
}

fn emit_proxy(
    ctx: &mut Ctx,
    d: &Dir,
    inh: &Inh,
    loc: Option<&Loc>,
    n: usize,
    out: &mut Vec<String>,
) {
    let target = d.args.first().map(String::as_str).unwrap_or("");
    // the same as without a path
    let same = ["$request_uri", "$uri$is_args$args", "$uri"];
    let target = same.iter().find_map(|s| target.strip_suffix(s));
    let target = target
        .filter(|t| !t.ends_with('/'))
        .unwrap_or(d.args.first().map_or("", String::as_str));
    let asked = target;
    let mut target = target.to_string();
    let app =
        regex::Regex::new(r"^(https?://)\$(?:\{(\w+)\}|(\w+))(:\d+)?(/.*)?$").expect("tested");
    if let Some(c) = app.captures(asked)
        && let Some(name) = c.get(2).or(c.get(3))
        && let Some(map) = ctx.maps.get(name.as_str())
    {
        let rows = map.block.iter().flatten();
        let mut values = rows.filter_map(|r| r.args.first());
        let scheme = if &c[1] == "https://" { "https://" } else { "" };
        let port = c.get(4).map_or("", |m| m.as_str());
        let fits = |v: &String| {
            !v.contains(['$', '/']) && !v.is_empty() && (port.is_empty() || !v.contains(':'))
        };
        if values.all(fits) {
            let app = (scheme, port.to_string());
            let to = use_map(ctx, name.as_str(), Some(app)).unwrap_or_default();
            target = format!("{to}{}", c.get(5).map_or("", |m| m.as_str()));
        }
    }
    let target = target.as_str();
    let (scheme, rest) = match (
        target.strip_prefix("http://"),
        target.strip_prefix("https://"),
    ) {
        (Some(r), _) => ("", r),
        (_, Some(r)) => ("https://", r),
        _ => ("", target),
    };
    let socket = rest.strip_prefix("unix:");
    if target.contains('$') || rest.is_empty() || socket.is_some() && scheme == "https://" {
        ctx.warn(format!(
            "line {}: proxy_pass {target} (variables, TLS over a unix socket) not supported",
            d.line
        ));
        out.push(ind(n, &todo(d)));
        return;
    }
    let (host, uri) = match socket {
        // unix:/run/app.sock:/uri/
        Some(path) => path
            .find(':')
            .map_or((rest, ""), |i| (&rest[..i + 5], &path[i + 1..])),
        None => rest
            .find('/')
            .map_or((rest, ""), |i| (&rest[..i], &rest[i..])),
    };
    let mut sub: Vec<String> = Vec::new();
    let (ups, mf, ft) = match ctx.http_ups.get(host).cloned() {
        Some(u) => {
            // both take turns unless told otherwise
            if let Some(p) = &u.policy {
                sub.push(format!("lb_policy {p}"));
            }
            expand(ctx, host, &u, scheme)
        }
        None => (vec![format!("{scheme}{host}")], None, None),
    };
    if ups.is_empty() {
        ctx.warn(format!(
            "line {}: upstream {host} has no server that can be used",
            d.line
        ));
        out.push(ind(n, &todo(d)));
        return;
    }
    if !uri.is_empty() {
        match loc {
            Some(l) if l.regex => {
                ctx.warn(format!(
                    "line {}: URI part of proxy_pass {target} inside a regex location dropped",
                    d.line
                ));
            }
            _ => {
                // what the location matched is replaced by the path of the target
                let pre = loc.map_or("/", |l| l.path.as_str());
                if pre != uri {
                    let re = format!("^{}", regex::escape(pre));
                    let to = uri.replace('$', "$$");
                    out.push(ind(n, &format!("uri path_regexp {} {}", q(&re), q(&to))));
                }
            }
        }
    }
    for (k, v) in &inh.headers {
        let kl = k.to_ascii_lowercase();
        let drop = v.contains("$proxy_add_x_forwarded_for")
            || matches!(kl.as_str(), "x-forwarded-for" | "upgrade" | "connection")
            || (kl == "host"
                && matches!(v.as_str(), "$host" | "$http_host" | "$host:$server_port"))
            || (kl == "x-forwarded-proto" && v == "$scheme")
            || (kl == "x-forwarded-host" && matches!(v.as_str(), "$host" | "$http_host"));
        if drop {
            continue;
        }
        if v.is_empty() {
            sub.push(format!("header_up {}", q(&format!("-{k}"))));
        } else {
            sub.push(format!(
                "header_up {} {}",
                q(k),
                q(&map_vars(ctx, v, &Caps::Vars))
            ));
        }
    }
    // nginx sends the name of the app unless told otherwise. That matters to one that is
    // somewhere else and has several sites.
    let name = crate::http::strip_port(host);
    let far = socket.is_none()
        && name.contains('.')
        && name.parse::<std::net::IpAddr>().is_err()
        && !ctx.http_ups.contains_key(host);
    if far
        && scheme.is_empty()
        && !inh
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        sub.push(format!("header_up Host {}", q(host)));
    }
    sub.extend(
        inh.hide
            .iter()
            .map(|h| format!("header_down {}", q(&format!("-{h}")))),
    );
    if let Some(m) = mf {
        sub.push(format!("max_fails {m}"));
    }
    if let Some(f) = ft {
        sub.push(format!("fail_duration {f}"));
    }
    if inh.connect.is_some() || inh.read.is_some() {
        sub.push("transport http {".into());
        if let Some(c) = &inh.connect {
            sub.push(format!("\tdial_timeout {c}"));
        }
        if let Some(r) = &inh.read {
            sub.push(format!("\tresponse_header_timeout {r}"));
        }
        sub.push("}".into());
    }
    let head = format!("reverse_proxy {}", quoted(&ups));
    if sub.is_empty() {
        out.push(ind(n, &head));
    } else {
        out.push(ind(n, &format!("{head} {{")));
        out.extend(sub.iter().map(|s| ind(n + 1, s)));
        out.push(ind(n, "}"));
    }
}

fn return_line(ctx: &mut Ctx, d: &Dir) -> String {
    let a = &d.args;
    let is_code = |s: &str| s.len() == 3 && s.chars().all(|c| c.is_ascii_digit());
    match a.len() {
        1 if a[0] == "444" => "abort".into(),
        1 if is_code(&a[0]) => format!("respond {}", a[0]),
        1 => format!("redir {} 302", q(&map_vars(ctx, &a[0], &Caps::Vars))),
        2 if matches!(a[0].as_str(), "301" | "302" | "303" | "307" | "308") => {
            format!("redir {} {}", q(&map_vars(ctx, &a[1], &Caps::Vars)), a[0])
        }
        2 if is_code(&a[0]) => format!(
            "respond {} {}",
            qq(&map_vars(ctx, &a[1], &Caps::Vars)),
            a[0]
        ),
        _ => ctx.unsupported(d),
    }
}

fn emit_rewrite(ctx: &mut Ctx, d: &Dir, in_location: bool, n: usize, out: &mut Vec<String>) {
    let a = &d.args;
    if a.len() < 2 || regex::Regex::new(&a[0]).is_err() {
        out.push(ind(n, &ctx.unsupported(d)));
        return;
    }
    let (re, rep) = (&a[0], a[1].strip_suffix('?').unwrap_or(&a[1]));
    let flag = a.get(2).map(String::as_str).unwrap_or("");
    let redirect = matches!(flag, "redirect" | "permanent")
        || rep.starts_with("http://")
        || rep.starts_with("https://")
        || rep.starts_with("$scheme");
    if redirect {
        ctx.matchers += 1;
        let name = format!("rewrite{}", ctx.matchers);
        let target = map_vars(ctx, rep, &Caps::Re(name.clone()));
        let code = if flag == "permanent" { 301 } else { 302 };
        out.push(ind(n, &format!("@{name} path_regexp {}", q(re))));
        out.push(ind(n, &format!("redir @{name} {} {code}", q(&target))));
    } else {
        // all of the path is replaced, not only the part that fits
        ctx.matchers += 1;
        let name = format!("rewrite{}", ctx.matchers);
        let mut target = map_vars(ctx, rep, &Caps::Re(name.clone()));
        if rep.contains('?') && !a[1].ends_with('?') {
            target.push_str("&{query}");
        }
        // then nginx looks for a location again, and `try_files` with one file does the same
        let how = match in_location && flag != "break" {
            true => "try_files",
            false => "rewrite",
        };
        out.push(ind(n, &format!("@{name} path_regexp {}", q(re))));
        out.push(ind(n, &format!("{how} @{name} {}", q(&target))));
    }
}

fn emit_error_page(
    ctx: &mut Ctx,
    d: &Dir,
    dirs: &[Dir],
    inh: &Inh,
    n: usize,
    out: &mut Vec<String>,
) {
    let target = d.args.last().map(String::as_str).unwrap_or("");
    if target
        .split('?')
        .next()
        .is_some_and(|t| t.ends_with(".php"))
    {
        // handle_errors has files only: this would send the source of the script
        ctx.warn(format!(
            "line {}: error_page {} runs a script, which handle_errors can not do, left out",
            d.line,
            d.args.join(" ")
        ));
        out.push(ind(n, &todo(d)));
        return;
    }
    let codes = d.args[..d.args.len().saturating_sub(1)].iter();
    let codes: Vec<&str> = codes
        .map(String::as_str)
        .filter(|c| c.parse().is_ok_and(|c: u16| (400..600).contains(&c)))
        .collect();
    if codes.is_empty() {
        return out.push(ind(n, &ctx.unsupported(d)));
    }
    if d.args.iter().any(|a| a.starts_with('=')) {
        ctx.warn(format!(
            "line {}: error_page {}: the status stays the one of the error",
            d.line,
            d.args.join(" ")
        ));
    }
    out.push(ind(n, &format!("handle_errors {} {{", codes.join(" "))));
    if target.starts_with('/') {
        // the location that nginx would send it from
        let fits = |x: &Dir| {
            let path = x.args.last()?;
            let how = x.args.first().filter(|_| x.args.len() > 1);
            match how.map_or("", String::as_str) {
                "=" => (path == target).then_some(usize::MAX),
                "~" | "~*" => {
                    let fits = regex::Regex::new(path).is_ok_and(|r| r.is_match(target));
                    fits.then_some(usize::MAX - 1)
                }
                _ if path == target => Some(usize::MAX),
                _ => target.starts_with(path.as_str()).then_some(path.len()),
            }
        };
        let all = dirs.iter().filter(|x| x.name == "location");
        let at = all.filter_map(|x| Some((fits(x)?, x))).max_by_key(|x| x.0);
        let of = |name: &str| {
            let d = at?.1.block.iter().flatten().find(|y| y.name == name)?;
            d.args.first().cloned()
        };
        let mut target = target.to_string();
        let root = match (of("root"), of("alias")) {
            (None, Some(a)) => {
                let before = at.map_or("", |x| x.1.args.last().map_or("", String::as_str));
                let rest = target.strip_prefix(before).unwrap_or(&target);
                target = format!("/{}", rest.trim_start_matches('/'));
                Some(a)
            }
            (r, _) => r,
        };
        let target = &target;
        if let Some(r) = &root {
            out.push(ind(n + 1, &format!("root * {}", q(r))));
        }
        out.push(ind(
            n + 1,
            &format!("rewrite {}", q(&map_vars(ctx, target, &Caps::Vars))),
        ));
        if root.is_some() || inh.root.is_some() {
            out.push(ind(n + 1, "file_server"));
        }
    } else if target.starts_with("http://") || target.starts_with("https://") {
        out.push(ind(
            n + 1,
            &format!("redir {} 302", q(&map_vars(ctx, target, &Caps::Vars))),
        ));
    } else {
        out.push(ind(n + 1, "respond \"{status} error\""));
    }
    out.push(ind(n, "}"));
}

fn include_warn(ctx: &mut Ctx, d: &Dir) {
    let p = d.args.first().map(String::as_str).unwrap_or("");
    let cgi = ["fastcgi", "uwsgi_params", "scgi_params"];
    if p.ends_with("mime.types") || cgi.iter().any(|c| p.contains(c)) {
        ctx.ignored.insert(format!("include {p}"));
    } else {
        ctx.warn(format!(
            "line {}: include {p} not followed — convert included files separately",
            d.line
        ));
    }
}

// ───────────────────────────── stream servers ─────────────────────────────

/// `map $ssl_preread_server_name $backend { ... }`: names and where they go.
fn sni_map(ctx: &mut Ctx, d: &Dir) -> bool {
    let [from, to] = d.args.as_slice() else {
        return false;
    };
    if from != "$ssl_preread_server_name" {
        return false;
    }
    let mut all = Vec::new();
    for x in d.block.iter().flatten() {
        let Some(app) = x.args.first() else {
            continue; // `hostnames;`
        };
        if x.name.starts_with('~') {
            ctx.warn(format!(
                "line {}: a name with a pattern ({}) can not be converted, left out",
                x.line, x.name
            ));
            continue;
        }
        // `.a.com` is both
        match x.name.strip_prefix('.') {
            Some(n) => all.push((format!("{n} *.{n}"), app.clone())),
            None => all.push((x.name.clone(), app.clone())),
        }
    }
    ctx.sni.insert(to.clone(), all);
    true
}

/// The lines of a `proxy` in a stream server.
fn stream_proxy(
    ctx: &mut Ctx,
    to: &str,
    options: &[String],
    n: usize,
    udp: bool,
) -> Option<Vec<String>> {
    let (ups, policy) = match ctx.stream_ups.get(to).cloned() {
        Some(u) => (expand(ctx, to, &u, "").0, u.policy),
        None => (vec![to.to_string()], None),
    };
    if ups.is_empty()
        || ups
            .iter()
            .any(|u| u.starts_with("unix:") || u.contains('$'))
    {
        return None;
    }
    let mut inner: Vec<String> = policy.iter().map(|p| format!("lb_policy {p}")).collect();
    // nginx waits ten minutes, which also keeps a quiet tunnel open
    if udp && !options.iter().any(|o| o.starts_with("idle_timeout")) {
        inner.push("idle_timeout 10m".into());
    }
    inner.extend(options.iter().cloned());
    if inner.is_empty() {
        return Some(vec![ind(n, &format!("proxy {}", quoted(&ups)))]);
    }
    let mut out = vec![ind(n, &format!("proxy {} {{", quoted(&ups)))];
    out.extend(inner.iter().map(|l| ind(n + 1, l)));
    out.push(ind(n, "}"));
    Some(out)
}

fn stream_server(ctx: &mut Ctx, dirs: &[Dir]) -> Vec<String> {
    ctx.servers_seen += 1;
    let (mut tcp, mut udp) = (Vec::new(), Vec::new());
    for d in dirs.iter().filter(|d| d.name == "listen") {
        let Some(l) = parse_listen(ctx, d) else {
            continue;
        };
        let (kind, to) = match d.args.iter().any(|a| a == "udp") {
            true => ("udp", &mut udp),
            false => ("tcp", &mut tcp),
        };
        let ip = l.ip.as_deref().unwrap_or("");
        push_unique(to, format!("{kind}/{ip}:{}", l.port));
    }
    if tcp.is_empty() && udp.is_empty() {
        ctx.warn("stream server without a port skipped");
        return Vec::new();
    }
    let both = [(tcp, false), (udp, true)];
    let all = both.into_iter().filter(|(a, _)| !a.is_empty());
    all.filter_map(|(addrs, udp)| stream_site(ctx, dirs, &addrs, udp))
        .collect()
}

fn stream_site(ctx: &mut Ctx, dirs: &[Dir], addrs: &[String], udp: bool) -> Option<String> {
    let first = |n: &str| {
        let d = dirs.iter().find(|d| d.name == n)?;
        d.args.first().cloned()
    };
    let mut options = Vec::new();
    if let Some(t) = first("proxy_connect_timeout") {
        options.push(format!("dial_timeout {}", dur(&t)));
    }
    match udp {
        true => {
            if let Some(t) = first("proxy_timeout") {
                options.push(format!("idle_timeout {}", dur(&t)));
            }
            if let Some(n) = first("proxy_responses").filter(|n| n != "0") {
                options.push(format!("responses {n}"));
            }
        }
        false if first("proxy_protocol").as_deref() == Some("on") => {
            options.push("proxy_protocol v1".into());
        }
        false => {}
    }
    let mut body = Vec::new();
    let mut to_app = false;
    for d in dirs {
        let a = d.args.first().map(String::as_str).unwrap_or("");
        match d.name.as_str() {
            "listen" | "ssl_preread" | "proxy_connect_timeout" => {}
            // the site for UDP has it, if there is one
            "proxy_responses" => {}
            "proxy_timeout" if udp || dirs.iter().any(|d| d.args.iter().any(|a| a == "udp")) => {}
            "proxy_protocol" if !udp || a == "off" => {}
            "allow" | "deny" if a != "unix:" => {
                body.push(ind(1, &format!("{} {}", d.name, q(a))));
            }
            "proxy_pass" => {
                // with a variable the name decides
                let names = ctx.sni.get(a).cloned().filter(|_| !udp);
                let mut lines = Vec::new();
                for (name, app) in names.clone().unwrap_or(vec![("default".into(), a.into())]) {
                    let rest = name == "default";
                    match stream_proxy(ctx, &app, &options, if rest { 1 } else { 2 }, udp) {
                        Some(l) if rest => lines.extend(l),
                        Some(l) => {
                            lines.push(ind(1, &format!("sni {name} {{")));
                            lines.extend(l);
                            lines.push(ind(1, "}"));
                        }
                        None if names.is_some() => ctx.warn(format!(
                            "line {}: {name} goes to {app}, which nginr can not reach, left out",
                            d.line
                        )),
                        None => lines.push(ind(1, &ctx.unsupported(d))),
                    }
                }
                to_app |= lines.iter().any(|l| l.trim_start().starts_with("proxy "));
                body.extend(lines);
            }
            other if IGNORED.contains(&other) => {
                ctx.ignored.insert(other.to_string());
            }
            _ => body.push(ind(1, &ctx.unsupported(d))),
        }
    }
    if !to_app {
        ctx.warn(format!(
            "stream server {}: nothing to pass connections to, so it is left out",
            addrs.join(", ")
        ));
        return None;
    }
    Some(site(&addrs.join(", "), &body))
}

// ───────────────────────────── mail servers ─────────────────────────────

/// All servers of `mail { ... }`. Those with the same name and login service are one site.
fn mail_servers(ctx: &mut Ctx, block: &[Dir]) -> Vec<String> {
    let mut all: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let servers = block.iter().filter(|d| d.name == "server");
    for s in servers {
        ctx.servers_seen += 1;
        let own = s.block.as_deref().unwrap_or(&[]);
        let find = |n: &str| {
            let d = own.iter().find(|d| d.name == n);
            d.or_else(|| block.iter().find(|d| d.name == n))
        };
        let first = |n: &str| find(n).and_then(|d| d.args.first().cloned());
        let Some(auth) = first("auth_http") else {
            ctx.warn(format!(
                "line {}: mail server without auth_http skipped",
                s.line
            ));
            continue;
        };
        let name = first("server_name").unwrap_or_else(|| {
            ctx.warn(format!(
                "line {}: this mail server has no server_name. Put the name people use in place of mail.example.com",
                s.line
            ));
            "mail.example.com".into()
        });
        if first("ssl_verify_client").is_some_and(|v| v != "off") {
            ctx.warn(format!(
                "line {}: mail server skipped, it asks for a certificate of the client, which nginr can not do for mail",
                s.line
            ));
            continue;
        }
        // by the address they are at
        let mut places: Vec<(Option<std::net::IpAddr>, Vec<String>)> = Vec::new();
        for d in own.iter().filter(|d| d.name == "listen") {
            let Some(l) = parse_listen(ctx, d) else {
                continue;
            };
            let ip = l.ip.as_ref().map(|i| i.trim_matches(['[', ']']).parse());
            let Ok(ip) = ip.transpose() else {
                ctx.warn(format!(
                    "line {}: a mail site needs an IP address to listen on, left out",
                    d.line
                ));
                continue;
            };
            let proto = first("protocol").unwrap_or_else(|| {
                match l.port.as_str() {
                    "143" | "993" => "imap",
                    "110" | "995" => "pop3",
                    _ => "smtp",
                }
                .into()
            });
            if l.port == "25" {
                ctx.warn(format!(
                    "line {}: port 25 is left out. nginr passes on people who log in, and other mail servers do not. Use tcp/:25 with proxy_protocol for them",
                    d.line
                ));
                continue;
            }
            let tls = l.ssl || first("ssl").as_deref() == Some("on");
            if !tls && !matches!(first("starttls").as_deref(), Some("on" | "only")) {
                ctx.warn(format!(
                    "line {}: nginr takes no password without encryption, so clients on port {} have to use STARTTLS",
                    d.line, l.port
                ));
            }
            let s = if tls { "s" } else { "" };
            let on = format!("{proto}{s}:{}", l.port);
            match places.iter_mut().find(|(i, _)| *i == ip) {
                // IPv6 can have a line of its own
                Some((_, all)) => push_unique(all, on),
                None => places.push((ip, vec![on])),
            }
        }
        if places.is_empty() {
            continue;
        }
        let url = match auth.contains("://") {
            true => auth,
            false => format!("http://{auth}"),
        };
        let heads = |b: &[Dir]| -> Vec<String> {
            let h = b.iter().filter(|d| d.name == "auth_http_header");
            h.map(|d| ind(2, &format!("header {}", quoted(&d.args))))
                .collect()
        };
        let mut headers = heads(own);
        if headers.is_empty() {
            headers = heads(block);
        }
        let mut body = match headers.is_empty() {
            true => vec![ind(1, &format!("auth {}", q(&url)))],
            false => {
                let mut v = vec![ind(1, &format!("auth {} {{", q(&url)))];
                v.append(&mut headers);
                v.push(ind(1, "}"));
                v
            }
        };
        if let (Some(c), Some(k)) = (first("ssl_certificate"), first("ssl_certificate_key")) {
            body.push(ind(1, &format!("tls {} {}", q(&c), q(&k))));
        }
        for d in own.iter().chain(block) {
            match d.name.as_str() {
                "server" | "listen" | "protocol" | "server_name" | "auth_http"
                | "auth_http_header" | "ssl" | "starttls" | "ssl_certificate"
                | "ssl_certificate_key" => {}
                "proxy_protocol" if d.args.first().is_some_and(|a| a == "on") => ctx.warn(format!(
                    "line {}: proxy_protocol belongs below `imap`, `pop3` and `smtp`, not to servers that auth names",
                    d.line
                )),
                n if n.starts_with("ssl_")
                    || n.starts_with("imap_")
                    || n.starts_with("pop3_")
                    || n.starts_with("smtp_")
                    || n.starts_with("proxy_")
                    || n.starts_with("auth_http")
                    || matches!(n, "xclient" | "timeout" | "resolver" | "resolver_timeout" | "max_errors")
                    || IGNORED.contains(&n) =>
                {
                    ctx.ignored.insert(n.to_string());
                }
                _ => other_directive(ctx, d, "mail"),
            }
        }
        for (ip, listens) in places {
            let mut body = body.clone();
            if let Some(ip) = ip {
                body.push(ind(1, &format!("bind {ip}")));
            }
            match all.iter_mut().find(|(n, _, b)| *n == name && *b == body) {
                Some((_, l, _)) => listens.into_iter().for_each(|x| push_unique(l, x)),
                None => all.push((name.clone(), listens, body)),
            }
        }
    }
    all.into_iter()
        .map(|(name, listens, mut body)| {
            body.push(ind(1, &format!("listen {}", listens.join(" "))));
            site(&format!("mail/{name}"), &body)
        })
        .collect()
}

// ───────────────────────────── driver ─────────────────────────────

fn other_directive(ctx: &mut Ctx, d: &Dir, scope: &str) {
    match d.name.as_str() {
        "include" => include_warn(ctx, d),
        n if IGNORED.contains(&n) => {
            ctx.ignored.insert(n.to_string());
        }
        // for WebSocket, which needs nothing here
        "map" if d.args.first().is_some_and(|a| a == "$http_upgrade") => {}
        "map" if scope != "stream" && d.args.len() == 2 => {}
        _ => ctx.warn(format!(
            "line {}: {scope}-level directive `{}` not converted",
            d.line, d.name
        )),
    }
}

pub fn convert(src: &str) -> Result<Converted, String> {
    convert_in(src, None)
}

/// How deep files may include each other.
const DEEP: usize = 10;

/// Put the files that `include` names in its place. What can not be read stays an `include`
/// and gets a warning.
fn follow(
    dirs: Vec<Dir>,
    base: &Path,
    depth: usize,
    empty: &mut Vec<String>,
) -> Result<Vec<Dir>, String> {
    let mut out = Vec::new();
    for mut d in dirs {
        if let Some(b) = d.block.take() {
            d.block = Some(follow(b, base, depth, empty)?);
        }
        let name = d.args.first().map(String::as_str).unwrap_or("");
        let skip = name.ends_with("mime.types") || name.contains("fastcgi");
        if d.name != "include" || d.block.is_some() || skip || depth == DEEP {
            out.push(d);
            continue;
        }
        let files = crate::config::parser::glob_paths(&base.join(name));
        if files.is_empty() && !name.contains('*') {
            out.push(d);
            continue;
        }
        if files.is_empty() {
            empty.push(format!(
                "line {}: no file fits `include {name}`, so nothing of it is in here",
                d.line
            ));
        }
        for f in files {
            let at = |e: String| format!("{}: {e}", f.display());
            let src = std::fs::read_to_string(&f).map_err(|e| at(e.to_string()))?;
            let inner = tokenize(&src).and_then(|t| parse(&t, &mut 0, false));
            out.extend(follow(inner.map_err(at)?, base, depth + 1, empty)?);
        }
    }
    Ok(out)
}

/// Convert a configuration. Files it includes are looked for in `base`, the folder of the main
/// file.
pub fn convert_in(src: &str, base: Option<&Path>) -> Result<Converted, String> {
    let toks = tokenize(src)?;
    let mut dirs = parse(&toks, &mut 0, false)?;
    let mut empty = Vec::new();
    if let Some(base) = base {
        dirs = follow(dirs, base, 0, &mut empty)?;
    }
    let mut ctx = Ctx::default();
    for w in empty {
        ctx.warn(w);
    }
    // Pass 1: upstreams and rate-limit zones (may be declared after their use).
    for d in &dirs {
        match (d.name.as_str(), &d.block) {
            ("upstream", Some(_)) => collect_upstream(&mut ctx, d, false),
            ("limit_req_zone", None) => collect_zone(&mut ctx, d),
            ("map", Some(_)) => collect_map(&mut ctx, d),
            ("http", Some(b)) => {
                for x in b {
                    match x.name.as_str() {
                        "upstream" => collect_upstream(&mut ctx, x, false),
                        "limit_req_zone" => collect_zone(&mut ctx, x),
                        "map" => collect_map(&mut ctx, x),
                        _ => {}
                    }
                }
            }
            ("stream", Some(b)) => {
                for x in b {
                    match x.name.as_str() {
                        "upstream" => collect_upstream(&mut ctx, x, true),
                        "map" if !sni_map(&mut ctx, x) => other_directive(&mut ctx, x, "stream"),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    drop_maps(&mut ctx);
    let mut n = 0;
    for d in &dirs {
        let all: Vec<&Dir> = match d.name.as_str() {
            "server" => vec![d],
            "http" => (d.block.iter().flatten())
                .filter(|x| x.name == "server")
                .collect(),
            _ => vec![],
        };
        for s in all {
            let own = s.block.as_deref().unwrap_or(&[]);
            collect_ports(&mut ctx.ports, n, own);
            let on = |d: &Dir| {
                d.name == "listen" && d.args.iter().any(|a| a == "ssl" || a.ends_with("443"))
                    || d.name == "ssl" && d.args.first().is_some_and(|a| a == "on")
            };
            if own.iter().any(on) {
                let names = own.iter().filter(|d| d.name == "server_name");
                let names: Vec<_> = names.flat_map(|d| &d.args).filter(|n| *n != "_").collect();
                if names.is_empty() {
                    ctx.tls_names.insert(String::new());
                }
                for n in names {
                    match n.strip_prefix('.') {
                        Some(r) => ctx.tls_names.extend([r.to_string(), format!("*.{r}")]),
                        None => ctx.tls_names.extend([n.clone()]),
                    }
                }
            }
            n += 1;
        }
    }
    // Pass 2: sites, in source order.
    let mut sites = Vec::new();
    for d in &dirs {
        let block = d.block.as_deref().unwrap_or(&[]);
        match d.name.as_str() {
            "server" => sites.extend(http_server(&mut ctx, block, &[])),
            "http" => {
                let inherited: Vec<Dir> = block
                    .iter()
                    .filter(|x| INHERITED.contains(&x.name.as_str()))
                    .cloned()
                    .collect();
                for x in block {
                    match x.name.as_str() {
                        "server" => sites.extend(http_server(
                            &mut ctx,
                            x.block.as_deref().unwrap_or(&[]),
                            &inherited,
                        )),
                        "upstream" | "limit_req_zone" => {}
                        "set_real_ip_from" => ctx.trust(x.args.first().map_or("", String::as_str)),
                        n if INHERITED.contains(&n) => {}
                        _ => other_directive(&mut ctx, x, "http"),
                    }
                }
            }
            "stream" => {
                for x in block {
                    match x.name.as_str() {
                        "server" => {
                            sites.extend(stream_server(&mut ctx, x.block.as_deref().unwrap_or(&[])))
                        }
                        "upstream" | "map" => {}
                        _ => other_directive(&mut ctx, x, "stream"),
                    }
                }
            }
            "mail" => sites.extend(mail_servers(&mut ctx, block)),
            "upstream" | "limit_req_zone" => {}
            "set_real_ip_from" => ctx.trust(d.args.first().map_or("", String::as_str)),
            _ => other_directive(&mut ctx, d, "main"),
        }
    }
    if ctx.servers_seen == 0 {
        return Err("no server blocks found (expected http { server { ... } }, stream { ... } or bare server blocks)".into());
    }
    if !ctx.ignored.is_empty() {
        let list = ctx.ignored.iter().cloned().collect::<Vec<_>>().join(", ");
        ctx.warn(format!("ignored directives with no Nginrfile equivalent (handled automatically or not applicable): {list}"));
    }
    let mut global = Vec::new();
    if !ctx.trusted.is_empty() {
        global.push(format!("\ttrusted_proxies {}", ctx.trusted.join(" ")));
    }
    if ctx.h2c {
        global.push("\tservers {\n\t\tprotocols h1 h2 h2c\n\t}".to_string());
    }
    if !global.is_empty() {
        sites.insert(0, format!("{{\n{}\n}}", global.join("\n")));
    }
    let mut s = String::from(HEADER);
    s.push('\n');
    for w in &ctx.warnings {
        s.push_str(&format!("# WARNING: {}\n", w.replace('\n', " ")));
    }
    s.push('\n');
    s.push_str(&sites.join("\n\n"));
    if !sites.is_empty() {
        s.push('\n');
    }
    Ok(Converted {
        nginrfile: s,
        warnings: ctx.warnings,
    })
}

/// The users of a file made by `htpasswd`. None if one of them would not get in.
fn password_file(path: &str) -> Option<Vec<(String, String)>> {
    if !path.starts_with('/') {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let lines = text.lines().map(str::trim);
    let users = lines.filter(|l| !l.is_empty() && !l.starts_with('#'));
    let users: Option<Vec<_>> = users
        .map(|l| {
            // a remark can follow the hash
            let mut parts = l.split(':');
            let (user, hash) = (parts.next()?, parts.next()?);
            let good = !user.is_empty() && crate::http::handlers::htpasswd::known(hash);
            good.then(|| (user.to_string(), hash.to_string()))
        })
        .collect();
    users.filter(|u| !u.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conv(src: &str) -> Converted {
        convert(src).unwrap_or_else(|e| panic!("convert failed: {e}"))
    }

    #[test]
    fn simple_proxy_server() {
        let c = conv(
            "http { server { listen 80; server_name example.com;
               location / { proxy_pass http://127.0.0.1:3000;
                 proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr;
                 proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
                 proxy_set_header X-Forwarded-Proto $scheme; } } }",
        );
        let o = &c.nginrfile;
        assert!(o.starts_with(HEADER), "{o}");
        assert!(o.contains("http://example.com {\n\tlocation / {\n\t\treverse_proxy 127.0.0.1:3000 {\n\t\t\theader_up X-Real-IP {remote_host}\n\t\t}\n\t}\n}"), "{o}");
        assert!(!o.contains("Host $") && !o.contains("X-Forwarded"), "{o}");
    }

    #[test]
    fn users_come_along() {
        crate::init_crypto();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("users");
        let src = format!(
            "server {{ listen 8080; auth_basic \"/Staff only\"; auth_basic_user_file {}; location / {{ proxy_pass http://b; }} }}",
            file.display()
        );
        let good = "# staff\nbob:$apr1$x$UKuMBND8xlxT5G/AErCfs.\nal:$2y$05$abc:a remark\n";
        std::fs::write(&file, good).unwrap();
        let o = conv(&src).nginrfile;
        let want = "basic_auth * \"Staff only\" {\n\t\tbob $apr1$x$UKuMBND8xlxT5G/AErCfs.\n\t\tal $2y$05$abc\n\t}";
        assert!(o.contains(want), "{o}");
        crate::config::build::load_str(&o, "test").unwrap();
        // one that can not get in is said, and nobody is let in
        std::fs::write(&file, format!("{good}eve:plain\n")).unwrap();
        let c = conv(&src);
        assert!(!c.nginrfile.contains("bob") && c.nginrfile.contains("deny all"));
        assert!(c.warnings.iter().any(|w| w.contains("users")));
    }

    #[test]
    fn upstream_weights_least_conn_timeouts() {
        let c = conv(
            "upstream backend { least_conn; keepalive 16;
               server 10.0.0.1:8080 weight=3 max_fails=3 fail_timeout=30s;
               server 10.0.0.2:8080; server 10.0.0.3:8080 down; }
             server { listen 8080; location /api/ { proxy_pass http://backend;
               proxy_connect_timeout 5; proxy_read_timeout 60s; proxy_hide_header X-Powered-By; } }",
        );
        let o = &c.nginrfile;
        assert!(o.contains(":8080 {\n\tlocation /api/ {\n\t\treverse_proxy 10.0.0.1:8080 weight=3 10.0.0.2:8080 {\n"), "{o}");
        for l in [
            "\t\t\tlb_policy least_conn",
            "\t\t\theader_down -X-Powered-By",
            "\t\t\tmax_fails 3",
            "\t\t\tfail_duration 30s",
            "\t\t\ttransport http {",
            "\t\t\t\tdial_timeout 5s",
            "\t\t\t\tresponse_header_timeout 60s",
        ] {
            assert!(o.contains(l), "missing {l:?} in\n{o}");
        }
        assert!(!o.contains("10.0.0.3"), "{o}");
    }

    #[test]
    fn hash_policies() {
        let c = conv("upstream a { hash $request_uri consistent; server x:1; } upstream b { hash $request_uri; server y:1; }
                      upstream h { ip_hash; server z:1; }
                      server { location /a { proxy_pass http://a; } location /b { proxy_pass https://b; } location /h { proxy_pass http://h; } }");
        assert!(
            c.nginrfile.contains("lb_policy ketama {orig_uri}"),
            "{}",
            c.nginrfile
        );
        assert!(
            c.nginrfile
                .contains("reverse_proxy https://y:1 {\n\t\t\tlb_policy uri_hash"),
            "{}",
            c.nginrfile
        );
        assert!(c.nginrfile.contains("lb_policy ip_hash"));
        for (of, to) in [
            ("least_time header", "smart"),
            ("random two least_time=last_byte", "smart"),
            ("random two", "p2c"),
        ] {
            let src = format!(
                "http {{ upstream u {{ {of}; server a:1; server b:1; }} server {{ listen 80; location / {{ proxy_pass http://u; }} }} }}"
            );
            let c = convert(&src);
            let out = c.unwrap().nginrfile;
            assert!(out.contains(&format!("lb_policy {to}")), "{out}");
        }
    }

    #[test]
    fn ssl_server_and_dropped_redirect_server() {
        let c = conv(
            "http { gzip on;
               server { listen 80; listen [::]:80; server_name example.com www.example.com; return 301 https://$host$request_uri; }
               server { listen 443 ssl http2; listen [::]:443 ssl; server_name example.com www.example.com;
                 ssl_certificate /etc/ssl/a.pem; ssl_certificate_key /etc/ssl/a.key; ssl_protocols TLSv1.2 TLSv1.3;
                 root /var/www/html; index index.html; client_max_body_size 10m;
                 add_header X-Frame-Options DENY always; } }",
        );
        let o = &c.nginrfile;
        assert!(o.contains("example.com, www.example.com {\n"), "{o}");
        for l in [
            "\ttls /etc/ssl/a.pem /etc/ssl/a.key",
            "\troot * /var/www/html",
            "\tencode gzip zstd",
            "\trequest_body 10MB",
            "\theader X-Frame-Options DENY\n",
            "\tfile_server\n}",
        ] {
            assert!(o.contains(l), "missing {l:?} in\n{o}");
        }
        assert!(!o.contains("http://") && !o.contains("\tredir"), "{o}");
        assert!(
            c.warnings
                .iter()
                .any(|w| w.contains("only redirected to HTTPS"))
        );
        assert!(c.warnings.iter().any(|w| w.contains("ssl_protocols")));
        assert!(
            o.contains("# WARNING: dropped HTTP server `example.com www.example.com`"),
            "{o}"
        );
    }

    #[test]
    fn certbot_redirect_pattern_dropped() {
        let c = conv(
            "server { if ($host = example.com) { return 301 https://$host$request_uri; }
                        listen 80; server_name example.com; return 404; }
             server { listen 443 ssl; server_name example.com; root /a; }",
        );
        assert!(c.warnings.iter().any(|w| w.contains("only redirected")));
        assert!(!c.nginrfile.contains("http://"));
    }

    #[test]
    fn location_modifiers_and_nesting() {
        let c = conv(
            r#"server { listen 8080; root /srv;
                 location = /exact { return 200 "x y"; }
                 location ^~ /static/ { expires 1d; }
                 location ~* \.(png|jpg)$ { add_header Cache-Control "max-age=86400"; }
                 location ~ ^/u/(\d+)$ { return 302 /user?id=$1; }
                 location /api { location /api/v2 { proxy_pass http://127.0.0.1:9000; } } }"#,
        );
        let o = &c.nginrfile;
        for l in [
            ":8080 {\n\troot * /srv\n",
            "\tlocation = /exact {\n\t\trespond \"x y\" 200\n\t}",
            "\tlocation ^~ /static/ {\n\t\theader Cache-Control \"max-age=86400\"\n\t\tfile_server\n\t}",
            "\tlocation ~* \\.(png|jpg)$ {\n\t\theader Cache-Control max-age=86400\n\t\tfile_server\n\t}",
            "\tlocation ~ ^/u/(\\d+)$ {\n\t\tredir /user?id={vars.1} 302\n\t}",
            "\tlocation /api {\n\t\tlocation /api/v2 {\n\t\t\treverse_proxy 127.0.0.1:9000\n\t\t}\n\t\tfile_server\n\t}",
        ] {
            assert!(o.contains(l), "missing {l:?} in\n{o}");
        }
        assert!(
            o.ends_with("\tfile_server\n}\n"),
            "no catch-all location => site file_server\n{o}"
        );
    }

    #[test]
    fn stream_block() {
        let c = conv("stream { upstream pg { least_conn; server 10.0.0.1:5432; server 10.0.0.2:5432; }
                      server { listen 5432; proxy_pass pg; } server { listen 53 udp; proxy_pass 8.8.8.8:53; } }");
        let o = &c.nginrfile;
        assert!(o.contains("tcp/:5432 {\n\tproxy 10.0.0.1:5432 10.0.0.2:5432 {\n\t\tlb_policy least_conn\n\t}\n}"), "{o}");
        assert!(o.contains("udp/:53 {\n\tproxy 8.8.8.8:53 {"), "{o}");
    }

    #[test]
    fn mail_servers_become_one_site() {
        let c = conv(
            "mail { server_name mail.a.com; auth_http localhost:9000/auth; auth_http_header X-Key k; imap_capabilities IDLE;
               ssl_certificate /c.pem; ssl_certificate_key /k.pem;
               server { listen 993 ssl; listen [::]:993 ssl; protocol imap; }
               server { listen 143; protocol imap; starttls on; }
               server { listen 465 ssl; xclient off; }
               server { listen 25; protocol smtp; smtp_auth none; } }",
        );
        let want = "mail/mail.a.com {\n\tauth http://localhost:9000/auth {\n\t\theader X-Key k\n\t}\n\ttls /c.pem /k.pem\n\tlisten imaps:993 imap:143 smtps:465\n}";
        assert!(c.nginrfile.contains(want), "{}", c.nginrfile);
        assert_eq!(c.nginrfile.matches("mail/").count(), 1);
        assert!(c.warnings.iter().any(|w| w.contains("port 25 is left out")));
    }

    #[test]
    fn streams_by_name_and_udp() {
        let c = conv(
            "stream {
               map $ssl_preread_server_name $to { hostnames; a.com one; .b.com 10.0.0.2:443; ~x$ one; default 10.0.0.3:443; }
               upstream one { hash $remote_addr; server 10.0.0.1:443; }
               server { listen 443; ssl_preread on; proxy_pass $to; proxy_protocol on; proxy_connect_timeout 2s; }
               server { listen 53 udp; listen 53; proxy_pass 1.1.1.1:53; proxy_responses 1; proxy_timeout 20s; allow 10.0.0.0/8; deny all; }
               server { listen 51820 udp; proxy_pass 10.0.0.4:51820; } }",
        );
        let o = &c.nginrfile;
        for want in [
            "\tsni a.com {\n\t\tproxy 10.0.0.1:443 {\n",
            "\tsni b.com *.b.com {\n\t\tproxy 10.0.0.2:443 {\n\t\t\tdial_timeout 2s\n\t\t\tproxy_protocol v1\n",
            "\n\tproxy 10.0.0.3:443 {\n",
            "tcp/:53 {\n\tproxy 1.1.1.1:53\n\tallow 10.0.0.0/8\n\tdeny all\n}",
            "udp/:53 {\n\tproxy 1.1.1.1:53 {\n\t\tidle_timeout 20s\n\t\tresponses 1\n",
            "udp/:51820 {\n\tproxy 10.0.0.4:51820 {\n\t\tidle_timeout 10m\n",
        ] {
            assert!(o.contains(want), "{want}\n{o}");
        }
        assert!(c.warnings.iter().any(|w| w.contains("~x$")), "{o}");
        crate::config::build::load_str(o, "t").unwrap();
    }

    #[test]
    fn scripts_apps_and_plain_h2() {
        let c = conv(
            "server { listen 80; root /app; index index.php; error_page 404 /index.php;
                       location / { try_files $uri $uri/ /index.php?$query_string; }
                       location ~ \\.php$ { fastcgi_pass unix:/run/fpm.sock; } }",
        );
        assert!(!c.nginrfile.contains("handle_errors {"), "{}", c.nginrfile);
        assert!(c.warnings.iter().any(|w| w.contains("runs a script")));
        let c = conv(
            "http { http2 on; server { listen 81; root /app; location / { try_files $uri @app; }
                       location @app { proxy_set_header X-A b; proxy_pass http://127.0.0.1:3000; } } }",
        );
        let o = &c.nginrfile;
        assert!(o.contains("\t\tprotocols h1 h2 h2c\n"), "{o}");
        assert!(
            o.contains(
                "\tlocation / {\n\t\troute {\n\t\t\tfile_server {\n\t\t\t\tpass_thru dirs\n\t\t\t}\n\t\t\thandle {\n\t\t\t\treverse_proxy 127.0.0.1:3000 {"
            ),
            "{o}"
        );
        assert!(!o.contains("@app"), "{o}");
        // the fallback is a block of its own, below the server
        let o = conv(
            "server { listen 81; root /app; proxy_set_header X-Scope server;
               location /a { proxy_set_header X-Scope a; try_files $uri $uri/ @app; }
               location @app { proxy_pass http://127.0.0.1:3000; deny all; } }",
        )
        .nginrfile;
        assert!(o.contains("\tpass_thru\n"), "{o}");
        assert!(
            o.contains("X-Scope server") && !o.contains("X-Scope a"),
            "{o}"
        );
        assert!(
            crate::config::parser::parse_str(&o, "t", std::path::Path::new(".")).is_ok(),
            "{o}"
        );
        // a server that is marked as down gets no scripts either
        let o = conv(
            "http { upstream php { server old:9000 down; server live:9000; }
               server { listen 81; root /app; location ~ \\.php$ { fastcgi_pass php; } } }",
        )
        .nginrfile;
        assert!(o.contains("php_fastcgi live:9000"), "{o}");
    }

    #[test]
    fn who_answers_to_other_names() {
        let c = conv(
            r"server { listen 81; server_name a.test; return 200 a; }
              server { listen 81 default_server; server_name b.test; return 200 b; }
              server { listen 81; server_name ~^r\d+$; return 200 r; }
              server { listen 82; server_name ~^r\d+$; return 200 only; }",
        );
        let o = &c.nginrfile;
        assert!(o.contains("http://b.test:81, http://:81 {"), "{o}");
        assert!(o.contains("http://a.test:81 {"), "{o}");
        assert!(!o.contains("\"r\""), "{o}");
        assert!(o.contains(":82 {"), "{o}");
    }

    #[test]
    fn expires_next_to_cache_control() {
        let c = conv("server { listen 81; expires 1y; add_header Cache-Control public; }");
        let o = &c.nginrfile;
        assert!(
            o.contains("header +Cache-Control \"max-age=31536000\""),
            "{o}"
        );
        assert!(o.contains("header +Cache-Control public"), "{o}");
    }

    #[test]
    fn what_a_review_found() {
        // each rewrite sees what the one before it made
        let c = conv("server { listen 80; rewrite ^/a$ /b; rewrite ^/b$ /c; }");
        assert!(
            c.nginrfile.contains("try_files @rewrite1 /b"),
            "{}",
            c.nginrfile
        );
        assert!(
            c.nginrfile.contains("try_files @rewrite2 /c"),
            "{}",
            c.nginrfile
        );
        // rules that keep people out are not lost on the way
        let src = "server { listen 80; root /srv; location ~ ^/private/(?!public) { deny all; } }";
        let c = conv(src);
        assert!(c.nginrfile.contains("(?!public)"), "{}", c.nginrfile);
        assert!(crate::config::build::load_str(&c.nginrfile, "t").is_err());
        let c =
            conv(r"server { listen 80; root /srv; location ~ /\.(?!well-known) { deny all; } }");
        assert!(!c.nginrfile.contains("\tlocation ~"), "{}", c.nginrfile);
        // only the location that asks for more gets more
        let c = conv(
            "server { listen 80; client_max_body_size 1m;
             location /upload { client_max_body_size 50m; proxy_pass http://127.0.0.1:1; }
             location /api { proxy_pass http://127.0.0.1:1; } }",
        );
        let o = &c.nginrfile;
        assert_eq!(o.matches("request_body 50MB").count(), 2, "{o}");
        let api = o.split("location /api {").nth(1).unwrap();
        assert!(api.trim_start().starts_with("request_body 1MB"), "{o}");
    }

    #[test]
    fn rewrites() {
        let c = conv("server { listen 80; rewrite ^/old/(.*)$ /new/$1 permanent;
                       rewrite ^/a/(.*)$ /b/$1 last; rewrite ^/x$ https://other.example/ redirect; }");
        let o = &c.nginrfile;
        assert!(
            o.contains(
                "\t@rewrite1 path_regexp ^/old/(.*)$\n\tredir @rewrite1 /new/{re.rewrite1.1} 301\n"
            ),
            "{o}"
        );
        assert!(
            o.contains(
                "\t@rewrite2 path_regexp ^/a/(.*)$\n\trewrite @rewrite2 /b/{re.rewrite2.1}\n"
            ),
            "{o}"
        );
        assert!(
            o.contains("\tredir @rewrite3 https://other.example/ 302"),
            "{o}"
        );
    }

    #[test]
    fn try_files_and_index() {
        let c = conv(
            "server { listen 80; server_name _; root /app; index index.php index.html;
                       location / { try_files $uri $uri/ /index.html; }
                       location /php { try_files $uri =404 /index.php$is_args$args; } }",
        );
        let o = &c.nginrfile;
        assert!(o.contains(":80 {\n"), "{o}");
        assert!(
            o.contains("\t\ttry_files {path} {path}/ /index.html\n\t}"),
            "{o}"
        );
        assert!(
            o.contains("try_files {path} =404 /index.php?{query}"),
            "{o}"
        );
        assert!(
            o.contains("\tfile_server {"),
            "try_files only picks the file, something has to send it\n{o}"
        );
        let c = conv("server { root /app; index index.php; autoindex on; }");
        assert!(
            c.nginrfile
                .contains("\tfile_server browse {\n\t\tindex index.php\n\t}"),
            "{}",
            c.nginrfile
        );
    }

    #[test]
    fn php_becomes_one_directive() {
        let c = conv(
            "server { listen 80; server_name a.test; root /app; index index.php index.html;
               location / { try_files $uri $uri/ /index.php?$args; }
               location ~ /\\.ht { deny all; }
               location ~ \\.php$ { include fastcgi_params; fastcgi_pass unix:/run/php.sock; } }",
        );
        let o = &c.nginrfile;
        assert!(
            o.contains(
                "\n\tphp_fastcgi unix:/run/php.sock {\n\t\tpath_info off\n\t}\n\tfile_server\n"
            ),
            "{o}"
        );
        assert!(
            !o.contains("try_files") && o.contains("location ~ /\\.ht"),
            "{o}"
        );
        // a rule inside the PHP location must not get lost
        let c =
            conv("server { root /app; location ~ \\.php$ { deny 1.2.3.4; fastcgi_pass p:9000; } }");
        assert!(c.nginrfile.contains("\t\tdeny 1.2.3.4"), "{}", c.nginrfile);
    }

    #[test]
    fn files_that_are_included() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sites")).unwrap();
        let a = "server { listen 80; server_name a.test; include snip; }";
        std::fs::write(dir.path().join("sites/a.conf"), a).unwrap();
        std::fs::write(dir.path().join("snip"), "return 204;").unwrap();
        let main = "http { include mime.types; include sites/*.conf; include none; }";
        let c = convert_in(main, Some(dir.path())).unwrap();
        assert!(c.nginrfile.contains("http://a.test {\n\trespond 204\n}"));
        assert!(c.warnings.iter().any(|w| w.contains("include none")));
    }

    /// What can not be converted must not leave a door open that nginx kept shut.
    #[test]
    fn nothing_is_open_that_was_closed() {
        let c = conv(
            "server { root /a; location /a { internal; } location /b { auth_request /x; }
               location /c { auth_basic x; auth_basic_user_file f; }
               location ~ /(?!x) { proxy_pass http://a; } client_max_body_size 1m;
               location /up { client_max_body_size 50m; } }",
        );
        let o = &c.nginrfile;
        assert_eq!(o.matches("\t\tdeny all\n").count(), 2, "{o}");
        assert!(
            o.contains("location /a {\n\t\trespond \"not found\" 404\n\t}"),
            "{o}"
        );
        assert!(o.contains("# TODO nginx: location ~"), "{o}");
        assert!(!o.contains("\n\trequest_body 1MB"), "{o}");
        crate::config::build::load_str(o, "t").unwrap();
    }

    /// Each of these once let somebody in, or lost a site.
    #[test]
    fn what_another_review_found() {
        let has = |src: &str, want: &[&str]| {
            let c = conv(src);
            for w in want {
                assert!(c.nginrfile.contains(w), "no {w:?} in\n{}", c.nginrfile);
            }
            let r = crate::config::build::load_str(&c.nginrfile, "t");
            assert!(r.is_ok(), "{:?}\n{}", r.err(), c.nginrfile);
            c.nginrfile
        };
        // another name is another site
        has(
            "http { server { listen 80; server_name old.com; return 301 https://new.com$request_uri; }
             server { listen 443 ssl; server_name new.com; root /a; } }",
            &["http://old.com {\n\tredir https://new.com{orig_uri} 301"],
        );
        // nobody serves it with TLS here
        has(
            "server { listen 80; server_name a.com; return 301 https://$host$request_uri; }",
            &["http://a.com {\n\tredir "],
        );
        // rules around all servers
        let o = has(
            "http { deny 1.2.3.4; server { listen 81; root /a; } server { listen 82; root /a; allow all; } }",
            &[],
        );
        assert_eq!(o.matches("deny 1.2.3.4").count(), 1, "{o}");
        // who may do what
        has(
            "server { listen 81; location / { limit_except GET POST { deny all; } proxy_pass http://a; } }",
            &["@except1 not method GET POST HEAD\n\t\tdeny @except1 all"],
        );
        has(
            r#"server { listen 81; allow 10.0.0.0/8; deny all; if ($http_x_key != "abc") { return 403; } root /a; }"#,
            &[
                "@if1 not header X-Key abc\n\tdeny @if1 all\n\t",
                "allow 10.0.0.0/8",
            ],
        );
        has(
            "server { listen 81; if ($request_method !~ ^(GET|HEAD)$) { return 405; } if ($host = b.com) { return 301 http://c.com; } root /a; }",
            &[
                "not method GET HEAD",
                "host b.com",
                "redir @if2 http://c.com 301",
            ],
        );
        for shut in [
            "auth_jwt x;",
            "secure_link $arg_a;",
            "secure_link $arg_a; secure_link_md5 \"$foo\"; auth_jwt x;",
            "if ($arg_key != abc) { return 403; }",
            "if ($http_x_key != abc) { set $a 1; return 403; }",
            "limit_except GET { allow 10.0.0.0/8; deny all; }",
        ] {
            has(
                &format!("server {{ listen 81; location / {{ {shut} proxy_pass http://a; }} }}"),
                &["\t\tdeny all"],
            );
        }
        // one certificate, and a client that has to show one
        let c = conv(
            "server { listen 443 ssl; server_name a.com; ssl_certificate r.pem; ssl_certificate_key r.key;
             ssl_certificate e.pem; ssl_certificate_key e.key; ssl_client_certificate ca.pem; ssl_verify_client optional;
             if ($ssl_client_verify != SUCCESS) { return 403; } }",
        );
        assert_eq!(c.nginrfile.matches("\ttls ").count(), 1, "{}", c.nginrfile);
        assert!(
            c.nginrfile.contains("mode require_and_verify"),
            "{}",
            c.nginrfile
        );
        // a server that only answers, and a location that does beside those in it
        let o = has(
            "server { listen 81; return 403; location /pub { proxy_pass http://a; } }",
            &["respond 403"],
        );
        assert!(!o.contains("/pub"), "{o}");
        has(
            "server { listen 81; location ^~ /w { location = /w/dav { return 301 /dav; } return 301 /index.php; } }",
            &[
                "location = /w/dav {",
                "location /w {\n\t\t\tredir /index.php 301",
            ],
        );
        // PHP: only what the pattern takes, and the check that the file is there
        let o = has(
            r"server { listen 81; root /a; location ~ \.php(?:$|/) { try_files $fastcgi_script_name =404; fastcgi_pass p:9000; } }",
            &["php_fastcgi p:9000"],
        );
        assert!(
            !o.contains("try_files $") && !o.contains("path_info"),
            "{o}"
        );
        // a page for each status
        has(
            "server { listen 81; root /a; error_page 404 /404.html; error_page 500 502 /50x.html; }",
            &[
                "handle_errors 404 {\n\t\trewrite /404.html",
                "handle_errors 500 502 {\n\t\trewrite /50x.html",
            ],
        );
    }

    /// Out of the configs that Nextcloud, GitLab, PeerTube, Mastodon and others ship.
    #[test]
    fn what_real_configs_need() {
        let has = |src: &str, want: &[&str], not: &[&str]| {
            let c = conv(src);
            let o = &c.nginrfile;
            let r = crate::config::build::load_str(o, "t");
            assert!(r.is_ok(), "{:?}\n{o}", r.err());
            for w in want {
                assert!(o.contains(w), "no {w:?} in\n{o}");
            }
            for w in not {
                assert!(!o.contains(w), "{w:?} is in\n{o}");
            }
        };
        // an upstream in a variable, as people do it for containers
        has(
            "server { listen 81; set $up http://app:3000; set $no $1; location / { resolver 127.0.0.11; proxy_pass $up$request_uri; }
             location /b { set $port 81; proxy_pass http://b:${port}; } }",
            &["reverse_proxy app:3000", "reverse_proxy b:81"],
            &["$up", "$port"],
        );
        // one that changes stays as it is
        has(
            "server { listen 81; set $a 1; if ($http_x) { set $a 2; } location / { return 200 $a; } }",
            &["# TODO nginx: set $a 1;"],
            &[],
        );
        // pages for errors from a place that is for nobody else
        has(
            r"server { listen 81; error_page 404 /404.html; error_page 502 /e/502.html; location / { proxy_pass http://a; }
             location ~ ^/(404|500)\.html$ { root /pages; internal; } location ^~ /e/ { alias /errors/; internal; } }",
            &[
                "root * /pages\n\t\trewrite /404.html\n\t\tfile_server",
                "root * /errors/\n\t\trewrite /502.html\n\t\tfile_server",
                "location ^~ /e/ {\n\t\trespond \"not found\" 404\n\t}",
            ],
            &["deny all"],
        );
        // never a file, always the app
        has(
            "server { listen 81; location / { client_max_body_size 5m; try_files /dev/null @api; } location @api { proxy_pass http://a; } }",
            &["request_body 5MB", "reverse_proxy a"],
            &["@api", "/dev/null", "file_server"],
        );
        // answers that are kept
        has(
            "http { proxy_cache_path /c keys_zone=C:1m; server { listen 81; location / { proxy_pass http://a; proxy_cache C; proxy_cache_valid 200 302 7d;
             proxy_cache_valid 404 1m; proxy_cache_use_stale error; add_header X-Cached $upstream_cache_status; add_header Cache-Control \"max-age=5$more\"; } } }",
            &["cache {\n\t\t\tttl 7d\n\t\t\tstale 1h\n\t\t}", "Cache-Control max-age=5\n"],
            &["X-Cached", "TODO"],
        );
        // who may say who the client is
        has(
            "http { set_real_ip_from 10.0.0.0/8; real_ip_header X-Forwarded-For; server { listen 81; location / { proxy_pass http://a; } } }",
            &["{\n\ttrusted_proxies 10.0.0.0/8\n}"],
            &["TODO"],
        );
        // Nextcloud: some scripts only, and the rest is for the front controller
        has(
            r"server { listen 81; root /n; index index.php index.html /index.php$request_uri; fastcgi_hide_header X-Powered-By;
             location ~ \.php(?:$|/) { rewrite ^/(?!index|remote|core\/ajax) /index.php$request_uri; set $path_info $fastcgi_path_info;
             try_files $fastcgi_script_name =404; fastcgi_pass p:9000; } location / { try_files $uri $uri/ /index.php$request_uri; } }",
            &[
                "\tphp_fastcgi p:9000\n",
                "not path_regexp ^/(?:index|remote|core\\/ajax)",
                "rewrite @rewrite1 /index.php{orig_uri}",
                "header -X-Powered-By",
                "\n\tfile_server",
            ],
            &["TODO", "index index", "$request_uri"],
        );
        // a pattern for scripts goes before a path that starts the same
        has(
            r"server { listen 81; root /n; location ~ \.php(?:$|/) { fastcgi_pass p:9000; } location /remote { return 301 /remote.php$request_uri; }
             location / { try_files $uri /index.php; } }",
            &["location ~ \\.php(?:$|/) {\n\t\tphp_fastcgi p:9000\n\t}\n\tphp_fastcgi p:9000"],
            &[],
        );
    }

    #[test]
    fn an_open_place_in_a_closed_site() {
        crate::init_crypto();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("users");
        std::fs::write(&file, "al:$2y$05$abc\n").unwrap();
        let f = file.display();
        let c = conv(&format!(
            "server {{ listen 81; auth_basic x; auth_basic_user_file {f}; location / {{ proxy_pass http://a; }}
             location /open {{ auth_basic off; proxy_pass http://a; }} location /b {{ proxy_pass http://b; }} }}"
        ));
        let o = &c.nginrfile;
        assert_eq!(o.matches("\t\tbasic_auth").count(), 2, "{o}");
        let open = o.split("location /open {").nth(1).unwrap();
        assert!(
            !open.split("location").next().unwrap().contains("auth"),
            "{o}"
        );
        // without `location /` nothing may be lost
        let c = conv(&format!(
            "server {{ listen 81; root /a; auth_basic x; auth_basic_user_file {f}; location /open {{ auth_basic off; }} }}"
        ));
        assert!(c.nginrfile.contains("\n\tbasic_auth") && !c.warnings.is_empty());
        // a file alone asks nobody
        let c = conv(&format!(
            "server {{ listen 81; root /a; auth_basic_user_file {f}; location /admin {{ auth_basic x; }} }}"
        ));
        assert!(!c.nginrfile.contains("\n\tbasic_auth"), "{}", c.nginrfile);
        assert!(c.nginrfile.contains("\t\tbasic_auth"), "{}", c.nginrfile);
        assert!(
            c.warnings.iter().all(|w| !w.contains("auth_basic")),
            "{:?}",
            c.warnings
        );
    }

    /// nginx takes each half of a login from wherever it is.
    #[test]
    fn a_login_in_two_halves() {
        crate::init_crypto();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("users");
        std::fs::write(&file, "al:$2y$05$abc\n").unwrap();
        let f = file.display();
        for (server, location, logins) in [
            (
                "auth_basic x;".into(),
                format!("auth_basic_user_file {f};"),
                1,
            ),
            (
                format!("auth_basic_user_file {f};"),
                "auth_basic x;".into(),
                1,
            ),
            (
                format!("auth_basic_user_file {f};"),
                "auth_basic off;".into(),
                0,
            ),
            (
                format!("auth_basic_user_file {f};"),
                "location /a/b { auth_basic x; proxy_pass http://b; }".into(),
                1,
            ),
            ("auth_basic x;".into(), String::new(), 0),
        ] {
            let c = conv(&format!(
                "server {{ listen 81; {server} location / {{ proxy_pass http://a; }}
                 location /a {{ {location} proxy_pass http://a; }} }}"
            ));
            let o = &c.nginrfile;
            assert_eq!(
                o.matches("basic_auth *").count(),
                logins,
                "{server} {location}\n{o}"
            );
            let first = o.split("location /a").next().unwrap();
            assert!(!first.contains("basic_auth"), "{o}");
        }
    }

    #[test]
    fn an_include_of_nothing_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let c = convert_in(
            "http { server { listen 81; return 200; } include sites/*; }",
            Some(dir.path()),
        )
        .unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("include sites/*")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn unknown_and_unsupported_directives() {
        let c = conv(
            "server { listen 80; proxy_cache_valid 200 1h; set $foo \"bar baz\";
                       location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; fastcgi_param A b; }
                       location @fallback { proxy_pass http://x; }
                       if ($http_user_agent ~ bot) { return 403; } include snippets/ssl.conf; }",
        );
        let o = &c.nginrfile;
        assert!(
            o.contains("\t# TODO nginx: proxy_cache_valid 200 1h;"),
            "{o}"
        );
        // nobody asks for it
        assert!(!o.contains("$foo"), "{o}");
        assert!(o.contains("\tphp_fastcgi unix:/run/php.sock"), "{o}");
        assert!(
            o.contains("# TODO nginx: location @fallback { proxy_pass http://x; }"),
            "{o}"
        );
        assert!(
            o.contains("\t@if1 header_regexp User-Agent bot\n\tdeny @if1 all\n"),
            "{o}"
        );
        for w in [
            "proxy_cache_valid",
            "@fallback",
            "include snippets/ssl.conf",
        ] {
            assert!(
                c.warnings.iter().any(|x| x.contains(w)),
                "no warning for {w}: {:?}",
                c.warnings
            );
        }
    }

    #[test]
    fn tokenizer_comments_quotes_escapes() {
        let toks = tokenize("a 'b c' \"d \\\"e\\\" # f\" g#h; # comment { ;\n${x}y {}").unwrap();
        let words: Vec<_> = toks.iter().map(|(t, _)| t.clone()).collect();
        let w = |s: &str| Tok::Word(s.into());
        assert_eq!(
            words,
            vec![
                w("a"),
                w("b c"),
                w("d \"e\" # f"),
                w("g#h"),
                Tok::Semi,
                w("${x}y"),
                Tok::Open,
                Tok::Close
            ]
        );
        let c = conv(
            "# top comment\nserver { # x\n listen 80; add_header X-T \"a # b \\\"c\\\"\"; add_header X-S '{host} ok'; }",
        );
        assert!(
            c.nginrfile.contains("\theader X-T \"a # b \\\"c\\\"\""),
            "{}",
            c.nginrfile
        );
        assert!(
            c.nginrfile.contains("\theader X-S \"{host} ok\""),
            "{}",
            c.nginrfile
        );
        assert!(convert("server { listen 80; ").is_err());
        assert!(convert("server { add_header X \"open; }").is_err());
        assert!(convert("server { listen 80 }").is_err());
        assert!(convert("events { }").is_err(), "no servers");
    }

    #[test]
    fn sockets_quotes_and_addresses() {
        let o = convert(
            "upstream b { server unix:/run/a.sock weight=2; }
             server { listen 127.0.0.1:80; listen [::1]:80; server_name a.b;
               location / { proxy_pass http://b; }
               location /x/ { proxy_pass http://unix:/run/x.sock:/y/; }
               location /q { return 200 \"a\\\\\"; } }
             server { listen 10.0.0.1:81; proxy_pass `; }",
        )
        .unwrap()
        .nginrfile;
        for want in [
            "http://a.b {\n\tbind 127.0.0.1 ::1\n",
            "reverse_proxy unix:/run/a.sock weight=2",
            "\t\turi path_regexp ^/x/ /y/\n\t\treverse_proxy unix:/run/x.sock\n",
            ":81 {\n\tbind 10.0.0.1\n\treverse_proxy \"`\"\n",
        ] {
            assert!(o.contains(want), "missing {want} in {o}");
        }
        crate::config::build::load_str(&o.replace("\"`\"", "c"), "t").unwrap();
    }

    #[test]
    fn variables_and_misc_mappings() {
        let c = conv("limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;
            server { listen 127.0.0.1:8081; server_name _;
              location / { proxy_pass http://b; proxy_set_header X-P $http_x_forwarded_proto;
                proxy_set_header X-Q $arg_page; proxy_set_header X-C $cookie_sid; proxy_set_header Accept-Encoding \"\"; }
              location /x/ { proxy_pass http://b/api/; }
              location /bad { return 444; } location /p { auth_basic \"Admin\"; auth_basic_user_file /etc/nginx/.htpasswd; return 200; }
              limit_req zone=one burst=20 nodelay; allow 10.0.0.0/8; deny all; access_log /var/log/x.log; access_log off;
              error_page 500 502 /50x.html; location = /50x.html { root /usr/share/nginx/html; } }");
        let o = &c.nginrfile;
        for l in [
            ":8081 {\n\tbind 127.0.0.1\n",
            "header_up X-P {header.X-Forwarded-Proto}",
            "header_up X-Q {query.page}",
            "header_up X-C {cookie.sid}",
            "header_up -Accept-Encoding",
            "\t\turi path_regexp ^/x/ /api/\n\t\treverse_proxy b",
            "\t\tabort",
            "# basic_auth {   # realm Admin; users from /etc/nginx/.htpasswd",
            "\trate_limit 10r/s burst 20",
            "\tallow 10.0.0.0/8\n\tdeny all",
            "\tlog {\n\t\toutput file /var/log/x.log\n\t}",
            "\thandle_errors 500 502 {\n\t\troot * /usr/share/nginx/html\n\t\trewrite /50x.html\n\t\tfile_server\n\t}",
        ] {
            assert!(o.contains(l), "missing {l:?} in\n{o}");
        }
        assert!(c.warnings.iter().any(|w| w.contains("htpasswd")));
        assert!(!c.warnings.iter().any(|w| w.contains("applies both")));
        let c =
            conv("server { listen 80; deny all; location /a { location /a/b { allow all; } } }");
        assert!(c.warnings.iter().any(|w| w.contains("applies both")));
        let c = conv(
            "limit_req_zone $binary_remote_addr zone=a:1m rate=1r/s;
            server { listen 80; limit_req zone=a; location /b { limit_req zone=a burst=9; } }",
        );
        assert!(c.warnings.iter().any(|w| w.contains("own limit_req")));
    }

    #[test]
    fn plain_http_hostname_and_deterministic() {
        let src = "server { listen 80; server_name example.org; location / { return 200 'hi'; } }
                   server { listen 8443 ssl; server_name a.test; ssl_certificate c; ssl_certificate_key k; }";
        let a = conv(src).nginrfile;
        assert!(
            a.contains("http://example.org {\n\tlocation / {\n\t\trespond \"hi\" 200\n\t}\n}"),
            "{a}"
        );
        assert!(a.contains("a.test:8443 {\n\ttls c k\n}"), "{a}");
        assert_eq!(a, conv(src).nginrfile);
        assert_eq!(
            a.lines().nth(1),
            Some(""),
            "no warnings => blank line after header\n{a}"
        );
    }

    #[test]
    fn quoting_rules() {
        assert_eq!(q("{host}{uri}"), "{host}{uri}");
        assert_eq!(q("a b"), "\"a b\"");
        assert_eq!(q("^/a{2}"), "\"^/a{2}\"");
        assert_eq!(q("x#y"), "\"x#y\"");
        assert_eq!(q(""), "\"\"");
    }

    /// Converts and loads.
    fn runs(src: &str) -> String {
        let c = conv(src);
        crate::config::build::load_str(&c.nginrfile, "t")
            .unwrap_or_else(|e| panic!("{e}\n{}", c.nginrfile));
        assert!(!c.nginrfile.contains("TODO"), "{}", c.nginrfile);
        c.nginrfile
    }

    #[test]
    fn maps() {
        let t = runs(
            r#"http {
             upstream blue { server 10.0.0.1:80; server 10.0.0.2:80; }
             map $http_user_agent $bad { default 0; "" 1; ~*(curl|wget) 1; "a b" 1; }
             map $host $backend { hostnames; default 10.0.0.9:3000; .a.com blue; x.com 10.0.0.3:80; }
             map $uri $new { ~^/old/(?<rest>.+)$ /new/$rest; ~^/p/(\d+)$ /page/$1; default ""; }
             map $new $go { "" 0; default 1; }
             map $scheme $unused { default 1; }
             server { listen 81; server_name a.com;
               if ($bad) { return 403; }
               if ($go = 1) { return 301 $new; }
               location / { proxy_pass http://$backend; }
               location /s/ { proxy_pass https://$backend$request_uri; } } }"#,
        );
        for want in [
            "map {header.User-Agent} {bad} {",
            "\"\" 1",
            "~(?i)(curl|wget) 1",
            "\"a b\" 1",
            "not vars bad 0 \"\"",
            "deny @if1 all",
            "vars go 1",
            "/new/{re.rest}",
            "/page/{re.1}",
            "\"10.0.0.1:80 10.0.0.2:80\"",
            "~^(.+\\.)?a\\.com$",
            "reverse_proxy {backend_app}",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert!(!t.contains("unused"), "{t}");
        assert!(
            t.find("{new} {").unwrap() < t.find("{go} {").unwrap(),
            "{t}"
        );
    }

    #[test]
    fn what_came_later() {
        let t = runs(
            r#"server { listen 81; server_name a.com; root /srv;
             location / { include uwsgi_params; uwsgi_param APP_ENV prod; uwsgi_param HTTPS on;
               uwsgi_read_timeout 90; uwsgi_pass unix:/run/a.sock; }
             location /scgi/ { scgi_pass 127.0.0.1:4000; }
             location /rpc/ { grpc_pass grpc://127.0.0.1:50051; }
             location /protected/ { internal; alias /data/files/; }
             location ~ /\.ht { return 404; }
             location /more { internal; }
             location /text/ { proxy_pass http://b:80; sub_filter "/a b" '/c "d"'; sub_filter_once off; }
             location /dl/ { secure_link $arg_st,$arg_e; secure_link_md5 "$secure_link_expires$uri top";
               if ($secure_link = "") { return 403; } if ($secure_link = "0") { return 410; }
               root /srv; } }"#,
        );
        for want in [
            "uwsgi unix:/run/a.sock {",
            "env APP_ENV prod",
            "read_timeout 90s",
            "scgi 127.0.0.1:4000",
            "reverse_proxy h2c://127.0.0.1:50051",
            "/protected/* /data/files\n",
            "/more/* /srv/more\n",
            "\"/a b\" \"/c \\\"d\\\"\"",
            "md5 \"{query.e}{path} top\"",
            "names st e",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert!(!t.contains("deny all"), "{t}");
        // it says so although the listener speaks plain HTTP
        assert!(t.contains("env HTTPS on"), "{t}");
        assert!(t.contains("types=text/html\n"), "{t}");
    }

    #[test]
    fn maps_mean_the_same() {
        let t = runs(
            r#"http {
             map $http_x_mode $mode { default a; ADMIN b; \default c; \~x d; }
             map $host $kind { hostnames; default x; *.example.com public; *.private.example.com private; ~^z last; A.com exact; }
             map $host $one { default ready; }
             map $one $two { ready yes; default no; }
             map $uri $id { ~^/(?<id>\d+)$ $id-$id_more; default ""; }
             map $uri $id_more { default m; }
             map $host $b { default 10.0.0.9; x.com 10.0.0.3; }
             server { listen 81; server_name a.com;
               location / { return 200 "$mode $kind $one $two $id"; }
               location /p/ { proxy_pass http://$b:3000; }
               location /q/ { proxy_pass http://$b/; }
               location /s/ { proxy_pass https://$b; } } }"#,
        );
        let at = |s: &str| t.find(s).unwrap_or_else(|| panic!("{s}\n{t}"));
        assert!(at("any_case") < at("ADMIN b"));
        at("~(?i)^default$ c");
        at("~(?i)^\\~x$ d");
        assert!(at("a.com exact") < at("private\\.example\\.com$ private"));
        assert!(at("private\\.example\\.com$ private") < at("^.+\\.example\\.com$ public"));
        assert!(at("example\\.com$ public") < at("~^z last"));
        assert!(at("{one} {") < at("{two} {") && at("{id_more} {") < at("{id} {"));
        at("{re.id}-{id_more}");
        at("x.com 10.0.0.3:3000");
        at("reverse_proxy {b_app_3000}");
        at("reverse_proxy {b_app_tls}");
        at("x.com https://10.0.0.3");
    }

    #[test]
    fn a_map_that_can_not_be_the_same() {
        for map in [
            "map $uri $bad { ~^/private/(?!public) 1; default 0; }",
            "map $host $bad { known.test 0; default -; }",
            "map $uri $x { ~(?!a) 1; } map $x $bad { 1 1; default 0; }",
        ] {
            let c = conv(&format!(
                "http {{ {map} server {{ listen 81; if ($bad) {{ return 403; }} location / {{ proxy_pass http://a:80; }} }} }}"
            ));
            let t = &c.nginrfile;
            assert!(t.contains("\n\tdeny all"), "{t}");
            assert!(!t.contains("map {"), "{t}");
            assert!(
                c.warnings.iter().any(|w| w.contains("$bad is left out")),
                "{:?}",
                c.warnings
            );
        }
        for how in [
            "if ($bad) { return 302 /login; }",
            "if ($bad) { rewrite ^ /denied last; }",
            "set $b $bad; if ($b) { return 403; }",
            "set $b $bad; if ($b) { return 302 /login; }",
            "set $b 0; if ($bad) { set $b 1; } if ($b) { return 403; }",
        ] {
            let c = conv(&format!(
                "http {{ map $uri $bad {{ ~(?!a) 1; default 0; }} server {{ listen 81; {how} location / {{ proxy_pass http://a:80; }} }} }}"
            ));
            assert!(
                c.nginrfile.contains("\n\tdeny all"),
                "{how}\n{}",
                c.nginrfile
            );
        }
        let c = conv(
            "http { map $host $path { default 1; } map $host $map_path { default 0; } server { listen 81; if ($path) { return 403; } return 200 $map_path; } }",
        );
        assert!(
            c.nginrfile.contains("not vars map_path_ 0"),
            "{}",
            c.nginrfile
        );
        assert!(c.nginrfile.contains("{map_path_} {"), "{}", c.nginrfile);
        let c = conv(
            "http { map $uri $b { /new new:80; default old:80; } server { listen 81; rewrite ^/old$ /new break; location / { proxy_pass http://$b; } } }",
        );
        assert!(
            c.warnings
                .iter()
                .any(|w| w.contains("before any `rewrite`")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn nothing_is_opened_up() {
        let c = conv(
            r#"http { upstream w { server a:1 weight=3; server b:1; }
             server { listen 81; server_name a.com;
             location / { proxy_pass http://b:80; }
             location /in/ { internal; alias /data/; deny all; }
             location /wide/ { internal; alias /w/; }
             location = /wide/key { deny all; }
             location ~ /\.ht { deny all; }
             location /u/ { uwsgi_pass suwsgi://app:3031; }
             location /w/ { uwsgi_pass w; }
             location /v/ { secure_link $arg_s,$arg_e; secure_link_md5 "$secure_link_expires$uri x";
               if ($secure_link = "") { return 403; } if ($secure_link = "1") { return 302 /yes; } } } }
             mail { auth_http localhost:9; ssl_certificate /c.pem; ssl_certificate_key /k.pem;
               server { listen 127.0.0.1:993 ssl; server_name m.a.com; }
               server { listen 995 ssl; server_name n.a.com; ssl_verify_client on; } }"#,
        );
        let t = &c.nginrfile;
        assert!(
            !t.contains("accel_redirect {") && !t.contains("uwsgi app:3031"),
            "{t}"
        );
        assert!(t.contains("uwsgi a:1 b:1"), "{t}");
        assert!(t.contains("# TODO nginx: if ($secure_link = "), "{t}");
        assert_eq!(t.matches("# TODO nginx: if").count(), 1, "{t}");
        assert!(
            t.contains("bind 127.0.0.1") && !t.contains("n.a.com {"),
            "{t}"
        );
        let said = c.warnings.join("\n");
        assert!(said.contains("rules of their own") && said.contains("certificate of the client"));
    }
}
