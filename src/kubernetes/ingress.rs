//! What an Ingress asks for, with the annotations of ingress-nginx, which many clusters are
//! full of. Each works as `nginx.ingress.kubernetes.io/<name>` and as `nginr/<name>`.
//!
//! Whoever may write an Ingress is not always who runs nginr. So no annotation holds
//! directives, and none can use placeholders, which could read the environment of nginr. One
//! that protects something and can not be done keeps its paths from being served: that is
//! noticed, a missing login is not.

use super::{Cfg, Cluster, Key, Kind, Rule, Stream, Tls, block, files, node, set, wildcard};
use crate::config::parser::Node;
use serde_json::{Value, json};
use std::path::Path;

const NGINX: &str = "nginx.ingress.kubernetes.io/";
const OURS: &str = "nginr/";

/// They tune how nginx works inside, and nginr has nothing to tune there. One line in the log
/// says so.
const NOT_NEEDED: &[&str] = &[
    "affinity-canary-behavior",
    "affinity-mode",
    "auth-cache-duration",
    "auth-cache-key",
    "auth-keepalive",
    "auth-keepalive-requests",
    "auth-keepalive-share-vars",
    "auth-keepalive-timeout",
    "auth-tls-verify-depth",
    "client-body-buffer-size",
    "connection-proxy-header",
    "enable-global-auth",
    "enable-opentelemetry",
    "enable-opentracing",
    "enable-rewrite-log",
    "http2-push-preload",
    "opentelemetry-trust-incoming-span",
    "preserve-trailing-slash",
    "proxy-buffer-size",
    "proxy-buffering",
    "proxy-buffers-number",
    "proxy-busy-buffers-size",
    "proxy-http-version",
    "proxy-max-temp-file-size",
    "proxy-next-upstream-timeout",
    "proxy-ssl-ciphers",
    "proxy-ssl-server-name",
    "proxy-ssl-verify-depth",
    "session-cookie-change-on-failure",
    "session-cookie-conditional-samesite-none",
    "ssl-ciphers",
    "ssl-prefer-server-ciphers",
    "upstream-hash-by-subset",
    "upstream-hash-by-subset-size",
];

/// Without them somebody gets in who should not, or gets something else than meant.
const NEEDED: &[&str] = &[
    "auth-snippet",
    "modsecurity-snippet",
    "server-snippet",
    "stream-snippet",
];

/// Parts of something else, which say nothing without it.
const PARTS: &[&str] = &[
    "auth-always-set-cookie",
    "auth-method",
    "auth-proxy-set-headers",
    "auth-realm",
    "auth-request-redirect",
    "auth-response-headers",
    "auth-secret",
    "auth-secret-type",
    "auth-signin",
    "auth-signin-redirect-param",
    "auth-tls-error-page",
    "auth-tls-match-cn",
    "auth-tls-pass-certificate-to-upstream",
    "auth-tls-verify-client",
    "cors-allow-credentials",
    "cors-allow-headers",
    "cors-allow-methods",
    "cors-allow-origin",
    "cors-expose-headers",
    "cors-max-age",
    "host",
    "limit-burst-multiplier",
    "limit-whitelist",
    "mirror-host",
    "mirror-request-body",
    "path",
    "permanent-redirect-code",
    "port",
    "proxy-next-upstream-tries",
    "proxy-redirect-to",
    "proxy-ssl-name",
    "proxy-ssl-protocols",
    "proxy-ssl-secret",
    "proxy-ssl-verify",
    "session-cookie-domain",
    "session-cookie-expires",
    "session-cookie-max-age",
    "session-cookie-name",
    "session-cookie-path",
    "session-cookie-samesite",
    "session-cookie-secure",
    "temporal-redirect-code",
    "tls",
    "tls-secret",
];

struct Notes<'a> {
    all: Vec<(&'a str, &'a str)>,
    used: std::cell::RefCell<Vec<&'a str>>,
}

impl<'a> Notes<'a> {
    fn of(v: &'a Value) -> Notes<'a> {
        let all = v["metadata"]["annotations"].as_object();
        let all = all.into_iter().flatten().filter_map(|(k, v)| {
            let k = k.strip_prefix(NGINX).or_else(|| k.strip_prefix(OURS))?;
            Some((k, v.as_str()?.trim()))
        });
        Notes {
            all: all.collect(),
            used: Default::default(),
        }
    }

    fn get(&self, k: &str) -> Option<&'a str> {
        let (k, v) = self.all.iter().find(|(n, _)| *n == k)?;
        self.used.borrow_mut().push(k);
        Some(*v).filter(|v| !v.is_empty())
    }

    fn on(&self, k: &str) -> bool {
        self.get(k) == Some("true")
    }

    /// A value that goes into a config as text.
    fn plain(&self, k: &str) -> Result<Option<&'a str>, String> {
        let v = self.get(k);
        match v.filter(|v| v.contains(['{', '}', '\\']) || v.chars().any(char::is_control)) {
            Some(v) => Err(format!("{k} can not be '{v}'")),
            None => Ok(v),
        }
    }

    fn number(&self, k: &str) -> Result<Option<u32>, String> {
        let v = self.get(k).map(|v| v.trim_end_matches('s').parse());
        v.transpose().map_err(|_| format!("{k} has to be a number"))
    }
}

/// `$host` and others as placeholders. None if there is one that nginr does not know.
fn vars(s: &str) -> Option<String> {
    if s.contains(['{', '}', '\\']) {
        return None;
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        let (name, more) = rest.split_at(end.unwrap_or(rest.len()));
        rest = more;
        let of = |kind: &str| {
            let v = name.strip_prefix(kind)?;
            Some(v.to_string()).filter(|v| !v.is_empty())
        };
        out.push_str(&match name {
            "host" | "best_http_host" | "http_host" => "{hostport}".into(),
            "request_uri" => "{orig_uri}".into(),
            "escaped_request_uri" => "{orig_uri_escaped}".into(),
            "uri" => "{path}".into(),
            "args" | "query_string" => "{query}".into(),
            "scheme" | "pass_access_scheme" => "{scheme}".into(),
            "remote_addr" | "binary_remote_addr" | "the_real_ip" => "{client_ip}".into(),
            "request_method" => "{method}".to_string(),
            _ => match (of("http_"), of("cookie_"), of("arg_")) {
                (Some(h), _, _) => format!("{{header.{}}}", h.replace('_', "-")),
                (_, Some(c), _) => format!("{{cookie.{c}}}"),
                (_, _, Some(a)) => format!("{{query.{a}}}"),
                _ => return None,
            },
        });
    }
    out.push_str(rest);
    Some(out)
}

/// The entries of a ConfigMap as fields of a message. `$host` and others work in them.
fn fields(c: &Cluster, ns: &str, k: &str, v: &str) -> Result<Vec<(String, String)>, String> {
    let (at, name) = v.split_once('/').unwrap_or((ns, v));
    if at != ns {
        return Err(format!("{k} names a ConfigMap of another namespace"));
    }
    let m = c.get(Kind::Config, ns, name);
    let m = m.ok_or_else(|| format!("{k}: there is no ConfigMap {name}"))?;
    let all = m["data"].as_object().into_iter().flatten();
    all.map(|(f, v)| field(f, v.as_str().unwrap_or("").trim()))
        .collect()
}

/// A field and its value, neither of which can do more than that.
fn field(name: &str, v: &str) -> Result<(String, String), String> {
    let n = http::HeaderName::from_bytes(name.as_bytes());
    let n = n.map_err(|_| format!("'{name}' is no name of a header"))?;
    if crate::http::handlers::forward_auth::never_copied(&n) && n != http::header::HOST {
        return Err(format!("the header {name} can not be set"));
    }
    let v = vars(v).filter(|v| !v.chars().any(char::is_control));
    let v = v.ok_or_else(|| format!("the value of the header {name} can not be used"))?;
    Ok((name.to_string(), v))
}

/// The words of each directive in a snippet for nginx. None if it has blocks or ends early.
fn words(s: &str) -> Option<Vec<Vec<String>>> {
    let (mut all, mut line, mut word) = (Vec::new(), Vec::new(), None::<String>);
    let mut cs = s.chars();
    while let Some(ch) = cs.next() {
        match ch {
            '#' if word.is_none() => {
                cs.by_ref().find(|c| *c == '\n');
            }
            '"' | '\'' if word.is_none() => {
                let w = word.insert(String::new());
                loop {
                    match cs.next()? {
                        '\\' => w.push(cs.next()?),
                        c if c == ch => break,
                        c => w.push(c),
                    }
                }
            }
            ';' => {
                line.extend(word.take());
                all.push(std::mem::take(&mut line));
            }
            '{' | '}' => return None,
            c if c.is_whitespace() => line.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    (line.is_empty() && word.is_none()).then_some(all)
}

/// The part of `configuration-snippet` that most of them consist of: fields of requests and
/// answers. What comes before the app is asked, and options of the proxy.
fn snippet(s: &str) -> Result<(Vec<Node>, Vec<Node>), String> {
    let (mut before, mut proxy) = (Vec::new(), Vec::new());
    let all = words(s).ok_or("nginr can not read the configuration-snippet")?;
    for w in all.iter().filter(|w| !w.is_empty()) {
        let bad = || {
            format!(
                "nginr can not do '{}' of a configuration-snippet. Put what it is for into config.sites and use nginr/import, or, if it works without, set nginr/ignore: \"configuration-snippet\"",
                w.join(" ")
            )
        };
        let of: Vec<&str> = w.iter().map(String::as_str).collect();
        match of.as_slice() {
            ["add_header", k, v] | ["add_header", k, v, "always"] => {
                let (k, v) = field(k, v)?;
                before.push(set("header", &[&format!("+{k}"), &v]));
            }
            ["more_set_headers", all @ ..] if !all.is_empty() => {
                for f in all {
                    let (k, v) = f.split_once(':').ok_or_else(bad)?;
                    let (k, v) = field(k.trim(), v.trim())?;
                    before.push(match v.is_empty() {
                        true => set("header", &[&format!("-{k}")]),
                        false => set("header", &[&k, &v]),
                    });
                }
            }
            ["more_clear_headers", all @ ..] if !all.is_empty() => {
                for k in all {
                    let (k, _) = field(k, "").map_err(|_| bad())?;
                    before.push(set("header", &[&format!("-{k}")]));
                }
            }
            ["proxy_hide_header", k] => {
                let (k, _) = field(k, "")?;
                proxy.push(set("header_down", &[&format!("-{k}")]));
            }
            // nginr does this by itself
            ["proxy_set_header", k, _]
                if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("upgrade") => {}
            ["proxy_http_version", _] => {}
            ["proxy_set_header", k, v] => {
                let (k, v) = field(k, v)?;
                proxy.push(match v.is_empty() {
                    true => set("header_up", &[&format!("-{k}")]),
                    false => set("header_up", &[&k, &v]),
                });
            }
            _ => return Err(bad()),
        }
    }
    Ok((before, proxy))
}

/// What the rules of the browser about other sites need. Also for a route of the Gateway API.
pub(super) struct Cors {
    pub origins: Vec<String>,
    pub methods: String,
    pub headers: String,
    pub expose: String,
    pub credentials: bool,
    pub age: u64,
}

impl Cors {
    pub fn nodes(&self) -> Vec<Node> {
        let any = self.origins.iter().any(|o| o == "*");
        let one = |o: &String| regex::escape(o).replace(r"\*", "[^/]*");
        let all: Vec<String> = self.origins.iter().map(one).collect();
        let from = match any {
            true => set("header", &["Origin"]),
            false => set(
                "header_regexp",
                &["Origin", &format!("(?i)^(?:{})$", all.join("|"))],
            ),
        };
        // to any site at all credentials are never given, whatever the annotation says
        let mut fields = vec![set(
            "Access-Control-Allow-Origin",
            &[if any { "*" } else { "{header.Origin}" }],
        )];
        if !any {
            fields.push(set("+Vary", &["Origin"]));
            if self.credentials {
                fields.push(set("Access-Control-Allow-Credentials", &["true"]));
            }
        }
        if !self.expose.is_empty() {
            fields.push(set("Access-Control-Expose-Headers", &[&self.expose]));
        }
        let mut before = Vec::new();
        for (k, v) in [
            ("Access-Control-Allow-Methods", &self.methods),
            ("Access-Control-Allow-Headers", &self.headers),
            ("Access-Control-Max-Age", &self.age.to_string()),
        ] {
            if !v.is_empty() {
                before.push(set(k, &[v]));
            }
        }
        let asks = vec![
            set("header", &["Origin"]),
            set("method", &["OPTIONS"]),
            set("header", &["Access-Control-Request-Method"]),
        ];
        let preflight = [vec![from.clone()], asks.clone()].concat();
        vec![
            block("@cors", &[], vec![from]),
            block("@preflight", &[], preflight),
            block("@asks", &[], asks),
            block("header", &["@cors"], fields),
            block("header", &["@preflight"], before),
            // the app is not asked, or it could allow what is not allowed here
            set("respond", &["@asks", "204"]),
        ]
    }
}

/// Everything about an Ingress that is the same for all of its paths.
#[derive(Default)]
pub(super) struct Common {
    /// What comes before the app is asked, in this order.
    pub before: Vec<Node>,
    /// Options of the proxy.
    pub proxy: Vec<Node>,
    pub transport: Vec<Node>,
    scheme: &'static str,
    /// The end: nothing is asked.
    pub instead: Option<Node>,
    rewrite: Option<String>,
    regex: bool,
    strip: bool,
    aliases: Vec<String>,
    cluster_ip: bool,
    /// Plain HTTP is answered too, and not only sent to HTTPS.
    http_too: bool,
    www: bool,
    client_ca: Option<(std::path::PathBuf, &'static str)>,
    pub imports: Vec<String>,
    /// Other pods, for when the service has none.
    spare: Vec<String>,
    /// TLS goes on to the pods as it comes.
    through: bool,
    /// What was read and left out.
    pub idle: Vec<String>,
}

fn sizes(v: &str) -> bool {
    crate::util::parse_size(v).is_some()
}

fn common(
    n: &Notes,
    c: &Cluster,
    ns: &str,
    dir: &Path,
    warn: &mut dyn FnMut(String),
) -> Result<Common, String> {
    let skip: Vec<String> = crate::docker::list(n.get("ignore").unwrap_or(""));
    let ignored = |k: &str| skip.iter().any(|s| s == k);
    for (k, v) in &n.all {
        if NEEDED.contains(k) && !ignored(k) && !v.is_empty() && *v != "false" {
            return Err(format!(
                "nginr can not do {k}. If it works without, say so with the annotation nginr/ignore: \"{k}\""
            ));
        }
    }
    let secret = |k: &str| -> Result<Option<&Value>, String> {
        let Some(s) = n.get(k) else { return Ok(None) };
        let (at, name) = s.split_once('/').unwrap_or((ns, s));
        if at != ns {
            return Err(format!("{k} names a secret of another namespace"));
        }
        let v = c.get(Kind::Secret, ns, name);
        v.map(Some)
            .ok_or_else(|| format!("{k}: there is no secret {name}"))
    };
    let mut before = Vec::new();
    if n.get("enable-access-log") == Some("false") {
        before.push(set("skip_log", &[]));
    }

    // who gets in
    let any = match n.get("satisfy") {
        None | Some("all") => false,
        Some("any") => true,
        Some(o) => return Err(format!("satisfy is all or any, not {o}")),
    };
    let login = n
        .all
        .iter()
        .any(|(k, _)| *k == "auth-type" || *k == "auth-url");
    // who has to log in
    let mut who = "*";
    for (k, what) in [
        ("denylist-source-range", "deny"),
        ("whitelist-source-range", "allow"),
        ("allowlist-source-range", "allow"),
    ] {
        if let Some(v) = n.plain(k)? {
            let nets = crate::docker::list(v);
            if let Some(bad) = nets.iter().find(|n| crate::util::Cidr::parse(n).is_none()) {
                return Err(format!("{k}: '{bad}' is no network"));
            }
            if any && login && what == "allow" {
                // the others can still log in
                let mut args = vec!["client_ip"];
                args.extend(refs(&nets));
                before.retain(|n: &Node| n.name != "@outside");
                before.push(block("@outside", &[], vec![set("not", &args)]));
                who = "@outside";
                continue;
            }
            before.push(set(what, &refs(&nets)));
            if what == "allow" {
                before.push(set("deny", &["all"]));
            }
        }
    }
    if n.on("enable-cors") {
        let text = |k: &str, or: &str| n.plain(k).map(|v| v.unwrap_or(or).to_string());
        let origins = crate::docker::list(&text("cors-allow-origin", "*")?);
        before.extend(
            Cors {
                origins,
                methods: text("cors-allow-methods", "GET, PUT, POST, DELETE, PATCH, OPTIONS")?,
                headers: text(
                    "cors-allow-headers",
                    "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization",
                )?,
                expose: text("cors-expose-headers", "")?,
                credentials: n.get("cors-allow-credentials") != Some("false"),
                age: n.number("cors-max-age")?.unwrap_or(1728000).into(),
            }
            .nodes(),
        );
    }

    // where else to go
    let mut instead = None;
    for (k, code, or) in [
        ("permanent-redirect", "permanent-redirect-code", "301"),
        ("temporal-redirect", "temporal-redirect-code", "302"),
    ] {
        if let Some(to) = n.get(k) {
            let to = vars(to).ok_or_else(|| format!("{k} can not be '{to}'"))?;
            let code = n.get(code).unwrap_or(or);
            if !["301", "302", "303", "307", "308"].contains(&code) {
                return Err(format!("{code} is not the status of a redirect"));
            }
            instead = Some(set("redir", &[&to, code]));
        }
    }
    if let Some(root) = n.plain("app-root")? {
        if !root.starts_with('/') {
            return Err("app-root has to be a path".into());
        }
        before.push(block("@root", &[], vec![set("path", &["/"])]));
        before.push(set("redir", &["@root", root, "302"]));
    }

    // what may be asked
    if n.on("enable-modsecurity") || n.on("enable-owasp-core-rules") {
        // the default of ModSecurity: tell, and let through
        before.push(set("waf", &["detect"]));
    }
    if let Some(v) = n.plain("proxy-body-size")?.filter(|v| *v != "0") {
        if !sizes(v) {
            return Err(format!("proxy-body-size: '{v}' is no size"));
        }
        before.push(set("request_body", &[v]));
    }
    let more = n.number("limit-burst-multiplier")?.unwrap_or(5).max(1);
    for (k, unit) in [("limit-rps", "s"), ("limit-rpm", "m")] {
        if let Some(v) = n.number(k)?.filter(|v| *v > 0) {
            let burst = v.saturating_mul(more).to_string();
            let mut all = vec![set("burst", &[&burst])];
            if let Some(w) = n.plain("limit-whitelist")? {
                // those have no limit
                let name = format!("@limit-{unit}");
                let nets = crate::docker::list(w);
                let mut args = vec!["client_ip"];
                args.extend(refs(&nets));
                before.push(block(&name, &[], vec![set("not", &args)]));
                before.push(block(
                    "rate_limit",
                    &[&name, &format!("{v}r/{unit}")],
                    std::mem::take(&mut all),
                ));
            } else {
                before.push(block("rate_limit", &[&format!("{v}r/{unit}")], all));
            }
        }
    }

    if let Some(v) = n.number("limit-connections")?.filter(|v| *v > 0) {
        let v = v.to_string();
        match n.plain("limit-whitelist")? {
            Some(w) => {
                let nets = crate::docker::list(w);
                let mut args = vec!["client_ip"];
                args.extend(refs(&nets));
                before.push(block("@limit-conn", &[], vec![set("not", &args)]));
                before.push(set("limit_conn", &["@limit-conn", &v]));
            }
            None => before.push(set("limit_conn", &[&v])),
        }
    }

    // logins
    match n.get("auth-type") {
        None => {}
        Some("basic") => {
            let s = secret("auth-secret")?.ok_or("auth-type needs auth-secret")?;
            let text = |k: &str| super::text(s, k);
            let lines = match n.get("auth-secret-type") {
                Some("auth-map") => {
                    let all = s["data"].as_object().into_iter().flatten();
                    let all = all.filter_map(|(k, _)| Some(format!("{k}:{}", text(k)?)));
                    all.collect::<Vec<_>>().join("\n")
                }
                _ => text("auth").ok_or("the secret of auth-secret has no 'auth'")?,
            };
            let mut users = Vec::new();
            for l in lines.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let (user, hash) = l.split_once(':').unwrap_or((l, ""));
                if !crate::http::handlers::htpasswd::known(hash) {
                    return Err(format!(
                        "the password of {user} is no hash nginr knows. Make one with `htpasswd -B`"
                    ));
                }
                users.push(set(user, &[hash]));
            }
            if users.is_empty() {
                return Err("the secret of auth-secret has no users".into());
            }
            let realm = n.plain("auth-realm")?.unwrap_or("Authentication Required");
            // a path would be taken for a matcher
            let realm = realm.trim_start_matches(['/', '@', '*']);
            before.push(block("basic_auth", &[who, realm], users));
        }
        Some(other) => return Err(format!("nginr can not do auth-type {other}")),
    }
    if let Some(url) = n.get("auth-url") {
        before.push(ask(n, c, ns, url, who)?);
    }

    match n.get("waf") {
        None | Some("off") => {}
        Some("on" | "true" | "block") => before.push(set("waf", &[])),
        Some("detect") => before.push(set("waf", &["detect"])),
        Some(o) => return Err(format!("waf is on, off or detect, not {o}")),
    }
    if let Some(ttl) = n.plain("cache")?.filter(|v| *v != "off") {
        before.push(block("cache", &[], vec![set("ttl", &[ttl])]));
    }

    // how the app is asked
    let mut proxy = Vec::new();
    let mut transport = Vec::new();
    let protocol = n.get("backend-protocol").unwrap_or("").to_ascii_lowercase();
    let scheme = match protocol.as_str() {
        "" | "http" | "auto_http" => "",
        "h2c" | "grpc" => "h2c://",
        "https" | "grpcs" => {
            if protocol == "grpcs" {
                transport.push(set("versions", &["2"]));
            }
            "https://"
        }
        other => return Err(format!("nginr can not do backend-protocol {other}")),
    };
    if scheme == "https://" {
        let name = n.plain("proxy-ssl-name")?;
        if let Some(name) = name {
            transport.push(set("tls_server_name", &[name]));
        }
        let s = secret("proxy-ssl-secret")?;
        if let Some(Tls::Files(crt, key)) = s.and_then(|s| files(dir, s).ok()) {
            let (crt, key) = (crt.to_string_lossy(), key.to_string_lossy());
            transport.push(set("tls_client_auth", &[&crt, &key]));
        }
        if let Some(v) = n.get("proxy-ssl-protocols") {
            let known = [("TLSv1.2", "tls1.2"), ("TLSv1.3", "tls1.3")];
            let on = known.iter().filter(|(k, _)| v.split(' ').any(|v| v == *k));
            let on: Vec<&str> = on.map(|(_, v)| *v).collect();
            if on.is_empty() {
                return Err(format!("nginr can not do proxy-ssl-protocols {v}"));
            }
            transport.push(set("tls_protocols", &on));
        }
        match n.get("proxy-ssl-verify") {
            Some("on") => {
                let s = s.ok_or("proxy-ssl-verify needs a secret")?;
                let ca = super::text(s, "ca.crt").ok_or("the secret has no ca.crt")?;
                let f = super::file(dir, &ca, "ca")?;
                transport.push(set("tls_trust_pool", &["file", &f.to_string_lossy()]));
            }
            // as in ingress-nginx: a pod has a certificate of its own making
            _ => transport.push(set("tls_insecure_skip_verify", &[])),
        }
    }
    if let Some(s) = n.number("proxy-connect-timeout")?.filter(|s| *s > 0) {
        transport.push(set("dial_timeout", &[&format!("{s}s")]));
    }
    if let Some(s) = n.number("proxy-read-timeout")?.filter(|s| *s > 0) {
        let s = format!("{s}s");
        transport.push(set("response_header_timeout", &[&s]));
        transport.push(set("read_idle_timeout", &[&s]));
    }
    if let Some(s) = n.number("proxy-send-timeout")?.filter(|s| *s > 0) {
        transport.push(set("write_timeout", &[&format!("{s}s")]));
    }
    if n.get("proxy-request-buffering") == Some("on") {
        proxy.push(set("buffer_requests", &[]));
    }
    match n.get("proxy-next-upstream") {
        Some("off") => proxy.push(set("lb_retries", &["0"])),
        on => {
            // no answer at all always leads to the next pod
            let codes = on.into_iter().flat_map(str::split_whitespace);
            let codes = codes.filter_map(|c| c.strip_prefix("http_"));
            let codes: Vec<&str> = codes
                .filter(|c| ["500", "502", "503", "504", "403", "404", "429"].contains(c))
                .collect();
            if !codes.is_empty() {
                proxy.push(set("lb_retry_on", &codes));
            }
            if let Some(t) = n.number("proxy-next-upstream-tries")?.filter(|t| *t > 0) {
                proxy.push(set("lb_retries", &[&(t - 1).to_string()]));
            }
        }
    }
    let mut cookie = Vec::new();
    if n.get("affinity") == Some("cookie") {
        if let Some(p) = n.plain("session-cookie-path")? {
            cookie.push(set("path", &[p]));
        }
        if let Some(d) = n.plain("session-cookie-domain")? {
            cookie.push(set("domain", &[d]));
        }
        let age = n.number("session-cookie-max-age")?;
        if let Some(s) = age.or(n.number("session-cookie-expires")?) {
            cookie.push(set("max_age", &[&format!("{s}s")]));
        }
        let same = n.plain("session-cookie-samesite")?;
        if let Some(s) = same {
            cookie.push(set("same_site", &[s]));
        }
        let secure = n.get("session-cookie-secure");
        if secure == Some("true") || same.is_some_and(|s| s.eq_ignore_ascii_case("none")) {
            cookie.push(set("secure", &[]));
        }
    }
    let policy: Option<Vec<String>> = if n.get("affinity") == Some("cookie") {
        let name = n.plain("session-cookie-name")?.unwrap_or("INGRESSCOOKIE");
        Some(vec!["sticky".into(), name.into()])
    } else if let Some(by) = n.get("upstream-hash-by") {
        let by = vars(by).ok_or_else(|| format!("upstream-hash-by can not be '{by}'"))?;
        Some(vec!["ketama".into(), by])
    } else {
        match n.get("load-balance") {
            None => None,
            Some("round_robin") => Some(vec!["round_robin".into()]),
            // what it is for: the less busy ones first
            Some("ewma") => Some(vec!["p2c".into()]),
            Some("least_conn") => Some(vec!["least_conn".into()]),
            Some("ip_hash") => Some(vec!["ip_hash".into()]),
            Some(o) => {
                warn(format!("there is no load-balance {o}"));
                None
            }
        }
    };
    if let Some(p) = policy {
        proxy.push(match cookie.is_empty() {
            true => set("lb_policy", &refs(&p)),
            false => block("lb_policy", &refs(&p), cookie),
        });
    }
    if let Some(h) = n.get("upstream-vhost") {
        let h = vars(h).ok_or_else(|| format!("upstream-vhost can not be '{h}'"))?;
        proxy.push(set("header_up", &["Host", &h]));
    }
    if let Some(p) = n.plain("x-forwarded-prefix")? {
        proxy.push(set("header_up", &["X-Forwarded-Prefix", p]));
    }
    // answers that name the app by another address
    for (k, field, starts) in [
        ("proxy-cookie-path", "Set-Cookie", ["Path=", "path="]),
        ("proxy-cookie-domain", "Set-Cookie", ["Domain=", "domain="]),
    ] {
        let Some(v) = n.plain(k)?.filter(|v| *v != "off") else {
            continue;
        };
        match v.split_whitespace().collect::<Vec<_>>().as_slice() {
            [from, to] if !from.starts_with('~') => {
                for s in starts {
                    let (from, to) = (format!("{s}{from}"), format!("{s}{to}"));
                    proxy.push(set("header_down", &[field, &from, &to]));
                }
            }
            _ => warn(format!("{k} takes two plain values, not '{v}'")),
        }
    }
    if let Some(from) = n.plain("proxy-redirect-from")? {
        match (from, n.plain("proxy-redirect-to")?) {
            ("off" | "default", _) => {}
            (f, Some(to)) if !f.starts_with('~') && !to.contains('$') => {
                proxy.push(set("header_down", &["Location", &format!("^{f}"), to]));
            }
            _ => warn("proxy-redirect-from and -to take a plain address each".into()),
        }
    }
    if let Some(v) = n.get("custom-headers") {
        for (k, v) in fields(c, ns, "custom-headers", v)? {
            before.push(set("header", &[&k, &v]));
        }
    }
    if let Some(s) = n
        .get("configuration-snippet")
        .filter(|_| !ignored("configuration-snippet"))
    {
        let (b, p) = snippet(s)?;
        before.extend(b);
        proxy.extend(p);
    }
    if let Some(to) = n.get("mirror-target") {
        match mirror(n, c, ns, to) {
            Ok(m) => before.push(m),
            Err(e) => warn(e),
        }
    }

    // pages for errors, and for when there is no pod
    let mut spare = Vec::new();
    let port = |name: &str| {
        let s = c.get(Kind::Service, ns, name);
        s.map(|s| s["spec"]["ports"][0]["port"].clone())
    };
    if let Some(name) = n.get("default-backend") {
        let port = port(name).ok_or_else(|| format!("there is no service {name}"))?;
        let b = json!({"service": {"name": name, "port": {"number": port}}});
        spare = c.upstreams(ns, &b, false)?;
    }
    if let Some(v) = n.get("custom-http-errors") {
        let codes = crate::docker::list(v);
        if codes.iter().any(|c| c.parse().is_ok_and(|c: u16| c < 400)) {
            warn("custom-http-errors takes 400 and more, the others stay as they are".into());
        }
        let codes: Vec<&str> = refs(&codes)
            .into_iter()
            .filter(|c| c.parse().is_ok_and(|c: u16| (400..600).contains(&c)))
            .collect();
        if spare.is_empty() {
            warn("custom-http-errors needs a default-backend with a pod that is ready".into());
        } else if !codes.is_empty() {
            let mut p = node("reverse_proxy", &refs(&spare), None);
            p.block = Some(vec![
                super::steady(),
                set("header_up", &["X-Code", "{err.status_code}"]),
                set("header_up", &["X-Original-URI", "{orig_uri}"]),
                set("header_up", &["X-Format", "{header.accept}"]),
                set("header_up", &["X-Namespace", ns]),
            ]);
            before.push(block("intercept", &codes, vec![p]));
        }
    }

    // the client shows a certificate
    let mut client_ca = None;
    let verify = n.get("auth-tls-verify-client").unwrap_or("on");
    if n.all.iter().any(|(k, _)| *k == "auth-tls-secret") && verify != "off" {
        let s = secret("auth-tls-secret")?.ok_or("auth-tls-secret is empty")?;
        let ca = super::text(s, "ca.crt").ok_or("the secret of auth-tls-secret has no ca.crt")?;
        let page = n.get("auth-tls-error-page");
        let mode = match verify {
            // a handshake that fails can not lead to a page
            "on" if page.is_some() => "verify_if_given",
            "on" => "require_and_verify",
            "optional" => "verify_if_given",
            o => return Err(format!("nginr can not do auth-tls-verify-client {o}")),
        };
        client_ca = Some((super::file(dir, &ca, "ca")?, mode));
        let mut first = Vec::new();
        if let Some(to) = page.filter(|_| verify == "on") {
            let to = vars(to).ok_or("auth-tls-error-page can not be used")?;
            first.push(block(
                "@no-cert",
                &[],
                vec![set("not", &["tls_client_subject", "^"])],
            ));
            first.push(set("redir", &["@no-cert", &to, "302"]));
        }
        if let Some(cn) = n.get("auth-tls-match-cn") {
            regex::Regex::new(cn).map_err(|e| format!("auth-tls-match-cn: {e}"))?;
            first.push(block(
                "@other-cert",
                &[],
                vec![set("not", &["tls_client_subject", cn])],
            ));
            first.push(set("respond", &["@other-cert", "403"]));
        }
        before.splice(0..0, first);
        for (k, v) in [
            ("ssl-client-verify", "{tls_client_verify}"),
            ("ssl-client-subject-dn", "{tls_client_subject}"),
            ("ssl-client-issuer-dn", "{tls_client_issuer}"),
        ] {
            proxy.push(set("header_up", &[k, v]));
        }
        proxy.push(match n.on("auth-tls-pass-certificate-to-upstream") {
            true => set(
                "header_up",
                &["ssl-client-cert", "{tls_client_certificate_pem_escaped}"],
            ),
            false => set("header_up", &["-ssl-client-cert"]),
        });
    }

    let through = n.on("ssl-passthrough");
    let guarded = before.iter().any(|b| {
        let guards = ["allow", "deny", "basic_auth", "forward_auth"];
        guards.contains(&b.name.as_str())
    });
    if through && (guarded || client_ca.is_some()) {
        return Err(
            "with ssl-passthrough nginr sees no requests, so it can not keep anybody out".into(),
        );
    }

    let mut done = Common {
        before,
        proxy,
        transport,
        scheme,
        instead,
        rewrite: n.plain("rewrite-target")?.map(str::to_string),
        regex: n.on("use-regex"),
        strip: n.on("strip-path"),
        aliases: crate::docker::list(n.plain("server-alias")?.unwrap_or("")),
        cluster_ip: n.on("service-upstream"),
        http_too: n.get("ssl-redirect") == Some("false") && !n.on("force-ssl-redirect"),
        www: n.on("from-to-www-redirect"),
        client_ca,
        imports: crate::docker::list(n.get("import").unwrap_or("")),
        spare,
        through,
        idle: Vec::new(),
    };
    let used = n.used.borrow();
    let known = |k: &&str| {
        used.contains(k)
            || PARTS.contains(k)
            || NOT_NEEDED.contains(k)
            || NEEDED.contains(k)
            || ignored(k)
            || k.starts_with("canary")
    };
    let rest: Vec<&str> = n
        .all
        .iter()
        .map(|(k, _)| *k)
        .filter(|k| !known(k))
        .collect();
    if !rest.is_empty() {
        warn(format!("nginr does nothing with {}", rest.join(", ")));
    }
    let idle = n.all.iter().map(|(k, _)| *k);
    let idle = idle.filter(|k| NOT_NEEDED.contains(k) && !ignored(k));
    done.idle = idle.map(str::to_string).collect();
    Ok(done)
}

/// What annotations with the prefix `nginr/` ask for, for a route of the Gateway API.
pub(super) fn of_route(
    c: &Cluster,
    ns: &str,
    v: &Value,
    dir: &Path,
    warn: &mut dyn FnMut(String),
) -> Result<Common, String> {
    let mut n = Notes::of(v);
    let ours = v["metadata"]["annotations"].as_object();
    n.all
        .retain(|(k, _)| ours.is_some_and(|a| a.contains_key(&format!("{OURS}{k}"))));
    // the route says these itself
    const ROUTE: &[&str] = &[
        "app-root",
        "backend-protocol",
        "canary",
        "force-ssl-redirect",
        "from-to-www-redirect",
        "permanent-redirect",
        "temporal-redirect",
        "rewrite-target",
        "server-alias",
        "service-upstream",
        "ssl-passthrough",
        "ssl-redirect",
        "strip-path",
        "use-regex",
        "default-backend",
        "auth-tls-secret",
    ];
    if let Some((k, _)) = n.all.iter().find(|(k, _)| ROUTE.contains(k)) {
        return Err(format!("{OURS}{k} is only for an Ingress"));
    }
    common(&n, c, ns, dir, warn)
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// Another service, by its address.
struct Other {
    https: bool,
    /// As it stands in the address, with the port if there is one.
    at: String,
    host: String,
    path: String,
    /// In this cluster.
    inside: bool,
    to: Vec<String>,
}

fn other(c: &Cluster, ns: &str, k: &str, url: &str) -> Result<Other, String> {
    let bad = || format!("{k} can not be '{url}'");
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return Err(bad()),
    };
    let i = rest.find(['/', '$']).unwrap_or(rest.len());
    let (at, path) = rest.split_at(i);
    let path = vars(if path.is_empty() { "/" } else { path }).ok_or_else(bad)?;
    if at.is_empty() || at.contains(['$', '{', '@', ' ', '?']) || path.contains(char::is_control) {
        return Err(bad());
    }
    let (host, port) = match at.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| bad())?),
        None => (at, if https { 443 } else { 80 }),
    };
    // a service of the cluster: its pods. Anything else only over HTTPS, so that nobody makes
    // nginr ask what listens on its own machine.
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let inside = match labels.as_slice() {
        [name] => Some((*name, ns)),
        [name, at] | [name, at, "svc"] | [name, at, "svc", "cluster", "local"] => {
            Some((*name, *at))
        }
        _ => None,
    };
    let inside = inside.filter(|(name, at)| c.get(Kind::Service, at, name).is_some());
    let to: Vec<String> = match inside {
        Some((name, at)) => {
            let b = json!({"service": {"name": name, "port": {"number": port}}});
            let ups = c.upstreams(at, &b, false)?;
            if ups.is_empty() {
                return Err(format!("{k}: no pod of {host} is ready"));
            }
            let scheme = if https { "https://" } else { "" };
            ups.iter().map(|u| format!("{scheme}{u}")).collect()
        }
        None if https => vec![format!("https://{host}:{port}")],
        None => return Err(format!("{k}: there is no service {host}")),
    };
    Ok(Other {
        https,
        at: at.to_string(),
        host: host.to_string(),
        path,
        inside: inside.is_some(),
        to,
    })
}

impl Other {
    /// A pod is asked by its address, and has a certificate for the name.
    fn named(&self, opts: &mut Vec<Node>) {
        if self.https && self.inside {
            let name = vec![set("tls_server_name", &[&self.host])];
            opts.push(block("transport", &["http"], name));
        }
    }
}

/// `mirror-target`: a copy of each request.
fn mirror(n: &Notes, c: &Cluster, ns: &str, url: &str) -> Result<Node, String> {
    let o = other(c, ns, "mirror-target", url)?;
    if !["/", "{orig_uri}", "/{orig_uri}"].contains(&&*o.path) {
        return Err("mirror-target: a copy keeps its path, so it ends with $request_uri".into());
    }
    if n.get("mirror-request-body") == Some("off") {
        return Err("mirror-request-body: off can not be done, so there are no copies".into());
    }
    let host = match n.get("mirror-host") {
        Some(h) => vars(h).ok_or("mirror-host can not be used")?,
        None => o.at.clone(),
    };
    let mut opts = vec![set("header_up", &["Host", &host])];
    o.named(&mut opts);
    Ok(block("mirror", &refs(&o.to), opts))
}

/// `auth-url`: another service says who gets in. `who` has to ask.
fn ask(n: &Notes, c: &Cluster, ns: &str, url: &str, who: &str) -> Result<Node, String> {
    let o = other(c, ns, "auth-url", url)?;
    let back = match n.get("auth-request-redirect") {
        Some(v) => vars(v).ok_or("auth-request-redirect can not be used")?,
        None => "{orig_uri}".to_string(),
    };
    let mut opts = vec![
        set("uri", &[&o.path]),
        set("header_up", &["Host", &o.at]),
        // what those written for nginx look at
        set(
            "header_up",
            &["X-Original-URL", "{scheme}://{hostport}{orig_uri}"],
        ),
        set("header_up", &["X-Original-Method", "{method}"]),
        set("header_up", &["X-Auth-Request-Redirect", &back]),
        // a session that goes on, with "auth-always-set-cookie" or without
        set("copy_cookies", &[]),
    ];
    o.named(&mut opts);
    if let Some(m) = n.plain("auth-method")? {
        opts.push(set("method", &[m]));
    }
    if let Some(v) = n.get("auth-proxy-set-headers") {
        for (k, v) in fields(c, ns, "auth-proxy-set-headers", v)? {
            opts.push(set("header_up", &[&k, &v]));
        }
    }
    if let Some(h) = n.plain("auth-response-headers")? {
        let names = crate::docker::list(h);
        opts.push(set("copy_headers", &refs(&names)));
    }
    if let Some(s) = n.get("auth-signin") {
        let bad = || format!("auth-signin can not be '{s}'");
        let mut to = vars(s).ok_or_else(bad)?;
        if !to.starts_with("https://") && !to.starts_with("http://") && !to.starts_with("{scheme}")
        {
            return Err(bad());
        }
        let back = n.plain("auth-signin-redirect-param")?.unwrap_or("rd");
        if !s.contains(&format!("{back}=")) {
            to.push(if s.contains('?') { '&' } else { '?' });
            to.push_str(&format!(
                "{back}={{scheme}}://{{hostport}}{{orig_uri_escaped}}"
            ));
        }
        opts.push(set("login", &[&to]));
    }
    let to = [vec![who.to_string()], o.to].concat();
    Ok(block("forward_auth", &refs(&to), opts))
}

/// How requests are shared with a second version of an app.
struct Canary {
    weight: u32,
    of: u32,
    header: Option<(String, Option<String>, bool)>,
    cookie: Option<String>,
    backends: Vec<(Option<String>, String, Value)>,
}

fn canary(n: &Notes, v: &Value) -> Result<Canary, String> {
    let header = match n.plain("canary-by-header")? {
        None => None,
        Some(h) => {
            let exact = n.plain("canary-by-header-value")?.map(str::to_string);
            let like = n.get("canary-by-header-pattern").map(str::to_string);
            let regex = exact.is_none() && like.is_some();
            Some((h.to_string(), exact.or(like), regex))
        }
    };
    let of = n.number("canary-weight-total")?.unwrap_or(100).max(1);
    let mut backends = Vec::new();
    for r in v["spec"]["rules"].as_array().into_iter().flatten() {
        let host = r["host"].as_str().map(str::to_ascii_lowercase);
        for p in r["http"]["paths"].as_array().into_iter().flatten() {
            let path = p["path"].as_str().unwrap_or("/").to_string();
            backends.push((host.clone(), path, p["backend"].clone()));
        }
    }
    Ok(Canary {
        weight: n.number("canary-weight")?.unwrap_or(0).min(of),
        of,
        header,
        cookie: n.plain("canary-by-cookie")?.map(str::to_string),
        backends,
    })
}

/// One set of pods, and how much of the requests it gets.
pub(super) type Share = (u32, Vec<String>);

/// The pods of several services so that each service gets its share, however many it has.
pub(super) fn weigh(shares: &[Share]) -> (Vec<String>, bool) {
    let gcd = |mut a: u64, mut b: u64| {
        while b > 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    let some: Vec<_> = shares
        .iter()
        .filter(|(w, u)| *w > 0 && !u.is_empty())
        .collect();
    if let [(_, one)] = some.as_slice() {
        return (one.clone(), false);
    }
    let sum: u64 = some.iter().map(|(w, _)| *w as u64).sum();
    // so fine that nobody gets nothing, and far from the end of a u32
    let each: Vec<u64> = some
        .iter()
        .map(|(w, u)| (*w as u64 * 1_000_000 / sum.max(1) / u.len() as u64).max(1))
        .collect();
    let by = each.iter().copied().fold(0, gcd).max(1);
    let mut out = Vec::new();
    for ((_, ups), w) in some.iter().zip(&each) {
        for u in ups {
            out.push(u.clone());
            out.push(format!("weight={}", w / by));
        }
    }
    (out, true)
}

/// The proxy for these pods, or what is said when there are none.
fn proxy(c: &Common, shares: &[Share]) -> Node {
    let (mut ups, weighted) = weigh(shares);
    if ups.is_empty() {
        ups = c.spare.clone();
    }
    if ups.is_empty() {
        return super::nobody();
    }
    let mut opts = c.proxy.clone();
    opts.push(super::steady());
    if weighted && !opts.iter().any(|o| o.name == "lb_policy") {
        opts.push(set("lb_policy", &["round_robin"]));
    }
    if !c.transport.is_empty() {
        opts.push(block("transport", &["http"], c.transport.clone()));
    }
    let to: Vec<String> = ups
        .iter()
        .map(|u| match u.starts_with("weight=") {
            true => u.clone(),
            false => format!("{}{u}", c.scheme),
        })
        .collect();
    let mut n = node("reverse_proxy", &refs(&to), None);
    if !opts.is_empty() {
        n.block = Some(opts);
    }
    n
}

fn mine(v: &Value, cfg: &Cfg) -> bool {
    let old = v["metadata"]["annotations"]["kubernetes.io/ingress.class"].as_str();
    let class = v["spec"]["ingressClassName"].as_str().or(old);
    class.is_some_and(|c| cfg.classes.iter().any(|m| m == c))
}

/// The Ingresses of our classes, the older ones first: of two that want the same the older
/// one has it.
pub(super) fn ours<'a>(c: &'a Cluster, cfg: &Cfg) -> Vec<(&'a Key, &'a Value)> {
    let all = c.of(Kind::Ingress).filter(|(_, v)| mine(v, cfg));
    let mut all: Vec<_> = all.collect();
    all.sort_by_key(|(k, v)| (super::born(v), *k));
    all
}

/// A Service with `nginr/host` needs no Ingress. It is taken as if there were one.
fn services(c: &Cluster, cfg: &Cfg) -> Vec<(Key, Value)> {
    let mut out = Vec::new();
    for (k, v) in c.of(Kind::Service).filter(|_| cfg.services) {
        let n = Notes::of(v);
        let Some(hosts) = n.get("host") else { continue };
        let port = n.get("port").and_then(|p| p.parse::<u16>().ok());
        let port = port.map_or(v["spec"]["ports"][0]["port"].clone(), Value::from);
        let to = json!({"service": {"name": k.1, "port": {"number": port}}});
        let path =
            json!({"path": n.get("path").unwrap_or("/"), "pathType": "Prefix", "backend": to});
        let rules: Vec<Value> = crate::docker::list(hosts)
            .iter()
            .map(|h| json!({"host": h, "http": {"paths": [path]}}))
            .collect();
        let tls = match (n.get("tls"), n.get("tls-secret")) {
            (Some("off"), _) => json!([]),
            (_, Some(s)) => json!([{"secretName": s}]),
            _ => json!([{}]),
        };
        let spec = json!({"rules": rules, "tls": tls});
        out.push((k.clone(), json!({"metadata": v["metadata"], "spec": spec})));
    }
    out.sort_by(|(a, v), (b, w)| (super::born(v), a).cmp(&(super::born(w), b)));
    out
}

#[derive(Default)]
pub(super) struct Found {
    pub rules: Vec<Rule>,
    pub streams: Vec<Stream>,
    pub errors: Vec<String>,
    /// What is good to know, and not wrong.
    pub notes: Vec<String>,
}

/// Everything the Ingresses of our classes ask for, and what is wrong with them. `https` is
/// the port for that.
pub(super) fn found(c: &Cluster, cfg: &Cfg, dir: &Path, https: u16) -> Found {
    let Found {
        rules: mut out,
        mut streams,
        mut errors,
        mut notes,
    } = Found::default();
    let alone = services(c, cfg);
    let mut ours = ours(c, cfg);
    // an Ingress says more, so it counts more
    ours.extend(alone.iter().map(|(k, v)| (k, v)));
    let mut second = Vec::new();
    for ((ns, name), v) in &ours {
        let n = Notes::of(v);
        if n.on("canary") {
            match canary(&n, v) {
                Ok(x) => second.push((ns, x)),
                Err(e) => errors.push(format!("{ns}/{name}: {e}")),
            }
        }
    }
    for ((ns, name), v) in ours {
        let n = Notes::of(v);
        if n.on("canary") {
            continue;
        }
        let full = format!("{ns}/{name}");
        let mut wrong = |e: String| errors.push(format!("{full}: {e}"));
        let (cm, broken) = match common(&n, c, ns, dir, &mut wrong) {
            Ok(cm) => (cm, false),
            Err(e) => {
                wrong(format!("{e}. Its paths are not served"));
                (Common::broken(), true)
            }
        };
        if !cm.idle.is_empty() {
            notes.push(told(&full, &cm.idle));
        }
        let mut one = One {
            c,
            cfg,
            ns,
            full: &full,
            v,
            cm: &cm,
            broken,
            second: &second,
            dir,
            out: &mut out,
            streams: &mut streams,
            https,
        };
        for r in v["spec"]["rules"].as_array().into_iter().flatten() {
            let host = r["host"].as_str().filter(|h| !h.is_empty());
            for p in r["http"]["paths"].as_array().into_iter().flatten() {
                if let Err(e) = one.path(host, p, &mut wrong) {
                    wrong(e);
                }
                for a in cm.aliases.iter().filter(|_| host.is_some()) {
                    if let Err(e) = one.path(Some(a), p, &mut wrong) {
                        wrong(e);
                    }
                }
            }
        }
        let rest = &v["spec"]["defaultBackend"];
        if rest.is_object()
            && let Err(e) = one.path(None, &json!({"path": "/", "backend": rest}), &mut wrong)
        {
            wrong(e);
        }
    }
    Found {
        rules: out,
        streams,
        errors,
        notes,
    }
}

pub(super) fn told(name: &str, idle: &[String]) -> String {
    format!(
        "{name}: not needed in nginr and left out: {}",
        idle.join(", ")
    )
}

impl Common {
    /// For paths that can not be served as they are meant to be.
    fn broken() -> Common {
        Common {
            instead: Some(set(
                "respond",
                &[
                    "the Ingress for this path can not be served, see the log of nginr",
                    "503",
                ],
            )),
            ..Common::default()
        }
    }
}

struct One<'a> {
    c: &'a Cluster,
    cfg: &'a Cfg,
    ns: &'a str,
    full: &'a str,
    v: &'a Value,
    cm: &'a Common,
    broken: bool,
    second: &'a [(&'a String, Canary)],
    dir: &'a Path,
    out: &'a mut Vec<Rule>,
    streams: &'a mut Vec<Stream>,
    https: u16,
}

impl One<'_> {
    fn tls(&self, host: &str, wrong: &mut dyn FnMut(String)) -> Tls {
        for t in self.v["spec"]["tls"].as_array().into_iter().flatten() {
            let hosts = t["hosts"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let fits = |h: &Value| wildcard(&h.as_str().unwrap_or("").to_ascii_lowercase(), host);
            if !hosts.is_empty() && !hosts.iter().any(fits) {
                continue;
            }
            let Some(s) = t["secretName"].as_str().filter(|s| !s.is_empty()) else {
                return Tls::Auto;
            };
            let made = match self.c.get(Kind::Secret, self.ns, s) {
                Some(v) => files(self.dir, v),
                None => Err("is not there".into()),
            };
            // cert-manager needs a moment. Until then plain HTTP would be a surprise for
            // whoever asked for TLS, and a certificate from two sides at once a mess.
            return made.unwrap_or_else(|e| {
                wrong(format!(
                    "{host} has a certificate nobody trusts for now, the secret {s} {e}"
                ));
                Tls::Internal
            });
        }
        Tls::None
    }

    /// TLS for this name goes to the pods unread. Plain HTTP is sent to it.
    fn through(&mut self, host: String, backend: &Value) -> Result<(), String> {
        let address = format!("tcp/:{}", self.https);
        let same = |s: &&Stream| s.address == address && s.sni.as_ref() == Some(&host);
        if let Some(s) = self.streams.iter().find(same) {
            // more paths of one Ingress change nothing, since nobody sees them
            return match s.name == self.full {
                true => Ok(()),
                false => Err(format!("{} has {host} already", s.name)),
            };
        }
        let ups = self.c.upstreams(self.ns, backend, self.cfg.external)?;
        self.streams.push(Stream {
            name: self.full.to_string(),
            address,
            sni: Some(host.clone()),
            nodes: vec![match ups.is_empty() {
                true => set("close", &[]),
                false => node("proxy", &refs(&ups), Some(vec![super::steady()])),
            }],
        });
        self.out.push(Rule {
            name: self.full.to_string(),
            host: Some(host),
            port: None,
            len: 1,
            exact: false,
            rank: 0,
            born: String::new(),
            owner: None,
            conds: vec![],
            nodes: vec![set("redir", &["https://{host}{uri}", "308"])],
            imports: vec![],
            tls: Tls::None,
            http_too: false,
            client_ca: None,
        });
        Ok(())
    }

    fn path(
        &mut self,
        host: Option<&str>,
        path: &Value,
        wrong: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let cm = self.cm;
        let host = host.map(str::to_ascii_lowercase);
        if let Some(h) = &host {
            super::check_host(h)?;
        }
        let p = path["path"].as_str().unwrap_or("/");
        let regex = cm.regex || cm.rewrite.as_ref().is_some_and(|r| r.contains('$'));
        super::check_path(p, regex)?;
        let exact = path["pathType"] == "Exact" && !regex;
        if cm.through && !self.broken {
            let Some(h) = host else {
                return Err("ssl-passthrough needs a host".into());
            };
            return self.through(h, &path["backend"]);
        }

        let base = match exact || regex {
            true => p,
            false => p.trim_end_matches('/'),
        };
        let below = format!("{base}/*");
        let from_start = format!("(?is)^{}", p.trim_start_matches('^'));
        let conds = if regex {
            regex::Regex::new(&from_start).map_err(|e| format!("the path '{p}': {e}"))?;
            match p {
                "/" => vec![],
                _ => vec![set("path_regexp", &[&from_start])],
            }
        } else {
            match (exact, base) {
                (true, b) => vec![set("path_case", &[b])],
                (_, "") => vec![],
                (_, b) => vec![set("path_case", &[b, &below])],
            }
        };

        // from here on what the app sees
        let mut inner = cm.before.clone();
        let tls = match &host {
            Some(h) => self.tls(h, wrong),
            None => Tls::None,
        };
        let force = |k: &str| Notes::of(self.v).on(k);
        if tls == Tls::None && force("force-ssl-redirect") {
            // something in front of nginr does the TLS
            inner.insert(0, block("@plain", &[], vec![set("protocol", &["http"])]));
            inner.insert(1, set("redir", &["@plain", "https://{host}{uri}", "308"]));
        }
        if let Some(to) = &cm.rewrite {
            let whole = format!("{from_start}.*$");
            match regex {
                true => inner.push(set("uri", &["path_regexp", &whole, &groups(to)])),
                false => inner.push(set("rewrite", &["*", to])),
            }
        } else if cm.strip && !base.is_empty() && !regex {
            inner.push(set("uri", &["strip_prefix", base]));
        }

        let end = |shares: &[Share]| cm.instead.clone().unwrap_or_else(|| proxy(cm, shares));
        let rule = |extra: Vec<Node>, last: Node, rank: usize| Rule {
            name: self.full.to_string(),
            host: host.clone(),
            port: None,
            // `/a/` takes `/a` too, and an exact `/a` counts more
            len: base.len().max(1),
            exact,
            rank,
            born: String::new(),
            owner: None,
            conds: conds.iter().cloned().chain(extra).collect(),
            nodes: inner.iter().cloned().chain([last]).collect(),
            imports: cm.imports.clone(),
            tls: tls.clone(),
            http_too: cm.http_too,
            client_ca: cm.client_ca.clone(),
        };

        let mut new = Vec::new();
        if self.broken || cm.instead.is_some() {
            new.push(rule(vec![], end(&[]), 0));
        } else {
            let c = self.c;
            let of = |b: &Value| match cm.cluster_ip {
                true => c.cluster_ip(self.ns, b),
                false => c.upstreams(self.ns, b, self.cfg.external),
            };
            let main = of(&path["backend"])?;
            let raw = path["path"].as_str().unwrap_or("/");
            let to = self.second.iter().filter(|(ns, _)| *ns == self.ns);
            let other = to
                .flat_map(|(_, k)| k.backends.iter().map(move |b| (k, b)))
                .find(|(_, (h, p, _))| *h == host && p == raw);
            let mut shares = vec![(1, main.clone())];
            if let Some((k, (_, _, b))) = other {
                let ups = of(b)?;
                let is = |n: Node, ups: &Vec<String>, rank| {
                    rule(vec![n], end(&[(1, ups.clone())]), rank)
                };
                // what a request says about itself counts more than chance
                match &k.header {
                    Some((h, None, _)) => {
                        new.push(is(set("header", &[h, "always"]), &ups, 4));
                        new.push(is(set("header", &[h, "never"]), &main, 3));
                    }
                    Some((h, Some(v), false)) => new.push(is(set("header", &[h, v]), &ups, 4)),
                    Some((h, Some(v), true)) => {
                        regex::Regex::new(v).map_err(|e| format!("canary: {e}"))?;
                        new.push(is(set("header_regexp", &[h, v]), &ups, 4));
                    }
                    None => {}
                }
                if let Some(name) = &k.cookie {
                    let name = regex::escape(name);
                    let like = |v: &str| {
                        let re = format!(r"(?:^|;\s*){name}={v}(?:;|$)");
                        set("header_regexp", &["Cookie", &re])
                    };
                    new.push(is(like("always"), &ups, 2));
                    new.push(is(like("never"), &main, 1));
                }
                shares = vec![(k.of - k.weight, main), (k.weight, ups)];
            }
            new.push(rule(vec![], end(&shares), 0));
        }
        if cm.www
            && let Some(h) = &host
            && !h.starts_with("*.")
        {
            let other = match h.strip_prefix("www.") {
                Some(bare) => bare.to_string(),
                None => format!("www.{h}"),
            };
            let to = format!("{{scheme}}://{h}{{uri}}");
            let mut r = rule(vec![], set("redir", &[&to, "308"]), 0);
            (r.tls, r.conds, r.len) = (self.tls(&other, &mut |_| {}), vec![], 1);
            r.nodes = r.nodes.split_off(r.nodes.len() - 1);
            r.host = Some(other);
            new.push(r);
        }
        self.out.extend(new);
        Ok(())
    }
}

/// `$1x` is the first group and an x, not a group called `1x`.
fn groups(to: &str) -> String {
    let re = regex::Regex::new(r"\$(\d)").expect("a constant");
    re.replace_all(to, "$${$1}").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page about Kubernetes on the website says what is true.
    #[test]
    fn the_website_knows_every_annotation() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Ok(js) = std::fs::read_to_string(root.join("site/assets/k8s-data.js")) else {
            return; // the crate comes without the website
        };
        let after = |name: &str| {
            let t = js.split_once(name).unwrap().1;
            &t[t.find('[').unwrap()..t.find("];").unwrap() + 1]
        };
        let notes = after("K8S_NOTES").replace("],\n]", "]]");
        let notes: Vec<[String; 4]> = serde_json::from_str(&notes).unwrap();
        let skip: Vec<String> = serde_json::from_str(after("K8S_SKIP")).unwrap();
        let me = include_str!("ingress.rs");
        let me = me.split_once("struct Notes").unwrap().1;
        let me = me.split_once("mod tests").unwrap().0;
        let used = |k: &str| me.contains(&format!("\"{k}\""));
        let of = |s: &str| {
            let all = notes.iter().filter(|n| n[1] == s);
            all.map(|n| n[0].trim_start_matches(OURS))
                .collect::<Vec<_>>()
        };
        for k in of("works") {
            assert!(used(k), "{k} is not done");
        }
        for k in &skip {
            assert!(!used(k), "{k} is done");
            assert!(NOT_NEEDED.contains(&&**k), "{k} is unknown");
        }
        let stop = of("stop");
        assert!(NEEDED.iter().all(|k| stop.contains(k)));
        assert_eq!(stop.len(), NEEDED.len());
        for k in NOT_NEEDED.iter().chain(PARTS) {
            let told = skip.iter().any(|s| s == k) || notes.iter().any(|n| n[0].ends_with(k));
            assert!(told, "the website does not know {k}");
        }
    }

    #[test]
    fn values() {
        let is = |s: &str, want: Option<&str>| assert_eq!(vars(s).as_deref(), want, "{s}");
        is(
            "https://$host/x?rd=$escaped_request_uri",
            Some("https://{hostport}/x?rd={orig_uri_escaped}"),
        );
        is("$http_x_user$arg_a", Some("{header.x-user}{query.a}"));
        is("$secret", None);
        is("{env.HOME}", None);
        assert_eq!(groups("/a/$2x$1"), "/a/${2}x${1}");
    }

    #[test]
    fn shares() {
        let ups = |n: usize, l: &str| (0..n).map(|i| format!("{l}{i}")).collect::<Vec<_>>();
        // nine of ten to three pods, one of ten to one
        let (all, weighted) = weigh(&[(90, ups(3, "a")), (10, ups(1, "b"))]);
        assert!(weighted);
        let w: Vec<u64> = all
            .iter()
            .filter_map(|s| s.strip_prefix("weight=")?.parse().ok())
            .collect();
        assert_eq!((w[0] * 3, w.len()), (w[3] * 9, 4), "{all:?}");
        assert_eq!(
            weigh(&[(1, ups(2, "a")), (0, ups(2, "b"))]),
            (ups(2, "a"), false)
        );
        assert_eq!(weigh(&[(1, vec![])]).0.len(), 0);
    }
}
