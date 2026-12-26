//! What an app can ask for beside its host: who gets in, how often, how it is asked. The names
//! are those of the annotations of ingress-nginx, which many people know, and work as
//! `nginr/<name>` and as `nginx.ingress.kubernetes.io/<name>` on objects of Kubernetes, and
//! as `nginr.<name>` in labels and tags.
//!
//! Whoever may start an app is not always who runs nginr. So no option holds directives, and
//! none can use placeholders, which could read the environment of nginr. One that protects
//! something and can not be done keeps its paths from being served: that is noticed, a
//! missing login is not.

use super::{Tls, block, file, files, node, set, split, steady, text};
use crate::config::parser::Node;
use serde_json::{Value, json};
use std::path::Path;

/// What else there is where an app runs. Labels of containers have nothing of this.
pub(crate) trait Around {
    fn get(&self, what: What, ns: &str, name: &str) -> Option<&Value>;
    /// The addresses behind a port of a service.
    fn upstreams(&self, ns: &str, backend: &Value) -> Result<Vec<String>, String>;
    /// Whether plain HTTP may go to a name that is not known from here.
    fn by_name(&self) -> bool {
        false
    }
}

pub(crate) enum What {
    Secret,
    Config,
    Service,
}

pub(crate) struct Nothing;

impl Around for Nothing {
    fn get(&self, _: What, _: &str, _: &str) -> Option<&Value> {
        None
    }
    fn upstreams(&self, _: &str, _: &Value) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    // a network of containers has names, and nobody here has a list of them
    fn by_name(&self) -> bool {
        true
    }
}

pub(crate) const NGINX: &str = "nginx.ingress.kubernetes.io/";
pub(crate) const OURS: &str = "nginr/";

/// They tune how nginx works inside, and nginr has nothing to tune there. One line in the log
/// says so.
pub(crate) const NOT_NEEDED: &[&str] = &[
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
pub(crate) const NEEDED: &[&str] = &[
    "auth-snippet",
    "modsecurity-snippet",
    "server-snippet",
    "stream-snippet",
];

/// They keep somebody out. One without a value is a mistake, such as a variable that is not
/// set, and never a reason to let everybody in.
const GUARDS: &[&str] = &[
    "allowlist-source-range",
    "auth-secret",
    "auth-tls-secret",
    "auth-type",
    "auth-url",
    "auth-users",
    "denylist-source-range",
    "import",
    "limit-connections",
    "limit-rpm",
    "limit-rps",
    "waf",
    "whitelist-source-range",
];

const SWITCHES: &[&str] = &[
    "auth-tls-pass-certificate-to-upstream",
    "canary",
    "compress",
    "cors-allow-credentials",
    "enable-access-log",
    "enable-cors",
    "enable-modsecurity",
    "enable-owasp-core-rules",
    "force-ssl-redirect",
    "from-to-www-redirect",
    "service-upstream",
    "session-cookie-secure",
    "ssl-passthrough",
    "ssl-redirect",
    "strip-path",
    "use-regex",
];

/// Yes or no, however somebody writes it.
pub(crate) fn switch(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "t" | "1" | "on" | "yes" => Some(true),
        "false" | "f" | "0" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// Parts of something else, which say nothing without it.
pub(crate) const PARTS: &[&str] = &[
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
    "network",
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

pub(crate) struct Notes<'a> {
    pub all: Vec<(&'a str, &'a str)>,
    pub used: std::cell::RefCell<Vec<&'a str>>,
}

impl<'a> Notes<'a> {
    pub fn of(v: &'a Value) -> Notes<'a> {
        let all = v["metadata"]["annotations"].as_object();
        let all = all.into_iter().flatten().filter_map(|(k, v)| {
            let v = v.as_str()?.trim();
            // for ingress-nginx an empty one is none, and charts write such
            let old = k.strip_prefix(NGINX);
            let old = old.filter(|k| !v.is_empty() || *k == "auth-tls-secret");
            Some((old.or_else(|| k.strip_prefix(OURS))?, v))
        });
        Notes {
            all: all.collect(),
            used: Default::default(),
        }
    }

    /// Labels, by their names without `nginr.`.
    pub fn labels(all: &'a [(String, String)]) -> Notes<'a> {
        Notes {
            all: all.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
            used: Default::default(),
        }
    }

    pub fn get(&self, k: &str) -> Option<&'a str> {
        let (k, v) = self.all.iter().find(|(n, _)| *n == k)?;
        self.used.borrow_mut().push(k);
        Some(*v).filter(|v| !v.is_empty())
    }

    pub fn on(&self, k: &str) -> bool {
        self.get(k).and_then(switch) == Some(true)
    }

    pub fn off(&self, k: &str) -> bool {
        self.get(k).and_then(switch) == Some(false)
    }

    /// A value that goes into a config as text.
    pub fn plain(&self, k: &str) -> Result<Option<&'a str>, String> {
        let v = self.get(k);
        match v.filter(|v| v.contains(['{', '}', '\\']) || v.chars().any(char::is_control)) {
            Some(v) => Err(format!("{k} can not be '{v}'")),
            None => Ok(v),
        }
    }

    pub fn number(&self, k: &str) -> Result<Option<u32>, String> {
        let v = self.get(k).map(|v| v.trim_end_matches('s').parse());
        v.transpose().map_err(|_| format!("{k} has to be a number"))
    }
}

/// `$host` and others as placeholders. None if there is one that nginr does not know.
pub(crate) fn vars(s: &str) -> Option<String> {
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
pub(crate) fn fields(
    c: &dyn Around,
    ns: &str,
    k: &str,
    v: &str,
) -> Result<Vec<(String, String)>, String> {
    let (at, name) = v.split_once('/').unwrap_or((ns, v));
    if at != ns {
        return Err(format!("{k} names a ConfigMap of another namespace"));
    }
    let m = c.get(What::Config, ns, name);
    let m = m.ok_or_else(|| format!("{k}: there is no ConfigMap {name}"))?;
    let all = m["data"].as_object().into_iter().flatten();
    all.map(|(f, v)| field(f, v.as_str().unwrap_or("").trim()))
        .collect()
}

/// A field and its value, neither of which can do more than that.
pub(crate) fn field(name: &str, v: &str) -> Result<(String, String), String> {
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
pub(crate) fn words(s: &str) -> Option<Vec<Vec<String>>> {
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
pub(crate) fn snippet(s: &str) -> Result<(Vec<Node>, Vec<Node>), String> {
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
pub(crate) struct Cors {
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
pub(crate) struct Common {
    /// What comes before the app is asked, in this order.
    pub before: Vec<Node>,
    /// Options of the proxy.
    pub proxy: Vec<Node>,
    pub transport: Vec<Node>,
    pub scheme: &'static str,
    /// The end: nothing is asked.
    pub instead: Option<Node>,
    pub rewrite: Option<String>,
    pub regex: bool,
    pub strip: bool,
    pub aliases: Vec<String>,
    pub cluster_ip: bool,
    /// Plain HTTP is answered too, and not only sent to HTTPS.
    pub http_too: bool,
    pub www: bool,
    /// Something in front of nginr does the TLS, and plain HTTP is sent there.
    pub force: bool,
    pub client_ca: Option<(std::path::PathBuf, &'static str)>,
    pub imports: Vec<String>,
    /// Other pods, for when the service has none.
    pub spare: Vec<String>,
    /// TLS goes on to the pods as it comes.
    pub through: bool,
    /// Whoever knows the app does not say at once when a copy of it has died.
    pub watch: bool,
    /// What was read and left out.
    pub idle: Vec<String>,
}

pub(crate) fn sizes(v: &str) -> bool {
    crate::util::parse_size(v).is_some()
}

pub(crate) fn common(
    n: &Notes,
    c: &dyn Around,
    ns: &str,
    dir: &Path,
    warn: &mut dyn FnMut(String),
) -> Result<Common, String> {
    let skip: Vec<String> = split(n.get("ignore").unwrap_or(""));
    let ignored = |k: &str| skip.iter().any(|s| s == k);
    for (k, v) in &n.all {
        if NEEDED.contains(k) && !ignored(k) && !v.is_empty() && *v != "false" {
            return Err(format!(
                "nginr can not do {k}. If it works without, say so with the annotation nginr/ignore: \"{k}\""
            ));
        }
    }
    for (k, v) in n.all.iter().filter(|(k, _)| !ignored(k)) {
        if v.is_empty() && GUARDS.contains(k) {
            return Err(format!("{k} is empty"));
        }
        if !v.is_empty() && SWITCHES.contains(k) && switch(v).is_none() {
            warn(format!("{k} is true or false, not {v}"));
        }
    }
    let secret = |k: &str| -> Result<Option<&Value>, String> {
        let Some(s) = n.get(k) else { return Ok(None) };
        let (at, name) = s.split_once('/').unwrap_or((ns, s));
        if at != ns {
            return Err(format!("{k} names a secret of another namespace"));
        }
        let v = c.get(What::Secret, ns, name);
        v.map(Some)
            .ok_or_else(|| format!("{k}: there is no secret {name}"))
    };
    let mut before = Vec::new();
    if n.off("enable-access-log") {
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
        .any(|(k, _)| ["auth-type", "auth-url", "auth-users"].contains(k));
    // who has to log in
    let mut who = "*";
    for (k, what) in [
        ("denylist-source-range", "deny"),
        ("whitelist-source-range", "allow"),
        ("allowlist-source-range", "allow"),
    ] {
        if let Some(v) = n.plain(k)? {
            let nets = split(v);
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
        let origins = split(&text("cors-allow-origin", "*")?);
        before.extend(
            Cors {
                origins,
                methods: text("cors-allow-methods", "GET, PUT, POST, DELETE, PATCH, OPTIONS")?,
                headers: text(
                    "cors-allow-headers",
                    "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization",
                )?,
                expose: text("cors-expose-headers", "")?,
                credentials: !n.off("cors-allow-credentials"),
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
                let nets = split(w);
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
                let nets = split(w);
                let mut args = vec!["client_ip"];
                args.extend(refs(&nets));
                before.push(block("@limit-conn", &[], vec![set("not", &args)]));
                before.push(set("limit_conn", &["@limit-conn", &v]));
            }
            None => before.push(set("limit_conn", &[&v])),
        }
    }

    // logins
    let mut basic = |lines: &str| -> Result<(), String> {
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
            return Err("there are no users to log in".into());
        }
        let realm = n.plain("auth-realm")?.unwrap_or("Authentication Required");
        // a path would be taken for a matcher
        let realm = realm.trim_start_matches(['/', '@', '*']);
        before.push(block("basic_auth", &[who, realm], users));
        Ok(())
    };
    if let Some(all) = n.plain("auth-users")? {
        basic(&all.replace(',', "\n"))?;
    }
    match n.get("auth-type") {
        None => {}
        Some("basic") => {
            let s = secret("auth-secret")?.ok_or("auth-type needs auth-secret")?;
            let text = |k: &str| text(s, k);
            let lines = match n.get("auth-secret-type") {
                Some("auth-map") => {
                    let all = s["data"].as_object().into_iter().flatten();
                    let all = all.filter_map(|(k, _)| Some(format!("{k}:{}", text(k)?)));
                    all.collect::<Vec<_>>().join("\n")
                }
                _ => text("auth").ok_or("the secret of auth-secret has no 'auth'")?,
            };
            basic(&lines)?;
        }
        Some(other) => return Err(format!("nginr can not do auth-type {other}")),
    }
    if let Some(url) = n.get("auth-url") {
        before.push(ask(n, c, ns, url, who)?);
    }

    match n.get("waf") {
        None | Some("off" | "false") => {}
        Some("on" | "true" | "block") => before.push(set("waf", &[])),
        Some("detect") => before.push(set("waf", &["detect"])),
        Some(o) => return Err(format!("waf is on, off or detect, not {o}")),
    }
    if n.on("compress") {
        before.push(set("encode", &[]));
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
                let ca = text(s, "ca.crt").ok_or("the secret has no ca.crt")?;
                let f = file(dir, &ca, "ca")?;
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
    if let Some(o) = n.get("affinity").filter(|o| *o != "cookie") {
        warn(format!("affinity can only be cookie, not {o}"));
    }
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
        if n.on("session-cookie-secure") || same.is_some_and(|s| s.eq_ignore_ascii_case("none")) {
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
            // the same idea as in ingress-nginx
            Some("smart" | "ewma") => Some(vec!["smart".into()]),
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
        let s = c.get(What::Service, ns, name);
        s.map(|s| s["spec"]["ports"][0]["port"].clone())
    };
    if let Some(name) = n.get("default-backend") {
        let port = port(name).ok_or_else(|| format!("there is no service {name}"))?;
        let b = json!({"service": {"name": name, "port": {"number": port}}});
        spare = c.upstreams(ns, &b)?;
    }
    if let Some(v) = n.get("custom-http-errors") {
        let codes = split(v);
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
                steady(),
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
        let ca = text(s, "ca.crt").ok_or("the secret of auth-tls-secret has no ca.crt")?;
        let page = n.get("auth-tls-error-page");
        let mode = match verify {
            // a handshake that fails can not lead to a page
            "on" if page.is_some() => "verify_if_given",
            "on" => "require_and_verify",
            "optional" => "verify_if_given",
            o => return Err(format!("nginr can not do auth-tls-verify-client {o}")),
        };
        client_ca = Some((file(dir, &ca, "ca")?, mode));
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
    let limits = ["limit-rps", "limit-rpm", "limit-connections"];
    if through && limits.iter().any(|k| n.get(k).is_some()) {
        warn("with ssl-passthrough nginr sees no requests, so it does not count them".into());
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
        aliases: split(n.plain("server-alias")?.unwrap_or("")),
        cluster_ip: n.on("service-upstream"),
        http_too: n.off("ssl-redirect") && !n.on("force-ssl-redirect"),
        www: n.on("from-to-www-redirect"),
        force: n.on("force-ssl-redirect"),
        client_ca,
        imports: split(n.get("import").unwrap_or("")),
        spare,
        through,
        watch: false,
        idle: Vec::new(),
    };
    done.sees()?;
    // ModSecurity only watches, unless it is asked for by our own name
    if through && !matches!(n.get("waf"), None | Some("off" | "false")) {
        return Err(BLIND.into());
    }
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
    // a typo in what keeps people out must not let them in
    for k in &rest {
        if let Some(g) = GUARDS.iter().find(|g| crate::util::distance(k, g) <= 2) {
            return Err(format!("there is no {k}, it is written {g}"));
        }
    }
    if !rest.is_empty() {
        warn(format!("nginr does nothing with {}", rest.join(", ")));
    }
    let idle = n.all.iter().map(|(k, _)| *k);
    let idle = idle.filter(|k| NOT_NEEDED.contains(k) && !ignored(k));
    done.idle = idle.map(str::to_string).collect();
    Ok(done)
}

/// What annotations with the prefix `nginr/` ask for, for a route of the Gateway API.
pub(crate) fn of_route(
    c: &dyn Around,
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

pub(crate) fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// Another service, by its address.
pub(crate) struct Other {
    https: bool,
    /// As it stands in the address, with the port if there is one.
    at: String,
    host: String,
    path: String,
    /// In this cluster.
    inside: bool,
    to: Vec<String>,
}

pub(crate) fn other(c: &dyn Around, ns: &str, k: &str, url: &str) -> Result<Other, String> {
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
    let inside = inside.filter(|(name, at)| c.get(What::Service, at, name).is_some());
    let to: Vec<String> = match inside {
        Some((name, at)) => {
            let b = json!({"service": {"name": name, "port": {"number": port}}});
            let ups = c.upstreams(at, &b)?;
            if ups.is_empty() {
                return Err(format!("{k}: no pod of {host} is ready"));
            }
            let scheme = if https { "https://" } else { "" };
            ups.iter().map(|u| format!("{scheme}{u}")).collect()
        }
        None if https => vec![format!("https://{host}:{port}")],
        // not what listens on the machine of nginr itself
        None if c.by_name()
            && crate::http::valid_host(host.as_bytes())
            && !host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
            && !host.to_ascii_lowercase().ends_with(".localhost")
            && host.parse::<std::net::Ipv4Addr>().is_err()
            && !host.contains(['[', ':']) =>
        {
            vec![format!("{host}:{port}")]
        }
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
pub(crate) fn mirror(n: &Notes, c: &dyn Around, ns: &str, url: &str) -> Result<Node, String> {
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
pub(crate) fn ask(
    n: &Notes,
    c: &dyn Around,
    ns: &str,
    url: &str,
    who: &str,
) -> Result<Node, String> {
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
        let names = split(h);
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

pub(crate) fn told(name: &str, idle: &[String]) -> String {
    format!(
        "{name}: not needed in nginr and left out: {}",
        idle.join(", ")
    )
}

const BLIND: &str = "with ssl-passthrough nginr sees no requests, so it can not keep anybody out";

impl Common {
    /// Whether nginr sees what it has to look at.
    pub fn sees(&self) -> Result<(), String> {
        let guards = ["allow", "deny", "basic_auth", "forward_auth"];
        let guarded = self.before.iter().any(|b| guards.contains(&b.name.as_str()))
            || self.client_ca.is_some()
            // nobody knows what is in there
            || !self.imports.is_empty();
        match self.through && guarded {
            true => Err(BLIND.into()),
            false => Ok(()),
        }
    }

    /// For paths that can not be served as they are meant to be.
    pub fn broken() -> Common {
        Common {
            instead: Some(set(
                "respond",
                &["this path can not be served, see the log of nginr", "503"],
            )),
            ..Common::default()
        }
    }
}
