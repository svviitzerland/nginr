//! What an Ingress asks for, with the annotations of ingress-nginx, which many clusters are
//! full of. Each works as `nginx.ingress.kubernetes.io/<name>` and as `nginr/<name>`.
//!
//! Whoever may write an Ingress is not always who runs nginr. So no annotation holds
//! directives, and none can use placeholders, which could read the environment of nginr. One
//! that protects something and can not be done keeps its paths from being served: that is
//! noticed, a missing login is not.

use super::{Cfg, Cluster, Key, Kind, Rule, Tls, block, files, node, set, wildcard};
use crate::config::parser::Node;
use serde_json::{Value, json};
use std::path::Path;

const NGINX: &str = "nginx.ingress.kubernetes.io/";
const OURS: &str = "nginr/";

/// They tune what nginr does by itself, or say what it does anyway.
const NO_MATTER: &[&str] = &[
    "affinity-mode",
    "affinity-canary-behavior",
    "auth-cache-duration",
    "auth-cache-key",
    "auth-keepalive",
    "auth-keepalive-requests",
    "auth-keepalive-share-vars",
    "auth-keepalive-timeout",
    "auth-method",
    "auth-proxy-set-headers",
    "client-body-buffer-size",
    "connection-proxy-header",
    "enable-access-log",
    "enable-global-auth",
    "enable-opentelemetry",
    "enable-opentracing",
    "enable-rewrite-log",
    "host",
    "http2-push-preload",
    "path",
    "port",
    "opentelemetry-trust-incoming-span",
    "preserve-trailing-slash",
    "proxy-buffer-size",
    "proxy-buffering",
    "proxy-buffers-number",
    "proxy-busy-buffers-size",
    "proxy-http-version",
    "proxy-max-temp-file-size",
    "proxy-request-buffering",
    "proxy-send-timeout",
    "proxy-ssl-ciphers",
    "proxy-ssl-protocols",
    "proxy-ssl-server-name",
    "proxy-ssl-verify-depth",
    "session-cookie-change-on-failure",
    "session-cookie-conditional-samesite-none",
    "session-cookie-expires",
    "session-cookie-max-age",
    "session-cookie-path",
    "session-cookie-samesite",
    "session-cookie-secure",
    "ssl-ciphers",
    "ssl-prefer-server-ciphers",
    "tls",
    "tls-secret",
    "upstream-hash-by-subset",
    "upstream-hash-by-subset-size",
];

/// Parts of something that is not turned on, or that changes little.
const PARTS: &[&str] = &[
    "auth-always-set-cookie",
    "auth-realm",
    "auth-request-redirect",
    "auth-response-headers",
    "auth-secret",
    "auth-secret-type",
    "auth-signin",
    "auth-signin-redirect-param",
    "auth-tls-error-page",
    "auth-tls-pass-certificate-to-upstream",
    "auth-tls-secret",
    "auth-tls-verify-client",
    "auth-tls-verify-depth",
    "cors-allow-credentials",
    "cors-allow-headers",
    "cors-allow-methods",
    "cors-allow-origin",
    "cors-expose-headers",
    "cors-max-age",
    "limit-burst-multiplier",
    "limit-whitelist",
    "permanent-redirect-code",
    "proxy-next-upstream-timeout",
    "proxy-next-upstream-tries",
    "proxy-ssl-name",
    "proxy-ssl-secret",
    "proxy-ssl-verify",
    "session-cookie-domain",
    "session-cookie-name",
    "temporal-redirect-code",
];

/// Without them somebody gets in who should not, or gets something else than meant.
const NEEDED: &[&str] = &[
    "auth-snippet",
    "auth-tls-match-cn",
    "configuration-snippet",
    "limit-connections",
    "modsecurity-snippet",
    "server-snippet",
    "ssl-passthrough",
    "stream-snippet",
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
struct Common {
    /// What comes before the app is asked, in this order.
    before: Vec<Node>,
    /// Options of the proxy.
    proxy: Vec<Node>,
    transport: Vec<Node>,
    scheme: &'static str,
    /// The end: nothing is asked.
    instead: Option<Node>,
    rewrite: Option<String>,
    regex: bool,
    strip: bool,
    aliases: Vec<String>,
    cluster_ip: bool,
    /// Plain HTTP is answered too, and not only sent to HTTPS.
    http_too: bool,
    www: bool,
    client_ca: Option<(std::path::PathBuf, &'static str)>,
    imports: Vec<String>,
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

    // who gets in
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
            before.push(set(what, &refs(&nets)));
            if what == "allow" {
                before.push(set("deny", &["all"]));
            }
        }
    }
    if n.get("satisfy") == Some("any") && !ignored("satisfy") {
        return Err("nginr can not do satisfy: any".into());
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
            before.push(block("basic_auth", &["*", realm], users));
        }
        Some(other) => return Err(format!("nginr can not do auth-type {other}")),
    }
    if let Some(url) = n.get("auth-url") {
        before.push(ask(n, c, ns, url)?);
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
        match n.get("proxy-ssl-verify") {
            Some("on") => {
                let s = secret("proxy-ssl-secret")?.ok_or("proxy-ssl-verify needs a secret")?;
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
    match n.get("proxy-next-upstream") {
        Some("off") => proxy.push(set("lb_retries", &["0"])),
        _ => {
            if let Some(t) = n.number("proxy-next-upstream-tries")?.filter(|t| *t > 0) {
                proxy.push(set("lb_retries", &[&(t - 1).to_string()]));
            }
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
        proxy.push(set("lb_policy", &refs(&p)));
    }
    if let Some(h) = n.get("upstream-vhost") {
        let h = vars(h).ok_or_else(|| format!("upstream-vhost can not be '{h}'"))?;
        proxy.push(set("header_up", &["Host", &h]));
    }
    if let Some(p) = n.plain("x-forwarded-prefix")? {
        proxy.push(set("header_up", &["X-Forwarded-Prefix", p]));
    }

    // the client shows a certificate
    let mut client_ca = None;
    let verify = n.get("auth-tls-verify-client").unwrap_or("on");
    if n.all.iter().any(|(k, _)| *k == "auth-tls-secret") && verify != "off" {
        let s = secret("auth-tls-secret")?.ok_or("auth-tls-secret is empty")?;
        let ca = super::text(s, "ca.crt").ok_or("the secret of auth-tls-secret has no ca.crt")?;
        let mode = match verify {
            "on" => "require_and_verify",
            "optional" => "verify_if_given",
            o => return Err(format!("nginr can not do auth-tls-verify-client {o}")),
        };
        client_ca = Some((super::file(dir, &ca, "ca")?, mode));
    }

    let done = Common {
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
    };
    let used = n.used.borrow();
    let known = |k: &&str| {
        used.contains(k)
            || PARTS.contains(k)
            || NO_MATTER.contains(k)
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
    Ok(done)
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// `auth-url`: another service says who gets in.
fn ask(n: &Notes, c: &Cluster, ns: &str, url: &str) -> Result<Node, String> {
    let bad = || format!("auth-url can not be '{url}'");
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return Err(bad()),
    };
    let i = rest.find('/').unwrap_or(rest.len());
    let (at, path) = rest.split_at(i);
    let path = vars(if path.is_empty() { "/" } else { path }).ok_or_else(bad)?;
    if at.is_empty() || at.contains(['$', '{', '@', ' ', '?']) {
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
                return Err(format!(
                    "no pod of {host} is ready, and nobody gets in without"
                ));
            }
            let scheme = if https { "https://" } else { "" };
            ups.iter().map(|u| format!("{scheme}{u}")).collect()
        }
        None if https => vec![format!("https://{host}:{port}")],
        None => return Err(format!("auth-url: there is no service {host}")),
    };
    let mut opts = vec![set("uri", &[&path]), set("header_up", &["Host", at])];
    if https && inside.is_some() {
        opts.push(block(
            "transport",
            &["http"],
            vec![set("tls_server_name", &[host])],
        ));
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
    let (ups, weighted) = weigh(shares);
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

/// Everything the Ingresses of our classes ask for, and what is wrong with them.
pub(super) fn rules(c: &Cluster, cfg: &Cfg, dir: &Path) -> (Vec<Rule>, Vec<String>) {
    let (mut out, mut errors) = (Vec::new(), Vec::new());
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
    (out, errors)
}

impl Common {
    /// For paths that can not be served as they are meant to be.
    fn broken() -> Common {
        Common {
            before: Vec::new(),
            proxy: Vec::new(),
            transport: Vec::new(),
            scheme: "",
            instead: Some(set(
                "respond",
                &[
                    "the Ingress for this path can not be served, see the log of nginr",
                    "503",
                ],
            )),
            rewrite: None,
            regex: false,
            strip: false,
            aliases: Vec::new(),
            cluster_ip: false,
            http_too: false,
            www: false,
            client_ca: None,
            imports: Vec::new(),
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
            let known = NO_MATTER.contains(&&**k) || PARTS.contains(&&**k);
            assert!(known, "{k} is unknown");
        }
        let stop = of("stop");
        assert!(NEEDED.iter().all(|k| stop.contains(k)));
        assert_eq!(stop.len(), NEEDED.len() + 1, "and satisfy");
        for k in NO_MATTER.iter().chain(PARTS) {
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
