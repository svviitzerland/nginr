//! The Gateway API: GatewayClass, Gateway, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and
//! UDPRoute, with ReferenceGrants. nginr serves all Gateways of its classes itself, it does
//! not start servers for them. What became of each object is written into its status.

use super::ingress::{Cors, Share, weigh};
use super::{Cfg, Cluster, Key, Kind, Rule, Stream, Tls, block, born, files, nobody, node, set};
use crate::config::parser::Node;
use serde_json::{Value, json};
use std::path::Path;

const GROUP: &str = "gateway.networking.k8s.io";
/// How GatewayClasses name us.
const CONTROLLER: &str = "svviitzerland.github.io/nginr";

/// The option of a listener for certificates that nginr gets itself, one for each name that a
/// route brings.
const CERTIFICATE: &str = "svviitzerland.github.io/certificate";

/// What an object should say about itself.
pub(super) type Status = (Kind, Key, Value);

#[derive(Default)]
pub(super) struct Found {
    pub rules: Vec<Rule>,
    pub streams: Vec<Stream>,
    pub status: Vec<Status>,
    /// What listeners want to be reached at.
    pub ports: std::collections::BTreeSet<(u16, &'static str)>,
    pub errors: Vec<String>,
}

struct Listener<'a> {
    gateway: &'a Key,
    born: &'a str,
    name: &'a str,
    port: u16,
    protocol: &'a str,
    host: Option<String>,
    from: &'a Value,
    kinds: Vec<Kind>,
    /// None if it can not be used.
    tls: Option<Tls>,
    attached: usize,
    conditions: Vec<Value>,
}

fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn condition(kind: &str, good: bool, reason: &str, message: &str, of: &Value) -> Value {
    json!({
        "type": kind,
        "status": if good { "True" } else { "False" },
        "reason": reason,
        "message": message,
        "observedGeneration": of["metadata"]["generation"],
    })
}

/// Text that is meant as it stands.
fn literal(v: &str) -> Result<String, String> {
    match v.chars().any(char::is_control) || v.contains('\\') {
        true => Err(format!("the value {v:?} can not be used")),
        false => Ok(v.replace('{', "\\{").replace('}', "\\}")),
    }
}

/// The names that both allow. `*.a.com` stands for any depth here.
fn both(a: Option<&str>, b: Option<&str>) -> Option<Option<String>> {
    let covers = |w: &str, h: &str| w.strip_prefix('*').is_some_and(|e| h.ends_with(e));
    match (a, b) {
        (None, x) | (x, None) => Some(x.map(str::to_string)),
        (Some(a), Some(b)) if a == b || covers(a, b) => Some(Some(b.into())),
        (Some(a), Some(b)) if covers(b, a) => Some(Some(a.into())),
        _ => None,
    }
}

/// Whether the owner of `to` lets objects of `from` in another namespace use it.
fn granted(c: &Cluster, from: (Kind, &str), to: (&str, &str, &str)) -> bool {
    let (kind, ns) = from;
    let (what, at, name) = to;
    ns == at
        || c.of(Kind::Grant).any(|((g, _), v)| {
            let is = |v: &Value, k: &str, w: &str| v[k].as_str().unwrap_or("") == w;
            g == at
                && list(&v["spec"]["from"]).any(|f| {
                    is(f, "group", GROUP) && is(f, "kind", kind.name()) && is(f, "namespace", ns)
                })
                && list(&v["spec"]["to"]).any(|t| {
                    is(t, "group", "")
                        && is(t, "kind", what)
                        && (t["name"].is_null() || t["name"] == name)
                })
        })
}

fn listeners<'a>(
    c: &Cluster,
    k: &'a Key,
    g: &'a Value,
    dir: &Path,
    errors: &mut Vec<String>,
) -> Vec<Listener<'a>> {
    let mut out: Vec<Listener> = Vec::new();
    for l in list(&g["spec"]["listeners"]) {
        let protocol = l["protocol"].as_str().unwrap_or("");
        let mode = l["tls"]["mode"].as_str().unwrap_or("Terminate");
        let can = match (protocol, mode) {
            ("HTTP", _) | ("HTTPS", "Terminate") => vec![Kind::Http, Kind::Grpc],
            ("TLS", "Passthrough") => vec![Kind::Tls],
            ("TCP", _) => vec![Kind::Tcp],
            ("UDP", _) => vec![Kind::Udp],
            _ => vec![],
        };
        let asked = l["allowedRoutes"]["kinds"].as_array();
        let kinds: Vec<Kind> = match asked {
            None => can.clone(),
            Some(a) => {
                let ok = |k: &Kind| {
                    a.iter().any(|v| {
                        v["kind"] == k.name() && v["group"].as_str().unwrap_or(GROUP) == GROUP
                    })
                };
                can.iter().copied().filter(ok).collect()
            }
        };
        let port = l["port"].as_u64().unwrap_or(0) as u16;
        let host = l["hostname"].as_str().filter(|h| !h.is_empty());
        let host = host.map(str::to_ascii_lowercase);

        // its certificate
        let mut refs = (true, "ResolvedRefs", String::new());
        let mut tls = Some(Tls::None);
        if protocol == "HTTPS" {
            let r = &l["tls"]["certificateRefs"][0];
            let ns = r["namespace"].as_str().unwrap_or(&k.0);
            let name = r["name"].as_str().unwrap_or("");
            let kind = r["kind"].as_str().unwrap_or("Secret");
            let made = if r.is_null() && l["tls"]["options"][CERTIFICATE] == "auto" {
                Ok(Tls::Auto)
            } else if r.is_null() {
                Err(("InvalidCertificateRef", "it names no certificate".into()))
            } else if kind != "Secret" || !r["group"].as_str().unwrap_or("").is_empty() {
                Err(("InvalidCertificateRef", format!("{kind} is no Secret")))
            } else if !granted(c, (Kind::Gateway, &k.0), ("Secret", ns, name)) {
                let e = format!("{ns} has no ReferenceGrant for the secret {name}");
                Err(("RefNotPermitted", e))
            } else {
                match c.get(Kind::Secret, ns, name) {
                    None => Err(("InvalidCertificateRef", format!("no secret {ns}/{name}"))),
                    Some(s) => files(dir, s)
                        .and_then(|t| super::usable_files(&t).map(|()| t))
                        .map_err(|e| ("InvalidCertificateRef", format!("the secret {name} {e}"))),
                }
            };
            tls = match made {
                Ok(t) => Some(t),
                Err((why, e)) => {
                    refs = (false, why, e);
                    None
                }
            };
        }
        if let Some(a) = asked
            && a.len() > kinds.len()
            && refs.0
        {
            refs = (
                false,
                "InvalidRouteKinds",
                "a kind does not fit its protocol".into(),
            );
        }
        let clash = out
            .iter()
            .find(|o| o.port == port && (o.protocol == "UDP") == (protocol == "UDP"))
            .filter(|o| {
                // both say in the TLS hello which one is meant
                let named = |p: &str| matches!(p, "HTTPS" | "TLS");
                let same = o.protocol == protocol || named(o.protocol) && named(protocol);
                !same || o.host == host
            });
        let accepted = if can.is_empty() {
            let why = match protocol {
                "TLS" => "UnsupportedValue",
                _ => "UnsupportedProtocol",
            };
            Some((why, format!("nginr can not do {protocol} with {mode}")))
        } else if let Some(o) = clash {
            let why = match o.protocol == protocol {
                true => "HostnameConflict",
                false => "ProtocolConflict",
            };
            Some((why, format!("{} has port {port} already", o.name)))
        } else if host
            .as_deref()
            .is_some_and(|h| super::check_host(h).is_err())
        {
            Some(("UnsupportedValue", "that is no hostname".into()))
        } else {
            None
        };
        let good = accepted.is_none() && tls.is_some();
        let name = l["name"].as_str().unwrap_or("");
        for e in [
            accepted.as_ref().map(|a| &a.1),
            (!refs.0).then_some(&refs.2),
        ]
        .into_iter()
        .flatten()
        {
            errors.push(format!("{}/{}: listener {name}: {e}", k.0, k.1));
        }
        let (why, text) = accepted.clone().unwrap_or(("Accepted", String::new()));
        let mut conditions = vec![
            condition("Accepted", accepted.is_none(), why, &text, g),
            condition(
                "Programmed",
                good,
                if good { "Programmed" } else { "Invalid" },
                "",
                g,
            ),
            condition("ResolvedRefs", refs.0, refs.1, &refs.2, g),
        ];
        if why.ends_with("Conflict") {
            conditions.push(condition("Conflicted", true, why, &text, g));
        }
        out.push(Listener {
            gateway: k,
            born: born(g),
            name,
            port,
            protocol,
            host,
            from: &l["allowedRoutes"]["namespaces"],
            kinds: if accepted.is_none() { kinds } else { vec![] },
            tls,
            attached: 0,
            conditions,
        });
    }
    out
}

fn allowed(c: &Cluster, l: &Listener, ns: &str) -> bool {
    match l.from["from"].as_str().unwrap_or("Same") {
        "All" => true,
        "Selector" => {
            let of = c.get(Kind::Namespace, "", ns);
            let label = |k: &str| of.and_then(|n| n["metadata"]["labels"][k].as_str());
            let s = &l.from["selector"];
            let all = s["matchLabels"].as_object().into_iter().flatten();
            of.is_some()
                && all.into_iter().all(|(k, v)| label(k) == v.as_str())
                && list(&s["matchExpressions"]).all(|e| {
                    let has = label(e["key"].as_str().unwrap_or(""));
                    let among = list(&e["values"]).any(|v| has.is_some() && v.as_str() == has);
                    match e["operator"].as_str() {
                        Some("In") => among,
                        Some("NotIn") => !among,
                        Some("Exists") => has.is_some(),
                        Some("DoesNotExist") => has.is_none(),
                        _ => false,
                    }
                })
        }
        _ => ns == l.gateway.0,
    }
}

/// The pods a rule sends to, with what is wrong. A backend that can not be used gets its
/// share of the requests all the same if there are others, and they take it.
struct Backends {
    shares: Vec<Share>,
    scheme: &'static str,
    /// The reason in the words of the Gateway API, and in ours.
    wrong: Option<(&'static str, String)>,
    any: bool,
}

fn backends(c: &Cluster, cfg: &Cfg, kind: Kind, ns: &str, rule: &Value) -> Backends {
    let mut b = Backends {
        shares: Vec::new(),
        scheme: if kind == Kind::Grpc { "h2c://" } else { "" },
        wrong: None,
        any: false,
    };
    for r in list(&rule["backendRefs"]) {
        let at = r["namespace"].as_str().unwrap_or(ns);
        let name = r["name"].as_str().unwrap_or("");
        let what = r["kind"].as_str().unwrap_or("Service");
        let made = if what != "Service" || !r["group"].as_str().unwrap_or("").is_empty() {
            Err(("InvalidKind", format!("{what} is no Service")))
        } else if !granted(c, (kind, ns), ("Service", at, name)) {
            let e = format!("{at} has no ReferenceGrant for the service {name}");
            Err(("RefNotPermitted", e))
        } else {
            let service = json!({"service": {"name": name, "port": {"number": r["port"]}}});
            let ups = c.upstreams(at, &service, cfg.external);
            ups.map_err(|e| ("BackendNotFound", e))
        };
        match made {
            Ok(ups) => {
                b.any = true;
                b.shares
                    .push((r["weight"].as_u64().unwrap_or(1) as u32, ups));
                let s = c.get(Kind::Service, at, name);
                let port =
                    s.and_then(|s| list(&s["spec"]["ports"]).find(|p| p["port"] == r["port"]));
                if port.is_some_and(|p| p["appProtocol"] == "kubernetes.io/h2c") {
                    b.scheme = "h2c://";
                }
            }
            Err(e) => b.wrong = b.wrong.or(Some(e)),
        }
    }
    b
}

/// The pods as arguments of a proxy, and its options.
fn pods(b: &Backends, scheme: &str, mut opts: Vec<Node>, name: &str) -> Option<Node> {
    let (ups, weighted) = weigh(&b.shares);
    if ups.is_empty() {
        return None;
    }
    opts.push(super::steady());
    if weighted {
        opts.push(set("lb_policy", &["round_robin"]));
    }
    let to: Vec<String> = ups
        .iter()
        .map(|u| match u.starts_with("weight=") {
            true => u.clone(),
            false => format!("{scheme}{u}"),
        })
        .collect();
    let to: Vec<&str> = to.iter().map(String::as_str).collect();
    let mut n = node(name, &to, None);
    if !opts.is_empty() {
        n.block = Some(opts);
    }
    Some(n)
}

/// What has to be true of a request, and how much that says.
struct Match {
    conds: Vec<Node>,
    len: usize,
    exact: bool,
    rank: usize,
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn header(h: &Value) -> Result<Node, String> {
    let (name, value) = (text(h, "name"), text(h, "value"));
    let whole = match h["type"].as_str() {
        Some("RegularExpression") => format!("^(?:{value})$"),
        _ if value.contains('*') => format!("^{}$", regex::escape(value)),
        _ => return Ok(set("header", &[name, value])),
    };
    regex::Regex::new(&whole).map_err(|e| format!("'{value}': {e}"))?;
    Ok(set("header_regexp", &[name, &whole]))
}

fn matches(kind: Kind, m: &Value) -> Result<Match, String> {
    let mut out = Match {
        conds: Vec::new(),
        len: 1,
        exact: false,
        rank: 0,
    };
    if kind == Kind::Grpc {
        let m = &m["method"];
        let (service, method) = (text(m, "service"), text(m, "method"));
        if m["type"] == "RegularExpression" {
            return Err("nginr can not do a pattern for a method of gRPC".into());
        }
        let fine = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
        };
        if !fine(service) || !fine(method) {
            return Err(format!("'{service}/{method}' is no method"));
        }
        match (service, method) {
            ("", "") => {}
            ("", m) => out
                .conds
                .push(set("path_regexp", &[&format!("^/[^/]+/{m}$")])),
            (s, "") => out.conds.push(set("path_case", &[&format!("/{s}/*")])),
            (s, m) => out.conds.push(set("path_case", &[&format!("/{s}/{m}")])),
        }
        out.exact = !service.is_empty() && !method.is_empty();
        out.len = 1 + service.len() * 100 + method.len();
    } else {
        let p = m["path"]["value"].as_str().unwrap_or("/");
        let how = m["path"]["type"].as_str().unwrap_or("PathPrefix");
        super::check_path(p, how == "RegularExpression")?;
        out.len = p.len();
        match how {
            "Exact" => {
                out.exact = true;
                out.conds.push(set("path_case", &[p]));
            }
            "PathPrefix" => {
                let base = p.trim_end_matches('/');
                // `/a/` takes `/a` too, and an exact `/a` counts more
                out.len = base.len().max(1);
                if !base.is_empty() {
                    out.conds
                        .push(set("path_case", &[base, &format!("{base}/*")]));
                }
            }
            "RegularExpression" => {
                let whole = format!("^(?:{p})$");
                regex::Regex::new(&whole).map_err(|e| format!("the path '{p}': {e}"))?;
                out.conds.push(set("path_regexp", &[&whole]));
            }
            o => return Err(format!("there is no kind of path called {o}")),
        }
        if let Some(m) = m["method"].as_str() {
            out.conds.push(set("method", &[m]));
            out.rank += 1_000_000;
        }
    }
    for h in list(&m["headers"]) {
        out.conds.push(header(h)?);
        out.rank += 1000;
    }
    for q in list(&m["queryParams"]) {
        let (name, value) = (text(q, "name"), text(q, "value"));
        if q["type"] == "RegularExpression" || value.contains('*') || name.contains('=') {
            return Err("nginr can not do a pattern for the query".into());
        }
        let one = format!("{name}={value}");
        // of two `query` one is enough, here both have to be there
        out.conds
            .push(match out.conds.iter().any(|c| c.name == "query") {
                false => set("query", &[&one]),
                true => block("not", &[], vec![set("not", &["query", &one])]),
            });
        out.rank += 1;
    }
    Ok(out)
}

/// What the filters of a rule do.
#[derive(Default)]
struct Filters {
    nodes: Vec<Node>,
    proxy: Vec<Node>,
    /// The end: no pod is asked.
    redirect: bool,
}

/// The path with another start, `prefix` replaced by `to`.
fn new_prefix(prefix: &str, to: &str) -> Node {
    let from = format!(
        "(?is)^{}(?P<rest>/.*)?$",
        regex::escape(prefix.trim_end_matches('/'))
    );
    let to = to.trim_end_matches('/').replace('$', "$$");
    set("uri", &["path_regexp", &from, &format!("{to}${{rest}}")])
}

fn filters(all: &Value, prefix: &str, l: &Listener) -> Result<Filters, String> {
    let mut f = Filters::default();
    let path = |p: &Value, nodes: &mut Vec<Node>| -> Result<(), String> {
        let to = match p["type"].as_str() {
            None => return Ok(()),
            Some("ReplaceFullPath") => text(p, "replaceFullPath"),
            _ => text(p, "replacePrefixMatch"),
        };
        if !to.is_empty() && !to.starts_with('/') || to.contains('?') {
            return Err(format!("the path '{to}' can not be used"));
        }
        nodes.push(match p["type"] == "ReplaceFullPath" {
            true => set("rewrite", &["*", &literal(to)?]),
            false => new_prefix(prefix, to),
        });
        Ok(())
    };
    let fields = |v: &Value, name: &str, nodes: &mut Vec<Node>| -> Result<(), String> {
        for (k, sign) in [("set", ""), ("add", "+")] {
            for h in list(&v[k]) {
                let field = format!("{sign}{}", text(h, "name"));
                nodes.push(set(name, &[&field, &literal(text(h, "value"))?]));
            }
        }
        for h in list(&v["remove"]) {
            nodes.push(set(name, &[&format!("-{}", h.as_str().unwrap_or(""))]));
        }
        Ok(())
    };
    for x in list(all) {
        match text(x, "type") {
            "RequestHeaderModifier" => {
                fields(&x["requestHeaderModifier"], "request_header", &mut f.nodes)?
            }
            "ResponseHeaderModifier" => {
                fields(&x["responseHeaderModifier"], "header", &mut f.nodes)?
            }
            "URLRewrite" => {
                let r = &x["urlRewrite"];
                path(&r["path"], &mut f.nodes)?;
                if let Some(h) = r["hostname"].as_str() {
                    super::check_host(h)?;
                    f.proxy.push(set("header_up", &["Host", h]));
                }
            }
            "RequestRedirect" => {
                let r = &x["requestRedirect"];
                path(&r["path"], &mut f.nodes)?;
                let https = l.protocol == "HTTPS";
                let scheme = r["scheme"]
                    .as_str()
                    .unwrap_or(if https { "https" } else { "http" });
                let host = r["hostname"].as_str().unwrap_or("{host}");
                if host != "{host}" {
                    super::check_host(host)?;
                }
                if !["http", "https"].contains(&scheme) {
                    return Err(format!("'{scheme}' is no scheme"));
                }
                let usual = if scheme == "https" { 443 } else { 80 };
                let port = match (r["port"].as_u64(), r["scheme"].is_string()) {
                    (Some(p), _) => p as u16,
                    (None, true) => usual,
                    (None, false) => l.port,
                };
                let port = match port == usual {
                    true => String::new(),
                    false => format!(":{port}"),
                };
                let code = r["statusCode"].as_u64().unwrap_or(302).to_string();
                let to = format!("{scheme}://{host}{port}{{uri}}");
                f.nodes.push(set("redir", &["*", &to, &code]));
                f.redirect = true;
            }
            "CORS" => {
                let r = &x["cors"];
                let join = |k: &str| {
                    let all: Vec<&str> = list(&r[k]).filter_map(Value::as_str).collect();
                    literal(&all.join(", "))
                };
                let origins = list(&r["allowOrigins"]).filter_map(Value::as_str);
                let cors = Cors {
                    origins: origins.map(str::to_string).collect(),
                    methods: join("allowMethods")?,
                    headers: join("allowHeaders")?,
                    expose: join("exposeHeaders")?,
                    credentials: r["allowCredentials"] == true,
                    age: r["maxAge"].as_u64().unwrap_or(5),
                };
                f.nodes.extend(cors.nodes());
            }
            o => return Err(format!("nginr can not do the filter {o}")),
        }
    }
    Ok(f)
}

/// A time as the Gateway API writes it, `1h30m`, `10s` or `500ms`.
fn time(v: &Value) -> Option<&str> {
    v.as_str().filter(|t| !matches!(*t, "0" | "0s" | "0ms"))
}

struct Route<'a> {
    kind: Kind,
    key: &'a Key,
    v: &'a Value,
}

/// The rules of a route at a listener.
fn http(
    c: &Cluster,
    cfg: &Cfg,
    r: &Route,
    l: &Listener,
    host: Option<&str>,
) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    let all = json!([{}]);
    for rule in list(&r.v["spec"]["rules"]) {
        let b = backends(c, cfg, r.kind, &r.key.0, rule);
        let ms = rule["matches"].as_array().filter(|m| !m.is_empty());
        if list(&rule["backendRefs"]).any(|b| list(&b["filters"]).next().is_some()) {
            return Err("nginr can not do filters of a backend".into());
        }
        for m in ms.unwrap_or(all.as_array().expect("written above")) {
            let m1 = matches(r.kind, m)?;
            let prefix = m["path"]["value"].as_str().unwrap_or("/");
            let f = filters(&rule["filters"], prefix, l)?;
            let mut nodes = f.nodes;
            let mut opts = f.proxy;
            let t = &rule["timeouts"];
            if let Some(t) = time(&t["backendRequest"]).or(time(&t["request"])) {
                let t = vec![set("response_header_timeout", &[t])];
                opts.push(block("transport", &["http"], t));
            }
            if let Some(n) = rule["retry"]["attempts"].as_u64() {
                opts.push(set("lb_retries", &[&n.to_string()]));
            }
            if !f.redirect {
                nodes.push(match pods(&b, b.scheme, opts, "reverse_proxy") {
                    Some(p) => p,
                    None if b.any => nobody(),
                    None => set(
                        "respond",
                        &["*", "the backend of this route can not be used", "500"],
                    ),
                });
            }
            out.push(Rule {
                name: format!("{}/{}", r.key.0, r.key.1),
                host: host.map(|h| match h.starts_with("*.") {
                    true => format!("*{h}"),
                    false => h.to_string(),
                }),
                port: Some(l.port),
                len: m1.len,
                exact: m1.exact,
                rank: m1.rank,
                born: born(r.v).to_string(),
                owner: Some((l.born.to_string(), l.gateway.clone())),
                conds: m1.conds,
                nodes,
                imports: Vec::new(),
                tls: l.tls.clone().unwrap_or(Tls::None),
                http_too: false,
                client_ca: None,
            });
        }
    }
    Ok(out)
}

/// Everything the Gateway API asks for.
pub(super) fn found(c: &Cluster, cfg: &Cfg, dir: &Path) -> Found {
    let mut f = Found::default();
    let mut classes = Vec::new();
    for (k, v) in c.of(Kind::Class) {
        if v["spec"]["controllerName"] == CONTROLLER {
            classes.push(k.1.as_str());
            let is = condition("Accepted", true, "Accepted", "", v);
            f.status
                .push((Kind::Class, k.clone(), json!({"conditions": [is]})));
        }
    }
    let mine = |g: &Value| {
        g["spec"]["gatewayClassName"]
            .as_str()
            .is_some_and(|n| classes.contains(&n))
    };
    let mut gateways: Vec<_> = c.of(Kind::Gateway).filter(|(_, g)| mine(g)).collect();
    gateways.sort_by_key(|(k, v)| (born(v), *k));
    let mut ls: Vec<Listener> = Vec::new();
    for (k, g) in &gateways {
        ls.extend(listeners(c, k, g, dir, &mut f.errors));
    }

    f.ports = ls
        .iter()
        .filter(|l| l.tls.is_some())
        .map(|l| (l.port, if l.protocol == "UDP" { "UDP" } else { "TCP" }))
        .collect();

    let mut routes = Vec::new();
    for kind in [Kind::Http, Kind::Grpc, Kind::Tls, Kind::Tcp, Kind::Udp] {
        routes.extend(c.of(kind).map(|(key, v)| Route { kind, key, v }));
    }
    routes.sort_by_key(|r| (born(r.v), r.key));
    for r in &routes {
        route(c, cfg, r, &gateways, &mut ls, &mut f);
    }

    for (k, g) in gateways {
        let own: Vec<&Listener> = ls.iter().filter(|l| l.gateway == k).collect();
        let good = own.iter().any(|l| l.conditions[1]["status"] == "True");
        let all = own.iter().all(|l| l.conditions[0]["status"] == "True");
        let why = if all { "Accepted" } else { "ListenersNotValid" };
        let at = super::reach(c, cfg);
        let at: Vec<Value> = at
            .iter()
            .map(|v| match v["ip"].as_str() {
                Some(ip) => json!({"type": "IPAddress", "value": ip}),
                None => json!({"type": "Hostname", "value": v["hostname"]}),
            })
            .collect();
        let of = own.iter().map(|l| {
            let kinds: Vec<Value> = l
                .kinds
                .iter()
                .map(|k| json!({"group": GROUP, "kind": k.name()}))
                .collect();
            json!({"name": l.name, "attachedRoutes": l.attached, "supportedKinds": kinds, "conditions": l.conditions})
        });
        f.status.push((
            Kind::Gateway,
            k.clone(),
            json!({
                "addresses": at,
                "conditions": [
                    condition("Accepted", good || all, why, "", g),
                    condition("Programmed", good, if good { "Programmed" } else { "Invalid" }, "", g),
                ],
                "listeners": of.collect::<Vec<_>>(),
            }),
        ));
    }
    f
}

fn route(
    c: &Cluster,
    cfg: &Cfg,
    r: &Route,
    gateways: &[(&Key, &Value)],
    ls: &mut [Listener],
    f: &mut Found,
) {
    let (ns, name) = r.key;
    let full = format!("{ns}/{name}");
    // what other controllers have written stays
    let others = list(&r.v["status"]["parents"]).filter(|p| p["controllerName"] != CONTROLLER);
    let mut parents: Vec<Value> = others.cloned().collect();
    let before = parents.len();
    let wrong = list(&r.v["spec"]["rules"])
        .filter_map(|x| backends(c, cfg, r.kind, ns, x).wrong)
        .next();
    let names: Vec<String> = list(&r.v["spec"]["hostnames"])
        .filter_map(|h| Some(h.as_str()?.to_ascii_lowercase()))
        .collect();
    let mut told = None;
    for p in list(&r.v["spec"]["parentRefs"]) {
        let at = p["namespace"].as_str().unwrap_or(ns);
        let is = p["kind"].as_str().unwrap_or("Gateway") == "Gateway"
            && p["group"].as_str().unwrap_or(GROUP) == GROUP;
        let Some((k, _)) = gateways
            .iter()
            .find(|(k, _)| is && k.0 == at && p["name"] == *k.1)
        else {
            continue;
        };
        let mut why = (
            "NoMatchingParent",
            "the Gateway has no such listener".to_string(),
        );
        let mut good = false;
        for l in ls.iter_mut().filter(|l| l.gateway == *k) {
            if p["sectionName"].as_str().is_some_and(|s| s != l.name)
                || p["port"].as_u64().is_some_and(|x| x != l.port as u64)
            {
                continue;
            }
            if !l.kinds.contains(&r.kind) || !allowed(c, l, ns) {
                if !good {
                    why = (
                        "NotAllowedByListeners",
                        "the listener does not take it".into(),
                    );
                }
                continue;
            }
            let hosts: Vec<Option<String>> =
                match names.is_empty() || matches!(r.kind, Kind::Tcp | Kind::Udp) {
                    true => vec![l.host.clone()],
                    false => names
                        .iter()
                        .filter_map(|n| both(l.host.as_deref(), Some(n)))
                        .collect(),
                };
            if hosts.is_empty() {
                if !good {
                    let e = "no hostname of it is one of the listener".into();
                    why = ("NoMatchingListenerHostname", e);
                }
                continue;
            }
            match serve(c, cfg, r, l, &hosts, f) {
                Ok(()) => {
                    good = true;
                    l.attached += 1;
                }
                Err(e) => {
                    told = Some(e.clone());
                    if !good {
                        why = ("UnsupportedValue", e);
                    }
                }
            }
        }
        if good {
            why = ("Accepted", String::new());
        }
        let refs = match &wrong {
            Some((why, e)) => condition("ResolvedRefs", false, why, e, r.v),
            None => condition("ResolvedRefs", true, "ResolvedRefs", "", r.v),
        };
        parents.push(json!({
            "parentRef": p,
            "controllerName": CONTROLLER,
            "conditions": [condition("Accepted", good, why.0, &why.1, r.v), refs],
        }));
    }
    let ours = |p: &Value| p["controllerName"] == CONTROLLER;
    if parents.len() == before && !list(&r.v["status"]["parents"]).any(ours) {
        return; // not for us, and never was
    }
    if parents.len() > before {
        let all = told.into_iter().chain(wrong.map(|w| w.1));
        f.errors.extend(all.map(|e| format!("{full}: {e}")));
    }
    f.status
        .push((r.kind, r.key.clone(), json!({"parents": parents})));
}

fn serve(
    c: &Cluster,
    cfg: &Cfg,
    r: &Route,
    l: &Listener,
    hosts: &[Option<String>],
    f: &mut Found,
) -> Result<(), String> {
    for h in hosts.iter().flatten() {
        super::check_host(h)?;
    }
    if matches!(r.kind, Kind::Http | Kind::Grpc) {
        // all or nothing: half a route is a surprise
        let mut new = Vec::new();
        for h in hosts {
            new.extend(http(c, cfg, r, l, h.as_deref())?);
        }
        if l.tls.is_some() {
            f.rules.extend(new);
        }
        return Ok(());
    }
    let mut rules = list(&r.v["spec"]["rules"]);
    let b = backends(
        c,
        cfg,
        r.kind,
        &r.key.0,
        rules.next().unwrap_or(&Value::Null),
    );
    if rules.next().is_some() {
        return Err("only one rule can be meant here".into());
    }
    // a name without pods is not a name for somebody else
    let none = || (r.kind == Kind::Tls).then(|| set("close", &[]));
    if let Some(proxy) = pods(&b, "", vec![], "proxy").or_else(none) {
        let udp = r.kind == Kind::Udp;
        for h in hosts {
            let address = format!("{}/:{}", if udp { "udp" } else { "tcp" }, l.port);
            let sni = h.clone().filter(|_| r.kind == Kind::Tls);
            if sni.is_none() && proxy.name == "close" {
                continue;
            }
            // the first one is the oldest
            let had = f
                .streams
                .iter()
                .find(|s| s.address == address && s.sni == sni);
            if let Some(s) = had {
                f.errors.push(format!(
                    "{}/{}: {} has {address} already",
                    r.key.0, r.key.1, s.name
                ));
                continue;
            }
            f.streams.push(Stream {
                name: format!("{}/{}", r.key.0, r.key.1),
                address,
                sni,
                proxy: proxy.clone(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let is = |a, b, want: Option<Option<&str>>| {
            assert_eq!(both(a, b), want.map(|w| w.map(str::to_string)));
        };
        is(None, Some("a.b"), Some(Some("a.b")));
        is(Some("*.b"), Some("a.b"), Some(Some("a.b")));
        is(Some("a.b"), Some("*.b"), Some(Some("a.b")));
        is(Some("a.b"), Some("c.b"), None);
        is(None, None, Some(None));
    }
}
