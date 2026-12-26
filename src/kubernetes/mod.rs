//! Sites from a Kubernetes cluster.
//!
//! ```text
//! {
//!     kubernetes {
//!         class nginr nginx
//!         publish ingress/nginr
//!     }
//! }
//! ```
//!
//! nginr reads Ingresses and the Gateway API, with the Services, EndpointSlices and Secrets
//! they name, and sends requests to the pods themselves. An annotation can name snippets of
//! the Nginrfile, but as with containers it can not hold directives, and a host that the
//! Nginrfile serves itself stays with it.

mod gateway;
mod ingress;
pub mod share;

use crate::config::build::build;
use crate::config::parser::{Document, Node, SiteBlock};
use crate::docker::without;
use crate::server::Server;
use bytes::{Bytes, BytesMut};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const ANSWER: usize = 256 * 1024 * 1024;
const LIMIT: Duration = Duration::from_secs(30);
/// The server ends a watch after this long, so silence for longer means that it is gone.
const WATCH: u64 = 290;

#[derive(Clone, Debug, PartialEq)]
pub struct Cfg {
    api: String,
    token: Option<PathBuf>,
    ca: Option<PathBuf>,
    classes: Vec<String>,
    namespaces: Vec<String>,
    /// Where nginr can be reached from outside: addresses, or `namespace/service`.
    publish: Vec<String>,
    /// Our own Service, which gets the ports that Gateways ask for.
    open: Option<Key>,
    /// Whether a Service of the type ExternalName may lead to any host nginr can reach.
    external: bool,
    /// Whether an annotation on a Service is enough.
    services: bool,
    /// The namespace where certificates are shared with other replicas.
    share: Option<String>,
}

impl Cfg {
    pub fn build(n: &Node) -> Result<Cfg, String> {
        if let Some(a) = n.args.first() {
            return Err(format!("{}: '{a}' belongs into braces", n.loc()));
        }
        let inside = Path::new(ACCOUNT).join("token").exists();
        let account = |f: &str| inside.then(|| Path::new(ACCOUNT).join(f));
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let mut cfg = Cfg {
            api: match (
                env("KUBERNETES_SERVICE_HOST"),
                env("KUBERNETES_SERVICE_PORT"),
            ) {
                (Some(h), p) => {
                    let h = if h.contains(':') { format!("[{h}]") } else { h };
                    format!("https://{h}:{}", p.as_deref().unwrap_or("443"))
                }
                _ => String::new(),
            },
            token: account("token"),
            ca: account("ca.crt"),
            classes: Vec::new(),
            namespaces: Vec::new(),
            publish: Vec::new(),
            open: None,
            external: false,
            services: false,
            share: share::home(),
        };
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("api", [v]) => cfg.api = v.trim_end_matches('/').into(),
                ("token_file", [v]) => cfg.token = Some(v.into()),
                ("ca_file", [v]) => cfg.ca = Some(v.into()),
                ("class", [_, ..]) => cfg.classes.extend(c.args.iter().cloned()),
                ("namespace", [_, ..]) => cfg.namespaces.extend(c.args.iter().cloned()),
                ("publish", [_, ..]) => cfg.publish.extend(c.args.iter().cloned()),
                ("allow_external_names", []) => cfg.external = true,
                ("services", []) => cfg.services = true,
                ("open_ports", [v]) => {
                    let (ns, name) = v.split_once('/').ok_or_else(|| {
                        format!("{}: open_ports takes namespace/service", c.loc())
                    })?;
                    cfg.open = Some((ns.to_string(), name.to_string()));
                }
                ("share_certificates", [v]) => {
                    cfg.share = Some(v.clone()).filter(|v| v != "off");
                }
                _ => {
                    return Err(format!(
                        "{}: kubernetes takes api, token_file, ca_file, class, namespace, publish, open_ports and share_certificates with a value, and services and allow_external_names",
                        c.loc()
                    ));
                }
            }
        }
        if cfg.classes.is_empty() {
            cfg.classes.push("nginr".into());
        }
        let name = |s: &String| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        };
        if let Some(bad) = cfg.namespaces.iter().find(|n| !name(n)) {
            return Err(format!("{}: '{bad}' is no namespace", n.loc()));
        }
        if !cfg.api.starts_with("https://") && !cfg.api.starts_with("http://") {
            return Err(format!(
                "{}: nginr does not run in a cluster. Say where it is with `api https://host:6443`, `token_file` and `ca_file`",
                n.loc()
            ));
        }
        Ok(cfg)
    }
}

// ---- the cluster as it is now ----

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    Ingress,
    Service,
    Slice,
    Secret,
    /// For headers, and authorities of apps.
    Config,
    // of the Gateway API, which not every cluster has
    Namespace,
    Class,
    Gateway,
    Http,
    Grpc,
    Tls,
    Tcp,
    Udp,
    Grant,
    Trust,
    Set,
}

impl Kind {
    const ALL: [Kind; 16] = [
        Kind::Ingress,
        Kind::Service,
        Kind::Slice,
        Kind::Secret,
        Kind::Config,
        Kind::Namespace,
        Kind::Class,
        Kind::Gateway,
        Kind::Http,
        Kind::Grpc,
        Kind::Tls,
        Kind::Tcp,
        Kind::Udp,
        Kind::Grant,
        Kind::Trust,
        Kind::Set,
    ];

    fn name(self) -> &'static str {
        match self {
            Kind::Ingress => "Ingress",
            Kind::Service => "Service",
            Kind::Slice => "EndpointSlice",
            Kind::Secret => "Secret",
            Kind::Config => "ConfigMap",
            Kind::Namespace => "Namespace",
            Kind::Class => "GatewayClass",
            Kind::Gateway => "Gateway",
            Kind::Http => "HTTPRoute",
            Kind::Grpc => "GRPCRoute",
            Kind::Tls => "TLSRoute",
            Kind::Tcp => "TCPRoute",
            Kind::Udp => "UDPRoute",
            Kind::Grant => "ReferenceGrant",
            Kind::Trust => "BackendTLSPolicy",
            Kind::Set => "ListenerSet",
        }
    }

    fn plural(self) -> String {
        match self {
            Kind::Ingress => "ingresses".into(),
            Kind::Class => "gatewayclasses".into(),
            Kind::Trust => "backendtlspolicies".into(),
            k => format!("{}s", k.name().to_ascii_lowercase()),
        }
    }

    fn whole_cluster(self) -> bool {
        matches!(self, Kind::Namespace | Kind::Class)
    }

    /// Where its versions are listed, if they differ from cluster to cluster.
    fn group(self) -> Option<&'static str> {
        (self >= Kind::Class).then_some("/apis/gateway.networking.k8s.io")
    }

    /// What is needed for Ingresses.
    fn basic(self) -> bool {
        self <= Kind::Secret
    }

    /// The path of all of them. `version` is for those with a group.
    fn at(self, ns: Option<&str>, version: &str) -> String {
        let api = match self {
            Kind::Ingress => "/apis/networking.k8s.io/v1".to_string(),
            Kind::Slice => "/apis/discovery.k8s.io/v1".into(),
            Kind::Service | Kind::Secret | Kind::Config | Kind::Namespace => "/api/v1".into(),
            k => format!("{}/{version}", k.group().unwrap_or("")),
        };
        let ns = ns.map(|n| format!("/namespaces/{n}")).unwrap_or_default();
        format!("{api}{ns}/{}", self.plural())
    }

    /// Which of them.
    fn only(self) -> &'static str {
        match self {
            // each release of Helm is a large one of its own
            Kind::Secret => {
                "&fieldSelector=type%21%3Dhelm.sh%2Frelease.v1%2Ctype%21%3Dkubernetes.io%2Fservice-account-token"
            }
            // the same one in every namespace
            Kind::Config => "&fieldSelector=metadata.name%21%3Dkube-root-ca.crt",
            _ => "",
        }
    }
}

type Key = (String, String);

#[derive(Default)]
struct Cluster {
    all: BTreeMap<Kind, BTreeMap<Key, Value>>,
    /// The version in which a kind is served.
    versions: BTreeMap<Kind, String>,
    /// Lists that have not come in once.
    missing: usize,
}

fn key(v: &Value) -> Key {
    let m = &v["metadata"];
    let s = |k: &str| m[k].as_str().unwrap_or("").to_string();
    (s("namespace"), s("name"))
}

/// When it was made. Of two that want the same the older one has it.
fn born(v: &Value) -> &str {
    v["metadata"]["creationTimestamp"].as_str().unwrap_or("")
}

/// An entry of a Secret.
fn text(secret: &Value, k: &str) -> Option<String> {
    use base64::Engine;
    let b = secret["data"][k].as_str()?;
    let b = base64::engine::general_purpose::STANDARD.decode(b).ok()?;
    String::from_utf8(b).ok().filter(|s| !s.is_empty())
}

fn address(ip: &str, port: u64) -> String {
    match ip.contains(':') {
        true => format!("[{ip}]:{port}"),
        false => format!("{ip}:{port}"),
    }
}

impl Cluster {
    fn of(&self, k: Kind) -> impl Iterator<Item = (&Key, &Value)> {
        self.all.get(&k).into_iter().flatten()
    }

    fn get(&self, k: Kind, ns: &str, name: &str) -> Option<&Value> {
        self.all.get(&k)?.get(&(ns.to_string(), name.to_string()))
    }

    /// A service and the port of it that is meant.
    fn service(&self, ns: &str, backend: &Value) -> Result<(&str, &Value, &Value), String> {
        let name = backend["service"]["name"].as_str();
        let name = name.ok_or("a backend is no service")?;
        let want = &backend["service"]["port"];
        let v = self
            .get(Kind::Service, ns, name)
            .ok_or_else(|| format!("there is no service {name}"))?;
        let port = v["spec"]["ports"].as_array().into_iter().flatten();
        let port = port
            .into_iter()
            .find(|p| match want["name"].as_str() {
                Some(n) => p["name"] == n,
                None => p["port"] == want["number"],
            })
            .unwrap_or(&Value::Null);
        let kept = v["metadata"]["name"].as_str().unwrap_or("");
        Ok((kept, v, port))
    }

    fn cluster_ip(&self, ns: &str, backend: &Value) -> Result<Vec<String>, String> {
        let (name, v, port) = self.service(ns, backend)?;
        match (v["spec"]["clusterIP"].as_str(), port["port"].as_u64()) {
            (Some(ip), Some(p)) if ip != "None" && !ip.is_empty() => Ok(vec![address(ip, p)]),
            _ => Err(format!("the service {name} has no address for that port")),
        }
    }

    /// The pods behind a port of a service, those that are ready.
    fn upstreams(&self, ns: &str, backend: &Value, external: bool) -> Result<Vec<String>, String> {
        let (name, s, port) = self.service(ns, backend)?;
        let want = &backend["service"]["port"];
        if s["spec"]["type"] == "ExternalName" {
            if !external {
                return Err(format!(
                    "the service {name} is an ExternalName, which can lead anywhere, also to nginr itself. Allow it with allow_external_names"
                ));
            }
            let host = s["spec"]["externalName"].as_str().unwrap_or("");
            let number = want["number"].as_u64().or(port["port"].as_u64());
            let number = number.ok_or_else(|| format!("the service {name} needs a port number"))?;
            if !crate::http::valid_host(host.as_bytes()) {
                return Err(format!("the service {name} has no host name"));
            }
            return Ok(vec![format!("{host}:{number}")]);
        }
        if port.is_null() {
            return Err(format!("the service {name} has no port {want}"));
        }
        let port = port["name"].as_str().unwrap_or("");
        let mut out = Vec::new();
        for ((n, _), v) in self.of(Kind::Slice) {
            if n != ns || v["metadata"]["labels"]["kubernetes.io/service-name"] != name {
                continue;
            }
            let ports = v["ports"].as_array().into_iter().flatten();
            let p = ports
                .filter(|p| p["name"].as_str().unwrap_or("") == port)
                .find_map(|p| p["port"].as_u64());
            let Some(p) = p else { continue };
            for e in v["endpoints"].as_array().into_iter().flatten() {
                // unknown counts as ready
                if e["conditions"]["ready"] == false {
                    continue;
                }
                // several addresses of one endpoint are the same pod
                if let Some(a) = e["addresses"][0].as_str() {
                    out.push(address(a, p));
                }
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

// ---- from there to sites ----

#[derive(Clone, Debug, PartialEq)]
enum Tls {
    None,
    /// nginr gets the certificate itself.
    Auto,
    /// Its own, that nobody trusts.
    Internal,
    /// From a Secret, in files of ours.
    Files(PathBuf, PathBuf),
}

/// Some requests, and what is done with them.
#[derive(Clone, Debug)]
struct Rule {
    /// `namespace/name` of what it comes from.
    name: String,
    /// None for all others.
    host: Option<String>,
    /// Of a listener. An Ingress has the usual ones.
    port: Option<u16>,
    // which one counts if several fit: the longer path, the exact one, the higher rank, the
    // older one
    len: usize,
    exact: bool,
    rank: usize,
    born: String,
    /// The Gateway it is served by, with its age.
    owner: Option<(String, Key)>,
    conds: Vec<Node>,
    /// In the order they act. The last one answers.
    nodes: Vec<Node>,
    imports: Vec<String>,
    tls: Tls,
    http_too: bool,
    client_ca: Option<(PathBuf, &'static str)>,
}

/// A port, or a name on it, that goes to pods as it comes.
#[derive(Clone, Debug)]
struct Stream {
    name: String,
    address: String,
    sni: Option<String>,
    /// `proxy` or `close`, and `tls` if that ends here.
    nodes: Vec<Node>,
}

#[derive(Clone, Debug, Default)]
struct Found {
    rules: Vec<Rule>,
    streams: Vec<Stream>,
    /// Changes with the certificates that others have ordered.
    shared: Vec<String>,
}

impl Found {
    /// Nodes know no `==`, and this is looked at once per change.
    fn same(&self, o: &Found) -> bool {
        format!("{self:?}") == format!("{o:?}")
    }
}

static FOUND: LazyLock<Mutex<Found>> = LazyLock::new(Default::default);
static VERSION: AtomicU64 = AtomicU64::new(0);
static RUNNING: LazyLock<Mutex<Option<(Cfg, CancellationToken)>>> = LazyLock::new(Default::default);

static SERVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the cluster has been read once. Before that every host is unknown, and nobody
/// should be sent here.
pub fn ready() -> bool {
    RUNNING.lock().is_none() || SERVED.load(Ordering::Acquire)
}

/// Changes whenever what is found does.
pub fn version() -> u64 {
    VERSION.load(Ordering::Acquire)
}

fn node(name: &str, args: &[&str], block: Option<Vec<Node>>) -> Node {
    Node {
        file: "kubernetes".into(),
        ..crate::docker::node(name, args, block)
    }
}

fn set(name: &str, args: &[&str]) -> Node {
    node(name, args, None)
}

fn block(name: &str, args: &[&str], inner: Vec<Node>) -> Node {
    node(name, args, Some(inner))
}

/// The cluster says which pods are well. Without this one slow answer would send everybody
/// to the others for ten seconds, also away from what a weight says.
fn steady() -> Node {
    set("max_fails", &["0"])
}

fn nobody() -> Node {
    set("respond", &["*", "no pod is ready", "503"])
}

fn wildcard(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix('*').is_some_and(|end| {
            let first = host.strip_suffix(end);
            first.is_some_and(|f| !f.is_empty() && !f.contains('.'))
        })
}

fn check_host(h: &str) -> Result<(), String> {
    let plain = h.strip_prefix("*.").unwrap_or(h);
    match plain.is_empty()
        || plain.contains(['*', ':', '{', '/'])
        || !crate::http::valid_host(plain.as_bytes())
    {
        true => Err(format!("'{h}' is not a host name")),
        false => Ok(()),
    }
}

/// Paths come from people who may not write the config, and in one a `{` reads the
/// environment.
fn check_path(p: &str, regex: bool) -> Result<(), String> {
    let bad = |c: char| c.is_control() || c == ' ' || c == '"' || !regex && "*{}\\".contains(c);
    match !p.starts_with('/') && !(regex && p.starts_with('^')) || p.contains(bad) {
        true => Err(format!("the path '{p}' can not be used")),
        false => Ok(()),
    }
}

/// A file of ours with this in it. Its name changes with that, so a config in use never sees
/// half of a new one.
fn file(dir: &Path, text: &str, end: &str) -> Result<PathBuf, String> {
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes());
    let name: String = sum.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let p = dir.join(format!("{name}.{end}"));
    if !p.exists() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        crate::tls::internal::write_private(&p, text)
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(p)
}

/// The certificate of a Secret as files.
fn files(dir: &Path, secret: &Value) -> Result<Tls, String> {
    match (text(secret, "tls.crt"), text(secret, "tls.key")) {
        (Some(c), Some(k)) => Ok(Tls::Files(file(dir, &c, "crt")?, file(dir, &k, "key")?)),
        _ => Err("has no tls.crt and tls.key".into()),
    }
}

fn usable_files(t: &Tls) -> Result<(), String> {
    match t {
        Tls::Files(c, k) => crate::tls::load_manual(c, k).map(drop),
        _ => Ok(()),
    }
}

type Snippets = HashMap<String, Vec<Node>>;

/// The sites of what was found last.
pub fn sites(snippets: &Snippets, ports: (u16, u16)) -> Vec<SiteBlock> {
    compile(&FOUND.lock(), snippets, ports)
}

/// The first snippet that does not exist. It can be the one that keeps people out, so
/// without it nothing is served.
fn missing<'a>(r: &'a Rule, snippets: &Snippets) -> Option<&'a String> {
    r.imports.iter().find(|i| !snippets.contains_key(*i))
}

/// `ports` are the usual ones for HTTP and HTTPS.
fn compile(all: &Found, snippets: &Snippets, ports: (u16, u16)) -> Vec<SiteBlock> {
    // by host, port, and whether that port is for TLS
    type At<'a> = (Option<&'a str>, Option<u16>, bool);
    let mut hosts: BTreeMap<At, Vec<&Rule>> = BTreeMap::new();
    for r in all.rules.iter().filter(|r| missing(r, snippets).is_none()) {
        let tls = r.port.is_some() && r.tls != Tls::None;
        let of = hosts.entry((r.host.as_deref(), r.port, tls));
        of.or_default().push(r);
    }
    let mut out = Vec::new();
    let mut add = |addresses, directives| {
        out.push(SiteBlock {
            addresses,
            directives,
            line: 0,
            file: "kubernetes".into(),
        })
    };
    for ((host, port, _), mut rules) in hosts {
        // all Gateways are one server here, and a route of one must not take over a name that
        // another serves. What has no name belongs to nobody
        if host.is_some() {
            let first = rules.iter().map(|r| &r.owner).min().cloned().flatten();
            rules.retain(|r| r.owner == first);
        }
        rules.sort_by(|a, b| {
            let k = |r: &Rule| (std::cmp::Reverse((r.len, r.exact, r.rank)), r.born.clone());
            k(a).cmp(&k(b))
        });
        let mut site: Vec<Node> = Vec::new();
        let mut ways = Vec::new();
        for r in &rules {
            let mut taken = Vec::new();
            for n in r.imports.iter().flat_map(|name| &snippets[name]) {
                // these belong to the site, not to a path of it
                match ["tls", "log", "handle_errors", "bind"].contains(&n.name.as_str()) {
                    true if site.iter().any(|x| x.name == n.name) => {}
                    true => site.push(n.clone()),
                    false => taken.push(n.clone()),
                }
            }
            ways.push((r, taken));
        }
        match ways.as_mut_slice() {
            // as somebody would write it, and as fast
            [(r, taken)] if r.conds.is_empty() && r.nodes.len() == 1 => {
                site.append(taken);
                let mut n = r.nodes[0].clone();
                n.args.retain(|a| n.name != "reverse_proxy" || a != "*");
                site.push(n);
            }
            _ => {
                // a `route` keeps the order, and each way in it ends with an answer
                let mut route = Vec::new();
                for (i, (r, taken)) in ways.into_iter().enumerate() {
                    let mut inner = r.nodes.clone();
                    if !taken.is_empty() {
                        inner.insert(0, block("handle", &[], taken));
                    }
                    if r.conds.is_empty() {
                        route.push(block("route", &[], inner));
                        break;
                    }
                    let m = format!("@way{i}");
                    route.push(block(&m, &[], r.conds.clone()));
                    route.push(block("route", &[&m], inner));
                }
                route.push(set("respond", &["*", "not found", "404"]));
                site.push(block("route", &[], route));
            }
        }
        let tls = rules.iter().map(|r| &r.tls).find(|t| **t != Tls::None);
        // if one path needs a certificate, the handshake does
        let mut ca = rules.iter().filter_map(|r| r.client_ca.as_ref());
        let first = ca.clone().next();
        let ca = ca.find(|(_, m)| *m == "require_and_verify").or(first);
        if !site.iter().any(|n| n.name == "tls") {
            let ask = ca.map(|(p, mode)| {
                let p = p.to_string_lossy();
                let how = vec![set("mode", &[mode]), set("trust_pool", &["file", &p])];
                vec![block("client_auth", &[], how)]
            });
            match tls {
                Some(Tls::Files(c, k)) => {
                    let (c, k) = (c.to_string_lossy(), k.to_string_lossy());
                    site.push(node("tls", &[&c, &k], ask));
                }
                Some(Tls::Internal) => site.push(node("tls", &["internal"], ask)),
                _ if ask.is_some() => site.push(node("tls", &[], ask)),
                _ => {}
            }
        }
        let too = rules.iter().any(|r| r.http_too);
        let addresses = match (host, port, tls) {
            (None, None, _) => vec![format!(":{}", ports.0)],
            (None, Some(p), _) => vec![format!(":{p}")],
            (Some(h), None, None) => vec![format!("http://{h}")],
            (Some(h), None, Some(_)) if too => vec![format!("http://{h}"), format!("https://{h}")],
            (Some(h), None, Some(_)) => vec![h.to_string()],
            (Some(h), Some(p), None) => vec![format!("http://{h}:{p}")],
            // with it comes what the CA asks for on the other port
            (Some(h), Some(p), Some(Tls::Auto)) if p == ports.1 => vec![h.to_string()],
            (Some(h), Some(p), Some(_)) => vec![format!("https://{h}:{p}")],
        };
        add(addresses, site);
    }

    let mut layer4: BTreeMap<&str, Vec<Node>> = BTreeMap::new();
    let mut had = std::collections::HashSet::new();
    for s in &all.streams {
        // the older one has it
        if !had.insert((&s.address, &s.sni)) {
            continue;
        }
        let of = layer4.entry(&s.address).or_default();
        match &s.sni {
            Some(h) => of.push(block("sni", &[h], s.nodes.clone())),
            None => of.extend(s.nodes.iter().cloned()),
        }
    }
    for (at, nodes) in layer4 {
        add(vec![at.to_string()], nodes);
    }
    out
}

/// What can be served, and what is wrong with the rest. One Ingress that does not fit must
/// not hold up the others.
fn usable(doc: &Document, found: Found, ports: (u16, u16)) -> (Found, Vec<String>) {
    let mut base = without(doc);
    base.global
        .retain(|n| n.name != "docker" && n.name != "kubernetes");
    let check = |f: &Found| {
        let mut doc = base.clone();
        doc.sites.extend(compile(f, &doc.snippets, ports));
        build(doc, String::new()).and_then(|rt| crate::tls::check(&rt))
    };
    if check(&found).is_ok() {
        return (found, Vec::new());
    }
    // those of one object belong together
    let mut parts: Vec<(String, Found)> = Vec::new();
    let mut at = HashMap::new();
    let mut of = |name: &String| {
        *at.entry(name.clone()).or_insert_with(|| {
            parts.push((name.clone(), Found::default()));
            parts.len() - 1
        })
    };
    let rules: Vec<_> = found.rules.into_iter().map(|r| (of(&r.name), r)).collect();
    let streams: Vec<_> = found
        .streams
        .into_iter()
        .map(|s| (of(&s.name), s))
        .collect();
    rules
        .into_iter()
        .for_each(|(i, r)| parts[i].1.rules.push(r));
    streams
        .into_iter()
        .for_each(|(i, s)| parts[i].1.streams.push(s));
    let shared = found.shared;
    let (mut good, mut errors) = (Found::default(), Vec::new());
    fit(&parts, &check, &mut good, &mut errors);
    good.shared = shared;
    (good, errors)
}

/// Add the parts that can be added. Halves are tried as a whole, since a build for every
/// single one takes long in a large cluster and mostly only one is wrong.
fn fit(
    parts: &[(String, Found)],
    check: &impl Fn(&Found) -> Result<(), String>,
    good: &mut Found,
    errors: &mut Vec<String>,
) {
    let had = (good.rules.len(), good.streams.len());
    for (_, p) in parts {
        good.rules.extend(p.rules.iter().cloned());
        good.streams.extend(p.streams.iter().cloned());
    }
    let Err(e) = check(good) else { return };
    good.rules.truncate(had.0);
    good.streams.truncate(had.1);
    if let [(name, _)] = parts {
        let e = e.trim_start_matches("kubernetes:0: ");
        errors.push(format!("{name} is not served: {e}"));
        return;
    }
    let (a, b) = parts.split_at(parts.len() / 2);
    fit(a, check, good, errors);
    fit(b, check, good, errors);
}

// ---- following the cluster ----

/// Follow the cluster, if the config says so. Called after every change of the config.
pub fn start(server: &Arc<Server>, want: Option<&Cfg>) {
    let mut cur = RUNNING.lock();
    if cur.as_ref().map(|c| &c.0) == want {
        return;
    }
    if let Some((_, tok)) = cur.take() {
        tok.cancel();
        *FOUND.lock() = Found::default();
        VERSION.fetch_add(1, Ordering::Release);
    }
    let Some(cfg) = want.cloned() else { return };
    let tok = CancellationToken::new();
    *cur = Some((cfg.clone(), tok.clone()));
    let server = server.clone();
    tokio::spawn(async move {
        loop {
            let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
                Box::pin(follow(server.clone(), cfg.clone()));
            let mut work = tokio::spawn(work);
            tokio::select! {
                _ = tok.cancelled() => return work.abort(),
                _ = &mut work => {}
            }
            // the sites stay as they are until it has read the cluster again
            tracing::error!(
                "kubernetes: a bug in nginr has stopped it, please report. Trying again"
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

struct Shared {
    cfg: Cfg,
    now: Mutex<Cluster>,
    ports: Mutex<std::collections::BTreeSet<(u16, &'static str)>>,
    news: tokio::sync::Notify,
}

async fn follow(server: Arc<Server>, cfg: Cfg) {
    let mut lists = Vec::new();
    for kind in Kind::ALL {
        match cfg.namespaces.is_empty() || kind.whole_cluster() {
            true => lists.push((kind, None)),
            false => lists.extend(cfg.namespaces.iter().map(|n| (kind, Some(n.clone())))),
        }
    }
    // the addresses to publish can be those of a service somewhere else
    for ns in cfg
        .publish
        .iter()
        .filter_map(|p| Some(p.split_once('/')?.0))
        .chain(cfg.open.iter().map(|k| k.0.as_str()))
    {
        let one = (Kind::Service, Some(ns.to_string()));
        if !cfg.namespaces.is_empty() && !lists.contains(&one) {
            lists.push(one);
        }
    }
    if let Some(ns) = &cfg.share {
        let one = (Kind::Secret, Some(ns.clone()));
        if !cfg.namespaces.is_empty() && !lists.contains(&one) {
            lists.push(one);
        }
    }
    let sh = Arc::new(Shared {
        now: Mutex::new(Cluster {
            missing: lists.len(),
            ..Cluster::default()
        }),
        cfg,
        news: tokio::sync::Notify::new(),
        ports: Default::default(),
    });
    // they end together with this function
    let mut all = tokio::task::JoinSet::new();
    for (kind, ns) in lists {
        all.spawn(mirror(sh.clone(), kind, ns));
    }
    all.spawn(share::run(sh.cfg.clone()));
    let (mut told, mut silent, mut shut) = (Vec::new(), false, false);
    let mut again = None;
    loop {
        // try again, also if nothing else happens
        let late = async {
            match again {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = sh.news.notified() => {}
            // what the others do not have yet can be given to them now
            _ = share::TURN.notified() => {}
            _ = late => {}
        }
        // a rollout changes much within a moment
        for _ in 0..10 {
            let more = tokio::time::timeout(Duration::from_millis(200), sh.news.notified());
            if more.await.is_err() {
                break;
            }
        }
        if sh.now.lock().missing > 0 {
            continue;
        }
        let status = apply(&server, &sh, &mut told).await;
        let rt = server.current.load_full();
        let acme = crate::tls::acme::AcmeCfg::of(&rt);
        let left = share::left(&sh.now.lock(), &acme, &rt.certs.acme);
        for [crt, key] in left {
            share::keep(&acme, &[&crt, &key]).await;
        }
        let good = match status {
            Some(s) => publish(&sh, s, &mut silent).await,
            None => false,
        };
        let opened = open(&sh).await.inspect_err(|e| {
            if !std::mem::replace(&mut shut, true) {
                tracing::warn!("kubernetes: the ports of our own Service: {e}. Trying again");
            }
        });
        shut &= opened.is_err();
        // what changes until then does not wait for it
        let bad = !good || opened.is_err();
        again = bad.then(|| tokio::time::Instant::now() + Duration::from_secs(5));
    }
}

/// Keep our copy of one kind of object up to date.
async fn mirror(sh: Arc<Shared>, kind: Kind, ns: Option<String>) {
    let (mut first, mut down) = (true, false);
    loop {
        let e = match mirror_once(&sh, kind, ns.as_deref(), &mut first, &mut down).await {
            Ok(()) => continue,
            Err(e) => e,
        };
        // the Gateway API is not in every cluster, and may come later
        let absent = !kind.basic() && e.contains(" 404 ");
        let mut wait = Duration::from_millis(2000 + fastrand::u64(..3000));
        if !absent && !std::mem::replace(&mut down, true) {
            let hint = match e.contains(" 403 ") {
                true => ". The service account of nginr may not read them, see the docs",
                false => "",
            };
            tracing::error!("kubernetes: {}: {e}{hint}. Trying again", kind.name());
        }
        if absent || !kind.basic() && e.contains(" 403 ") {
            // the rest works without
            wait = Duration::from_secs(60);
            let mut now = sh.now.lock();
            if let Some(of) = now.all.get_mut(&kind) {
                of.retain(|k, _| ns.as_ref().is_some_and(|n| *n != k.0));
            }
            if std::mem::take(&mut first) {
                now.missing -= 1;
            }
            sh.news.notify_one();
        }
        // not all at the same moment
        tokio::time::sleep(wait).await;
    }
}

/// List, then follow the changes. Ends when the list has to be read again.
async fn mirror_once(
    sh: &Shared,
    kind: Kind,
    ns: Option<&str>,
    first: &mut bool,
    down: &mut bool,
) -> Result<(), String> {
    let version = match kind.group() {
        None => String::new(),
        Some(g) => version_of(sh, kind, g).await?,
    };
    let (at, more) = (kind.at(ns, &version), kind.only());
    sh.now.lock().versions.insert(kind, version);
    let mut all = BTreeMap::new();
    let mut next = String::new();
    let mut version = loop {
        let l = call(
            &sh.cfg,
            Method::GET,
            &format!("{at}?limit=500{more}{next}"),
            None,
        )
        .await?;
        let l = whole(l).await?;
        for v in l["items"].as_array().into_iter().flatten() {
            all.insert(key(v), slim(kind, v.clone()));
        }
        match l["metadata"]["continue"].as_str() {
            Some(c) if !c.is_empty() => {
                next = format!(
                    "&continue={}",
                    percent_encoding::utf8_percent_encode(c, percent_encoding::NON_ALPHANUMERIC)
                );
            }
            _ => {
                break l["metadata"]["resourceVersion"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
            }
        }
    };
    {
        let mut now = sh.now.lock();
        let of = now.all.entry(kind).or_default();
        let same = |k: &Key| ns.is_none_or(|n| n == k.0);
        of.retain(|k, _| !same(k));
        of.extend(all);
        if std::mem::take(first) {
            now.missing -= 1;
        }
        if kind == Kind::Secret {
            share::seen(&now);
        }
    }
    sh.news.notify_one();
    if std::mem::take(down) {
        tracing::info!("kubernetes: {}: connected again", kind.name());
    }
    loop {
        let q = format!(
            "{at}?watch=1&allowWatchBookmarks=true&timeoutSeconds={WATCH}&resourceVersion={version}{more}"
        );
        let mut body = call(&sh.cfg, Method::GET, &q, None).await?;
        let mut buf = BytesMut::new();
        loop {
            let quiet = Duration::from_secs(WATCH + 30);
            let f = match tokio::time::timeout(quiet, body.frame()).await {
                Err(_) => return Err("the cluster went silent".into()),
                Ok(None) => break,
                Ok(Some(f)) => f.map_err(|e| e.to_string())?,
            };
            buf.extend_from_slice(f.data_ref().map_or(&[], |d| &d[..]));
            if buf.len() > ANSWER {
                return Err("an answer without an end".into());
            }
            let mut changed = false;
            while let Some(i) = buf.iter().position(|b| *b == b'\n') {
                let line = buf.split_to(i + 1);
                let ev: Value = serde_json::from_slice(&line).map_err(|e| e.to_string())?;
                let v = &ev["object"];
                if let Some(n) = v["metadata"]["resourceVersion"].as_str() {
                    version = n.to_string();
                }
                let mut now = sh.now.lock();
                let of = now.all.entry(kind).or_default();
                match ev["type"].as_str() {
                    Some("ADDED" | "MODIFIED") => {
                        let new = slim(kind, v.clone());
                        // much of what changes is not about us
                        changed |= of.get(&key(v)) != Some(&new);
                        of.insert(key(v), new);
                    }
                    Some("DELETED") => changed |= of.remove(&key(v)).is_some(),
                    Some("BOOKMARK") => {}
                    // the version is too old by now: from the beginning
                    _ => return Ok(()),
                }
            }
            if changed && kind == Kind::Secret {
                share::seen(&sh.now.lock());
            }
            if changed {
                sh.news.notify_one();
            }
        }
    }
}

/// The newest version of a kind that the cluster has.
async fn version_of(sh: &Shared, kind: Kind, group: &str) -> Result<String, String> {
    let g = whole(call(&sh.cfg, Method::GET, group, None).await?).await?;
    for v in g["versions"].as_array().into_iter().flatten() {
        let Some(v) = v["version"].as_str() else {
            continue;
        };
        let at = format!("{group}/{v}");
        let all = whole(call(&sh.cfg, Method::GET, &at, None).await?).await?;
        let mut all = all["resources"].as_array().into_iter().flatten();
        if all.any(|r| r["name"] == kind.plural()) {
            return Ok(v.to_string());
        }
    }
    Err(format!(
        "{group} answered 404 (nothing) for {}",
        kind.plural()
    ))
}

/// Without what changes all the time and is never looked at. Of a Secret only what nginr
/// can use stays in memory.
fn slim(kind: Kind, mut v: Value) -> Value {
    if kind == Kind::Config {
        // dashboards and scripts, which are large and nothing for a header
        if let Some(d) = v["data"].as_object_mut() {
            d.retain(|k, v| k == "ca.crt" || v.as_str().is_some_and(|v| v.len() < 8192));
        }
        if let Some(o) = v.as_object_mut() {
            o.remove("binaryData");
        }
    }
    if let Some(m) = v["metadata"].as_object_mut() {
        m.remove("managedFields");
        m.remove("resourceVersion");
        if let Some(a) = m.get_mut("annotations").and_then(Value::as_object_mut) {
            a.remove("kubectl.kubernetes.io/last-applied-configuration");
        }
    }
    v
}

/// Serve what is in the cluster now, and give back what the objects should say about
/// themselves. None if that did not work.
async fn apply(
    server: &Arc<Server>,
    sh: &Shared,
    told: &mut Vec<String>,
) -> Option<Vec<gateway::Status>> {
    let now = server.current.load_full();
    let dir = now.global.storage.join("kubernetes");
    let port = (now.global.http_port, now.global.https_port);
    let (mut found, mut errors, notes, status) = {
        let c = sh.now.lock();
        let shared = share::take(&c, &now.global.storage);
        let ingress::Found {
            rules,
            mut streams,
            mut errors,
            mut notes,
        } = ingress::found(&c, &sh.cfg, &dir, port.1);
        let g = gateway::found(&c, &sh.cfg, &dir);
        errors.extend(g.errors);
        notes.extend(g.notes);
        streams.extend(g.streams);
        *sh.ports.lock() = g.ports;
        let mut found = Found {
            rules,
            streams,
            shared,
        };
        found.rules.extend(g.rules);
        let mut status = g.status;
        let at = reach(&c, &sh.cfg);
        // a load balancer that has none for a moment is no reason to take it from everybody
        if !at.is_empty() {
            let at = json!({"loadBalancer": {"ingress": at}});
            let ours = ingress::ours(&c, &sh.cfg).into_iter();
            status.extend(ours.map(|(k, _)| (Kind::Ingress, k.clone(), at.clone())));
        }
        (found, errors, notes, status)
    };
    let current = |new: &Found| {
        FOUND.lock().same(new) && now.containers == crate::docker::version() + version()
    };
    if !current(&found) {
        let (good, more) = usable(&now.doc, found, port);
        found = good;
        errors.extend(more);
    }
    for r in &found.rules {
        if let Some(name) = missing(r, &now.doc.snippets) {
            errors.push(format!("{}: the Nginrfile has no snippet ({name})", r.name));
        }
    }
    let mut once = std::collections::HashSet::new();
    errors.retain(|e| once.insert(e.clone()));
    for e in errors.iter().filter(|e| !told.contains(e)) {
        tracing::error!("kubernetes: {e}");
    }
    for n in notes.iter().filter(|n| !told.contains(n)) {
        tracing::info!("kubernetes: {n}");
    }
    errors.extend(notes);
    *told = errors;
    if current(&found) {
        SERVED.store(true, Ordering::Release);
        return Some(status);
    }
    let sites = compile(&found, &now.doc.snippets, port).len();
    let old = std::mem::replace(&mut *FOUND.lock(), found);
    VERSION.fetch_add(1, Ordering::Release);
    if let Err(e) = server.rebuild().await {
        tracing::error!("kubernetes: the new state is not used: {e}");
        *FOUND.lock() = old;
        VERSION.fetch_add(1, Ordering::Release);
        return None;
    }
    SERVED.store(true, Ordering::Release);
    tracing::info!("kubernetes: {sites} sites");
    tidy(&dir);
    Some(status)
}

/// Remove the files that are no longer used.
fn tidy(dir: &Path) {
    let used = format!("{:?}", FOUND.lock());
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if !used.contains(&*f.file_name().to_string_lossy()) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// Where nginr can be reached, for `kubectl get ingress` and external-dns.
fn reach(c: &Cluster, cfg: &Cfg) -> Vec<Value> {
    let mut at: Vec<Value> = Vec::new();
    for p in &cfg.publish {
        match p.split_once('/') {
            Some((ns, name)) => {
                let s = c.get(Kind::Service, ns, name);
                let all = s.map(|s| &s["status"]["loadBalancer"]["ingress"]);
                for v in all.and_then(Value::as_array).into_iter().flatten() {
                    let k = if v["ip"].is_string() {
                        "ip"
                    } else {
                        "hostname"
                    };
                    at.push(json!({k: v[k]}));
                }
            }
            None if p.parse::<std::net::IpAddr>().is_ok() => at.push(json!({"ip": p})),
            None => at.push(json!({"hostname": p})),
        }
    }
    at
}

/// Give conditions the time since when they are so, and say whether anything is new.
fn since(new: &mut Value, old: &Value, now: &str) -> bool {
    match new {
        Value::Object(n) if n.contains_key("reason") && n.contains_key("type") => {
            let same = ["status", "reason", "message", "observedGeneration"];
            let same = same.iter().all(|k| n.get(*k) == old.get(*k));
            let time = match n["status"] == old["status"] {
                true => old["lastTransitionTime"].as_str().unwrap_or(now),
                false => now,
            };
            n.insert("lastTransitionTime".into(), time.into());
            !same
        }
        Value::Object(n) => {
            let mut changed = false;
            for (k, v) in n.iter_mut() {
                changed |= since(v, &old[k], now);
            }
            changed
        }
        Value::Array(n) => {
            let none = vec![];
            let old = old.as_array().unwrap_or(&none);
            let mut changed = n.len() != old.len();
            for (i, v) in n.iter_mut().enumerate() {
                // the same condition can be in another place
                let twin = old
                    .iter()
                    .find(|o| !v["type"].is_null() && o["type"] == v["type"]);
                let twin = twin.or(old.get(i)).unwrap_or(&Value::Null);
                changed |= since(v, twin, now);
            }
            changed
        }
        v => v != old,
    }
}

/// Others may have something to say in the same place.
fn theirs(new: &mut Value, old: &Value) {
    if let Some(ours) = new.get_mut("conditions").and_then(Value::as_array_mut) {
        for c in old["conditions"].as_array().into_iter().flatten() {
            if !ours.iter().any(|o| o["type"] == c["type"]) {
                ours.push(c.clone());
            }
        }
    }
}

/// Write what the objects say about themselves, where it changed. False if that did not
/// work. After the first failure it is `silent` until it works again.
async fn publish(sh: &Shared, status: Vec<gateway::Status>, silent: &mut bool) -> bool {
    let time = time::OffsetDateTime::now_utc().replace_nanosecond(0);
    let time = time.ok().and_then(|t| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    });
    let time = time.unwrap_or_default();
    let mut todo = Vec::new();
    {
        let c = sh.now.lock();
        for (kind, (ns, name), mut new) in status {
            let Some(v) = c.get(kind, &ns, &name) else {
                continue;
            };
            theirs(&mut new, &v["status"]);
            let ls = new.get_mut("listeners").and_then(Value::as_array_mut);
            for l in ls.into_iter().flatten() {
                let old = v["status"]["listeners"].as_array().into_iter().flatten();
                if let Some(old) = old.into_iter().find(|o| o["name"] == l["name"]) {
                    theirs(l, old);
                }
            }
            if !since(&mut new, &v["status"], &time) {
                continue;
            }
            let version = c.versions.get(&kind).map_or("", String::as_str);
            let at = kind.at((!ns.is_empty()).then_some(&ns), version);
            todo.push((format!("{at}/{name}/status"), format!("{ns}/{name}"), new));
        }
    }
    let mut good = true;
    for (path, name, new) in todo {
        let body = json!({"status": new}).to_string();
        let r = async { whole(call(&sh.cfg, Method::PATCH, &path, Some(body)).await?).await };
        match r.await {
            Ok(_) => {}
            // gone by now
            Err(e) if e.contains(" 404 ") => {}
            Err(e) => {
                if !std::mem::replace(silent, true) {
                    tracing::warn!("kubernetes: the status of {name}: {e}. Trying again");
                }
                good = false;
            }
        }
    }
    *silent &= !good;
    good
}

/// Ports of our own Service, as many as the Gateways need. The others there belong to
/// somebody else, and the cluster knows which are whose.
async fn open(sh: &Shared) -> Result<(), String> {
    let Some((ns, name)) = &sh.cfg.open else {
        return Ok(());
    };
    let mut want = sh.ports.lock().clone();
    let (mut have, mut other) = (std::collections::BTreeSet::new(), Vec::new());
    {
        let c = sh.now.lock();
        let Some(s) = c.get(Kind::Service, ns, name) else {
            if want.is_empty() {
                return Ok(());
            }
            return Err(format!("there is no Service {ns}/{name}"));
        };
        for p in s["spec"]["ports"].as_array().into_iter().flatten() {
            let udp = p["protocol"] == "UDP";
            let at = (
                p["port"].as_u64().unwrap_or(0) as u16,
                if udp { "UDP" } else { "TCP" },
            );
            match p["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("gateway-"))
            {
                true => have.insert(at),
                false => {
                    other.push(at);
                    false
                }
            };
        }
    }
    want.retain(|p| !other.contains(p));
    if want == have {
        return Ok(());
    }
    let ports: Vec<Value> = want
        .iter()
        .map(|(port, is)| {
            let name = format!("gateway-{}-{port}", is.to_lowercase());
            json!({"name": name, "port": port, "targetPort": port, "protocol": is})
        })
        .collect();
    let body = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": ns},
        "spec": {"ports": ports},
    });
    let at = Kind::Service.at(Some(ns), "");
    let at = format!("{at}/{name}?fieldManager=nginr-gateways&force=true");
    whole(call(&sh.cfg, Method::PATCH, &at, Some(body.to_string())).await?).await?;
    let all: Vec<String> = want.iter().map(|(p, is)| format!("{p}/{is}")).collect();
    tracing::info!("kubernetes: open for Gateways: {}", all.join(" "));
    Ok(())
}

// ---- talking to it ----

async fn whole(b: Incoming) -> Result<Value, String> {
    let read = Limited::new(b, ANSWER).collect();
    let b = tokio::time::timeout(LIMIT, read)
        .await
        .map_err(|_| "no answer in time")?
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&b.to_bytes()).map_err(|e| e.to_string())
}

fn trust(ca: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(p) => {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            let bad = |e: String| format!("{}: {e}", p.display());
            let all = CertificateDer::pem_file_iter(p).map_err(|e| bad(e.to_string()))?;
            for c in all {
                let c = c.map_err(|e| bad(e.to_string()))?;
                roots.add(c).map_err(|e| bad(e.to_string()))?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn call(cfg: &Cfg, m: Method, path: &str, body: Option<String>) -> Result<Incoming, String> {
    let run = async {
        let u: http::Uri = cfg
            .api
            .parse()
            .map_err(|_| format!("bad address {}", cfg.api))?;
        let https = u.scheme_str() == Some("https");
        let host = u.host().unwrap_or("");
        let port = u.port_u16().unwrap_or(if https { 443 } else { 80 });
        let at = format!("{host}:{port}");
        let s = crate::proxy::dial::tcp(&at, Duration::from_secs(10))
            .await
            .map_err(|e| format!("{at}: {e}"))?;
        crate::server::listener::keep_alive(&s);
        if !https {
            return send(s, cfg, &at, m, path, body).await;
        }
        let name = host.trim_matches(['[', ']']).to_string();
        let name = rustls::pki_types::ServerName::try_from(name).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(trust(cfg.ca.as_deref())?));
        let s = tls
            .connect(name, s)
            .await
            .map_err(|e| format!("{at}: {e}"))?;
        send(s, cfg, &at, m, path, body).await
    };
    tokio::time::timeout(LIMIT, run)
        .await
        .map_err(|_| "no answer in time".to_string())?
}

async fn send<S>(
    s: S,
    cfg: &Cfg,
    host: &str,
    m: Method,
    path: &str,
    body: Option<String>,
) -> Result<Incoming, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let patch = m == Method::PATCH;
    let mut req = http::Request::builder()
        .method(m)
        .uri(path)
        .header("host", host)
        .header("accept", "application/json")
        .header("user-agent", concat!("nginr/", env!("CARGO_PKG_VERSION")));
    if body.is_some() {
        let kind = match path.contains("fieldManager=") {
            true => "application/apply-patch+yaml",
            false if patch => "application/merge-patch+json",
            false => "application/json",
        };
        req = req.header("content-type", kind);
    }
    if let Some(p) = &cfg.token {
        // it is replaced every hour
        let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut v = http::HeaderValue::from_str(&format!("Bearer {}", t.trim()))
            .map_err(|_| format!("{} holds no token", p.display()))?;
        v.set_sensitive(true);
        req = req.header("authorization", v);
    }
    let body = http_body_util::Full::new(Bytes::from(body.unwrap_or_default()));
    let req = req.body(body).map_err(|e| e.to_string())?;
    let r = tx.send_request(req).await.map_err(|e| e.to_string())?;
    match r.status() {
        s if s.is_success() => Ok(r.into_body()),
        // for a watch that is too old, and the list is read again
        StatusCode::GONE => Err("the list is too old".into()),
        s => {
            let at = path.split('?').next().unwrap_or("");
            Err(format!("{at} answered {} ({s})", s.as_u16()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_that_does_not_fit() {
        let rule = |i: usize| Rule {
            name: format!("d/{i}"),
            host: Some(format!("{i}.test")),
            port: None,
            len: 1,
            exact: false,
            rank: 0,
            born: String::new(),
            owner: None,
            conds: Vec::new(),
            nodes: vec![set("reverse_proxy", &["10.0.0.1:80"])],
            imports: Vec::new(),
            tls: Tls::None,
            http_too: false,
            client_ca: None,
        };
        let mut rules: Vec<Rule> = (0..300).map(rule).collect();
        for bad in [0, 77, 299] {
            rules[bad].tls = Tls::Files("/none.crt".into(), "/none.key".into());
        }
        let doc = "a.test {\n respond a\n}";
        let doc = crate::config::parser::parse_str(doc, "t", Path::new(".")).unwrap();
        let streams = Vec::new();
        let (good, errors) = usable(
            &doc,
            Found {
                rules,
                streams,
                shared: vec![],
            },
            (80, 443),
        );
        assert_eq!((good.rules.len(), errors.len()), (297, 3), "{errors:?}");
        assert!(errors[1].starts_with("d/77 is not served: "), "{errors:?}");
    }

    #[test]
    fn wildcards() {
        assert!(wildcard("*.a.test", "x.a.test") && wildcard("a.test", "a.test"));
        assert!(!wildcard("*.a.test", "a.test") && !wildcard("*.a.test", "x.y.a.test"));
        // a rule for the wildcard itself
        assert!(wildcard("*.a.test", "*.a.test"));
    }

    #[test]
    fn times_of_conditions() {
        let c = |status: &str, gen_: u32| json!({"conditions": [{"type": "A", "status": status, "reason": "r", "message": "", "observedGeneration": gen_}]});
        let mut a = c("True", 1);
        assert!(since(&mut a, &Value::Null, "one"));
        let mut b = c("True", 1);
        assert!(!since(&mut b, &a, "two"), "nothing is new");
        let mut b = c("True", 2);
        assert!(since(&mut b, &a, "two"));
        assert_eq!(b["conditions"][0]["lastTransitionTime"], "one");
        let mut b = c("False", 2);
        assert!(since(&mut b, &a, "two"));
        assert_eq!(b["conditions"][0]["lastTransitionTime"], "two");
    }
}
