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

use crate::apps::api::{Api, At, whole};
use crate::apps::options::{Around, What};
use crate::apps::{self, By, Found, News};
use crate::config::parser::Node;
use crate::server::Server;
use bytes::BytesMut;
use http::Method;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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
    /// Say nothing about where nginr is.
    silent: bool,
    /// The GatewayClasses that are served, all of nginr if None.
    gateways: Option<Vec<String>>,
    /// Whether an annotation on a Service is enough.
    services: bool,
    /// The namespace where certificates are shared with other replicas.
    share: Option<String>,
}

impl Cfg {
    /// Whether Gateways of this class are ours.
    fn has(&self, class: &str) -> bool {
        let of = self.gateways.as_ref();
        of.is_none_or(|all| all.iter().any(|c| c == class))
    }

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
            silent: false,
            gateways: None,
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
                ("publish", [v]) if v == "off" => cfg.silent = true,
                ("gateway_class", [v]) if v == "off" => cfg.gateways = Some(Vec::new()),
                ("gateway_class", [_, ..]) => {
                    let all = cfg.gateways.get_or_insert_default();
                    all.extend(c.args.iter().cloned());
                }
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
                        "{}: kubernetes takes api, token_file, ca_file, class, gateway_class, namespace, publish, open_ports and share_certificates with a value, and services and allow_external_names",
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
    /// The names of the EndpointSlices of each service.
    slices: BTreeMap<Key, Vec<String>>,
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

fn address(ip: &str, port: u64) -> String {
    match ip.contains(':') {
        true => format!("[{ip}]:{port}"),
        false => format!("{ip}:{port}"),
    }
}

impl Around for Cluster {
    fn get(&self, what: What, ns: &str, name: &str) -> Option<&Value> {
        let kind = match what {
            What::Secret => Kind::Secret,
            What::Config => Kind::Config,
            What::Service => Kind::Service,
        };
        Cluster::get(self, kind, ns, name)
    }

    fn upstreams(&self, ns: &str, backend: &Value) -> Result<Vec<String>, String> {
        Cluster::upstreams(self, ns, backend, false)
    }
}

impl Cluster {
    fn of(&self, k: Kind) -> impl Iterator<Item = (&Key, &Value)> {
        self.all.get(&k).into_iter().flatten()
    }

    fn get(&self, k: Kind, ns: &str, name: &str) -> Option<&Value> {
        self.all.get(&k)?.get(&(ns.to_string(), name.to_string()))
    }

    /// Which pods are behind which service, so that not all are looked at for each of them.
    fn sort(&mut self) {
        let mut of: BTreeMap<Key, Vec<String>> = BTreeMap::new();
        for ((ns, name), v) in self.of(Kind::Slice) {
            if let Some(s) = v["metadata"]["labels"]["kubernetes.io/service-name"].as_str() {
                let k = (ns.clone(), s.to_string());
                of.entry(k).or_default().push(name.clone());
            }
        }
        self.slices = of;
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
        let all = self.slices.get(&(ns.to_string(), name.to_string()));
        for s in all.into_iter().flatten() {
            let Some(v) = self.get(Kind::Slice, ns, s) else {
                continue;
            };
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

// ---- following the cluster ----

struct Shared {
    cfg: Cfg,
    now: Mutex<Cluster>,
    ports: Mutex<std::collections::BTreeSet<(u16, &'static str)>>,
    news: tokio::sync::Notify,
    /// What the objects should say about themselves by now.
    status: Mutex<Option<Vec<gateway::Status>>>,
    tell: tokio::sync::Notify,
}

pub(crate) async fn follow(server: Arc<Server>, cfg: Cfg) {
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
        status: Default::default(),
        tell: Default::default(),
    });
    // they end together with this function
    let mut all = tokio::task::JoinSet::new();
    for (kind, ns) in lists {
        all.spawn(mirror(sh.clone(), kind, ns));
    }
    all.spawn(share::run(sh.cfg.clone()));
    all.spawn(tell(sh.clone()));
    let mut told = Vec::new();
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
        let mut bad = status.is_none();
        for [crt, key] in left {
            bad |= !share::keep(&acme, &[&crt, &key]).await;
        }
        if let Some(s) = status {
            *sh.status.lock() = Some(s);
            sh.tell.notify_one();
        }
        // what changes until then does not wait for it
        again = bad.then(|| tokio::time::Instant::now() + Duration::from_secs(5));
    }
}

/// Write to the cluster what became of its objects. Beside everything else, so that a new pod
/// does not wait for hundreds of them.
async fn tell(sh: Arc<Shared>) {
    let (mut silent, mut shut, mut good) = (false, false, true);
    loop {
        let late = async {
            match good {
                true => std::future::pending().await,
                false => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        };
        tokio::select! {
            _ = sh.tell.notified() => {}
            _ = late => {}
        }
        let status = sh.status.lock().clone().unwrap_or_default();
        good = publish(&sh, status, &mut silent).await;
        let opened = open(&sh).await.inspect_err(|e| {
            if !std::mem::replace(&mut shut, true) {
                tracing::warn!("kubernetes: the ports of our own Service: {e}. Trying again");
            }
        });
        shut &= opened.is_err();
        good &= opened.is_ok();
    }
}

/// Keep our copy of one kind of object up to date.
async fn mirror(sh: Arc<Shared>, kind: Kind, ns: Option<String>) {
    let (mut first, mut down, mut times) = (true, false, 0);
    loop {
        let e = match mirror_once(&sh, kind, ns.as_deref(), &mut first, &mut down).await {
            Ok(()) => continue,
            Err(e) => e,
        };
        // the Gateway API is not in every cluster, and may come later
        let absent = !kind.basic() && e.contains(" 404 ");
        let mut wait = Duration::from_millis(2000 + fastrand::u64(..3000));
        let known = !std::mem::replace(&mut down, true);
        times = if known { 1 } else { times + 1 };
        if !absent && known {
            let hint = match e.contains(" 403 ") {
                true => ". The service account of nginr may not read them, see the docs",
                false => "",
            };
            tracing::error!("kubernetes: {}: {e}{hint}. Trying again", kind.name());
        }
        // one such answer can also come from a cluster that is just being changed
        let sure = first || times > 5;
        if sure && (absent || !kind.basic() && e.contains(" 403 ")) {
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
    if std::mem::take(down) && kind.basic() {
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
    let (news, status) = {
        let mut c = sh.now.lock();
        c.sort();
        let shared = share::take(&c, &now.global.storage);
        let i = ingress::found(&c, &sh.cfg, &dir, now.global.https_port);
        let g = gateway::found(&c, &sh.cfg, &dir);
        // not those that the Nginrfile has for something else
        let mut open = g.ports;
        open.retain(|(p, _)| !own_ports(&now).contains(p));
        *sh.ports.lock() = open;
        let mut status = g.status;
        let at = reach(&c, &sh.cfg);
        // a load balancer that has none for a moment is no reason to take it from everybody
        if !at.is_empty() {
            let at = json!({"loadBalancer": {"ingress": at}});
            let ours = ingress::ours(&c, &sh.cfg).into_iter();
            status.extend(ours.map(|(k, _)| (Kind::Ingress, k.clone(), at.clone())));
        }
        let news = News {
            found: Found {
                rules: [i.rules, g.rules].concat(),
                streams: [i.streams, g.streams].concat(),
                shared,
            },
            errors: [i.errors, g.errors].concat(),
            notes: [i.notes, g.notes].concat(),
        };
        (news, status)
    };
    if !apps::take(server, By::Kubernetes, news, told).await {
        return None;
    }
    tidy(&dir);
    Some(status)
}

/// Ports that sites of the Nginrfile name.
fn own_ports(now: &crate::config::build::Runtime) -> Vec<u16> {
    let file = now.doc.sites.iter().filter(|s| s.line > 0);
    let usual = [now.global.http_port, now.global.https_port];
    file.flat_map(|s| &s.addresses)
        .filter_map(|a| crate::config::build::parse_address(a).ok()?.port)
        .filter(|p| !usual.contains(p))
        .collect()
}

/// Remove the files that are no longer used.
fn tidy(dir: &Path) {
    let used = apps::used(By::Kubernetes);
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if !used.contains(&*f.file_name().to_string_lossy()) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// Where nginr can be reached, for `kubectl get ingress` and external-dns.
fn reach(c: &Cluster, cfg: &Cfg) -> Vec<Value> {
    let mut at: Vec<Value> = Vec::new();
    for p in cfg.publish.iter().filter(|_| !cfg.silent) {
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
                // the same one can be in another place, and what others wrote stays as it is
                let twin = old.iter().find(|o| *o == v);
                let same = |o: &&Value| {
                    let who = ["type", "name", "controllerName", "parentRef", "ancestorRef"];
                    v.is_object() && who.iter().all(|k| o[*k] == v[*k])
                };
                let twin = twin.or_else(|| old.iter().find(same));
                let twin = twin.or(old.get(i)).unwrap_or(&Value::Null);
                changed |= since(v, twin, now);
            }
            changed
        }
        v => v != old,
    }
}

/// The conditions that are ours to write. One that we no longer have is gone.
const OURS: &[&str] = &["Accepted", "Programmed", "ResolvedRefs", "Conflicted"];

/// Others may have something to say in the same place.
fn theirs(new: &mut Value, old: &Value) {
    if let Some(ours) = new.get_mut("conditions").and_then(Value::as_array_mut) {
        for c in old["conditions"].as_array().into_iter().flatten() {
            let known = c["type"].as_str().is_some_and(|t| OURS.contains(&t));
            if !known && !ours.iter().any(|o| o["type"] == c["type"]) {
                ours.push(c.clone());
            }
        }
    }
}

/// Write what the objects say about themselves, where it changed. False if that did not
/// work. After the first failure it is `silent` until it works again.
async fn publish(sh: &Arc<Shared>, status: Vec<gateway::Status>, silent: &mut bool) -> bool {
    use futures_util::StreamExt;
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
            // a cluster with an older Gateway API drops it, and would be told again and again
            if new["attachedListenerSets"] == 0 && v["status"]["attachedListenerSets"].is_null() {
                new.as_object_mut()
                    .map(|n| n.remove("attachedListenerSets"));
            }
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
    // a few at once, for the first start in a large cluster
    let write = |(path, name, new): (String, String, Value)| async move {
        let body = json!({"status": new}).to_string();
        let r = async { whole(call(&sh.cfg, Method::PATCH, &path, Some(body)).await?).await };
        (name, r.await)
    };
    let mut all = futures_util::stream::iter(todo)
        .map(write)
        .buffer_unordered(8);
    while let Some((name, r)) = all.next().await {
        match r {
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

async fn call(cfg: &Cfg, m: Method, path: &str, body: Option<String>) -> Result<Incoming, String> {
    let api = Api {
        at: At::Url(cfg.api.clone()),
        token: cfg.token.clone(),
        ca: cfg.ca.clone(),
        limit: LIMIT,
    };
    Ok(api.call(m, path, body).await?.into_body())
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // what another controller wrote stays as it is, wherever it is in the list
        let by = |who: &str, mut v: Value, time: &str| {
            v["conditions"][0]["lastTransitionTime"] = time.into();
            v["controllerName"] = who.into();
            v
        };
        let theirs = by("them", c("True", 1), "zero");
        let old = json!([by("us", c("True", 1), "one"), theirs]);
        let mut new = json!([theirs, by("us", c("True", 2), "")]);
        assert!(since(&mut new, &old, "two"));
        assert_eq!(new[0], theirs);
        assert_eq!(new[1]["conditions"][0]["lastTransitionTime"], "one");
    }
}
