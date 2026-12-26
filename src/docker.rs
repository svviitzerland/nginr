//! Sites from container labels.
//!
//! ```text
//! {
//!     docker
//! }
//! ```
//!
//! ```text
//! labels:
//!   nginr: app.example.com
//!   nginr.port: 3000
//! ```
//!
//! Only containers with an `nginr` label are looked at. A label can name a site, a port, a
//! path and snippets of the Nginrfile. It can not hold directives, and a host that the
//! Nginrfile serves itself stays with the Nginrfile.

use crate::config::build::{Runtime, build};
use crate::config::parser::{Document, Node, SiteBlock};
use crate::server::Server;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, PartialEq)]
pub struct Cfg {
    endpoint: Endpoint,
    network: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
enum Endpoint {
    Unix(String),
    Tcp(String),
}

impl Cfg {
    /// `docker [unix:///var/run/docker.sock | tcp://socket-proxy:2375] { network web }`
    pub fn build(n: &Node) -> Result<Cfg, String> {
        let endpoint = match n.args.as_slice() {
            [] => Endpoint::Unix("/var/run/docker.sock".into()),
            [a] => {
                let tcp = ["tcp://", "http://"].iter().find_map(|p| a.strip_prefix(p));
                match (tcp, a.strip_prefix("unix://")) {
                    (Some(t), _) => Endpoint::Tcp(t.trim_end_matches('/').to_string()),
                    (_, Some(p)) => Endpoint::Unix(p.to_string()),
                    _ if a.starts_with('/') => Endpoint::Unix(a.clone()),
                    _ => {
                        return Err(format!(
                            "{}: docker takes unix:///path or tcp://host:port, not '{a}'",
                            n.loc()
                        ));
                    }
                }
            }
            _ => return Err(format!("{}: docker takes one address", n.loc())),
        };
        let mut network = None;
        for c in n.children() {
            match (c.name.as_str(), c.args.as_slice()) {
                ("network", [v]) => network = Some(v.clone()),
                _ => return Err(format!("{}: unknown docker option '{}'", c.loc(), c.name)),
            }
        }
        Ok(Cfg { endpoint, network })
    }
}

/// A labelled container.
#[derive(Clone, Debug, PartialEq)]
pub struct Container {
    name: String,
    hosts: Vec<String>,
    path: Option<String>,
    strip: bool,
    upstream: String,
    imports: Vec<String>,
}

static FOUND: LazyLock<Mutex<Vec<Container>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static VERSION: AtomicU64 = AtomicU64::new(0);
static RUNNING: LazyLock<Mutex<Option<(Cfg, CancellationToken)>>> =
    LazyLock::new(|| Mutex::new(None));

/// Changes whenever the containers do.
pub fn version() -> u64 {
    VERSION.load(Ordering::Acquire)
}

pub(crate) fn list(v: &str) -> Vec<String> {
    v.split([',', ' '])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl Container {
    fn read(v: &Value, cfg: &Cfg, ours: &[String]) -> Result<Option<Container>, String> {
        let label = |k: &str| v["Labels"][k].as_str().map(str::trim);
        let Some(hosts) = label("nginr") else {
            return Ok(None);
        };
        // one that is not ready would answer with errors
        let state = v["Status"].as_str().unwrap_or("");
        // and a paused one takes connections without ever answering
        let not = ["(unhealthy)", "(health: starting)", "(Paused)"];
        if not.iter().any(|n| state.contains(n)) {
            return Ok(None);
        }
        let hosts = list(&hosts.to_ascii_lowercase());
        if hosts.is_empty() {
            return Err("the nginr label has no host name".into());
        }
        for h in &hosts {
            let a = crate::config::build::parse_address(h)?;
            let name = a.host.strip_prefix("*.").unwrap_or(&a.host);
            if a.tcp || a.udp || name.is_empty() || !crate::http::valid_host(name.as_bytes()) {
                return Err(format!("'{h}' is not a host name"));
            }
        }
        let port: u16 = match label("nginr.port") {
            Some(p) => p.parse().map_err(|_| format!("'{p}' is not a port"))?,
            None => v["Ports"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["Type"] == "tcp")
                .filter_map(|p| p["PrivatePort"].as_u64())
                .min()
                .and_then(|p| p.try_into().ok())
                .ok_or("the container exposes no port. Set the label nginr.port")?,
        };
        let nets: BTreeMap<&str, &str> = v["NetworkSettings"]["Networks"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, n)| (k.as_str(), n["IPAddress"].as_str().unwrap_or("")))
            .collect();
        let want = label("nginr.network").or(cfg.network.as_deref());
        let ip = match want {
            Some(w) => {
                // compose puts the project in front of the name
                let end = format!("_{w}");
                let found = nets
                    .get(w)
                    .or_else(|| nets.iter().find(|(k, _)| k.ends_with(&end)).map(|(_, v)| v));
                *found.ok_or_else(|| format!("the container is not in the network '{w}'"))?
            }
            None if nets.contains_key("host") => "127.0.0.1",
            None => nets
                .iter()
                .find(|(k, ip)| !ip.is_empty() && ours.iter().any(|o| o == *k))
                .or_else(|| nets.iter().find(|(_, ip)| !ip.is_empty()))
                .map_or("", |(_, ip)| ip),
        };
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Err("the container has no address".into());
        }
        let path = match label("nginr.path") {
            None | Some("") | Some("/") => None,
            Some(p) if p.starts_with('/') && !p.contains(['*', '{', ' ']) => {
                Some(p.trim_end_matches('/').to_string())
            }
            Some(p) => return Err(format!("nginr.path '{p}' is not a path such as /api")),
        };
        Ok(Some(Container {
            name: v["Names"][0]
                .as_str()
                .unwrap_or("?")
                .trim_start_matches('/')
                .to_string(),
            hosts,
            path,
            strip: label("nginr.strip_path") == Some("true"),
            upstream: format!("{ip}:{port}"),
            imports: list(label("nginr.import").unwrap_or("")),
        }))
    }
}

pub(crate) fn node(name: &str, args: &[&str], block: Option<Vec<Node>>) -> Node {
    Node {
        name: name.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        block,
        line: 0,
        file: "docker".into(),
    }
}

type Snippets = HashMap<String, Vec<Node>>;

impl Container {
    /// The first snippet it asks for that does not exist.
    fn missing(&self, snippets: &Snippets) -> Option<&str> {
        let mut names = self.imports.iter().map(String::as_str);
        names.find(|i| !snippets.contains_key(*i))
    }
}

/// The sites of the containers found last.
pub fn sites(snippets: &Snippets) -> Vec<SiteBlock> {
    let found = FOUND.lock();
    for c in found.iter() {
        if let Some(name) = c.missing(snippets) {
            tracing::error!(
                "docker: {} is not served: the Nginrfile has no snippet ({name})",
                c.name
            );
        }
    }
    compile(&found, snippets)
}

/// A config as the file has it, without the sites of containers.
pub(crate) fn without(doc: &Document) -> Document {
    let mut doc = doc.clone();
    doc.sites.retain(|s| s.line > 0);
    doc
}

/// Build a config again, with the containers that run now.
pub fn again(rt: &Runtime) -> Result<Runtime, String> {
    build(without(&rt.doc), rt.source.clone())
}

/// A container that asks for a snippet that does not exist gets no site: the snippet can be
/// the one that keeps people out.
fn compile(all: &[Container], snippets: &Snippets) -> Vec<SiteBlock> {
    // host, then path: longer ones first, no path last
    type Paths<'a> = BTreeMap<(std::cmp::Reverse<usize>, &'a str), Vec<&'a Container>>;
    let mut hosts: BTreeMap<&str, Paths> = BTreeMap::new();
    for c in all.iter().filter(|c| c.missing(snippets).is_none()) {
        let path = c.path.as_deref().unwrap_or("");
        for h in &c.hosts {
            let paths = hosts.entry(h).or_default();
            let k = (std::cmp::Reverse(path.len()), path);
            paths.entry(k).or_default().push(c);
        }
    }
    let mut out = Vec::new();
    for (host, paths) in hosts {
        let mut site = Vec::new();
        let plain = paths.len() == 1 && paths.keys().all(|k| k.1.is_empty());
        for (i, ((_, path), cs)) in paths.iter().enumerate() {
            let mut inner: Vec<Node> = Vec::new();
            let mut done: Vec<&str> = Vec::new();
            for name in cs.iter().flat_map(|c| &c.imports) {
                if done.contains(&name.as_str()) {
                    continue;
                }
                done.push(name);
                for n in snippets.get(name).into_iter().flatten() {
                    // these belong to the site, not to a path of it
                    let whole = ["tls", "log", "handle_errors", "bind"].contains(&n.name.as_str());
                    match whole && !plain {
                        true if site.iter().any(|x: &Node| x.name == n.name) => {}
                        true => site.push(n.clone()),
                        false => inner.push(n.clone()),
                    }
                }
            }
            if cs.iter().any(|c| c.strip) && !path.is_empty() {
                inner.push(node("uri", &["strip_prefix", path], None));
            }
            let mut ups: Vec<&str> = cs.iter().map(|c| c.upstream.as_str()).collect();
            ups.sort();
            ups.dedup();
            inner.push(node("reverse_proxy", &ups, None));
            if plain {
                site.extend(inner);
            } else if path.is_empty() {
                site.push(node("handle", &[], Some(inner)));
            } else {
                let m = format!("@docker{i}");
                site.push(node(&m, &["path", path, &format!("{path}/*")], None));
                site.push(node("handle", &[&m], Some(inner)));
            }
        }
        out.push(SiteBlock {
            addresses: vec![host.to_string()],
            directives: site,
            line: 0,
            file: "docker".into(),
        });
    }
    out
}

/// Follow the containers, if the config says so. Called after every change of the config.
pub fn start(server: &Arc<Server>, want: Option<&Cfg>) {
    let mut cur = RUNNING.lock();
    if cur.as_ref().map(|c| &c.0) == want {
        return;
    }
    if let Some((_, tok)) = cur.take() {
        tok.cancel();
        FOUND.lock().clear();
        VERSION.fetch_add(1, Ordering::Release);
    }
    let Some(cfg) = want.cloned() else { return };
    let tok = CancellationToken::new();
    *cur = Some((cfg.clone(), tok.clone()));
    let work: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
        Box::pin(follow(server.clone(), cfg));
    tokio::spawn(async move {
        tokio::select! {
            _ = tok.cancelled() => {}
            _ = work => {}
        }
    });
}

async fn follow(server: Arc<Server>, cfg: Cfg) {
    let mut down = false;
    let mut told = Vec::new();
    loop {
        match watch(&server, &cfg, &mut down, &mut told).await {
            Ok(()) => {}
            Err(e) if !down => {
                down = true;
                let hint = match e.contains("denied") {
                    true => ". nginr needs read access to the Docker socket, see the docs",
                    false => "",
                };
                tracing::error!("docker: {e}{hint}. Trying again");
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// List the containers, then again after every event. Ends when the connection does.
async fn watch(
    server: &Arc<Server>,
    cfg: &Cfg,
    down: &mut bool,
    told: &mut Vec<String>,
) -> Result<(), String> {
    // first the events, so that nothing between the two is missed
    let filter = "%7B%22type%22%3A%5B%22container%22%5D%2C%22event%22%3A%5B%22start%22%2C%22die%22%2C%22pause%22%2C%22unpause%22%2C%22health_status%22%5D%7D";
    let mut events = get(cfg, &format!("/events?filters={filter}")).await?;
    refresh(server, cfg, told).await?;
    if std::mem::take(down) {
        tracing::info!("docker: connected again");
    }
    loop {
        match tokio::time::timeout(Duration::from_secs(60), events.frame()).await {
            Ok(None) => return Ok(()),
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(_))) => {
                // `compose up` starts many at once
                let quiet = Duration::from_millis(400);
                for _ in 0..10 {
                    match tokio::time::timeout(quiet, events.frame()).await {
                        Ok(Some(Ok(_))) => {}
                        _ => break,
                    }
                }
            }
            Err(_) => {} // look again now and then
        }
        refresh(server, cfg, told).await?;
    }
}

/// The containers that can be served, and what is wrong with the others. One that does not
/// fit must not hold up the rest.
fn usable(doc: &Document, found: &[Container]) -> (Vec<Container>, Vec<String>) {
    let mut base = without(doc);
    base.global.retain(|n| n.name != "docker");
    let check = |cs: &[Container]| {
        let mut doc = base.clone();
        doc.sites.extend(compile(cs, &doc.snippets));
        build(doc, String::new()).map(drop)
    };
    if check(found).is_ok() {
        return (found.to_vec(), Vec::new());
    }
    let (mut good, mut errors) = (Vec::new(), Vec::new());
    for c in found {
        good.push(c.clone());
        if let Err(e) = check(&good) {
            good.pop();
            let e = e.trim_start_matches("docker:0: ");
            errors.push(format!("{} is not served: {e}", c.name));
        }
    }
    (good, errors)
}

/// List the containers and apply what changed. `told` has the complaints made last time.
async fn refresh(server: &Arc<Server>, cfg: &Cfg, told: &mut Vec<String>) -> Result<(), String> {
    let body = get(cfg, "/containers/json").await?;
    let read = Limited::new(body, 64 * 1024 * 1024).collect();
    let b = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .map_err(|_| "no answer in time")?
        .map_err(|e| e.to_string())?
        .to_bytes();
    let all: Vec<Value> = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
    // the networks nginr itself is in, when it runs in a container
    let me = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let me = me.trim();
    let ours: Vec<String> = all
        .iter()
        .filter(|c| me.len() >= 12 && c["Id"].as_str().is_some_and(|i| i.starts_with(me)))
        .filter_map(|c| c["NetworkSettings"]["Networks"].as_object())
        .flat_map(|n| n.keys().cloned())
        .collect();
    let (mut found, mut errors) = (Vec::new(), Vec::new());
    for v in &all {
        match Container::read(v, cfg, &ours) {
            Ok(c) => found.extend(c),
            Err(e) => {
                let name = v["Names"][0].as_str().unwrap_or("?");
                errors.push(format!(
                    "{} is not served: {e}",
                    name.trim_start_matches('/')
                ));
            }
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    let now = server.current.load_full();
    let current = |new: &[Container]| *FOUND.lock() == new && now.containers == version();
    if !current(&found) {
        let (good, more) = usable(&now.doc, &found);
        found = good;
        errors.extend(more);
    }
    for e in errors.iter().filter(|e| !told.contains(e)) {
        tracing::error!("docker: {e}");
    }
    *told = errors;
    if current(&found) {
        return Ok(());
    }
    let names: Vec<String> = found
        .iter()
        .filter(|c| c.missing(&now.doc.snippets).is_none())
        .map(|c| format!("{} -> {}", c.hosts.join(", "), c.name))
        .collect();
    let old = std::mem::replace(&mut *FOUND.lock(), found);
    VERSION.fetch_add(1, Ordering::Release);
    if let Err(e) = server.rebuild().await {
        tracing::error!("docker: the new containers are not used: {e}");
        *FOUND.lock() = old;
        VERSION.fetch_add(1, Ordering::Release);
        return Ok(());
    }
    match names.is_empty() {
        true => tracing::info!("docker: no labelled containers"),
        false => tracing::info!("docker: {}", names.join("; ")),
    }
    Ok(())
}

async fn get(cfg: &Cfg, path: &str) -> Result<Incoming, String> {
    let run = async {
        match &cfg.endpoint {
            Endpoint::Tcp(a) => {
                let s = tokio::net::TcpStream::connect(a)
                    .await
                    .map_err(|e| format!("{a}: {e}"))?;
                send(s, a, path).await
            }
            #[cfg(unix)]
            Endpoint::Unix(p) => {
                let s = tokio::net::UnixStream::connect(p)
                    .await
                    .map_err(|e| format!("{p}: {e}"))?;
                send(s, "docker", path).await
            }
            #[cfg(not(unix))]
            Endpoint::Unix(_) => Err("use tcp:// here".to_string()),
        }
    };
    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .map_err(|_| "no answer in time".to_string())?
}

async fn send<S>(s: S, host: &str, path: &str) -> Result<Incoming, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let req = http::Request::get(path)
        .header("host", host)
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| e.to_string())?;
    let r = tx.send_request(req).await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("{path} answered {}", r.status()));
    }
    Ok(r.into_body())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read(labels: Value) -> Result<Option<Container>, String> {
        let v = json!({"Names": ["/app"], "Labels": labels, "Status": "Up 3 seconds",
            "Ports": [{"PrivatePort": 9000, "Type": "tcp"}, {"PrivatePort": 3000, "Type": "tcp"}],
            "NetworkSettings": {"Networks": {"a_web": {"IPAddress": "172.18.0.2"}, "b": {"IPAddress": "172.19.0.2"}}}});
        let cfg = Cfg {
            endpoint: Endpoint::Unix(String::new()),
            network: None,
        };
        Container::read(&v, &cfg, &["b".into()])
    }

    #[test]
    fn labels() {
        assert!(read(json!({"traefik.enable": "true"})).unwrap().is_none());
        let c = read(json!({"nginr": "a.com, www.a.com"})).unwrap().unwrap();
        assert_eq!(c.hosts, ["a.com", "www.a.com"]);
        // the lowest port, in a network nginr shares
        assert_eq!(c.upstream, "172.19.0.2:3000");
        let c = read(json!({"nginr": "a.com", "nginr.port": "81", "nginr.network": "web"}));
        assert_eq!(c.unwrap().unwrap().upstream, "172.18.0.2:81");
        for bad in [
            json!({"nginr": ""}),
            json!({"nginr": ":80"}),
            json!({"nginr": "tcp/:5432"}),
            json!({"nginr": "a.com{respond"}),
            json!({"nginr": "a.com", "nginr.port": "x"}),
            json!({"nginr": "a.com", "nginr.path": "api"}),
            json!({"nginr": "a.com", "nginr.network": "none"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn same_host_shares_a_site() {
        let c = |name: &str, path: Option<&str>| Container {
            name: name.into(),
            hosts: vec!["a.com".into()],
            path: path.map(Into::into),
            strip: false,
            upstream: format!("{name}:1"),
            imports: vec![],
        };
        let one = compile(&[c("x", None), c("y", None)], &HashMap::new());
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].directives[0].name, "reverse_proxy");
        assert_eq!(one[0].directives[0].args, ["x:1", "y:1"]);
        let two = compile(&[c("x", None), c("y", Some("/api"))], &HashMap::new());
        let names: Vec<&str> = two[0].directives.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["@docker0", "handle", "handle"]);
        assert_eq!(two[0].directives[1].args, ["@docker0"]);
    }
}
