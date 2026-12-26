//! Sites of apps that run somewhere else: containers, services of Swarm, jobs of Nomad,
//! everything in a Kubernetes cluster, and what a list says.
//!
//! Each kind of place has a file that only finds the apps and says what they ask for. How a
//! site is made of that, what an option means, and how a new state is put in place is here
//! and the same for all of them. So `limit-rps` does the same thing as a label of a container
//! and as an annotation of an Ingress.
//!
//! Who may start an app is not always who runs nginr. So nothing here takes directives, a
//! host that the Nginrfile serves itself stays with it, and one app that does not fit does
//! not hold up the others.

pub(crate) mod api;
pub mod docker;
pub(crate) mod labels;
pub mod list;
pub mod nomad;
pub(crate) mod options;
pub(crate) mod way;

use crate::config::build::{GlobalOptions, Runtime, build};
use crate::config::parser::{Document, Node, SiteBlock};
use crate::server::Server;
use base64::Engine;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// What stands where the file name of a directive is.
const FILE: &str = "apps";

/// Where apps come from. Of two that want the same host the first one here has it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum By {
    Docker,
    Nomad,
    Kubernetes,
    List,
}

impl By {
    const ALL: [By; 4] = [By::Docker, By::Nomad, By::Kubernetes, By::List];

    /// The global option that turns it on.
    pub fn name(self) -> &'static str {
        match self {
            By::Docker => "docker",
            By::Nomad => "nomad",
            By::Kubernetes => "kubernetes",
            By::List => "apps",
        }
    }

    fn named(name: &str) -> Option<By> {
        By::ALL.into_iter().find(|b| b.name() == name)
    }

    fn on(self, g: &GlobalOptions) -> bool {
        match self {
            By::Docker => g.docker.is_some(),
            By::Nomad => g.nomad.is_some(),
            By::Kubernetes => g.kubernetes.is_some(),
            By::List => g.apps.is_some(),
        }
    }
}

static FOUND: LazyLock<Mutex<BTreeMap<By, Found>>> = LazyLock::new(Default::default);
static VERSION: AtomicU64 = AtomicU64::new(0);
/// The config that each was started with.
static RUNNING: LazyLock<Mutex<BTreeMap<By, (String, CancellationToken)>>> =
    LazyLock::new(Default::default);
/// Those whose apps have been read once.
static SERVED: Mutex<Vec<By>> = Mutex::new(Vec::new());

/// Whether the apps have been read once. Before that every host is unknown, and nobody
/// should be sent here.
pub fn ready(by: By) -> bool {
    !RUNNING.lock().contains_key(&by) || SERVED.lock().contains(&by)
}

/// Changes whenever the apps do.
pub fn version() -> u64 {
    VERSION.load(Ordering::Acquire)
}

/// Say that they did, or that something else did that a config is built from.
pub(crate) fn changed() {
    VERSION.fetch_add(1, Ordering::Release);
}

/// Whether a config has sites from here at all.
pub fn any(g: &GlobalOptions) -> bool {
    By::ALL.iter().any(|b| b.on(g))
}

/// The sites of everything that was found last.
pub fn sites(g: &GlobalOptions, snippets: &Snippets) -> Vec<SiteBlock> {
    let found = FOUND.lock();
    let on = By::ALL.iter().filter(|b| b.on(g));
    let mut out: Vec<SiteBlock> = Vec::new();
    for f in on.filter_map(|b| found.get(b)) {
        let mut new = compile(f, snippets, (g.http_port, g.https_port));
        new.retain_mut(|s| {
            let taken = |a: &String| out.iter().any(|o| o.addresses.contains(a));
            s.addresses.retain(|a| !taken(a));
            !s.addresses.is_empty()
        });
        out.append(&mut new);
    }
    out
}

/// A config as the file has it, without the sites from here.
pub(crate) fn without(doc: &Document) -> Document {
    let mut doc = doc.clone();
    doc.sites.retain(|s| s.line > 0);
    doc
}

/// Build a config again, with the apps that run now.
pub fn again(rt: &Runtime) -> Result<Runtime, String> {
    build(without(&rt.doc), rt.source.clone())
}

/// Follow all that the config names. Called after every change of it.
pub fn start(server: &Arc<Server>, g: &GlobalOptions) {
    follow(server, By::Docker, g.docker.as_ref(), docker::follow);
    follow(server, By::Nomad, g.nomad.as_ref(), nomad::follow);
    follow(server, By::List, g.apps.as_ref(), list::follow);
    follow(
        server,
        By::Kubernetes,
        g.kubernetes.as_ref(),
        crate::kubernetes::follow,
    );
}

fn follow<C, F>(server: &Arc<Server>, by: By, want: Option<&C>, run: fn(Arc<Server>, C) -> F)
where
    C: Clone + std::fmt::Debug + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let mut all = RUNNING.lock();
    let text = want.map(|c| format!("{c:?}"));
    if all.get(&by).map(|r| &r.0) == text.as_ref() {
        return;
    }
    if let Some((_, tok)) = all.remove(&by) {
        tok.cancel();
        FOUND.lock().remove(&by);
        SERVED.lock().retain(|b| *b != by);
        changed();
    }
    let (Some(cfg), Some(text)) = (want.cloned(), text) else {
        return;
    };
    let tok = CancellationToken::new();
    all.insert(by, (text, tok.clone()));
    let server = server.clone();
    tokio::spawn(async move {
        loop {
            let work: Pin<Box<dyn Future<Output = ()> + Send>> =
                Box::pin(run(server.clone(), cfg.clone()));
            let mut work = tokio::spawn(work);
            tokio::select! {
                _ = tok.cancelled() => return work.abort(),
                _ = &mut work => {}
            }
            // the sites stay as they are until it has read everything again
            let name = by.name();
            tracing::error!("{name}: a bug in nginr has stopped it, please report. Trying again");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

/// What was read, and what there is to say about it.
#[derive(Default)]
pub(crate) struct News {
    pub found: Found,
    pub errors: Vec<String>,
    /// Good to know, and not wrong.
    pub notes: Vec<String>,
}

/// Put a new state in place. `told` is what was said last time, so that nothing is said
/// twice. False if it could not be done.
pub(crate) async fn take(server: &Arc<Server>, by: By, news: News, told: &mut Vec<String>) -> bool {
    let News {
        mut found,
        mut errors,
        notes,
    } = news;
    let name = by.name();
    let now = server.current.load_full();
    let ports = (now.global.http_port, now.global.https_port);
    let current =
        |new: &Found| FOUND.lock().get(&by).is_some_and(|f| f.same(new)) && now.apps == version();
    if !current(&found) {
        let (good, more) = usable(&now.doc, found, ports);
        found = good;
        errors.extend(more);
    }
    for r in &found.rules {
        if let Some(s) = missing(r, &now.doc.snippets) {
            errors.push(format!(
                "{} is not served: the Nginrfile has no snippet ({s})",
                r.name
            ));
        }
    }
    for (of, a) in taken(by, &compile(&found, &now.doc.snippets, ports), &now) {
        errors.push(format!("{a} is not served from here: {} has it", of.name()));
    }
    let mut once = std::collections::HashSet::new();
    errors.retain(|e| once.insert(e.clone()));
    for e in errors.iter().filter(|e| !told.contains(e)) {
        tracing::error!("{name}: {e}");
    }
    for n in notes.iter().filter(|n| !told.contains(n)) {
        tracing::info!("{name}: {n}");
    }
    errors.extend(notes);
    *told = errors;
    let served = || {
        let mut all = SERVED.lock();
        if !all.contains(&by) {
            all.push(by);
        }
    };
    if current(&found) {
        served();
        return true;
    }
    let sites = compile(&found, &now.doc.snippets, ports);
    let old = FOUND.lock().insert(by, found);
    changed();
    if let Err(e) = server.rebuild().await {
        tracing::error!("{name}: the new state is not used: {e}");
        let mut all = FOUND.lock();
        match old {
            Some(old) => all.insert(by, old),
            None => all.remove(&by),
        };
        changed();
        return false;
    }
    served();
    let hosts: Vec<&str> = sites
        .iter()
        .filter_map(|s| Some(s.addresses.last()?.as_str()))
        .collect();
    match hosts.len() {
        n @ 1..10 => tracing::info!("{name}: {n} sites, {}", hosts.join(", ")),
        n => tracing::info!("{name}: {n} sites"),
    }
    true
}

/// Addresses that one before this has already.
fn taken(by: By, sites: &[SiteBlock], now: &Runtime) -> Vec<(By, String)> {
    let all = FOUND.lock();
    let ports = (now.global.http_port, now.global.https_port);
    let before = all.iter().filter(|(b, _)| **b < by && b.on(&now.global));
    before
        .flat_map(|(b, f)| {
            let theirs = compile(f, &now.doc.snippets, ports);
            let theirs = theirs.into_iter().flat_map(|s| s.addresses);
            theirs.map(|a| (*b, a))
        })
        .filter(|(_, a)| sites.iter().any(|s| s.addresses.contains(a)))
        .collect()
}

/// Whether a file of ours is in use.
pub(crate) fn uses(by: By, file: &str) -> bool {
    let all = FOUND.lock();
    all.get(&by)
        .is_some_and(|f| format!("{f:?}").contains(file))
}

pub(crate) fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

pub(crate) fn split(v: &str) -> Vec<String> {
    v.split([',', ' '])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Tls {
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
pub(crate) struct Rule {
    /// `namespace/name` of what it comes from.
    pub name: String,
    /// None for all others.
    pub host: Option<String>,
    /// Of a listener. An Ingress has the usual ones.
    pub port: Option<u16>,
    // which one counts if several fit: the longer path, the exact one, the higher rank, the
    // older one
    pub len: usize,
    pub exact: bool,
    pub rank: usize,
    pub born: String,
    /// The Gateway it is served by, with its age.
    pub owner: Option<(String, (String, String))>,
    pub conds: Vec<Node>,
    /// In the order they act. The last one answers.
    pub nodes: Vec<Node>,
    pub imports: Vec<String>,
    pub tls: Tls,
    pub http_too: bool,
    pub client_ca: Option<(PathBuf, &'static str)>,
}

/// A port, or a name on it, that goes to pods as it comes.
#[derive(Clone, Debug)]
pub(crate) struct Stream {
    pub name: String,
    pub address: String,
    pub sni: Option<String>,
    /// `proxy` or `close`, and `tls` if that ends here.
    pub nodes: Vec<Node>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Found {
    pub rules: Vec<Rule>,
    pub streams: Vec<Stream>,
    /// Changes with the certificates that others have ordered.
    pub shared: Vec<String>,
}

impl Found {
    /// Nodes know no `==`, and this is looked at once per change.
    pub fn same(&self, o: &Found) -> bool {
        format!("{self:?}") == format!("{o:?}")
    }
}

pub(crate) fn node(name: &str, args: &[&str], block: Option<Vec<Node>>) -> Node {
    Node {
        name: name.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        block,
        line: 0,
        file: FILE.into(),
    }
}

pub(crate) fn set(name: &str, args: &[&str]) -> Node {
    node(name, args, None)
}

pub(crate) fn block(name: &str, args: &[&str], inner: Vec<Node>) -> Node {
    node(name, args, Some(inner))
}

/// The cluster says which pods are well. Without this one slow answer would send everybody
/// to the others for ten seconds, also away from what a weight says.
pub(crate) fn steady() -> Node {
    set("max_fails", &["0"])
}

pub(crate) fn nobody() -> Node {
    set("respond", &["*", "no pod is ready", "503"])
}

pub(crate) fn wildcard(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix('*').is_some_and(|end| {
            let first = host.strip_suffix(end);
            first.is_some_and(|f| !f.is_empty() && !f.contains('.'))
        })
}

pub(crate) fn check_host(h: &str) -> Result<(), String> {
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
pub(crate) fn check_path(p: &str, regex: bool) -> Result<(), String> {
    let bad = |c: char| c.is_control() || c == ' ' || c == '"' || !regex && "*{}\\".contains(c);
    match !p.starts_with('/') && !(regex && p.starts_with('^')) || p.contains(bad) {
        true => Err(format!("the path '{p}' can not be used")),
        false => Ok(()),
    }
}

/// A file of ours with this in it. Its name changes with that, so a config in use never sees
/// half of a new one.
pub(crate) fn file(dir: &Path, text: &str, end: &str) -> Result<PathBuf, String> {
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
pub(crate) fn files(dir: &Path, secret: &Value) -> Result<Tls, String> {
    match (text(secret, "tls.crt"), text(secret, "tls.key")) {
        (Some(c), Some(k)) => Ok(Tls::Files(file(dir, &c, "crt")?, file(dir, &k, "key")?)),
        _ => Err("has no tls.crt and tls.key".into()),
    }
}

pub(crate) fn usable_files(t: &Tls) -> Result<(), String> {
    match t {
        Tls::Files(c, k) => crate::tls::load_manual(c, k).map(drop),
        _ => Ok(()),
    }
}

pub(crate) type Snippets = HashMap<String, Vec<Node>>;

/// The first snippet that does not exist. It can be the one that keeps people out, so
/// without it nothing is served.
pub(crate) fn missing<'a>(r: &'a Rule, snippets: &Snippets) -> Option<&'a String> {
    r.imports.iter().find(|i| !snippets.contains_key(*i))
}

/// `ports` are the usual ones for HTTP and HTTPS.
pub(crate) fn compile(all: &Found, snippets: &Snippets, ports: (u16, u16)) -> Vec<SiteBlock> {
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
            file: FILE.into(),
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
pub(crate) fn usable(doc: &Document, found: Found, ports: (u16, u16)) -> (Found, Vec<String>) {
    let mut base = without(doc);
    base.global.retain(|n| By::named(&n.name).is_none());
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
pub(crate) fn fit(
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
        let e = e.trim_start_matches(&format!("{FILE}:0: "));
        errors.push(format!("{name} is not served: {e}"));
        return;
    }
    let (a, b) = parts.split_at(parts.len() / 2);
    fit(a, check, good, errors);
    fit(b, check, good, errors);
}

/// One set of pods, and how much of the requests it gets.
pub(crate) type Share = (u32, Vec<String>);

/// The pods of several services so that each service gets its share, however many it has.
pub(crate) fn weigh(shares: &[Share]) -> (Vec<String>, bool) {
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

/// An entry of a Secret.
pub(crate) fn text(secret: &Value, k: &str) -> Option<String> {
    let b = secret["data"][k].as_str()?;
    let b = base64::engine::general_purpose::STANDARD.decode(b).ok()?;
    String::from_utf8(b).ok().filter(|s| !s.is_empty())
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
}
