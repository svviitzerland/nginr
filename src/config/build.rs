//! Turns a parsed Nginrfile into a runnable configuration generation.

use super::parser::{Document, Node, SiteBlock};
use crate::http::matcher::{HostPattern, MatcherSet};
use crate::http::route::{Entry, compile_block};
use crate::logging::AccessLog;
use crate::proxy::egress::Egress;
use crate::proxy::mail::MailProxy;
use crate::proxy::stream::{Pool, StreamProxy};
use crate::proxy::udp::UdpProxy;
use crate::tls::client_auth::ClientAuth;
use crate::tls::dns::Dns;
use crate::util::{Cidr, parse_duration};
use base64::Engine;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AutoHttps {
    On,
    Off,
    DisableRedirects,
}

#[derive(Clone, Debug)]
pub struct GlobalOptions {
    pub admin: Option<String>,
    pub email: Option<String>,
    pub acme_ca: String,
    /// Root certificate of a private ACME CA (step-ca, Pebble).
    pub acme_ca_root: Option<PathBuf>,
    /// DNS provider for every site that has none of its own.
    pub acme_dns: Option<Arc<Dns>>,
    pub acme_eab: Option<Arc<crate::tls::acme::Eab>>,
    /// Who says whether a name may have a certificate on demand.
    pub on_demand_ask: Option<Arc<str>>,
    pub storage: PathBuf,
    pub http_port: u16,
    pub https_port: u16,
    pub auto_https: AutoHttps,
    pub grace_period: Duration,
    /// The same after `nginr upgrade`, where a new process serves already.
    pub upgrade_grace_period: Duration,
    pub trusted_proxies: Vec<Cidr>,
    /// Balancers that start each connection with a PROXY header.
    pub proxy_protocol: Vec<Cidr>,
    pub docker: Option<crate::apps::docker::Cfg>,
    pub kubernetes: Option<crate::kubernetes::Cfg>,
    pub nomad: Option<crate::apps::nomad::Cfg>,
    pub apps: Option<crate::apps::list::Cfg>,
    pub dynamic_dns: Option<crate::plugins::dyndns::Cfg>,
    pub crowdsec: Option<crate::crowdsec::Cfg>,
    pub notify: Vec<crate::notify::Target>,
    /// Who may connect from behind a router.
    pub tunnels: Vec<crate::proxy::home::Allowed>,
    pub geoip: Option<Arc<crate::geoip::Geo>>,
    pub tracing: Option<crate::otlp::Cfg>,
    pub debug: bool,
    pub max_connections: usize,
    /// Connections one client address may hold at once (0: no limit). IPv6 clients are
    /// counted per /64.
    pub max_connections_per_ip: usize,
    /// How long a write to a client may make no progress.
    pub write_timeout: Duration,
    /// How long a client may pause in the middle of a request body.
    pub read_body_timeout: Duration,
    pub read_header_timeout: Duration,
    pub idle_timeout: Duration,
    pub workers: Option<usize>,
    pub default_bind: Option<IpAddr>,
    pub h2: bool,
    /// HTTP/2 over cleartext on plain listeners (`protocols h1 h2c`). Off by default, so
    /// plain HTTP skips protocol sniffing.
    pub h2c: bool,
    /// HTTP/3 next to every HTTPS listener (`protocols h1 h2 h3`).
    pub h3: bool,
    pub server_header: bool,
    /// Serve simple sites with nginr's own HTTP engines (`fast_lane off` disables it).
    pub fast_lane: bool,
    /// Pin each worker to a CPU and keep connections on the CPU their packets arrive on.
    pub cpu_affinity: bool,
}

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

pub fn default_storage() -> PathBuf {
    if let Ok(p) = std::env::var("NGINR_DATA") {
        return p.into();
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(x).join("nginr");
    }
    match std::env::var("HOME") {
        Ok(h) if cfg!(target_os = "macos") => {
            PathBuf::from(h).join("Library/Application Support/nginr")
        }
        Ok(h) => PathBuf::from(h).join(".local/share/nginr"),
        Err(_) => PathBuf::from("./nginr-data"),
    }
}

impl Default for GlobalOptions {
    fn default() -> Self {
        GlobalOptions {
            admin: Some("localhost:2019".into()),
            email: None,
            acme_ca: LETS_ENCRYPT.into(),
            acme_ca_root: None,
            acme_dns: None,
            acme_eab: None,
            on_demand_ask: None,
            storage: default_storage(),
            http_port: 80,
            https_port: 443,
            auto_https: AutoHttps::On,
            grace_period: Duration::from_secs(10),
            upgrade_grace_period: Duration::from_secs(3600),
            trusted_proxies: vec![],
            proxy_protocol: vec![],
            docker: None,
            kubernetes: None,
            nomad: None,
            apps: None,
            dynamic_dns: None,
            crowdsec: None,
            notify: vec![],
            tunnels: vec![],
            geoip: None,
            tracing: None,
            debug: false,
            max_connections: 0,
            max_connections_per_ip: 0,
            write_timeout: Duration::from_secs(30),
            read_body_timeout: Duration::from_secs(60),
            read_header_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(120),
            workers: None,
            default_bind: None,
            h2: true,
            h2c: false,
            h3: false,
            server_header: true,
            fast_lane: true,
            cpu_affinity: true,
        }
    }
}

fn parse_global(nodes: &[Node]) -> Result<GlobalOptions, String> {
    let mut g = GlobalOptions::default();
    for n in nodes {
        let a0 = n.args.first().map(String::as_str);
        let need = || a0.ok_or_else(|| format!("{}: {} needs a value", n.loc(), n.name));
        if matches!(
            n.name.as_str(),
            "admin"
                | "email"
                | "acme_ca"
                | "acme_ca_root"
                | "storage"
                | "http_port"
                | "https_port"
                | "auto_https"
                | "grace_period"
                | "shutdown_timeout"
                | "upgrade_grace_period"
                | "workers"
                | "default_bind"
                | "server_header"
                | "fast_lane"
                | "cpu_affinity"
        ) {
            n.at_most(1)?;
        }
        let switch = || match a0 {
            None | Some("on") => Ok(true),
            Some("off") => Ok(false),
            Some(o) => Err(format!("{}: {} is on or off, not '{o}'", n.loc(), n.name)),
        };
        match n.name.as_str() {
            "admin" => {
                g.admin = if a0 == Some("off") {
                    None
                } else {
                    let a = need()?;
                    let port = a.rsplit_once(':').map(|(_, p)| p.parse::<u16>());
                    if !matches!(port, Some(Ok(_))) {
                        return Err(format!(
                            "{}: admin needs an address such as localhost:2019, or off",
                            n.loc()
                        ));
                    }
                    Some(a.to_string())
                }
            }
            "email" => {
                let a = need()?;
                if !a.is_empty() && !a.contains('@') {
                    return Err(format!("{}: '{a}' is no email address", n.loc()));
                }
                // empty: a variable that is not set
                g.email = Some(a.to_string()).filter(|a| !a.is_empty())
            }
            "acme_ca" => {
                let url = need()?;
                if !url.starts_with("https://") && !url.starts_with("http://") {
                    return Err(format!("{}: acme_ca needs a URL, not '{url}'", n.loc()));
                }
                g.acme_ca = url.to_string()
            }
            "acme_ca_root" => g.acme_ca_root = Some(need()?.into()),
            "acme_dns" => g.acme_dns = Some(Arc::new(Dns::build(n)?)),
            "acme_eab" => {
                let (mut id, mut key) = (None, None);
                for c in n.children() {
                    let v = c.args.first().filter(|_| c.args.len() == 1);
                    let v = v.ok_or_else(|| format!("{}: {} needs a value", c.loc(), c.name))?;
                    match c.name.as_str() {
                        "key_id" => id = Some(v.clone()),
                        "mac_key" => {
                            let v = v.trim_end_matches('=').replace('+', "-").replace('/', "_");
                            let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v);
                            let b = b.map_err(|_| format!("{}: mac_key is no base64", c.loc()))?;
                            key = Some(b).filter(|b| !b.is_empty());
                        }
                        o => return Err(format!("{}: unknown acme_eab option '{o}'", c.loc())),
                    }
                }
                let (Some(id), Some(key)) = (id, key) else {
                    return Err(format!("{}: acme_eab needs key_id and mac_key", n.loc()));
                };
                g.acme_eab = Some(Arc::new(crate::tls::acme::Eab { id, key }));
            }
            "on_demand_tls" => {
                if !n.args.is_empty() || n.children().is_empty() {
                    return Err(format!("{}: usage: on_demand_tls {{ ask <url> }}", n.loc()));
                }
                for c in n.children() {
                    let url = c.args.first().map_or("", String::as_str);
                    let http = url.starts_with("http://") || url.starts_with("https://");
                    match c.name.as_str() {
                        "ask" if http && c.args.len() == 1 && url.parse::<http::Uri>().is_ok() => {
                            g.on_demand_ask = Some(url.into())
                        }
                        "ask" => return Err(format!("{}: ask needs a URL", c.loc())),
                        o => {
                            return Err(format!("{}: unknown on_demand_tls option '{o}'", c.loc()));
                        }
                    }
                }
            }
            "acme_staging" => {
                n.at_most(0)?;
                g.acme_ca = LETS_ENCRYPT_STAGING.into()
            }
            "storage" => g.storage = need()?.into(),
            "http_port" => {
                g.http_port = need()?
                    .parse()
                    .map_err(|_| format!("{}: bad port", n.loc()))?
            }
            "https_port" => {
                g.https_port = need()?
                    .parse()
                    .map_err(|_| format!("{}: bad port", n.loc()))?
            }
            "auto_https" => {
                g.auto_https = match need()? {
                    "off" => AutoHttps::Off,
                    "disable_redirects" => AutoHttps::DisableRedirects,
                    "on" => AutoHttps::On,
                    o => return Err(format!("{}: unknown auto_https value '{o}'", n.loc())),
                }
            }
            "grace_period" | "shutdown_timeout" => {
                g.grace_period =
                    parse_duration(need()?).ok_or_else(|| format!("{}: bad duration", n.loc()))?
            }
            "upgrade_grace_period" => {
                g.upgrade_grace_period =
                    parse_duration(need()?).ok_or_else(|| format!("{}: bad duration", n.loc()))?
            }
            "trusted_proxies" => g.trusted_proxies.extend(n.networks()?),
            "proxy_protocol" => g.proxy_protocol.extend(n.networks()?),
            "dynamic_dns" => g.dynamic_dns = Some(crate::plugins::dyndns::Cfg::build(n)?),
            "kubernetes" => g.kubernetes = Some(crate::kubernetes::Cfg::build(n)?),
            "nomad" => g.nomad = Some(crate::apps::nomad::Cfg::build(n)?),
            "apps" => g.apps = Some(crate::apps::list::Cfg::build(n)?),
            "docker" => g.docker = Some(crate::apps::docker::Cfg::build(n)?),
            "crowdsec" => g.crowdsec = Some(crate::crowdsec::Cfg::build(n)?),
            "notify" => g.notify.push(crate::notify::Target::build(n)?),
            "tunnel" => g.tunnels.push(crate::proxy::home::Allowed::build(n)?),
            "debug" => {
                n.at_most(0)?;
                g.debug = true
            }
            "workers" => {
                g.workers = Some(
                    need()?
                        .parse()
                        .map_err(|_| format!("{}: bad worker count", n.loc()))?,
                )
            }
            "default_bind" => {
                g.default_bind = Some(
                    need()?
                        .parse()
                        .map_err(|_| format!("{}: bad bind address", n.loc()))?,
                )
            }
            "max_connections" => g.max_connections = n.number()?,
            "max_connections_per_ip" => g.max_connections_per_ip = n.number()?,
            "server_header" => g.server_header = switch()?,
            "geoip" => g.geoip = Some(Arc::new(crate::geoip::Geo::build(n)?)),
            "tracing" => g.tracing = Some(crate::otlp::Cfg::parse(n)?),
            "fast_lane" => g.fast_lane = switch()?,
            "cpu_affinity" => g.cpu_affinity = switch()?,
            "servers" => {
                for c in n.children() {
                    match c.name.as_str() {
                        "max_connections" => g.max_connections = c.number()?,
                        "protocols" => {
                            let known = |p: &String| ["h1", "h2", "h2c", "h3"].contains(&&**p);
                            if c.args.is_empty() || !c.args.iter().all(known) {
                                return Err(format!(
                                    "{}: protocols takes h1, h2, h2c and h3",
                                    c.loc()
                                ));
                            }
                            g.h2 = c.args.iter().any(|p| p == "h2");
                            g.h2c = c.args.iter().any(|p| p == "h2c");
                            g.h3 = c.args.iter().any(|p| p == "h3");
                        }
                        "timeouts" => {
                            for t in c.children() {
                                let d = t.duration()?;
                                match t.name.as_str() {
                                    "read_header" => g.read_header_timeout = d,
                                    "idle" => g.idle_timeout = d,
                                    "read_body" => g.read_body_timeout = d,
                                    "write" => g.write_timeout = d,
                                    o => return Err(format!("{}: unknown timeout '{o}'", t.loc())),
                                }
                            }
                        }
                        "trusted_proxies" => g.trusted_proxies.extend(c.networks()?),
                        o => return Err(format!("{}: unknown servers option '{o}'", c.loc())),
                    }
                }
            }
            // accepted so that a Caddyfile loads
            "log" | "order" => tracing::warn!(
                "{}: '{}' has no effect in the global options, {}",
                n.loc(),
                n.name,
                match n.name.as_str() {
                    "log" => "put it into the sites",
                    _ => "directives run in the order of nginr",
                }
            ),
            o => return Err(format!("{}: unknown global option '{o}'", n.loc())),
        }
    }
    if let Some(geo) = &g.geoip {
        geo.load(&g.storage); // which may come after `geoip`
    }
    Ok(g)
}

/// The first directive that asks where a client is.
fn by_country(n: &Node) -> Option<&Node> {
    let is = |a: &String| a == "country";
    let matcher = n.name.starts_with('@') || n.name == "not";
    let asks = match n.name.as_str() {
        "allow" | "deny" => n.args.iter().any(is),
        _ if matcher => n.args.iter().find(|a| *a != "not").is_some_and(is),
        _ => false,
    };
    let names = |a: &String| crate::http::placeholder::Template::parse(a).uses_country();
    if asks || n.args.iter().any(names) {
        return Some(n);
    }
    let kids = n.children();
    let kid = kids.iter().find(|c| matcher && c.name == "country");
    kid.or_else(|| kids.iter().find_map(by_country))
}

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Directives that remember something from one request to the next.
const STATEFUL: [&str; 2] = ["cache", "rate_limit"];

type Places = HashMap<String, Option<String>>;

pub struct BuildCtx {
    pub global: GlobalOptions,
    pub matchers: HashMap<String, Arc<MatcherSet>>,
    pub tasks: Vec<Task>,
    /// Inside of a `location`.
    pub in_location: bool,
    /// The addresses of the site being built.
    pub site: String,
    /// What keeps state in this site: how many there are of a kind, and by their place in
    /// the file the text of the outermost block. None when a snippet puts one place into
    /// several. Then the names that are given away. See [`BuildCtx::name`].
    state: HashMap<String, (usize, Places)>,
    names: std::collections::HashSet<String>,
    /// The caches of this configuration by zone.
    pub zones: HashMap<String, Arc<crate::http::handlers::cache::Store>>,
    pub saved: crate::saved::Saved,
    pub ai: Vec<Arc<crate::ai::Ai>>,
    pub resolve: crate::proxy::names::Names,
    /// Every upstream there is.
    pub ups: Vec<Arc<crate::proxy::upstream::UpstreamState>>,
    pub names_set: crate::http::handlers::headers::Names,
    /// For the next `root`, see there. And how many blocks have some that are apart.
    pub root_at: Option<(u32, u32)>,
    pub roots: u32,
}

impl BuildCtx {
    pub fn new(global: GlobalOptions) -> Self {
        BuildCtx {
            global,
            matchers: HashMap::new(),
            tasks: vec![],
            in_location: false,
            site: String::new(),
            state: HashMap::new(),
            names: Default::default(),
            zones: HashMap::new(),
            saved: Default::default(),
            ai: vec![],
            resolve: Default::default(),
            ups: vec![],
            names_set: Default::default(),
            root_at: None,
            roots: 0,
        }
    }
    /// Start with a site: who it is, and all its directives.
    fn enter(&mut self, site: String, all: &[Node]) {
        self.site = site;
        self.names.clear();
        self.state.clear();
        let mut maps = HashMap::new();
        crate::http::handlers::map::names(all, &mut maps);
        crate::http::placeholder::declare(maps);
        for top in all {
            self.find_state(top, top);
        }
    }
    fn find_state(&mut self, d: &Node, top: &Node) {
        if STATEFUL.contains(&d.name.as_str()) {
            let (n, places) = self.state.entry(d.name.clone()).or_default();
            *n += 1;
            let text = serde_json::to_string(top).unwrap_or_default();
            places
                .entry(d.loc())
                .and_modify(|t| *t = t.take().filter(|t| *t == text))
                .or_insert(Some(text.clone()));
        }
        for c in d.children() {
            self.find_state(c, top);
        }
    }
    /// A name for a directive that keeps state, so that a reload finds what was there. The
    /// only one of its kind keeps it wherever it moves and whatever changes in it. One of
    /// several is known by the text of the block it is in. Where even that does not tell
    /// them apart the name is a new one: better to start empty than with another's pages.
    pub fn name(&mut self, d: &Node) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEW: AtomicU64 = AtomicU64::new(0);
        let mut name = format!("{} {}", self.site, d.name);
        if let Some((n, places)) = self.state.get(&d.name)
            && *n > 1
        {
            match places.get(&d.loc()) {
                Some(Some(text)) => name += text,
                _ => name += &format!(" new {}", NEW.fetch_add(1, Ordering::Relaxed)),
            }
        }
        // more than one in the same block
        while !self.names.insert(name.clone()) {
            name.push('+');
        }
        name
    }
    /// Register a background task owned by this configuration generation.
    pub fn spawn(&mut self, f: impl Future<Output = ()> + Send + 'static) {
        self.tasks.push(Box::pin(f));
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TlsMode {
    None,
    /// ACME-managed public certificate
    Acme,
    /// The same, ordered when somebody comes with the name
    OnDemand,
    /// locally-trusted internal CA
    Internal,
    Manual {
        cert: PathBuf,
        key: PathBuf,
    },
}

/// A `handle_errors [<code>|4xx|5xx ...]` block.
pub struct ErrorRoute {
    /// Inclusive ranges. Empty: every error.
    codes: Vec<(u16, u16)>,
    pub entries: Vec<Entry>,
}

impl ErrorRoute {
    pub(crate) fn build(d: &Node, b: &mut BuildCtx) -> Result<ErrorRoute, String> {
        let codes = d
            .args
            .iter()
            .map(|a| match a.as_str() {
                "4xx" => Ok((400, 499)),
                "5xx" => Ok((500, 599)),
                _ => a
                    .parse::<u16>()
                    .ok()
                    .filter(|c| (400..600).contains(c))
                    .map(|c| (c, c))
                    .ok_or_else(|| {
                        format!(
                            "{}: {} takes codes such as 404, 4xx or 5xx, not '{a}'",
                            d.loc(),
                            d.name
                        )
                    }),
            })
            .collect::<Result<_, _>>()?;
        Ok(ErrorRoute {
            codes,
            entries: compile_block(d.children(), b, true)?,
        })
    }

    pub fn covers(&self, status: u16) -> bool {
        self.codes.is_empty() || self.codes.iter().any(|(a, z)| (*a..=*z).contains(&status))
    }
}

fn nested_errors(n: &Node) -> Option<&Node> {
    if n.name == "handle_errors" {
        return Some(n);
    }
    n.children().iter().find_map(nested_errors)
}

pub struct Site {
    pub hosts: Vec<HostPattern>,
    pub entries: Vec<Entry>,
    pub errors: Option<Arc<Vec<ErrorRoute>>>,
    pub log: Option<Arc<AccessLog>>,
    pub label: String,
    /// Request counters, shared with earlier generations of the same site.
    pub stats: Arc<crate::metrics::SiteStats>,
    /// Set when the fast lane can serve this site without the handler chain.
    pub fast: Option<crate::fast::Plan>,
    /// Only clients with a certificate that this accepts.
    pub client_auth: Option<Arc<ClientAuth>>,
    /// Its certificates are ordered when somebody comes with a name.
    pub on_demand: bool,
}

pub enum ListenerKind {
    Http(HostRouter),
    Tcp(Arc<StreamProxy>),
    Egress(Arc<Egress>),
    Mail(Arc<MailProxy>, crate::proxy::mail::Listen),
}

pub struct ListenerCfg {
    pub addr: SocketAddr,
    pub tls: bool,
    pub kind: ListenerKind,
    /// Names on an HTTPS port whose connections go elsewhere unread.
    pub through: Option<Arc<StreamProxy>>,
}

impl ListenerCfg {
    /// Whether it needs the local authority even without a certificate of its own.
    pub fn signs(&self) -> bool {
        matches!(&self.kind, ListenerKind::Egress(e) if e.signs())
    }
}

#[derive(Default)]
pub struct HostRouter {
    exact: HashMap<String, Arc<Site>, ahash::RandomState>,
    wildcard: Vec<(HostPattern, Arc<Site>)>,
    catch_all: Option<Arc<Site>>,
    /// Whether any site here can be served by the fast lane.
    pub fast: bool,
    /// Whether any site here asks for the certificate of the client.
    pub client_auth: bool,
    /// Whether any site here gets its certificates when somebody comes.
    pub on_demand: bool,
}

impl HostRouter {
    /// `any`: one of its addresses here has no name, so it answers to all that no other
    /// site has.
    pub fn add(&mut self, site: Arc<Site>, any: bool) {
        self.fast |= site.fast.is_some();
        self.client_auth |= site.client_auth.is_some();
        self.on_demand |= site.on_demand;
        if any && self.catch_all.is_none() {
            self.catch_all = Some(site.clone());
        }
        for h in &site.hosts {
            match h {
                HostPattern::Exact(e) => {
                    self.exact.entry(e.clone()).or_insert_with(|| site.clone());
                }
                _ => self.wildcard.push((h.clone(), site.clone())),
            }
        }
        // the one that says most comes first
        self.wildcard.sort_by_key(|(h, _)| match h {
            HostPattern::Deep(w) => (std::cmp::Reverse(w.len()), 1),
            HostPattern::Wildcard(w) | HostPattern::Exact(w) => (std::cmp::Reverse(w.len()), 0),
        });
    }
    pub fn route(&self, host: &str) -> Option<&Arc<Site>> {
        if let Some(s) = self.exact.get(host) {
            return Some(s);
        }
        if let Some((_, s)) = self.wildcard.iter().find(|(p, _)| p.matches(host)) {
            return Some(s);
        }
        self.catch_all.as_ref()
    }
    fn has(&self, h: &HostPattern) -> bool {
        match h {
            HostPattern::Exact(e) => self.exact.contains_key(e),
            HostPattern::Wildcard(w) => self
                .wildcard
                .iter()
                .any(|(o, _)| matches!(o, HostPattern::Wildcard(o) if o == w)),
            HostPattern::Deep(w) => self
                .wildcard
                .iter()
                .any(|(o, _)| matches!(o, HostPattern::Deep(o) if o == w)),
        }
    }
    /// Whether every site passes all its requests on.
    pub fn only_proxies(&self) -> bool {
        use crate::fast::{Plan, Serve};
        let proxy = |s: &Arc<Site>| {
            let serve = s.fast.as_ref().map(|Plan { serve, .. }| serve);
            matches!(serve, Some(Serve::Proxy(..)))
        };
        self.sites().iter().all(proxy)
    }
    pub fn sites(&self) -> Vec<Arc<Site>> {
        let mut v: Vec<Arc<Site>> = self.exact.values().cloned().collect();
        v.extend(self.wildcard.iter().map(|(_, s)| s.clone()));
        v.extend(self.catch_all.iter().cloned());
        v
    }
}

/// Certificates the TLS layer must provide for this generation.
#[derive(Default, Clone, Debug)]
pub struct CertPlan {
    pub acme: Vec<String>,
    pub internal: Vec<String>,
    /// Some site orders for names that are not known yet.
    pub on_demand: bool,
    /// Names in `acme` that are validated through DNS.
    pub dns: HashMap<String, Arc<Dns>>,
    pub manual: Vec<(Vec<String>, PathBuf, PathBuf)>,
}

pub struct Runtime {
    pub global: GlobalOptions,
    pub listeners: BTreeMap<SocketAddr, ListenerCfg>,
    /// `udp/` sites. The same number is another port there.
    pub udp: BTreeMap<SocketAddr, Arc<UdpProxy>>,
    pub certs: CertPlan,
    pub tasks: Mutex<Vec<Task>>,
    pub source: String,
    /// The state of the apps this was built with.
    pub apps: u64,
    /// Names of upstreams that are looked up again and again.
    pub resolve: crate::proxy::names::Names,
    /// Every upstream there is, to show how they are.
    pub ups: Vec<Arc<crate::proxy::upstream::UpstreamState>>,
    pub ai: Vec<Arc<crate::ai::Ai>>,
    pub doc: Document,
}

#[derive(Debug, Clone)]
pub struct Address {
    pub scheme: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub tcp: bool,
    pub udp: bool,
    /// The way out. It is TCP as well.
    pub egress: bool,
    /// A mail server of this name, on the ports for mail.
    pub mail: bool,
}

pub fn parse_address(a: &str) -> Result<Address, String> {
    let of = |k: &str| {
        let rest = a.strip_prefix(k)?;
        rest.strip_prefix("://").or_else(|| rest.strip_prefix('/'))
    };
    let (tcp, udp, egress) = (of("tcp"), of("udp"), of("egress"));
    if let Some(rest) = tcp.or(udp).or(egress) {
        let (h, p) = rest
            .rsplit_once(':')
            .ok_or_else(|| format!("address '{a}' needs a port"))?;
        return Ok(Address {
            scheme: None,
            host: h.to_string(),
            port: Some(p.parse().map_err(|_| format!("bad port in '{a}'"))?),
            tcp: udp.is_none(),
            udp: udp.is_some(),
            egress: egress.is_some(),
            mail: false,
        });
    }
    if let Some(name) = of("mail") {
        if name.is_empty() || name.starts_with('*') || !crate::http::valid_host(name.as_bytes()) {
            return Err(format!(
                "'{a}' needs the name of the mail server, as in mail/mail.example.com. Ports go into `listen`"
            ));
        }
        return Ok(Address {
            scheme: None,
            host: name.to_ascii_lowercase(),
            port: None,
            tcp: false,
            udp: false,
            egress: false,
            mail: true,
        });
    }
    let (scheme, rest) = match a.split_once("://") {
        Some((s, r)) => {
            if s != "http" && s != "https" {
                return Err(format!("unsupported scheme in site address '{a}'"));
            }
            (Some(s.to_string()), r)
        }
        None => (None, a),
    };
    let (rest, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !matches!(path, "" | "*") {
        // served as if the path were not there, the site would show more than was asked for
        return Err(format!(
            "site address '{a}' has a path. Leave it out and put `handle /{path} {{ ... }}` into the site"
        ));
    }
    let (host, port) = if rest.starts_with('[') {
        match rest.find("]:") {
            Some(i) => (rest[..=i].to_string(), Some(&rest[i + 2..])),
            None => (rest.to_string(), None),
        }
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (rest.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => Some(
            p.parse::<u16>()
                .map_err(|_| format!("bad port in site address '{a}'"))?,
        ),
        None => None,
    };
    Ok(Address {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        tcp: false,
        udp: false,
        egress: false,
        mail: false,
    })
}

fn is_ip(h: &str) -> bool {
    h.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
}

fn is_local_name(h: &str) -> bool {
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".test")
        || !h.contains('.')
}

struct SiteTls {
    mode: TlsMode,
    dns: Option<Arc<Dns>>,
    client_auth: Option<Arc<ClientAuth>>,
    /// It does not say where the certificate comes from.
    open: bool,
}

/// All `tls` lines of a site as one. A snippet can bring the second one, with who may come in.
fn one_tls(site: &SiteBlock) -> Result<Option<Node>, String> {
    let mut one: Option<Node> = None;
    for d in site.directives.iter().filter(|d| d.name == "tls") {
        let Some(o) = &mut one else {
            one = Some(d.clone());
            continue;
        };
        let source =
            |n: &Node| !n.args.is_empty() || n.children().iter().any(|c| c.name != "client_auth");
        let unused = source(o) && source(d) && o.args != d.args;
        if unused {
            tracing::warn!(
                "{}: this site has a certificate from {} already, so this one is not used",
                d.loc(),
                o.loc()
            );
        }
        if !source(o) {
            o.args = d.args.clone();
        }
        let more = |c: &&Node| !unused || c.name == "client_auth";
        for c in d.children().iter().filter(more) {
            let same = o.children().iter().find(|b| b.name == c.name);
            match same {
                None => o.block.get_or_insert_default().push(c.clone()),
                Some(b) if serde_json::to_value(b).ok() == serde_json::to_value(c).ok() => {}
                Some(b) => {
                    return Err(format!(
                        "{}: this site has another {} at {}",
                        c.loc(),
                        c.name,
                        b.loc()
                    ));
                }
            }
        }
    }
    Ok(one)
}

fn site_tls(site: &SiteBlock) -> Result<Option<SiteTls>, String> {
    if let Some(d) = one_tls(site)? {
        // An option that is skipped in silence can be the one that keeps people out.
        if let Some(c) = d.children().iter().find(|c| {
            !matches!(
                c.name.as_str(),
                "dns" | "issuer" | "client_auth" | "on_demand"
            )
        }) {
            return Err(format!(
                "{}: nginr has no tls option '{}'. It knows dns, issuer, client_auth and on_demand",
                c.loc(),
                c.name
            ));
        }
        let dns = match d.children().iter().find(|c| c.name == "dns") {
            Some(c) => Some(Arc::new(Dns::build(c)?)),
            None => None,
        };
        let client_auth = match d.children().iter().find(|c| c.name == "client_auth") {
            Some(c) => Some(Arc::new(ClientAuth::build(c)?)),
            None => None,
        };
        let open = d.args.is_empty() && d.children().iter().all(|c| c.name == "client_auth");
        let mode = match d.args.as_slice() {
            [m] if m == "internal" => TlsMode::Internal,
            [m] if m == "off" => TlsMode::None,
            [email] if email.contains('@') => TlsMode::Acme,
            [cert, key] => TlsMode::Manual {
                cert: cert.into(),
                key: key.into(),
            },
            [] => {
                let mut m = TlsMode::Acme;
                for c in d.children() {
                    if c.name == "issuer" && c.args.first().map(String::as_str) == Some("internal")
                    {
                        m = TlsMode::Internal;
                    }
                }
                m
            }
            _ => {
                return Err(format!(
                    "{}: usage: tls internal | tls <email> | tls <cert> <key>",
                    d.loc()
                ));
            }
        };
        let demand = d.children().iter().find(|c| c.name == "on_demand");
        let mode = match demand {
            None => mode,
            Some(c) => {
                c.at_most(0)?;
                c.no_block()?;
                if mode != TlsMode::Acme || d.children().iter().any(|c| c.name == "dns") {
                    return Err(format!(
                        "{}: on_demand gets its certificates from a public CA, without DNS",
                        c.loc()
                    ));
                }
                TlsMode::OnDemand
            }
        };
        return Ok(Some(SiteTls {
            mode,
            dns,
            client_auth,
            open,
        }));
    }
    Ok(None)
}

/// Where a site listens.
fn bind_ips(site: &SiteBlock, usual: IpAddr) -> Result<Vec<IpAddr>, String> {
    let mut v = Vec::new();
    for d in site.directives.iter().filter(|d| d.name == "bind") {
        d.no_block()?;
        for a in &d.args {
            v.push(
                a.trim_matches(|c| c == '[' || c == ']')
                    .parse::<IpAddr>()
                    .map_err(|_| format!("{}: bad bind address '{a}'", d.loc()))?,
            );
        }
    }
    if v.is_empty() {
        v.push(usual);
    }
    Ok(v)
}

/// What the upstreams of a site that is no website need.
fn watch_pool(p: &Pool, b: &mut BuildCtx) -> Result<(), String> {
    for t in p.ups.iter().filter_map(|u| u.tunnel()) {
        if !b.global.tunnels.iter().any(|a| a.name == t) {
            return Err(format!(
                "there is no tunnel {t}. The global options need `tunnel {t} <key>`"
            ));
        }
    }
    b.ups.extend(p.ups.iter().map(|u| u.state.clone()));
    if let Some(w) = p.watch() {
        b.spawn(w);
    }
    Ok(())
}

fn mail_site(
    site: &SiteBlock,
    addrs: &[Address],
    b: &mut BuildCtx,
    listeners: &mut BTreeMap<SocketAddr, ListenerCfg>,
    certs: &mut CertPlan,
) -> Result<(), String> {
    if !addrs.iter().all(|a| a.mail) {
        return Err("mail/ and other addresses can't be mixed in one site".into());
    }
    let tls = site_tls(site)?;
    if tls.as_ref().is_some_and(|t| t.client_auth.is_some()) {
        return Err("client_auth is only for websites".into());
    }
    for h in addrs.iter().map(|a| &a.host) {
        let local = is_ip(h) || is_local_name(h);
        let mode = match &tls {
            Some(t) if !(t.open && local) => t.mode.clone(),
            None if b.global.auto_https == AutoHttps::Off => TlsMode::None,
            _ if local => TlsMode::Internal,
            _ => TlsMode::Acme,
        };
        match mode {
            TlsMode::None => {
                return Err(
                    "nobody should send a password without encryption, so a mail site needs `tls <cert.pem> <key.pem>` here"
                        .into(),
                );
            }
            TlsMode::OnDemand => return Err("on_demand is only for websites".into()),
            TlsMode::Manual { cert, key } => certs.manual.push((vec![h.clone()], cert, key)),
            TlsMode::Internal => {
                if !certs.internal.contains(h) {
                    certs.internal.push(h.clone());
                }
            }
            TlsMode::Acme => {
                let dns = tls.as_ref().and_then(|t| t.dns.clone());
                if let Some(d) = dns.or_else(|| b.global.acme_dns.clone()) {
                    certs.dns.insert(h.clone(), d);
                }
                if !certs.acme.contains(h) {
                    certs.acme.push(h.clone());
                }
            }
        }
    }
    let g = &b.global;
    let usual = g.default_bind.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let m = MailProxy::build(
        &addrs[0].host,
        &site.directives,
        g.geoip.clone(),
        &g.trusted_proxies,
    )?;
    let m = Arc::new(m);
    for p in m.pools() {
        watch_pool(p, b)?;
    }
    for ip in bind_ips(site, usual)? {
        for on in &m.listens {
            let addr = SocketAddr::new(ip, on.port);
            let l = ListenerCfg {
                addr,
                tls: false,
                kind: ListenerKind::Mail(m.clone(), *on),
                through: None,
            };
            if let Some(old) = listeners.insert(addr, l) {
                return Err(match old.kind {
                    ListenerKind::Mail(..) => format!(
                        "port {} belongs to another mail site already. One site can have several names, and `user *@example.com {{ ... }}` for several servers",
                        on.port
                    ),
                    _ => format!("address {addr} already in use by another server"),
                });
            }
        }
    }
    Ok(())
}

pub fn build(mut doc: Document, source: String) -> Result<Runtime, String> {
    let mut global = parse_global(&doc.global)?;
    let saved = crate::saved::Saved::load(&global.storage)?;
    for t in &saved.tunnels {
        // the key in the file counts
        if global.tunnels.iter().any(|g| g.name == t.name) {
            continue;
        }
        match crate::proxy::home::Allowed::saved(t) {
            Some(a) => global.tunnels.push(a),
            None => tracing::error!(
                "the saved tunnel {:?} is left out, its key is broken",
                t.name
            ),
        }
    }
    for n in &saved.notify {
        match crate::notify::Target::saved(n, &global.storage) {
            Ok(t) => global.notify.push(t),
            Err(e) => tracing::error!("notify {} is left out: {e}", n.name),
        }
    }
    let apps = crate::apps::version();
    // last: a host the file serves stays with the file
    let found = crate::apps::sites(&global, &doc.snippets, &doc.sites);
    doc.sites.extend(found);
    let mut b = BuildCtx::new(global.clone());
    b.saved = saved;
    let more = crate::sites::blocks(&b.saved.sites, &doc.sites, &global);
    doc.sites.extend(more);
    let mut listeners: BTreeMap<SocketAddr, ListenerCfg> = BTreeMap::new();
    let mut udp: BTreeMap<SocketAddr, Arc<UdpProxy>> = BTreeMap::new();
    let mut certs = CertPlan::default();
    let mut redirect_hosts: Vec<(String, u16)> = Vec::new();
    let mut redirect_any = false;
    let mut explicit_http_hosts: Vec<String> = Vec::new();
    let unspecified =
        |g: &GlobalOptions| g.default_bind.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));

    for site in &doc.sites {
        if global.geoip.is_none()
            && let Some(n) = site.directives.iter().find_map(by_country)
        {
            return Err(format!(
                "{}: countries need a database. Put `geoip` into the global options at the top of the file, and nginr downloads one",
                n.loc()
            ));
        }
        if site.addresses.is_empty() {
            return Err(format!(
                "{}:{}: site block without an address",
                site.file, site.line
            ));
        }
        let addrs: Vec<Address> = site
            .addresses
            .iter()
            .map(|a| parse_address(a))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}:{}: {e}", site.file, site.line))?;

        // L4 servers
        if addrs.iter().any(|a| a.tcp || a.udp) {
            let kind = |a: &Address| (a.tcp, a.udp, a.egress);
            if !addrs.iter().all(|a| kind(a) == kind(&addrs[0])) {
                return Err(format!(
                    "{}:{}: tcp/, udp/, egress/ and HTTP addresses can't be mixed in one site",
                    site.file, site.line
                ));
            }
            let geo = global.geoip.clone();
            let at = |e: String| format!("{}:{}: {e}", site.file, site.line);
            enum L4 {
                Tcp(Arc<StreamProxy>),
                Udp(Arc<UdpProxy>),
                Egress(Arc<Egress>),
            }
            let sp = match (addrs[0].udp, addrs[0].egress) {
                (_, true) => L4::Egress(Arc::new(Egress::build(&site.directives).map_err(at)?)),
                (true, _) => L4::Udp(Arc::new(
                    UdpProxy::build(&site.directives, geo).map_err(at)?,
                )),
                _ => L4::Tcp(Arc::new(
                    StreamProxy::build(&site.directives, geo).map_err(at)?,
                )),
            };
            let pools: Vec<_> = match &sp {
                L4::Tcp(sp) => sp.pools().collect(),
                L4::Udp(up) => vec![&up.pool],
                L4::Egress(_) => vec![],
            };
            for p in pools {
                watch_pool(p, &mut b).map_err(at)?;
            }
            if let L4::Tcp(sp) = &sp {
                for (all, new) in [
                    (&mut certs.acme, &sp.certs.order),
                    (&mut certs.internal, &sp.certs.sign),
                ] {
                    let new = new.iter().filter(|n| !all.contains(n)).cloned();
                    let new: Vec<String> = new.collect();
                    all.extend(new);
                }
            }
            for a in &addrs {
                let ip = if a.host.is_empty() {
                    unspecified(&global)
                } else {
                    a.host
                        .trim_matches(|c| c == '[' || c == ']')
                        .parse()
                        .map_err(|_| format!("{} is no IP address to listen on", a.host))?
                };
                let sa = SocketAddr::new(ip, a.port.unwrap());
                let mut tcp = |kind| {
                    let l = ListenerCfg {
                        addr: sa,
                        tls: false,
                        kind,
                        through: None,
                    };
                    match listeners.get_mut(&sa) {
                        None => listeners.insert(sa, l).is_some(),
                        // the names of `sni`, and HTTPS for all others
                        Some(o) if o.tls && o.through.is_none() => match l.kind {
                            ListenerKind::Tcp(sp) if sp.only_names() => {
                                o.through = Some(sp);
                                false
                            }
                            _ => true,
                        },
                        Some(_) => true,
                    }
                };
                let taken = match &sp {
                    L4::Tcp(sp) => tcp(ListenerKind::Tcp(sp.clone())),
                    L4::Egress(e) => tcp(ListenerKind::Egress(e.clone())),
                    L4::Udp(up) => udp.insert(sa, up.clone()).is_some(),
                };
                if taken {
                    return Err(format!(
                        "{}:{}: address {sa} already in use by another server",
                        site.file, site.line
                    ));
                }
            }
            continue;
        }

        if addrs.iter().any(|a| a.mail) {
            mail_site(site, &addrs, &mut b, &mut listeners, &mut certs).map_err(|e| {
                match e.starts_with(&*site.file) {
                    true => e,
                    false => format!("{}:{}: {e}", site.file, site.line),
                }
            })?;
            continue;
        }

        let tls_dir = site_tls(site)?;
        let client_auth = tls_dir.as_ref().and_then(|t| t.client_auth.clone());
        let bind_ips = bind_ips(site, unspecified(&global))?;

        let log = match site.directives.iter().find(|d| d.name == "log") {
            Some(d) => Some(Arc::new(AccessLog::build(d)?)),
            None => None,
        };

        let mut on_demand = false;
        // Group addresses into (port, tls) listeners.
        let mut per_listener: BTreeMap<(u16, bool), (Vec<HostPattern>, bool)> = BTreeMap::new();
        for a in &addrs {
            // written for the Gateway API, where a wildcard stands for any depth
            let deep = a.host.strip_prefix("*").filter(|h| h.starts_with("*."));
            let host = deep.unwrap_or(&a.host).to_string();
            let has_host = !host.is_empty() && host != "*";
            let mode = if a.scheme.is_none() && a.port == Some(global.http_port) && addrs.len() > 1
            {
                // `:80, :443 { tls cert key }`
                TlsMode::None
            } else if let Some(t) = &tls_dir {
                match t.open && (is_ip(&host) || is_local_name(&host)) {
                    true => TlsMode::Internal,
                    false => t.mode.clone(),
                }
            } else if a.scheme.as_deref() == Some("http")
                || global.auto_https == AutoHttps::Off
                || !has_host
            {
                if a.scheme.as_deref() == Some("https") {
                    TlsMode::Internal
                } else {
                    TlsMode::None
                }
            } else if a.port == Some(global.http_port) {
                TlsMode::None
            } else if is_ip(&host) {
                if a.scheme.as_deref() == Some("https") || a.port.is_none() {
                    TlsMode::Internal
                } else {
                    TlsMode::None
                }
            } else if is_local_name(&host) || (host.starts_with("*.") && global.acme_dns.is_none())
            {
                TlsMode::Internal
            } else {
                TlsMode::Acme
            };
            let mode = if a.scheme.as_deref() == Some("http") {
                TlsMode::None
            } else {
                mode
            };
            let tls = mode != TlsMode::None;
            if !tls && client_auth.is_some() {
                return Err(format!(
                    "{}:{}: client_auth asks for a certificate, and over plain HTTP nobody has one. Give the http address a site of its own",
                    site.file, site.line
                ));
            }
            if mode == TlsMode::OnDemand {
                if global.on_demand_ask.is_none() {
                    return Err(format!(
                        "{}:{}: tls on_demand needs `on_demand_tls {{ ask <url> }}` in the global options. Without it anybody could have certificates ordered in your name",
                        site.file, site.line
                    ));
                }
                certs.on_demand = true;
                on_demand = true;
                if !has_host && a.port.is_none_or(|p| p == global.https_port) {
                    redirect_any = true;
                }
            }
            let port = a.port.unwrap_or(if tls {
                global.https_port
            } else {
                global.http_port
            });
            if has_host {
                match &mode {
                    TlsMode::Acme => {
                        let dns = tls_dir.as_ref().and_then(|t| t.dns.clone());
                        match dns.or_else(|| global.acme_dns.clone()) {
                            Some(d) => {
                                certs.dns.insert(host.clone(), d);
                            }
                            None if host.starts_with("*.") => {
                                return Err(format!(
                                    "{}:{}: a public certificate for {host} needs a DNS provider: tls {{ dns cloudflare <token> }}",
                                    site.file, site.line
                                ));
                            }
                            None => {}
                        }
                        if !certs.acme.contains(&host) {
                            certs.acme.push(host.clone());
                        }
                    }
                    TlsMode::Internal => {
                        if !certs.internal.contains(&host) {
                            certs.internal.push(host.clone());
                        }
                    }
                    TlsMode::Manual { cert, key } => {
                        certs
                            .manual
                            .push((vec![host.clone()], cert.clone(), key.clone()))
                    }
                    TlsMode::OnDemand => {}
                    TlsMode::None => explicit_http_hosts.push(host.clone()),
                }
                if tls
                    && a.scheme.is_none()
                    && a.port.is_none()
                    && global.auto_https == AutoHttps::On
                {
                    redirect_hosts.push((host.clone(), port));
                }
            } else if tls {
                // TLS without a hostname: its certificate, or an internal one, for whatever
                // name arrives
                match &mode {
                    TlsMode::OnDemand => {}
                    TlsMode::Manual { cert, key } => {
                        let any = crate::tls::ANY.to_string();
                        certs.manual.push((vec![any], cert.clone(), key.clone()))
                    }
                    _ => certs.internal.push("localhost".into()),
                }
            }
            let e = per_listener.entry((port, tls)).or_default();
            if has_host && !HostPattern::fits(&host) {
                return Err(format!(
                    "{}:{}: no host is like '{host}', only its first part can be *",
                    site.file, site.line
                ));
            }
            match has_host {
                true => e.0.push(match deep {
                    Some(h) => HostPattern::Deep(h[1..].to_ascii_lowercase()),
                    None => HostPattern::parse(&host),
                }),
                false => e.1 = true,
            }
        }

        // Browsers only try HTTP/3 where they are told about it.
        let ports: Vec<String> = per_listener
            .keys()
            .filter(|(_, tls)| *tls)
            .map(|(p, _)| format!("h3=\":{p}\"; ma=86400"))
            .collect();
        let mut directives = std::borrow::Cow::Borrowed(&site.directives);
        // A certificate of the client is only asked for over TCP, and one on demand is only
        // ordered, renewed and read from the disk there
        if global.h3 && !ports.is_empty() && client_auth.is_none() && !on_demand {
            // The last `header` acts first, so that one of the site can change or remove it.
            directives.to_mut().push(Node {
                name: "header".into(),
                args: vec!["Alt-Svc".into(), ports.join(", ")],
                block: None,
                line: site.line,
                file: site.file.clone(),
            });
        }
        // Compile the route once per site block.
        b.matchers.clear();
        let ips: Vec<String> = bind_ips.iter().map(IpAddr::to_string).collect();
        let who = format!("{} on {}", site.addresses.join(","), ips.join(","));
        b.enter(who, &site.directives);
        let entries = compile_block(&directives, &mut b, true)?;
        let mut errors = Vec::new();
        for d in &site.directives {
            if d.name == "handle_errors" {
                errors.push(ErrorRoute::build(d, &mut b)?);
            } else if let Some(n) = d.children().iter().find_map(nested_errors) {
                return Err(format!(
                    "{}: handle_errors belongs to the site, not into another block",
                    n.loc()
                ));
            }
        }
        // the ones for chosen codes come before the one for the rest
        errors.sort_by_key(|e| e.codes.is_empty());
        let errors = (!errors.is_empty()).then_some(errors);

        // One Site object per listener so host lists match what each listener serves.
        let entries = Arc::new(entries);
        let errors = errors.map(Arc::new);
        for ((port, tls), (hosts, any)) in per_listener {
            let site_obj = Arc::new(Site {
                client_auth: client_auth.clone(),
                on_demand: on_demand && tls,
                fast: (global.fast_lane && global.tracing.is_none() && client_auth.is_none())
                    .then(|| crate::fast::plan(&entries, errors.is_some()))
                    .flatten(),
                hosts: hosts.clone(),
                entries: vec![Entry {
                    matcher: None,
                    handler: Arc::new(SharedRoute(entries.clone())),
                }],
                errors: errors.clone(),
                log: log.clone(),
                stats: crate::metrics::site(&site.addresses.join(", ")),
                label: site.addresses.join(", "),
            });
            for ip in &bind_ips {
                let sa = SocketAddr::new(*ip, port);
                let l = listeners.entry(sa).or_insert_with(|| ListenerCfg {
                    addr: sa,
                    tls,
                    kind: ListenerKind::Http(HostRouter::default()),
                    through: None,
                });
                if let ListenerKind::Tcp(sp) = &l.kind
                    && tls
                    && sp.only_names()
                {
                    l.through = Some(sp.clone());
                    l.kind = ListenerKind::Http(HostRouter::default());
                    l.tls = true;
                }
                if l.tls != tls {
                    return Err(format!(
                        "{}:{}: port {port} is used for both HTTP and HTTPS sites; use a different port or scheme",
                        site.file, site.line
                    ));
                }
                match &mut l.kind {
                    ListenerKind::Http(r) => {
                        for h in site_obj.hosts.iter().filter(|h| r.has(h)) {
                            tracing::warn!(
                                "{}:{}: another site has {} on port {port} already, and that one answers",
                                site.file,
                                site.line,
                                h.name()
                            );
                        }
                        r.add(site_obj.clone(), any)
                    }
                    ListenerKind::Mail(..) => {
                        return Err(format!(
                            "{}:{}: port {port} already used by a mail/ server",
                            site.file, site.line
                        ));
                    }
                    ListenerKind::Tcp(_) | ListenerKind::Egress(_) => {
                        return Err(format!(
                            "{}:{}: port {port} already used by a tcp/ or egress/ server. Next to HTTPS a tcp/ site can only have `sni` with names",
                            site.file, site.line
                        ));
                    }
                }
            }
        }
    }

    // Automatic HTTP→HTTPS redirects (+ ACME HTTP-01 challenges, answered before routing).
    if !redirect_hosts.is_empty() || !certs.acme.is_empty() || certs.on_demand {
        let sa = SocketAddr::new(unspecified(&global), global.http_port);
        let l = listeners.entry(sa).or_insert_with(|| ListenerCfg {
            addr: sa,
            tls: false,
            kind: ListenerKind::Http(HostRouter::default()),
            through: None,
        });
        // a certificate over DNS does not need the port
        let asks = |h: &String| !certs.dns.contains_key(h);
        if matches!(l.kind, ListenerKind::Mail(..))
            && (certs.on_demand || certs.acme.iter().any(asks))
        {
            return Err(format!(
                "port {} is needed for certificates, so a mail site can not have it. Leave it out of `listen`, or get them over DNS",
                global.http_port
            ));
        }
        if let ListenerKind::Http(r) = &mut l.kind {
            let any = redirect_any && global.auto_https == AutoHttps::On;
            // nothing: whatever name no other site has
            let any = any.then(|| (String::new(), global.https_port));
            for (host, port) in redirect_hosts.iter().chain(&any) {
                if explicit_http_hosts.contains(host) {
                    continue;
                }
                let target = if *port == 443 {
                    "https://{host}{uri}".to_string()
                } else {
                    format!("https://{{host}}:{port}{{uri}}")
                };
                let src = format!("redir {target} 308\n");
                let doc = super::parser::parse_str(
                    &format!("x {{\n{src}}}"),
                    "<auto-https>",
                    std::path::Path::new("."),
                )
                .map_err(|e| e.0)?;
                let entries = compile_block(&doc.sites[0].directives, &mut b, true)?;
                let site = Site {
                    hosts: match host.as_str() {
                        "" => vec![],
                        h => vec![HostPattern::parse(h)],
                    },
                    entries,
                    errors: None,
                    log: None,
                    fast: None,
                    client_auth: None,
                    on_demand: false,
                    stats: crate::metrics::site(&format!("redirect {host}")),
                    label: format!("redirect {host}"),
                };
                r.add(Arc::new(site), host.is_empty());
            }
        }
    }

    // HTTP/3 would share the port and each of the two take a part of the packets
    let h3 = |a: &&SocketAddr| global.h3 && listeners.get(a).is_some_and(|l| l.tls);
    if let Some(a) = udp.keys().find(h3) {
        return Err(format!(
            "udp/{a}: HTTP/3 uses this port. Turn it off with `servers {{ protocols h1 h2 }}` or choose another one"
        ));
    }

    Ok(Runtime {
        global,
        listeners,
        udp,
        certs,
        tasks: Mutex::new(std::mem::take(&mut b.tasks)),
        source,
        apps,
        resolve: b.resolve,
        ups: b.ups,
        ai: b.ai,
        doc,
    })
}

/// Lets several listeners share one compiled chain.
struct SharedRoute(Arc<Vec<Entry>>);

impl crate::http::Handler for SharedRoute {
    fn handle<'a>(
        &'a self,
        req: crate::http::Req,
        ctx: &'a mut crate::http::Ctx,
        next: crate::http::Next<'a>,
    ) -> crate::http::BoxFut<'a, crate::http::HandlerResult> {
        Box::pin(async move {
            let parent = next;
            let n = crate::http::Next {
                chain: &self.0,
                parent: Some(&parent),
                by: false,
            };
            n.run(req, ctx).await
        })
    }
}

pub fn load_str(src: &str, file: &str) -> Result<Runtime, String> {
    let base = std::path::Path::new(file)
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let doc = super::parser::parse_str(src, file, &base).map_err(|e| e.0)?;
    build(doc, src.to_string())
}

pub fn load_file(path: &std::path::Path) -> Result<Runtime, String> {
    let src =
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    load_str(&src, &path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_has_no_path() {
        for a in ["a.com", "https://a.com/", "a.com/*", "http://[::1]:80"] {
            assert!(parse_address(a).is_ok(), "{a}");
        }
        assert!(
            parse_address("a.com/api/*")
                .unwrap_err()
                .contains("handle /api/*")
        );
    }

    #[test]
    fn addresses() {
        let a = parse_address("https://example.com:8443").unwrap();
        assert_eq!(
            (a.scheme.as_deref(), a.host.as_str(), a.port),
            (Some("https"), "example.com", Some(8443))
        );
        let a = parse_address(":8080").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("", Some(8080)));
        let a = parse_address("[::1]:9000").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("[::1]", Some(9000)));
        assert!(parse_address("tcp/:5432").unwrap().tcp);
        assert!(parse_address("udp://[::1]:53").unwrap().udp);
    }

    #[test]
    fn auto_https_plan() {
        let rt = load_str(
            "example.com {\n respond hi\n}\nlocalhost {\n respond lo\n}\n:8080 {\n respond x\n}\n",
            "t",
        )
        .unwrap();
        assert_eq!(rt.certs.acme, vec!["example.com"]);
        assert_eq!(rt.certs.internal, vec!["localhost"]);
        let ports: Vec<u16> = rt.listeners.keys().map(|a| a.port()).collect();
        assert!(ports.contains(&443) && ports.contains(&80) && ports.contains(&8080));
    }

    #[test]
    fn tls_options_are_not_skipped() {
        let site = |o: &str| {
            load_str(
                &format!("a.com {{\n tls {{\n  {o}\n }}\n respond x\n}}\n"),
                "t",
            )
        };
        let e = site("ciphers x").err().unwrap();
        assert!(e.contains("ciphers"), "{e}");
        assert!(site("dns cloudflare tok").is_ok());
        assert!(site("issuer internal").is_ok());
        assert!(site("dns cloudflare \"\"").is_err());
        let wild = load_str("*.a.com {\n tls a@b.c\n respond x\n}\n", "t")
            .err()
            .unwrap();
        assert!(wild.contains("DNS provider"), "{wild}");
    }

    #[test]
    fn bad_values_are_not_skipped() {
        for bad in [
            "{\n servers {\n  trusted_proxies 10.0.0.0/99\n }\n}\n:80 {\n respond x\n}",
            "{\n servers {\n  max_connections many\n }\n}\n:80 {\n respond x\n}",
            ":80 {\n encode {\n  level fast\n }\n}",
            ":80 {\n rate_limit 1r/s {\n  burst x\n }\n}",
            ":80 {\n reverse_proxy localhost:99999\n}",
            ":80 {\n reverse_proxy localhost:80 {\n  lb_retries x\n }\n}",
            ":80 {\n reverse_proxy localhost:80 {\n  health_port x\n }\n}",
            "tcp/:80 {\n proxy a:1 {\n  max_fails x\n }\n}",
            "tcp/:80 {\n proxy a:1 weight=x\n}",
        ] {
            assert!(load_str(bad, "t").is_err(), "{bad}");
        }
        let caddy =
            "{\n servers {\n  trusted_proxies static private_ranges\n }\n}\n:80 {\n respond x\n}";
        assert_eq!(
            load_str(caddy, "t").unwrap().global.trusted_proxies.len(),
            6
        );
    }

    #[test]
    fn a_typo_gets_a_hint() {
        let e = |d: &str| load_str(&format!(":80 {{\n {d}\n}}"), "t").err().unwrap();
        assert!(e("reverse_prxy a:1").contains("Did you mean 'reverse_proxy'?"));
        assert!(e("file_sever").contains("Did you mean 'file_server'?"));
        assert!(!e("lua_block").contains("Did you mean"));
    }

    #[test]
    fn mixed_port_conflict() {
        let e = load_str(
            "http://a.com:9000 {\n respond a\n}\nhttps://b.com:9000 {\n respond b\n}\n",
            "t",
        )
        .err()
        .unwrap();
        assert!(e.contains("both HTTP and HTTPS"), "{e}");
    }

    #[test]
    fn unknown_directive_errors_with_line() {
        let e = load_str(":8080 {\n respnd hi\n}\n", "Nginrfile")
            .err()
            .unwrap();
        assert!(e.contains("Nginrfile:2") && e.contains("respnd"), "{e}");
    }
}
