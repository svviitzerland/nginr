//! The Gateway API: GatewayClass, Gateway, ListenerSet, HTTPRoute, GRPCRoute, TLSRoute, TCPRoute
//! and UDPRoute, with BackendTLSPolicies and ReferenceGrants. nginr serves all Gateways of its classes itself, it does
//! not start servers for them. What became of each object is written into its status.

use super::{Cfg, Cluster, Key, Kind, born};
use crate::apps::options::{Common, Cors, of_route, told};
use crate::apps::{
    Rule, Share, Stream, Tls, block, check_host, check_path, file, files, hurry, items, nobody,
    set, steady, text as entry, usable_files, weigh, wildcard,
};
use crate::config::parser::Node;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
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
    pub ports: BTreeSet<(u16, &'static str)>,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    /// Services that routes lead to, and the Gateway of each.
    used: BTreeSet<(Key, Key)>,
}

/// What the parts of this file look things up in.
struct Env<'a> {
    c: &'a Cluster,
    cfg: &'a Cfg,
    dir: &'a Path,
    trust: Trust,
}

struct Listener<'a> {
    gateway: &'a Key,
    /// Of the Gateway.
    born: &'a str,
    /// The Gateway or a ListenerSet.
    owner: (Kind, &'a Key),
    name: &'a str,
    port: u16,
    protocol: &'a str,
    host: Option<String>,
    from: &'a Value,
    kinds: Vec<Kind>,
    /// None if it can not be used. With several certificates each name has the one for it.
    tls: Option<Vec<Tls>>,
    /// Who may connect at all.
    client_ca: Option<(std::path::PathBuf, &'static str)>,
    /// What nginr shows to apps that want a certificate.
    client: Option<Tls>,
    attached: usize,
    conditions: Vec<Value>,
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
                && items(&v["spec"]["from"]).any(|f| {
                    is(f, "group", GROUP) && is(f, "kind", kind.name()) && is(f, "namespace", ns)
                })
                && items(&v["spec"]["to"]).any(|t| {
                    is(t, "group", "")
                        && is(t, "kind", what)
                        && (t["name"].is_null() || t["name"] == name)
                })
        })
}

/// The certificate of a listener, or why there is none, in the words of the Gateway API and
/// in ours.
fn certificate(e: &Env, from: (Kind, &str), r: &Value) -> Result<Tls, (&'static str, String)> {
    const BAD: &str = "InvalidCertificateRef";
    let ns = r["namespace"].as_str().unwrap_or(from.1);
    let name = text(r, "name");
    let kind = r["kind"].as_str().unwrap_or("Secret");
    if kind != "Secret" || !text(r, "group").is_empty() {
        return Err((BAD, format!("{kind} is no Secret")));
    }
    if !granted(e.c, from, ("Secret", ns, name)) {
        let e = format!("{ns} has no ReferenceGrant for the secret {name}");
        return Err(("RefNotPermitted", e));
    }
    let s = e.c.get(Kind::Secret, ns, name);
    let s = s.ok_or_else(|| (BAD, format!("no secret {ns}/{name}")))?;
    files(e.dir, s)
        .and_then(|t| usable_files(&t).map(|()| t))
        .map_err(|e| (BAD, format!("the secret {name} {e}")))
}

/// Authorities in one file, from the `ca.crt` of ConfigMaps and Secrets. What is wrong comes
/// beside those that are good.
type Authorities = (Vec<String>, Option<(&'static str, String)>);

fn authorities(e: &Env, from: (Kind, &str), all: &Value) -> Authorities {
    let (mut good, mut wrong) = (Vec::new(), None);
    for r in items(all) {
        let ns = r["namespace"].as_str().unwrap_or(from.1);
        let (kind, name) = (text(r, "kind"), text(r, "name"));
        let of = match kind {
            "ConfigMap" if text(r, "group").is_empty() => Kind::Config,
            "Secret" if text(r, "group").is_empty() => Kind::Secret,
            _ => {
                wrong = Some(("InvalidKind", format!("{kind} holds no authority")));
                continue;
            }
        };
        if !granted(e.c, from, (kind, ns, name)) {
            let e = format!("{ns} has no ReferenceGrant for {name}");
            wrong = Some(("RefNotPermitted", e));
            continue;
        }
        let v = e.c.get(of, ns, name);
        let pem = v.and_then(|v| match of {
            Kind::Config => v["data"]["ca.crt"].as_str().map(str::to_string),
            _ => entry(v, "ca.crt"),
        });
        let made = pem.ok_or(format!("{kind} {ns}/{name} has no ca.crt"));
        let made = made.and_then(|pem| {
            let f = file(e.dir, &pem, "ca")?;
            let certs = crate::tls::client_auth::read_certs(&f.to_string_lossy())?;
            crate::tls::client_auth::roots(&certs).map(|_| pem)
        });
        match made {
            Ok(pem) => good.push(pem),
            Err(e) => wrong = Some(("InvalidCACertificateRef", e)),
        }
    }
    (good, wrong)
}

/// How pods are asked over TLS, by the BackendTLSPolicies.
#[derive(Default)]
struct Trust {
    /// By service and the name of its port, or any port. None if the policy can not be used,
    /// and then nothing is sent there.
    of: BTreeMap<(Key, Option<String>), Option<Vec<Node>>>,
    all: Vec<(Key, Vec<Key>, Vec<Value>)>,
}

impl Trust {
    fn read(e: &Env, errors: &mut Vec<String>) -> Trust {
        let mut t = Trust::default();
        let mut all: Vec<_> = e.c.of(Kind::Trust).collect();
        all.sort_by_key(|(k, v)| (born(v), *k));
        for (k, v) in all {
            let made = Trust::one(e, k, v);
            let (nodes, refs) = (made.0, made.1);
            let mut accepted = match &nodes {
                Ok(_) => Ok(()),
                Err(e) => Err(e.clone()),
            };
            let mut services = Vec::new();
            for r in items(&v["spec"]["targetRefs"]) {
                if text(r, "kind") != "Service" || !text(r, "group").is_empty() {
                    continue;
                }
                let service = (k.0.clone(), text(r, "name").to_string());
                services.push(service.clone());
                let at = (service, r["sectionName"].as_str().map(str::to_string));
                match t.of.entry(at) {
                    std::collections::btree_map::Entry::Vacant(at) => {
                        at.insert(nodes.as_ref().ok().cloned());
                    }
                    _ => accepted = Err(("Conflicted", "an older policy is for the same".into())),
                }
            }
            if let Err((_, e)) = &accepted {
                errors.push(format!("{}/{}: {e}", k.0, k.1));
            } else if let Some((_, e)) = &refs {
                errors.push(format!("{}/{}: {e}", k.0, k.1));
            }
            let accepted = match accepted {
                Ok(()) => condition("Accepted", true, "Accepted", "", v),
                Err((why, e)) => condition("Accepted", false, why, &e, v),
            };
            let refs = match refs {
                None => condition("ResolvedRefs", true, "ResolvedRefs", "", v),
                Some((why, e)) => condition("ResolvedRefs", false, why, &e, v),
            };
            t.all.push((k.clone(), services, vec![accepted, refs]));
        }
        t
    }

    #[allow(clippy::type_complexity)]
    fn one(
        e: &Env,
        k: &Key,
        v: &Value,
    ) -> (
        Result<Vec<Node>, (&'static str, String)>,
        Option<(&'static str, String)>,
    ) {
        let how = &v["spec"]["validation"];
        let mut out = vec![set("tls_server_name", &[text(how, "hostname")])];
        let names = items(&how["subjectAltNames"]).map(|n| match text(n, "type") {
            "URI" => text(n, "uri"),
            _ => text(n, "hostname"),
        });
        let names: Vec<&str> = names.filter(|n| !n.is_empty()).collect();
        if !names.is_empty() {
            out.push(set("tls_verify_names", &names));
        }
        if let Some(known) = how["wellKnownCACertificates"]
            .as_str()
            .filter(|k| !k.is_empty())
        {
            return match known {
                "System" => (Ok(out), None),
                o => (
                    Err(("Invalid", format!("there are no authorities {o}"))),
                    None,
                ),
            };
        }
        let (good, mut wrong) = authorities(e, (Kind::Trust, &k.0), &how["caCertificateRefs"]);
        if let Some(w) = wrong.as_mut().filter(|w| w.0 == "RefNotPermitted") {
            w.0 = "InvalidCACertificateRef";
        }
        if good.is_empty() {
            let e = "it has no authority that can be used".to_string();
            return (Err(("NoValidCACertificate", e)), wrong);
        }
        match file(e.dir, &good.join("\n"), "ca") {
            Ok(f) => {
                out.push(set("tls_trust_pool", &["file", &f.to_string_lossy()]));
                (Ok(out), wrong)
            }
            Err(e) => (Err(("Invalid", e)), wrong),
        }
    }

    /// For a port of a service. The outer None if no policy is about it.
    fn get(&self, ns: &str, name: &str, port: &str) -> Option<&Option<Vec<Node>>> {
        let at = |p: Option<&str>| {
            let k = ((ns.to_string(), name.to_string()), p.map(str::to_string));
            self.of.get(&k)
        };
        at(Some(port)).or_else(|| at(None))
    }
}

/// The listeners of a Gateway, or of a ListenerSet `k` that belongs to one.
fn listeners<'a>(
    e: &Env,
    (gateway, g): (&'a Key, &'a Value),
    owner: (Kind, &'a Key),
    v: &'a Value,
    out: &mut Vec<Listener<'a>>,
    errors: &mut Vec<String>,
) {
    let k = owner.1;
    let show = &g["spec"]["tls"]["backend"]["clientCertificateRef"];
    let show = (!show.is_null()).then(|| certificate(e, (Kind::Gateway, &gateway.0), show));
    let show = show.and_then(Result::ok);
    for l in items(&v["spec"]["listeners"]) {
        let protocol = l["protocol"].as_str().unwrap_or("");
        let mode = l["tls"]["mode"].as_str().unwrap_or("Terminate");
        let can = match (protocol, mode) {
            ("HTTP", _) | ("HTTPS", "Terminate") => vec![Kind::Http, Kind::Grpc],
            ("TLS", "Passthrough" | "Terminate") => vec![Kind::Tls],
            ("TCP", _) => vec![Kind::Tcp],
            ("UDP", _) => vec![Kind::Udp],
            _ => vec![],
        };
        let asked = l["allowedRoutes"]["kinds"].as_array();
        let asked = asked.filter(|a| !a.is_empty());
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
        let mut tls = Some(vec![Tls::None]);
        let ends = protocol == "HTTPS" || protocol == "TLS" && mode == "Terminate";
        if ends {
            let all = l["tls"]["certificateRefs"].as_array();
            let mut good = Vec::new();
            for r in all.into_iter().flatten() {
                match certificate(e, (owner.0, &k.0), r) {
                    Ok(t) => good.push(t),
                    Err((why, e)) => refs = (false, why, e),
                }
            }
            if all.is_none_or(Vec::is_empty) {
                match l["tls"]["options"][CERTIFICATE] == "auto" {
                    true => good.push(Tls::Auto),
                    false => {
                        let e = "it names no certificate".to_string();
                        refs = (false, "InvalidCertificateRef", e);
                    }
                }
            }
            tls = Some(good).filter(|g| !g.is_empty());
        }
        let (mut client_ca, mut nobody_known) = (None, None);
        if protocol == "HTTPS" {
            let front = &g["spec"]["tls"]["frontend"];
            let one = items(&front["perPort"]).find(|p| p["port"] == l["port"]);
            let one = one.map_or(&front["default"], |p| &p["tls"]);
            let how = &one["validation"];
            if how.is_object() {
                let from = (Kind::Gateway, &*gateway.0);
                let (good, wrong) = authorities(e, from, &how["caCertificateRefs"]);
                if let Some((why, e)) = wrong {
                    let why = match why {
                        "InvalidKind" => "InvalidCACertificateKind",
                        o => o,
                    };
                    refs = (false, why, e);
                }
                let f = file(e.dir, &good.join("\n"), "ca");
                match f {
                    // that lets everybody in, also with a certificate made for somebody else
                    _ if how["mode"] == "AllowInsecureFallback" => {
                        let e = "nginr can not do the mode AllowInsecureFallback".to_string();
                        refs = (false, "InvalidCACertificateRef", e);
                        tls = None;
                    }
                    Ok(f) if !good.is_empty() => client_ca = Some((f, "require_and_verify")),
                    // nobody gets in rather than everybody
                    _ => {
                        tls = None;
                        nobody_known = Some("no authority for clients can be used".to_string());
                    }
                }
            }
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
            .filter(|o| {
                o.gateway == gateway
                    && o.port == port
                    && (o.protocol == "UDP") == (protocol == "UDP")
                    && o.conditions[0]["status"] == "True"
            })
            .find(|o| {
                // both say in the TLS hello which one is meant
                let named = |p: &str| matches!(p, "HTTPS" | "TLS");
                let same = o.protocol == protocol || named(o.protocol) && named(protocol);
                !same || o.host == host
            });
        let accepted = if can.is_empty() {
            let e = format!("nginr can not do {protocol} with {mode}");
            Some(("UnsupportedProtocol", e))
        } else if let Some(o) = clash {
            let why = match o.protocol == protocol {
                true => "HostnameConflict",
                false => "ProtocolConflict",
            };
            Some((why, format!("{} has port {port} already", o.name)))
        } else if host.as_deref().is_some_and(|h| check_host(h).is_err()) {
            Some(("UnsupportedValue", "that is no hostname".into()))
        } else {
            nobody_known.map(|e| ("NoValidCACertificate", e))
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
        let clashes = why.ends_with("Conflict");
        let programmed = match good {
            true => "Programmed",
            false if clashes => why,
            false => "Invalid",
        };
        let mut conditions = vec![
            condition("Accepted", accepted.is_none(), why, &text, v),
            condition("Programmed", good, programmed, "", v),
            condition("ResolvedRefs", refs.0, refs.1, &refs.2, v),
        ];
        conditions.push(match clashes {
            true => condition("Conflicted", true, why, &text, v),
            false => condition("Conflicted", false, "NoConflicts", "", v),
        });
        out.push(Listener {
            gateway,
            owner,
            born: born(g),
            name,
            port,
            protocol,
            host,
            from: &l["allowedRoutes"]["namespaces"],
            kinds: if accepted.is_none() { kinds } else { vec![] },
            tls,
            client_ca,
            client: show.clone(),
            attached: 0,
            conditions,
        });
    }
}

fn allowed(c: &Cluster, l: &Listener, ns: &str) -> bool {
    selects(c, l.from, "Same", &l.owner.1.0, ns)
}

/// Whether `from`, which belongs to something in `home`, takes objects of `ns`.
fn selects(c: &Cluster, from: &Value, or: &str, home: &str, ns: &str) -> bool {
    match from["from"].as_str().unwrap_or(or) {
        "All" => true,
        "None" => false,
        "Selector" => {
            let of = c.get(Kind::Namespace, "", ns);
            let label = |k: &str| of.and_then(|n| n["metadata"]["labels"][k].as_str());
            let s = &from["selector"];
            let all = s["matchLabels"].as_object().into_iter().flatten();
            // without a selector nobody is meant
            of.is_some()
                && s.is_object()
                && all.into_iter().all(|(k, v)| label(k) == v.as_str())
                && items(&s["matchExpressions"]).all(|e| {
                    let has = label(e["key"].as_str().unwrap_or(""));
                    let among = items(&e["values"]).any(|v| has.is_some() && v.as_str() == has);
                    match e["operator"].as_str() {
                        Some("In") => among,
                        Some("NotIn") => !among,
                        Some("Exists") => has.is_some(),
                        Some("DoesNotExist") => has.is_none(),
                        _ => false,
                    }
                })
        }
        _ => ns == home,
    }
}

/// A service as a route names it.
struct Backend {
    ups: Vec<String>,
    scheme: &'static str,
    /// Options for TLS to it.
    tls: Vec<Node>,
    /// Its policy can not be used, so nothing is sent there.
    shut: bool,
}

/// The reason in the words of the Gateway API, and in ours.
type Wrong = (&'static str, String);

fn backend(e: &Env, kind: Kind, ns: &str, r: &Value) -> Result<Backend, Wrong> {
    let at = r["namespace"].as_str().unwrap_or(ns);
    let name = text(r, "name");
    let what = r["kind"].as_str().unwrap_or("Service");
    if what != "Service" || !text(r, "group").is_empty() {
        return Err(("InvalidKind", format!("{what} is no Service")));
    }
    if !granted(e.c, (kind, ns), ("Service", at, name)) {
        let e = format!("{at} has no ReferenceGrant for the service {name}");
        return Err(("RefNotPermitted", e));
    }
    let service = json!({"service": {"name": name, "port": {"number": r["port"]}}});
    let ups = e.c.upstreams(at, &service, e.cfg.external);
    let ups = ups.map_err(|e| ("BackendNotFound", e))?;
    let s = e.c.get(Kind::Service, at, name);
    let port = s.and_then(|s| items(&s["spec"]["ports"]).find(|p| p["port"] == r["port"]));
    let port = port.unwrap_or(&Value::Null);
    let h2 = kind == Kind::Grpc || port["appProtocol"] == "kubernetes.io/h2c";
    let mut b = Backend {
        ups,
        scheme: if h2 { "h2c://" } else { "" },
        tls: Vec::new(),
        shut: false,
    };
    if let Some(p) = e.trust.get(at, name, text(port, "name")) {
        b.scheme = "https://";
        b.shut = p.is_none();
        b.tls = p.clone().unwrap_or_default();
        if h2 {
            b.tls.push(set("versions", &["2"]));
        }
    }
    Ok(b)
}

/// Everything a rule sends to, with its share and its own filters.
fn backends<'a>(
    e: &Env,
    kind: Kind,
    ns: &str,
    rule: &'a Value,
) -> Vec<(u32, &'a Value, Result<Backend, Wrong>)> {
    let all = items(&rule["backendRefs"]).map(|r| {
        let weight = r["weight"].as_u64().unwrap_or(1) as u32;
        (weight, &r["filters"], backend(e, kind, ns, r))
    });
    all.collect()
}

/// What is wrong with the services a rule names, also in its filters.
fn wrong(e: &Env, kind: Kind, ns: &str, rule: &Value) -> Option<Wrong> {
    let of = |all: &Value| {
        items(all).find_map(|f| {
            let r = [&f["requestMirror"], &f["externalAuth"]];
            let r = r.into_iter().find(|f| f.is_object())?;
            backend(e, kind, ns, &r["backendRef"]).err()
        })
    };
    let own = items(&rule["backendRefs"])
        .find_map(|r| backend(e, kind, ns, r).err().or_else(|| of(&r["filters"])));
    own.or_else(|| of(&rule["filters"]))
}

/// The pods as arguments of a proxy, and its options.
fn pods(shares: &[Share], scheme: &str, mut opts: Vec<Node>, name: &str) -> Option<Node> {
    let (ups, weighted) = weigh(shares);
    if ups.is_empty() {
        return None;
    }
    opts.push(steady());
    if weighted && !opts.iter().any(|o| o.name == "lb_policy") {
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
    Some(block(name, &to, opts))
}

/// Options for one app, with those for its connection in one block.
fn options(b: &Backend, l: &Listener, mut opts: Vec<Node>, transport: &[Node]) -> Vec<Node> {
    let mut all = transport.to_vec();
    if b.scheme == "https://" {
        all.extend(b.tls.iter().cloned());
        if let Some(Tls::Files(c, k)) = &l.client {
            let (c, k) = (c.to_string_lossy(), k.to_string_lossy());
            all.push(set("tls_client_auth", &[&c, &k]));
        }
        // the app hears the name that was asked for, and not the address of its pod
        if !opts
            .iter()
            .any(|o| o.name == "header_up" && o.args.first().is_some_and(|a| a == "Host"))
        {
            opts.push(set("header_up", &["Host", "{hostport}"]));
        }
    }
    if !all.is_empty() {
        opts.push(block("transport", &["http"], all));
    }
    opts
}

fn broken() -> Node {
    set(
        "respond",
        &["*", "the backend of this route can not be used", "500"],
    )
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
        let all = m;
        let m = &m["method"];
        let (service, method) = (text(m, "service"), text(m, "method"));
        if m["type"] == "RegularExpression" {
            let any = |s: &'_ str| if s.is_empty() { "[^/]+" } else { s }.to_string();
            let whole = format!("^/(?:{})/(?:{})$", any(service), any(method));
            regex::Regex::new(&whole).map_err(|e| format!("'{service}/{method}': {e}"))?;
            out.conds.push(set("path_regexp", &[&whole]));
            out.len = 1 + service.len() * 100 + method.len();
            for h in items(&all["headers"]) {
                out.conds.push(header(h)?);
                out.rank += 1000;
            }
            return Ok(out);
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
        check_path(p, how == "RegularExpression")?;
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
    for h in items(&m["headers"]) {
        out.conds.push(header(h)?);
        out.rank += 1000;
    }
    for q in items(&m["queryParams"]) {
        let (name, value) = (text(q, "name"), text(q, "value"));
        let one = match q["type"] == "RegularExpression" {
            true => format!("^(?:{value})$"),
            false => format!("^{}$", regex::escape(value)),
        };
        regex::Regex::new(&one).map_err(|e| format!("'{value}': {e}"))?;
        let plain = q["type"] != "RegularExpression" && !value.contains('*') && !name.contains('=');
        let args = match plain {
            true => vec!["query".to_string(), format!("{name}={value}")],
            false => vec!["query_regexp".to_string(), name.to_string(), one],
        };
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        // of two with one name one is enough, here both have to be there
        out.conds
            .push(match out.conds.iter().any(|c| c.name == args[0]) {
                false => set(args[0], &args[1..]),
                true => block("not", &[], vec![set("not", &args)]),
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

fn filters(
    e: &Env,
    of: (Kind, &str),
    all: &Value,
    prefix: &str,
    l: &Listener,
) -> Result<Filters, String> {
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
            for h in items(&v[k]) {
                let field = format!("{sign}{}", text(h, "name"));
                nodes.push(set(name, &[&field, &literal(text(h, "value"))?]));
            }
        }
        for h in items(&v["remove"]) {
            nodes.push(set(name, &[&format!("-{}", h.as_str().unwrap_or(""))]));
        }
        Ok(())
    };
    for x in items(all) {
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
                    check_host(h)?;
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
                    check_host(host)?;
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
                    let all: Vec<&str> = items(&r[k]).filter_map(Value::as_str).collect();
                    literal(&all.join(", "))
                };
                let origins = items(&r["allowOrigins"]).filter_map(Value::as_str);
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
            "RequestMirror" => {
                let r = &x["requestMirror"];
                // what is wrong with it stands in the status, and the rest goes on
                let Ok(b) = backend(e, of.0, of.1, &r["backendRef"]) else {
                    continue;
                };
                let share = match (r["percent"].as_f64(), &r["fraction"]) {
                    (Some(p), _) => p,
                    (_, f) if f.is_object() => {
                        let of = f["denominator"].as_f64().unwrap_or(100.0).max(1.0);
                        f["numerator"].as_f64().unwrap_or(0.0) * 100.0 / of
                    }
                    _ => 100.0,
                };
                let share = format!("{:.4}", share.clamp(0.0, 100.0));
                let opts = options(&b, l, vec![set("percent", &[&share])], &[]);
                let to = pods(&[(1, b.ups.clone())], b.scheme, opts, "mirror");
                f.nodes.extend(to.filter(|_| !b.shut));
            }
            "ExternalAuth" => f.nodes.push(ask(e, of, &x["externalAuth"], l)?),
            o => return Err(format!("nginr can not do the filter {o}")),
        }
    }
    Ok(f)
}

/// Another service says who gets in. If it can not be asked, nobody does.
fn ask(e: &Env, of: (Kind, &str), r: &Value, l: &Listener) -> Result<Node, String> {
    if r["protocol"] != "HTTP" {
        return Err("ExternalAuth works with the protocol HTTP, not with GRPC".into());
    }
    if r["forwardBody"]["maxSize"].as_u64().unwrap_or(0) > 0 {
        return Err("ExternalAuth can not send the body of a request".into());
    }
    let how = &r["http"];
    let names = |k: &str| -> Vec<&str> { items(&how[k]).filter_map(Value::as_str).collect() };
    let path = match text(how, "path") {
        "" => "/",
        p => p,
    };
    check_path(path, false)?;
    let Ok(b) = backend(e, of.0, of.1, &r["backendRef"]) else {
        return Ok(broken());
    };
    let mut opts = vec![
        set("uri", &[path]),
        set("add_path", &[]),
        set("only_200", &[]),
        set("method", &["{method}"]),
        set("send_headers", &names("allowedHeaders")),
    ];
    let copy = names("allowedResponseHeaders");
    if !copy.is_empty() {
        opts.push(set("copy_headers", &copy));
    }
    let to = pods(
        &[(1, b.ups.clone())],
        b.scheme,
        options(&b, l, opts, &[]),
        "forward_auth",
    );
    Ok(match to {
        Some(to) if !b.shut => to,
        _ => broken(),
    })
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

/// The rules of a route at a listener. `own` is what its annotations ask for.
fn http(
    e: &Env,
    r: &Route,
    l: &Listener,
    host: Option<&str>,
    own: &Common,
) -> Result<Vec<Rule>, String> {
    let mut out = Vec::new();
    let all = json!([{}]);
    let of = (r.kind, &*r.key.0);
    for rule in items(&r.v["spec"]["rules"]) {
        let ms = rule["matches"].as_array().filter(|m| !m.is_empty());
        for m in ms.unwrap_or(all.as_array().expect("written above")) {
            let m1 = matches(r.kind, m)?;
            let prefix = m["path"]["value"].as_str().unwrap_or("/");
            let f = filters(e, of, &rule["filters"], prefix, l)?;
            let mut nodes = [own.before.clone(), f.nodes].concat();
            let mut opts = [own.proxy.clone(), f.proxy].concat();
            let mut transport = own.transport.clone();
            let t = &rule["timeouts"];
            if let Some(t) = time(&t["request"]) {
                opts.push(set("request_timeout", &[t]));
            }
            if let Some(t) = time(&t["backendRequest"]) {
                transport.push(set("response_header_timeout", &[t]));
            }
            let again = &rule["retry"];
            if again.is_object() {
                let n = again["attempts"].as_u64().unwrap_or(1);
                opts.push(set("lb_retries", &[&n.to_string()]));
                let codes: Vec<String> = items(&again["codes"]).map(Value::to_string).collect();
                if !codes.is_empty() {
                    let codes: Vec<&str> = codes.iter().map(String::as_str).collect();
                    opts.push(set("lb_retry_on", &codes));
                }
                if let Some(t) = time(&again["backoff"]) {
                    opts.push(set("lb_backoff", &[t]));
                }
            }
            if !f.redirect {
                nodes.push(send(e, of, l, rule, prefix, opts, &transport)?);
            }
            // one that fits the name, or the first
            let certs = l.tls.as_deref().unwrap_or_default();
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
                imports: own.imports.clone(),
                tls: fitting(certs, host).cloned().unwrap_or(Tls::None),
                http_too: false,
                client_ca: l.client_ca.clone(),
            });
        }
    }
    Ok(out)
}

/// Whether nginr ends the TLS of a listener.
fn ends(l: &Listener) -> bool {
    let all = l.tls.as_deref().unwrap_or_default();
    all.iter().any(|t| !matches!(t, Tls::None))
}

/// The certificate for a name, among those of a listener.
fn fitting<'a>(all: &'a [Tls], host: Option<&str>) -> Option<&'a Tls> {
    let (Some(host), [_, _, ..]) = (host, all) else {
        return all.first();
    };
    let has = |t: &&Tls| {
        let Tls::Files(c, _) = t else { return false };
        let certs = crate::tls::client_auth::read_certs(&c.to_string_lossy());
        let names = certs.ok().and_then(|c| crate::tls::names_in(&c[0]));
        let names = names.unwrap_or_default();
        let same = |n: &String| n == host || !host.starts_with('*') && wildcard(n, host);
        names.iter().any(same)
    };
    all.iter().find(has).or(all.first())
}

/// The end of a rule: the apps it goes to. If they differ in more than their share, each has
/// a way of its own.
fn send(
    e: &Env,
    of: (Kind, &str),
    l: &Listener,
    rule: &Value,
    prefix: &str,
    opts: Vec<Node>,
    transport: &[Node],
) -> Result<Node, String> {
    let all = backends(e, of.0, of.1, rule);
    let some = |v: &Value| items(v).next().is_some();
    let bad = |b: &Result<Backend, Wrong>| b.is_err();
    // its share of the requests gets an error, as the Gateway API wants it
    let lost: u32 = all.iter().filter(|a| bad(&a.2)).map(|a| a.0).sum();
    let good: Vec<_> = all
        .iter()
        .filter_map(|(w, f, b)| Some((*w, *f, b.as_ref().ok()?)))
        .collect();
    let one = |shares: &[Share], b: &Backend, opts: Vec<Node>| {
        if b.shut {
            return broken();
        }
        let (mut opts, mut transport) = (opts, transport.to_vec());
        let copies = shares.iter().map(|s| s.1.len()).sum();
        hurry(copies, &mut opts, &mut transport);
        let opts = options(b, l, opts, &transport);
        pods(shares, b.scheme, opts, "reverse_proxy").unwrap_or_else(nobody)
    };
    let Some((_, _, first)) = good.first() else {
        return Ok(broken());
    };
    let key = |b: &Backend| (b.scheme, b.shut, format!("{:?}", b.tls));
    let alike = good
        .iter()
        .all(|(_, f, b)| !some(f) && key(b) == key(first));
    if alike && lost == 0 {
        let shares: Vec<Share> = good.iter().map(|(w, _, b)| (*w, b.ups.clone())).collect();
        return Ok(one(&shares, first, opts));
    }
    let mut ways = Vec::new();
    for (w, f, b) in good.iter().filter(|g| g.0 > 0) {
        let f = filters(e, of, f, prefix, l)?;
        let mut nodes = f.nodes;
        if !f.redirect {
            let opts = [opts.clone(), f.proxy].concat();
            nodes.push(one(&[(1, b.ups.clone())], b, opts));
        }
        // in this order
        ways.push(block(&w.to_string(), &[], vec![block("route", &[], nodes)]));
    }
    if lost > 0 {
        ways.push(block(&lost.to_string(), &[], vec![broken()]));
    }
    Ok(match ways.is_empty() {
        true => nobody(),
        false => block("split", &[], ways),
    })
}

/// Everything the Gateway API asks for.
pub(super) fn found(c: &Cluster, cfg: &Cfg, dir: &Path) -> Found {
    let mut f = Found::default();
    let mut classes = Vec::new();
    for (k, v) in c.of(Kind::Class) {
        if v["spec"]["controllerName"] == CONTROLLER && cfg.has(&k.1) {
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
    let mut e = Env {
        c,
        cfg,
        dir,
        trust: Trust::default(),
    };
    e.trust = Trust::read(&e, &mut f.errors);
    let mut sets: Vec<_> = c.of(Kind::Set).collect();
    sets.sort_by_key(|(k, v)| (born(v), *k));
    let mut ls: Vec<Listener> = Vec::new();
    // the Gateway, the set and whether that may add to it
    let mut added = Vec::new();
    for &(k, g) in &gateways {
        listeners(&e, (k, g), (Kind::Gateway, k), g, &mut ls, &mut f.errors);
        for &(sk, s) in &sets {
            let p = &s["spec"]["parentRef"];
            let is = p["name"] == *k.1
                && p["namespace"].as_str().unwrap_or(&sk.0) == k.0
                && p["kind"].as_str().unwrap_or("Gateway") == "Gateway"
                && p["group"].as_str().unwrap_or(GROUP) == GROUP;
            if !is {
                continue;
            }
            let from = &g["spec"]["allowedListeners"]["namespaces"];
            let may = selects(c, from, "None", &k.0, &sk.0);
            if may {
                listeners(&e, (k, g), (Kind::Set, sk), s, &mut ls, &mut f.errors);
            }
            added.push((k, sk, s, may));
        }
    }
    let owners: Vec<(Kind, &Key)> = gateways
        .iter()
        .map(|(k, _)| (Kind::Gateway, *k))
        .chain(added.iter().map(|a| (Kind::Set, a.1)))
        .collect();

    f.ports = ls
        .iter()
        .filter(|l| l.tls.is_some() && l.conditions[0]["status"] == "True")
        .map(|l| (l.port, if l.protocol == "UDP" { "UDP" } else { "TCP" }))
        .collect();

    let mut routes = Vec::new();
    for kind in [Kind::Http, Kind::Grpc, Kind::Tls, Kind::Tcp, Kind::Udp] {
        routes.extend(c.of(kind).map(|(key, v)| Route { kind, key, v }));
    }
    routes.sort_by_key(|r| (born(r.v), r.key));
    for r in &routes {
        route(&e, r, &owners, &mut ls, &mut f);
    }

    // a policy tells about itself for each Gateway whose routes lead to its service
    for (k, services, conditions) in &e.trust.all {
        let Some(v) = c.get(Kind::Trust, &k.0, &k.1) else {
            continue;
        };
        let theirs = |a: &&Value| {
            a["controllerName"] != CONTROLLER || elsewhere(&e, &k.0, &a["ancestorRef"])
        };
        let old = || items(&v["status"]["ancestors"]);
        let mut all: Vec<Value> = old().filter(theirs).cloned().collect();
        let mut at: Vec<&Key> = Vec::new();
        for (s, g) in &f.used {
            if services.contains(s) && !at.contains(&g) {
                at.push(g);
            }
        }
        // no more than fit
        for g in at.into_iter().take(16usize.saturating_sub(all.len())) {
            all.push(json!({
                "ancestorRef": {"group": GROUP, "kind": "Gateway", "namespace": g.0, "name": g.1},
                "controllerName": CONTROLLER,
                "conditions": conditions,
            }));
        }
        if !all.is_empty() || old().next().is_some() {
            f.status
                .push((Kind::Trust, k.clone(), json!({"ancestors": all})));
        }
    }
    let tell = |l: &Listener| {
        let kinds: Vec<Value> = l
            .kinds
            .iter()
            .map(|k| json!({"group": GROUP, "kind": k.name()}))
            .collect();
        json!({"name": l.name, "attachedRoutes": l.attached, "supportedKinds": kinds, "conditions": l.conditions})
    };
    let is = |l: &Listener, i: usize| l.conditions[i]["status"] == "True";
    for (_, sk, s, may) in &added {
        let own: Vec<&Listener> = ls.iter().filter(|l| l.owner == (Kind::Set, *sk)).collect();
        let good = own.iter().any(|l| is(l, 1));
        let (yes, why, text) = match (*may, good) {
            (false, _) => (
                false,
                "NotAllowed",
                "allowedListeners of the Gateway does not take it",
            ),
            (_, false) => (false, "ListenersNotValid", ""),
            _ => (true, "Accepted", ""),
        };
        let programmed = match (good, may) {
            (true, _) => "Programmed",
            (_, true) => "ListenersNotValid",
            _ => "NotAllowed",
        };
        let all: Vec<Value> = own.iter().map(|l| tell(l)).collect();
        f.status.push((
            Kind::Set,
            (*sk).clone(),
            json!({
                "conditions": [
                    condition("Accepted", yes, why, text, s),
                    condition("Programmed", good, programmed, "", s),
                ],
                "listeners": all,
            }),
        ));
    }

    for (k, g) in gateways {
        let own: Vec<&Listener> = ls
            .iter()
            .filter(|l| l.owner == (Kind::Gateway, k))
            .collect();
        let good = own.iter().any(|l| is(l, 1));
        let all = own.iter().all(|l| is(l, 0));
        let why = if all { "Accepted" } else { "ListenersNotValid" };
        let sets = added.iter().filter(|(g, sk, _, may)| {
            let mut of = ls.iter().filter(|l| l.owner == (Kind::Set, *sk));
            *g == k && *may && of.any(|l| is(l, 1))
        });
        let sets = sets.count();
        let at = super::reach(c, cfg);
        let at: Vec<Value> = at
            .iter()
            .map(|v| match v["ip"].as_str() {
                Some(ip) => json!({"type": "IPAddress", "value": ip}),
                None => json!({"type": "Hostname", "value": v["hostname"]}),
            })
            .collect();
        let params = !g["spec"]["infrastructure"]["parametersRef"].is_null();
        let accepted = match params {
            true => {
                let e = "nginr has no parameters for a Gateway";
                condition("Accepted", false, "InvalidParameters", e, g)
            }
            false => condition("Accepted", good || all, why, "", g),
        };
        let mut conditions = vec![
            accepted,
            condition(
                "Programmed",
                good,
                if good { "Programmed" } else { "Invalid" },
                "",
                g,
            ),
        ];
        let show = &g["spec"]["tls"]["backend"]["clientCertificateRef"];
        if !show.is_null() {
            conditions.push(match certificate(&e, (Kind::Gateway, &k.0), show) {
                Ok(_) => condition("ResolvedRefs", true, "ResolvedRefs", "", g),
                Err((why, text)) => {
                    let why = match why {
                        "InvalidCertificateRef" => "InvalidClientCertificateRef",
                        o => o,
                    };
                    condition("ResolvedRefs", false, why, &text, g)
                }
            });
        }
        f.status.push((
            Kind::Gateway,
            k.clone(),
            json!({
                "addresses": at,
                "attachedListenerSets": sets,
                "conditions": conditions,
                "listeners": own.iter().map(|l| tell(l)).collect::<Vec<_>>(),
            }),
        ));
    }
    f
}

/// Whether a Gateway, or a set of one, belongs to another nginr in this cluster.
fn elsewhere(e: &Env, ns: &str, r: &Value) -> bool {
    if e.cfg.gateways.is_none() {
        return false;
    }
    let at = r["namespace"].as_str().unwrap_or(ns);
    if r["kind"] == "ListenerSet" {
        let set = e.c.get(Kind::Set, at, text(r, "name"));
        return set.is_some_and(|s| elsewhere(e, at, &s["spec"]["parentRef"]));
    }
    let g = e.c.get(Kind::Gateway, at, text(r, "name"));
    let class = g.and_then(|g| g["spec"]["gatewayClassName"].as_str());
    class.is_some_and(|c| !e.cfg.has(c))
}

fn route(e: &Env, r: &Route, owners: &[(Kind, &Key)], ls: &mut [Listener], f: &mut Found) {
    let (ns, name) = r.key;
    let full = format!("{ns}/{name}");
    // what other controllers have written stays
    let other = |p: &&Value| p["controllerName"] != CONTROLLER || elsewhere(e, ns, &p["parentRef"]);
    let others = items(&r.v["status"]["parents"]).filter(other);
    let mut parents: Vec<Value> = others.cloned().collect();
    let before = parents.len();
    let wrong = items(&r.v["spec"]["rules"]).find_map(|x| wrong(e, r.kind, ns, x));
    let names: Vec<String> = items(&r.v["spec"]["hostnames"])
        .filter_map(|h| Some(h.as_str()?.to_ascii_lowercase()))
        .collect();
    let mut refused = None;
    for p in items(&r.v["spec"]["parentRefs"]) {
        let at = p["namespace"].as_str().unwrap_or(ns);
        let kind = p["kind"].as_str().unwrap_or("Gateway");
        let is = p["group"].as_str().unwrap_or(GROUP) == GROUP;
        let Some(owner) = owners
            .iter()
            .find(|(what, k)| is && what.name() == kind && k.0 == at && p["name"] == *k.1)
        else {
            continue;
        };
        let mut why = ("NoMatchingParent", "it has no such listener".to_string());
        let mut good = false;
        for l in ls.iter_mut().filter(|l| l.owner == *owner) {
            if p["sectionName"].as_str().is_some_and(|s| s != l.name)
                || p["port"].as_u64().is_some_and(|x| x != l.port as u64)
            {
                continue;
            }
            if !l.kinds.contains(&r.kind) || !allowed(e.c, l, ns) {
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
            match serve(e, r, l, &hosts, f) {
                Ok(()) => {
                    good = true;
                    l.attached += 1;
                    let rules = items(&r.v["spec"]["rules"]);
                    for b in rules.flat_map(|x| items(&x["backendRefs"])) {
                        let at = b["namespace"].as_str().unwrap_or(ns);
                        let service = (at.to_string(), text(b, "name").to_string());
                        f.used.insert((service, l.gateway.clone()));
                    }
                }
                Err(e) => {
                    refused = Some(e.clone());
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
    let ours = |p: &Value| !other(&p);
    // each stays where it was
    let old = |p: &Value| {
        let same = |o: &Value| {
            o["controllerName"] == p["controllerName"] && o["parentRef"] == p["parentRef"]
        };
        items(&r.v["status"]["parents"]).position(same)
    };
    let added = parents.len() > before;
    parents.sort_by_cached_key(|p| old(p).unwrap_or(usize::MAX));
    if !added && !items(&r.v["status"]["parents"]).any(ours) {
        return; // not for us, and never was
    }
    if added {
        let all = refused.into_iter().chain(wrong.map(|w| w.1));
        f.errors.extend(all.map(|e| format!("{full}: {e}")));
    }
    f.status
        .push((r.kind, r.key.clone(), json!({"parents": parents})));
}

fn serve(
    e: &Env,
    r: &Route,
    l: &Listener,
    hosts: &[Option<String>],
    f: &mut Found,
) -> Result<(), String> {
    for h in hosts.iter().flatten() {
        check_host(h)?;
    }
    if l.tls.iter().flatten().any(|t| *t == Tls::Auto) && hosts.contains(&None) {
        return Err("a certificate from a CA needs a hostname, here or at the listener".into());
    }
    if matches!(r.kind, Kind::Http | Kind::Grpc) {
        // all or nothing: half a route is a surprise
        let mut new = Vec::new();
        let name = format!("{}/{}", r.key.0, r.key.1);
        let mut warn = |w: String| f.errors.push(format!("{name}: {w}"));
        let own = of_route(e.c, &r.key.0, r.v, e.dir, &mut warn)?;
        if !own.idle.is_empty() {
            f.notes.push(told(&name, &own.idle));
        }
        for h in hosts {
            new.extend(http(e, r, l, h.as_deref(), &own)?);
        }
        if l.tls.is_some() {
            f.rules.extend(new);
        }
        return Ok(());
    }
    let mut rules = items(&r.v["spec"]["rules"]);
    let all = backends(e, r.kind, &r.key.0, rules.next().unwrap_or(&Value::Null));
    let mut plain = false;
    let shares: Vec<Share> = all
        .into_iter()
        .filter_map(|(w, _, b)| {
            let b = b.ok()?;
            // what nginr has opened never goes on in the clear if a policy asks for TLS
            let secret = l.protocol == "TLS" && b.scheme == "https://" && ends(l);
            plain |= secret;
            (!secret).then_some((w, b.ups))
        })
        .collect();
    if plain {
        f.errors.push(format!(
            "{}/{}: nginr can not ask an app over TLS (yet) where a TLSRoute ends TLS, so it is not asked at all",
            r.key.0, r.key.1
        ));
    }
    if rules.next().is_some() {
        return Err("only one rule can be meant here".into());
    }
    // a name without pods is not a name for somebody else
    let none = || (r.kind == Kind::Tls).then(|| set("close", &[]));
    if let Some(proxy) = pods(&shares, "", vec![], "proxy").or_else(none) {
        let Some(certs) = &l.tls else { return Ok(()) };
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
            let mut nodes = vec![proxy.clone()];
            // TLS ends here, and the app sees what was in it
            let ends = proxy.name == "proxy";
            match fitting(certs, h.as_deref()).filter(|_| ends) {
                Some(Tls::Files(c, k)) => {
                    let (c, k) = (c.to_string_lossy(), k.to_string_lossy());
                    nodes.push(set("tls", &[&c, &k]));
                }
                Some(Tls::Auto) => nodes.push(set("tls", &[])),
                _ => {}
            }
            f.streams.push(Stream {
                name: format!("{}/{}", r.key.0, r.key.1),
                address,
                sni,
                nodes,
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
