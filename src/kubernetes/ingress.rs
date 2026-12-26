//! What an Ingress asks for. Its annotations are the options that all apps have, see
//! `apps::options`.

use super::{Cfg, Cluster, Key, Kind, born};
use crate::apps::options::{Common, Notes, common, told};
use crate::apps::way::{Canary, Way, through};
use crate::apps::{Rule, Stream, Tls, check_host, files, items, split, wildcard};
use serde_json::{Value, json};
use std::path::Path;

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
    all.sort_by_key(|(k, v)| (born(v), *k));
    all
}

/// A Service with `nginr/host` needs no Ingress. It is taken as if there were one.
fn services(c: &Cluster, cfg: &Cfg) -> Vec<(Key, Value)> {
    let mut out = Vec::new();
    for (k, v) in c.of(Kind::Service).filter(|_| cfg.services) {
        let n = Notes::of(v);
        let Some(hosts) = n.get("host") else { continue };
        // a number or a name. What is neither has no port, and that is said
        let port = match n.get("port").map(|p| (p, p.parse::<u16>())) {
            None => json!({"number": v["spec"]["ports"][0]["port"]}),
            Some((_, Ok(p))) => json!({"number": p}),
            Some((p, _)) => json!({"name": p}),
        };
        let to = json!({"service": {"name": k.1, "port": port}});
        let path =
            json!({"path": n.get("path").unwrap_or("/"), "pathType": "Prefix", "backend": to});
        let rules: Vec<Value> = split(hosts)
            .iter()
            .map(|h| json!({"host": h, "http": {"paths": [path]}}))
            .collect();
        let tls = match (n.get("tls"), n.get("tls-secret")) {
            (Some("off"), _) => json!([]),
            (Some("internal"), _) => json!([{"internal": true}]),
            (_, Some(s)) => json!([{"secretName": s}]),
            _ => json!([{}]),
        };
        let spec = json!({"rules": rules, "tls": tls});
        out.push((k.clone(), json!({"metadata": v["metadata"], "spec": spec})));
    }
    out.sort_by(|(a, v), (b, w)| (born(v), a).cmp(&(born(w), b)));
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
            match Canary::of(&n) {
                Ok(x) => second.push((ns, x, *v)),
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
        let cm = match common(&n, c, ns, dir, &mut wrong) {
            Ok(cm) => cm,
            Err(e) => {
                wrong(format!("{e}. Its paths are not served"));
                Common::broken()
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

struct One<'a> {
    c: &'a Cluster,
    cfg: &'a Cfg,
    ns: &'a str,
    full: &'a str,
    v: &'a Value,
    cm: &'a Common,
    /// Newer versions, with their namespace and their Ingress.
    second: &'a [(&'a String, Canary, &'a Value)],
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
            // only from an annotation, an Ingress has no such field
            if t["internal"] == true {
                return Tls::Internal;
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

    /// TLS for this name goes to the pods unread.
    fn through(&mut self, host: String, backend: &Value) -> Result<(), String> {
        let ups = self.c.upstreams(self.ns, backend, self.cfg.external)?;
        let (stream, rule) = through(self.full, host, &ups, self.https);
        let same = |s: &&Stream| s.address == stream.address && s.sni == stream.sni;
        if let Some(s) = self.streams.iter().find(same) {
            // more paths of one Ingress change nothing, since nobody sees them
            return match s.name == self.full {
                true => Ok(()),
                false => Err(format!("{} has that name already", s.name)),
            };
        }
        self.streams.push(stream);
        self.out.push(rule);
        Ok(())
    }

    /// A path that can not be served is closed. Without a rule of its own its requests would
    /// go to the next one of the host, which may be open.
    fn path(
        &mut self,
        host: Option<&str>,
        path: &Value,
        wrong: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let done = self.serve(host, path, wrong);
        if done.is_err() && !self.cm.through && host.is_none_or(|h| check_host(h).is_ok()) {
            let host = host.map(str::to_ascii_lowercase);
            let tls = host.as_ref().map_or(Tls::None, |h| self.tls(h, wrong));
            let way = Way {
                name: self.full,
                path: path["path"].as_str().unwrap_or("/"),
                exact: path["pathType"] == "Exact",
                main: Vec::new(),
                second: None,
                www: tls.clone(),
                tls,
                host,
                forced: false,
            };
            let shut = Common {
                regex: self.cm.regex || self.cm.rewrite.as_ref().is_some_and(|r| r.contains('$')),
                ..Common::broken()
            };
            self.out.extend(way.rules(&shut).unwrap_or_default());
        }
        done
    }

    fn serve(
        &mut self,
        host: Option<&str>,
        path: &Value,
        wrong: &mut dyn FnMut(String),
    ) -> Result<(), String> {
        let cm = self.cm;
        let host = host.map(str::to_ascii_lowercase);
        if let Some(h) = &host {
            check_host(h)?;
        }
        let raw = path["path"].as_str().unwrap_or("/");
        if cm.through {
            let h = host.ok_or("ssl-passthrough needs a host")?;
            return self.through(h, &path["backend"]);
        }
        let (c, ns) = (self.c, self.ns);
        let of = |b: &Value| match cm.cluster_ip {
            // nobody is asked
            _ if cm.instead.is_some() => Ok(Vec::new()),
            true => c.cluster_ip(ns, b),
            false => c.upstreams(ns, b, self.cfg.external),
        };
        // the same place in an Ingress of a newer version
        let same = |v: &Value| {
            let at = |r: &Value| r["host"].as_str().map(str::to_ascii_lowercase);
            let mut rules = items(&v["spec"]["rules"]).filter(|r| at(r) == host);
            rules.find_map(|r| {
                let mut paths = items(&r["http"]["paths"]);
                let p = paths.find(|p| p["path"].as_str().unwrap_or("/") == raw)?;
                Some(p["backend"].clone())
            })
        };
        let mut newer = self.second.iter().filter(|(at, ..)| *at == ns);
        let second = newer.find_map(|(_, k, v)| Some((k, same(v)?)));
        let second = second.map(|(k, b)| Ok::<_, String>((k, of(&b)?)));
        let www = host.as_deref().map(|h| match h.strip_prefix("www.") {
            Some(bare) => bare.to_string(),
            None => format!("www.{h}"),
        });
        let mut tls = host.as_ref().map_or(Tls::None, |h| self.tls(h, wrong));
        // ingress-nginx has a certificate of its own for a host without `tls`
        let forced = cm.force && tls == Tls::None && host.is_some();
        if forced {
            tls = Tls::Internal;
            let h = host.as_deref().unwrap_or("");
            wrong(format!(
                "{h} is sent to HTTPS and has no tls, so its certificate is one that nobody trusts"
            ));
        }
        let new = Way {
            name: self.full,
            path: raw,
            exact: path["pathType"] == "Exact",
            main: of(&path["backend"])?,
            second: second.transpose()?,
            tls,
            forced,
            www: www.map_or(Tls::None, |h| self.tls(&h, &mut |_| {})),
            host,
        };
        self.out.extend(new.rules(cm)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::options::{NEEDED, NOT_NEEDED, OURS, PARTS};

    /// The page about platforms on the website says what is true.
    #[test]
    fn the_website_knows_every_annotation() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Ok(js) = std::fs::read_to_string(root.join("site/assets/platforms-data.js")) else {
            return; // the crate comes without the website
        };
        let after = |name: &str| {
            let t = js.split_once(name).unwrap().1;
            &t[t.find('[').unwrap()..t.find("];").unwrap() + 1]
        };
        let notes = after("OPTIONS").replace("],\n]", "]]");
        let notes: Vec<[String; 4]> = serde_json::from_str(&notes).unwrap();
        // groups of names, each with a reason
        let skip: Vec<(String, String, Vec<String>)> =
            serde_json::from_str(&after("NOT_NEEDED").replace("],\n]", "]]")).unwrap();
        let skip: Vec<String> = skip.into_iter().flat_map(|s| s.2).collect();
        let options = include_str!("../apps/options.rs");
        let me = [
            options.split_once("struct Notes").unwrap().1,
            include_str!("../apps/way.rs"),
            include_str!("../apps/docker.rs"),
            include_str!("ingress.rs")
                .split_once("mod tests")
                .unwrap()
                .0,
        ]
        .concat();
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
}
