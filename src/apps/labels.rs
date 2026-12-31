//! Apps that say in labels or tags what they want.
//!
//! ```text
//! nginr=app.example.com
//! nginr.port=3000
//! nginr.limit-rps=10
//! ```
//!
//! A second site of the same app has a number, as in `nginr.2=admin.example.com` and
//! `nginr.2.port=9000`.

use super::options::{Common, Notes, Nothing, common, switch, told};
use super::way::{Canary, Way, through};
use super::{By, News, Tls, split, take};
use crate::config::build::parse_address;
use crate::server::Server;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// An app, and one place where it wants to be.
#[derive(Clone, Debug)]
pub(crate) struct App {
    pub name: String,
    /// The options without `nginr.`, and what `nginr` itself says as `host`.
    labels: Vec<(String, String)>,
    /// Where it runs.
    pub ups: Vec<String>,
    /// Why it can not be served.
    pub wrong: Option<String>,
    /// Its health check is not good, or not yet.
    pub ill: bool,
}

impl App {
    /// None if there is no `nginr` label.
    pub fn read<'l>(name: &str, labels: impl Iterator<Item = (&'l str, &'l str)>) -> Vec<App> {
        let mut all: BTreeMap<u32, Vec<(String, String)>> = BTreeMap::new();
        for (k, v) in labels {
            let Some(k) = k.strip_prefix("nginr") else {
                continue;
            };
            let k = match k.strip_prefix(['.', '/']) {
                Some(k) => k,
                None if k.is_empty() => "host",
                None => continue,
            };
            let (first, rest) = k.split_once('.').unwrap_or((k, "host"));
            let (n, k) = match first.parse() {
                Ok(n) => (n, rest),
                Err(_) => (0, k),
            };
            let k = k.to_ascii_lowercase().replace('_', "-");
            all.entry(n).or_default().push((k, v.trim().to_string()));
        }
        let all = all.into_values().map(|labels| App {
            name: name.to_string(),
            labels,
            ups: Vec::new(),
            wrong: None,
            ill: false,
        });
        all.filter(|a| a.get("host").is_some()).collect()
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        let all = &self.labels;
        all.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// The port it says, or the lowest of those that are known.
    pub fn port(&self, known: impl Iterator<Item = u16>) -> Result<u16, String> {
        match self.get("port") {
            Some(p) => p.parse().map_err(|_| format!("'{p}' is not a port")),
            None => known.min().ok_or_else(|| {
                "nobody knows which port it listens on. Set the label nginr.port".into()
            }),
        }
    }

    /// The names it wants, and whether each has TLS.
    fn hosts(&self) -> Result<Vec<(String, Tls)>, String> {
        let all = self.get("host").unwrap_or("").to_ascii_lowercase();
        let also = self.get("server-alias").unwrap_or("").to_ascii_lowercase();
        let all = split(&all);
        if all.is_empty() {
            return Err("the nginr label has no host name".into());
        }
        let own = match self.get("tls") {
            None | Some("" | "auto" | "on" | "true") => Tls::Auto,
            Some("off" | "false" | "no") => Tls::None,
            Some("internal") => Tls::Internal,
            Some(o) => return Err(format!("tls is off or internal, not {o}")),
        };
        // more names of a site without TLS have none either
        let plain = all.iter().all(|h| h.starts_with("http://"));
        let also = split(&also).into_iter().map(|h| match plain {
            true if !h.contains("://") => format!("http://{h}"),
            _ => h,
        });
        let mut out = Vec::new();
        for h in all.into_iter().chain(also) {
            let a = parse_address(&h)?;
            let name = a.host.strip_prefix("*.").unwrap_or(&a.host);
            if a.tcp
                || a.udp
                || a.mail
                || name.is_empty()
                || !crate::http::valid_host(name.as_bytes())
            {
                return Err(format!("'{h}' is not a host name"));
            }
            out.push(match h.strip_prefix("http://") {
                Some(h) => (h.to_string(), Tls::None),
                None => (h, own.clone()),
            });
        }
        Ok(out)
    }
}

/// Those that want the same place are the same app, and get turns.
#[derive(Default)]
struct Place<'a> {
    main: Vec<&'a App>,
    canary: Vec<&'a App>,
    tls: Option<Tls>,
    /// One wants it with TLS and one without.
    both: bool,
}

impl Place<'_> {
    fn add(&mut self, tls: Tls) {
        match &self.tls {
            None => self.tls = Some(tls),
            Some(t) if (*t == Tls::None) == (tls == Tls::None) => {}
            Some(t) => {
                self.both = true;
                if *t == Tls::None {
                    self.tls = Some(tls);
                }
            }
        }
    }
}

/// The sites of these apps. `https` is the port for that.
pub(crate) fn found(apps: &[App], dir: &Path, https: u16) -> News {
    let mut news = News::default();
    let mut places: BTreeMap<(String, String), Place> = BTreeMap::new();
    let mut shut: Vec<(&App, String, String, Tls)> = Vec::new();
    for a in apps {
        if let Some(e) = &a.wrong {
            news.errors.push(format!("{} is not served: {e}", a.name));
        }
        let hosts = match a.hosts() {
            Ok(h) => h,
            Err(e) => {
                news.errors.push(format!("{} is not served: {e}", a.name));
                continue;
            }
        };
        let path = a.get("path").unwrap_or("/").trim_end_matches('/');
        for (h, tls) in hosts {
            if a.wrong.is_some() {
                shut.push((a, h, path.to_string(), tls));
                continue;
            }
            let p = places.entry((h, path.to_string())).or_default();
            match a.get("canary").and_then(switch) == Some(true) {
                true => p.canary.push(a),
                false => p.main.push(a),
            }
            p.add(tls);
        }
    }
    // what is meant for an app that can not be served must not end at another one of the host
    for (a, host, path, tls) in shut {
        let there = places.contains_key(&(host.clone(), path.clone()));
        if there || !places.keys().any(|(h, _)| *h == host) {
            continue;
        }
        let way = Way {
            name: &a.name,
            host: Some(host),
            path: if path.is_empty() { "/" } else { &path },
            exact: false,
            main: Vec::new(),
            second: None,
            tls: tls.clone(),
            www: tls,
            forced: false,
        };
        news.found
            .rules
            .extend(way.rules(&Common::broken()).unwrap_or_default());
    }
    for ((host, path), p) in places {
        let Some(first) = p.main.first() else {
            let name = &p.canary[0].name;
            let e = format!("{name} is not served: there is no app that it is the canary of");
            news.errors.push(e);
            continue;
        };
        let mut cm = p.options(dir, &mut news);
        cm.http_too |= p.both;
        if cm.through && !path.is_empty() {
            let e = "with ssl-passthrough nginr sees no paths, so all of the host goes to it";
            news.notes.push(format!("{}: {e}", first.name));
        }
        let name = &first.name;
        let main = addresses(&p.main);
        if cm.through {
            let (stream, rule) = through(name, host, &main, https);
            news.found.streams.push(stream);
            news.found.rules.push(rule);
            continue;
        }
        let canary = p
            .canary
            .first()
            .map(|a| Canary::of(&Notes::labels(&a.labels)));
        let canary = match canary.transpose() {
            Ok(c) => c,
            Err(e) => {
                news.errors.push(format!("{}: {e}", p.canary[0].name));
                None
            }
        };
        let tls = p.tls.clone().unwrap_or(Tls::Auto);
        let way = Way {
            name,
            host: Some(host),
            path: if path.is_empty() { "/" } else { &path },
            exact: false,
            main,
            second: canary.as_ref().map(|c| (c, addresses(&p.canary))),
            tls: tls.clone(),
            www: tls,
            forced: false,
        };
        match way.rules(&cm) {
            Ok(r) => news.found.rules.extend(r),
            Err(e) => news.errors.push(format!("{name} is not served: {e}")),
        }
    }
    news.errors.sort();
    news.errors.dedup();
    news.notes.sort();
    news.notes.dedup();
    news
}

/// Serve what was read. False if that did not work.
pub(super) async fn serve(
    server: &Arc<Server>,
    by: By,
    read: Vec<Result<App, String>>,
    notes: Vec<String>,
    told: &mut Vec<String>,
) -> bool {
    let (mut apps, mut errors) = (Vec::new(), Vec::new());
    for r in read {
        match r {
            Ok(a) => apps.push(a),
            Err(e) => errors.push(e),
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    let now = server.current.load_full();
    let dir = now.global.storage.join("apps");
    let mut news = found(&apps, &dir, now.global.https_port);
    news.errors.extend(errors);
    news.notes.extend(notes);
    take(server, by, news, told).await
}

/// Where they run. The ones that are not healthy are asked only if there is no other: a check
/// that comes once a minute, or is wrong itself, must not keep a whole app away.
fn addresses(apps: &[&App]) -> Vec<String> {
    let well = apps.iter().any(|a| !a.ill);
    let good = apps.iter().filter(|a| !well || !a.ill);
    let mut all: Vec<String> = good.flat_map(|a| a.ups.iter().cloned()).collect();
    all.sort();
    all.dedup();
    all
}

impl Place<'_> {
    /// The options of the first one, and what any of them asks for to keep people out.
    fn options(&self, dir: &Path, news: &mut News) -> Common {
        let mut out: Option<Common> = None;
        // a newer version is no way around what keeps people out
        for (a, main) in
            (self.main.iter().map(|a| (a, true))).chain(self.canary.iter().map(|a| (a, false)))
        {
            let n = Notes::labels(&a.labels);
            let mut wrong = |e: String| news.errors.push(format!("{}: {e}", a.name));
            let cm = match common(&n, &Nothing, "", dir, &mut wrong) {
                Ok(cm) => cm,
                Err(e) => {
                    wrong(format!("{e}. It is not served"));
                    return Common::broken();
                }
            };
            if !cm.idle.is_empty() {
                news.notes.push(told(&a.name, &cm.idle));
            }
            let Some(all) = &mut out else {
                out = Some(cm);
                continue;
            };
            let text = |n: &crate::config::parser::Node| format!("{n:?}");
            for n in cm.before {
                if !all.before.iter().any(|o| text(o) == text(&n)) {
                    all.before.push(n);
                }
            }
            for i in cm.imports {
                if !all.imports.contains(&i) {
                    all.imports.push(i);
                }
            }
            all.strip |= cm.strip && main;
        }
        let mut out = out.unwrap_or_default();
        if let Err(e) = out.sees() {
            let name = &self.main[0].name;
            news.errors.push(format!("{name}: {e}. It is not served"));
            return Common::broken();
        }
        // nobody else says when one of them has died
        out.watch = true;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn app(name: &str, labels: &[(&str, &str)]) -> Vec<App> {
        let mut all = App::read(name, labels.iter().copied());
        for a in &mut all {
            a.ups = vec![format!("{name}:{}", a.port([80].into_iter()).unwrap())];
        }
        all
    }

    fn show(all: &[crate::config::parser::Node], deep: usize) -> String {
        let one = |n: &crate::config::parser::Node| {
            let words = [&[n.name.clone()][..], &n.args].concat().join(" ");
            let tabs = "\t".repeat(deep);
            match &n.block {
                Some(b) => format!("{tabs}{words} {{\n{}{tabs}}}\n", show(b, deep + 1)),
                None => format!("{tabs}{words}\n"),
            }
        };
        all.iter().map(one).collect()
    }

    fn sites(apps: Vec<Vec<App>>) -> (String, Vec<String>) {
        let news = found(&apps.concat(), Path::new("/none"), 443);
        let guard = crate::apps::set("deny", &["all"]);
        let snippets = HashMap::from([("inside".to_string(), vec![guard])]);
        let all = crate::apps::compile(&news.found, &snippets, (80, 443));
        let all = all.iter().map(|s| {
            let lines = show(&s.directives, 1);
            format!("{} {{\n{lines}}}\n", s.addresses.join(", "))
        });
        (all.collect(), news.errors)
    }

    #[test]
    fn as_somebody_would_write_it() {
        let (s, e) = sites(vec![
            app("y", &[("nginr", "a.com"), ("other", "x")]),
            app(
                "x",
                &[("nginr", "a.com, http://b.com"), ("nginr.port", "81")],
            ),
            app("no", &[("nginrx", "c.com")]),
        ]);
        assert_eq!(e, [""; 0]);
        assert_eq!(
            s,
            "a.com {\n\treverse_proxy x:81 y:80 {\n\t\tlb_retries 2\n\t\ttransport http {\n\t\t\tdial_timeout 1s\n\t\t}\n\t}\n}\nhttp://b.com {\n\treverse_proxy x:81\n}\n"
        );
    }

    #[test]
    fn more_than_one_site() {
        let l = [
            ("nginr", "a.com"),
            ("nginr.2", "b.com"),
            ("nginr.2.port", "9000"),
        ];
        let (s, _) = sites(vec![app("x", &l)]);
        assert_eq!(
            s,
            "a.com {\n\treverse_proxy x:80\n}\nb.com {\n\treverse_proxy x:9000\n}\n"
        );
    }

    #[test]
    fn options_of_all_count() {
        let (s, e) = sites(vec![
            app("a", &[("nginr", "a.com"), ("nginr.path", "/api/")]),
            app(
                "b",
                &[
                    ("nginr", "a.com"),
                    ("nginr.path", "/api"),
                    ("nginr.import", "inside"),
                    ("nginr.limit_rps", "5"),
                    ("nginr.strip_path", "true"),
                ],
            ),
            app("c", &[("nginr", "a.com"), ("nginr.waf", "maybe")]),
        ]);
        for want in [
            "deny all",
            "rate_limit 5r/s",
            "strip_prefix /api",
            "a:80 b:80",
            "503",
        ] {
            assert!(s.contains(want), "{want}: {s}");
        }
        assert!(e.len() == 1 && e[0].starts_with("c: waf is on"), "{e:?}");
    }

    #[test]
    fn logins_and_certificates() {
        let hash = "$2y$05$Ch8iNFXYf.iXYXGUwIVUPOyLzrvEBbGAZ0Hzw4SbVjFJQjPvnQVtK";
        let two = format!("ana:{hash}, bob:{hash}");
        let l = [
            ("nginr", "a.internal"),
            ("nginr.tls", "internal"),
            ("nginr.auth-users", &two),
            ("nginr.compress", "true"),
        ];
        let (s, e) = sites(vec![app("x", &l)]);
        assert_eq!(e, [""; 0]);
        for want in ["tls internal", "encode", "ana $2y$", "bob $2y$"] {
            assert!(s.contains(want), "{want}: {s}");
        }
        let (s, e) = sites(vec![app("x", &[l[0], ("nginr.auth-users", "ana:secret")])]);
        assert!(s.contains("503") && e.len() == 1, "{s}");
    }

    #[test]
    fn what_is_no_place() {
        for bad in ["", ":80", "tcp/:5432", "a.com{respond", "a.com/x"] {
            let (s, e) = sites(vec![app("x", &[("nginr", bad)])]);
            assert!(s.is_empty() && e.len() == 1, "{bad}: {s}");
        }
        for path in ["api", "/a{env.X}", "/a b"] {
            let (s, e) = sites(vec![app("x", &[("nginr", "a.com"), ("nginr.path", path)])]);
            assert!(s.is_empty() && e.len() == 1, "{path}: {s}");
        }
        let x = &App::read("x", [("nginr", "a.com"), ("nginr.port", "x")].into_iter())[0];
        assert!(x.port([80].into_iter()).is_err());
    }
}
