//! Sites that were made by a command or in the web interface, and not in the config.
//!
//! What such a site can be is only what is listed here. The parts are put together as they
//! are and never read as text, so nothing somebody types becomes another directive.

use crate::ai::manage::sites as with_ai;
use crate::config::build::{GlobalOptions, Runtime, parse_address};
use crate::config::parser::{Node, SiteBlock};
use crate::manage::By;
use crate::proxy::home;
use crate::saved::{Login, More, Saved, Site, change};
use crate::server::Server;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// What stands where the file name of a directive is.
const FROM: &str = "<saved>";

/// The `lb_policy` that a site with several apps can have.
pub const WAYS: [&str; 3] = ["smart", "round_robin", "sticky"];

fn node(name: &str, args: &[&str], block: Option<Vec<Node>>) -> Node {
    Node {
        name: name.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        block,
        line: 0,
        file: FROM.into(),
    }
}

/// `app.example.com`, `*.example.com`, `http://app.local:8080` or `:8080`.
fn good_address(a: &str) -> Result<(), String> {
    let bad = || format!("'{}' is not an address such as app.example.com", clean(a));
    let host = a.strip_prefix("http://").or(a.strip_prefix("https://"));
    let host = host.unwrap_or(a);
    let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-:*".contains(c);
    if host.is_empty() || a.len() > 250 || !host.chars().all(fits) {
        return Err(bad());
    }
    let p = parse_address(a).map_err(|_| bad())?;
    let name = p.host.strip_prefix("*.").unwrap_or(&p.host);
    if p.tcp || p.udp || name.contains([':', '*']) || (p.host.is_empty() && p.port.is_none()) {
        return Err(bad());
    }
    Ok(())
}

/// `tcp/:2222` or `udp/10.0.0.1:53`: a port for something that is not a website.
fn good_port(a: &str) -> Result<(), String> {
    let bad = || format!("'{}' is not a port such as tcp/:2222", clean(a));
    let at = a.strip_prefix("tcp/").or(a.strip_prefix("udp/"));
    let at = at.ok_or_else(bad)?;
    let fits = |c: char| c.is_ascii_digit() || ".:[]abcdef".contains(c);
    let p = parse_address(a).map_err(|_| bad())?;
    let ip = p.host.trim_matches(['[', ']']);
    let here = ip.is_empty() || ip.parse::<std::net::IpAddr>().is_ok();
    match a.len() <= 60 && at.chars().all(fits) && here && p.port.is_some_and(|p| p > 0) {
        true => Ok(()),
        false => Err(bad()),
    }
}

/// `mail/mail.example.com`, a mail server and no website.
fn good_mail(a: &str) -> Result<(), String> {
    let fits = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-".contains(c);
    let name = a.strip_prefix("mail/").filter(|n| n.chars().all(fits));
    match name.is_some() && a.len() <= 250 && parse_address(a).is_ok_and(|p| p.mail) {
        true => Ok(()),
        false => Err(format!(
            "'{}' is not a mail server such as mail/mail.example.com",
            clean(a)
        )),
    }
}

/// `10.0.0.5` or `tls://10.0.0.5`. The protocols have a port each, so there is none here.
fn good_mail_server(u: &str) -> Result<(), String> {
    let host = u.strip_prefix("tls://").or(u.strip_prefix("starttls://"));
    let host = host.unwrap_or(u);
    match host.len() <= 250 && crate::http::valid_host(host.as_bytes()) && !host.is_empty() {
        true => Ok(()),
        false => Err(format!(
            "'{}' is not a mail server such as 10.0.0.5 or tls://10.0.0.5, without a port",
            clean(u)
        )),
    }
}

fn clean(s: &str) -> String {
    let s: String = s.chars().take(80).collect();
    s.escape_debug().to_string()
}

/// `localhost:3000`, `https://10.0.0.5:8443`, `tunnel/home` or `tunnel/home/blog`. No path and
/// no unix socket: behind one of those can be the whole machine.
fn good_upstream(u: &str, admin: Option<&str>) -> Result<(), String> {
    let bad = || format!("'{}' is not an address such as localhost:3000", clean(u));
    if let Some(name) = u.strip_prefix(home::PREFIX) {
        return match home::good_route(name) {
            true => Ok(()),
            false => Err(format!(
                "'{}' can not be the name of a tunnel. It takes small letters, digits and -",
                clean(name)
            )),
        };
    }
    let host = u.strip_prefix("http://").or(u.strip_prefix("https://"));
    let host = host.unwrap_or(u);
    let fits = |c: char| c.is_ascii_alphanumeric() || ".-_:[]".contains(c);
    if host.is_empty() || u.len() > 250 || !host.chars().all(fits) {
        return Err(bad());
    }
    let a: http::uri::Authority = host.parse().map_err(|_| bad())?;
    if a.host().is_empty() || (a.port().is_none() && u == host) {
        return Err(format!("{} (with its port)", bad()));
    }
    let own = admin.and_then(|a| a.rsplit_once(':')?.1.parse::<u16>().ok());
    if own.is_some() && a.port_u16() == own && is_here(a.host()) {
        return Err("this would open the admin API of nginr to visitors".into());
    }
    Ok(())
}

fn is_here(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).trim_end_matches('.');
    h.eq_ignore_ascii_case("localhost")
        || h.to_ascii_lowercase().ends_with(".localhost")
        || (h.parse::<std::net::IpAddr>())
            .is_ok_and(|i| i.to_canonical().is_loopback() || i.is_unspecified())
}

/// `/srv/www`. Whether it is there is only looked at when it is added.
fn good_folder(f: &str) -> Result<(), String> {
    let plain =
        f.len() <= 1000 && !f.contains(['{', '}', '"', '`']) && !f.contains(char::is_control);
    let up = std::path::Path::new(f)
        .components()
        .any(|c| c == std::path::Component::ParentDir);
    match plain && !up && std::path::Path::new(f).is_absolute() {
        true => Ok(()),
        false => Err(format!("'{}' is not a folder such as /srv/www", clean(f))),
    }
}

/// `/api`, with nothing that a matcher reads as more than letters.
fn good_path(p: &str) -> Result<(), String> {
    let fits = |c: char| c.is_ascii_alphanumeric() || "/-_.~".contains(c);
    let parts = p.strip_prefix('/').map(|p| p.split('/'));
    let parts = parts.is_some_and(|mut a| a.all(|s| !matches!(s, "" | "." | "..")));
    match parts && p.len() <= 200 && p.chars().all(fits) {
        true => Ok(()),
        false => Err(format!("'{}' is not a path such as /api", clean(p))),
    }
}

/// `unix//run/php/php-fpm.sock` or `127.0.0.1:9000`.
fn good_php(p: &str, admin: Option<&str>) -> Result<(), String> {
    match p.strip_prefix("unix/") {
        Some(s) if !s.contains(char::is_whitespace) => good_folder(s).map_err(|_| {
            format!(
                "'{}' is not a socket such as unix//run/php/php-fpm.sock",
                clean(p)
            )
        }),
        _ if p.contains("://") || p.starts_with(home::PREFIX) => Err(format!(
            "'{}' is not an address such as 127.0.0.1:9000",
            clean(p)
        )),
        _ => good_upstream(p, admin),
    }
}

/// `https://example.com` with or without a path.
fn good_target(u: &str) -> Result<(), String> {
    let bad = || format!("'{}' is not a URL such as https://example.com", clean(u));
    let p: http::Uri = u.parse().map_err(|_| bad())?;
    let ok = matches!(p.scheme_str(), Some("http" | "https"))
        && p.authority().is_some_and(|a| !a.as_str().contains('@'))
        && u.len() <= 1000
        && !u.contains(['{', '}']);
    ok.then_some(()).ok_or_else(bad)
}

pub fn good_user(u: &str) -> Result<(), String> {
    let ok = |c: char| c.is_alphanumeric() || "._-@".contains(c);
    match (1..=60).contains(&u.chars().count()) && u.chars().all(ok) {
        true => Ok(()),
        false => Err(format!("'{}' can not be a user name", clean(u))),
    }
}

impl Site {
    fn tunnels(&self) -> impl Iterator<Item = &str> {
        let below = self.more.paths.iter().map(|p| &p.to);
        let all = self.to.iter().chain(below);
        all.filter_map(|u| Some(home::split(u.strip_prefix(home::PREFIX)?).0))
    }

    pub fn check(&self, admin: Option<&str>) -> Result<(), String> {
        match self.kind.as_str() {
            "stream" => good_port(&self.address)?,
            "mail" => good_mail(&self.address)?,
            _ => good_address(&self.address)?,
        }
        match self.kind.as_str() {
            "stream" => {
                if self.to.is_empty() || self.to.len() > 50 {
                    return Err("say where the app is, such as localhost:5432".into());
                }
                if self.to.iter().any(|u| u.contains("://")) {
                    return Err("behind tcp/ and udp/ an app is only a host and a port".into());
                }
                self.to.iter().try_for_each(|u| good_upstream(u, admin))?;
                let more = self.more.health.is_some() || !self.more.paths.is_empty();
                if self.firewall || self.rate.is_some() || self.login.is_some() || more {
                    let what = "--waf, --rate, --login, --health and --path";
                    return Err(format!("{what} are for websites, not for tcp/ and udp/"));
                }
                if self.balance.as_deref() == Some("sticky") {
                    return Err("there are no cookies in tcp/ and udp/, so not sticky".into());
                }
            }
            "mail" => {
                if self.to.is_empty() || self.to.len() > 50 {
                    return Err("say where the mail server is, such as 10.0.0.5".into());
                }
                self.to.iter().try_for_each(|u| good_mail_server(u))?;
                let more = self.more.health.is_some() || !self.more.paths.is_empty();
                if self.firewall || self.rate.is_some() || self.login.is_some() || more {
                    let what = "--waf, --rate, --login, --health and --path";
                    return Err(format!("{what} are for websites, not for mail/"));
                }
                if self.balance.as_deref() == Some("sticky") {
                    return Err("there are no cookies in mail/, so not sticky".into());
                }
            }
            "proxy" => {
                if self.to.is_empty() || self.to.len() > 50 {
                    return Err("say where the app is, such as localhost:3000".into());
                }
                let https = |u: &String| u.starts_with("https://");
                if self.to.iter().any(https) != self.to.iter().all(https) {
                    return Err("either all apps of a site use https or none".into());
                }
                self.to.iter().try_for_each(|u| good_upstream(u, admin))?;
            }
            "redirect" => match self.to.as_slice() {
                [u] => good_target(u)?,
                _ => return Err("a redirect goes to one URL".into()),
            },
            "files" => match self.to.as_slice() {
                [f] => good_folder(f)?,
                _ => return Err("a site shows one folder".into()),
            },
            "ai" | "ui" if self.to.is_empty() => {}
            _ => {
                return Err(
                    "a site is a proxy, a redirect, files, a stream, mail, ai or ui".into(),
                );
            }
        }
        let m = &self.more;
        if self.kind != "files" && (m.spa || m.php.is_some()) {
            return Err("--spa and --php are for a folder".into());
        }
        if m.spa && m.php.is_some() {
            return Err("a site has either --spa or --php".into());
        }
        if let Some(p) = &m.php {
            good_php(p, admin)?;
        }
        if let Some(h) = &m.health {
            if self.kind != "proxy" {
                return Err("only an app can be asked whether it is well".into());
            }
            if h != "/" {
                good_path(h.strip_suffix('/').unwrap_or(h))?;
            }
        }
        if !m.paths.is_empty() && !matches!(self.kind.as_str(), "proxy" | "files") {
            return Err("only an app or a folder can have other apps below it".into());
        }
        for (i, p) in m.paths.iter().enumerate() {
            good_path(&p.path)?;
            good_upstream(&p.to, admin)?;
            if m.paths[..i].iter().any(|o| o.path == p.path) {
                return Err(format!("{} is there twice", p.path));
            }
        }
        if let Some(b) = &self.balance
            && !WAYS.contains(&b.as_str())
        {
            return Err(format!(
                "'{}' is not a way to share requests, use smart, round_robin or sticky",
                clean(b)
            ));
        }
        for a in &self.allow {
            if crate::util::Cidr::parse(a).is_none() {
                return Err(format!(
                    "'{}' is not an address or network such as 10.0.0.0/8",
                    clean(a)
                ));
            }
        }
        if let Some(r) = &self.rate
            && !crate::http::handlers::limits::parse_rate(r)
                .is_some_and(|(n, w)| (1.0..=1e9).contains(&n) && !w.is_zero())
        {
            return Err(format!("'{}' is not a limit such as 20r/s", clean(r)));
        }
        if let Some(l) = &self.login {
            good_user(&l.user)?;
            if !l.hash.starts_with("$2") {
                return Err("the login needs a password".into());
            }
        }
        Ok(())
    }

    /// What answers, and before it the apps that have a path of their own.
    fn below(&self, d: &mut Vec<Node>, rest: Vec<Node>) {
        d.push(node("encode", &[], None));
        if self.more.paths.is_empty() {
            return d.extend(rest);
        }
        let mut paths: Vec<_> = self.more.paths.iter().collect();
        // `/api/v2` before `/api`
        paths.sort_by_key(|p| std::cmp::Reverse(p.path.len()));
        for p in paths {
            let to = vec![node("reverse_proxy", &[&p.to], None)];
            d.push(node("handle_path", &[&format!("{}/*", p.path)], Some(to)));
        }
        d.push(node("handle", &[], Some(rest)));
    }

    fn block(&self) -> SiteBlock {
        let mut d = Vec::new();
        if !self.allow.is_empty() {
            let all: Vec<&str> = self.allow.iter().map(String::as_str).collect();
            d.push(node("allow", &all, None));
            d.push(node("deny", &["all"], None));
        }
        if self.firewall {
            d.push(node("waf", &[], None));
        }
        if let Some(r) = &self.rate {
            d.push(node("rate_limit", &[r], None));
        }
        if let Some(l) = &self.login {
            let user = node(&l.user, &[&l.hash], None);
            d.push(node("basic_auth", &[], Some(vec![user])));
        }
        let to: Vec<&str> = self.to.iter().map(String::as_str).collect();
        let way = self.balance.as_ref().filter(|_| to.len() > 1);
        let way = way.map(|b| node("lb_policy", &[b], None));
        match self.kind.as_str() {
            "stream" | "mail" => d.push(node("proxy", &to, way.map(|w| vec![w]))),
            "proxy" => {
                let mut how: Vec<Node> = way.into_iter().collect();
                if let Some(h) = &self.more.health {
                    how.push(node("health_uri", &[h], None));
                }
                let how = (!how.is_empty()).then_some(how);
                self.below(&mut d, vec![node("reverse_proxy", &to, how)]);
            }
            "files" => {
                d.push(node("root", &["*", &self.to[0]], None));
                let mut show = Vec::new();
                if self.more.spa {
                    show.push(node("try_files", &["{path}", "/index.html"], None));
                }
                if let Some(p) = &self.more.php {
                    show.push(node("php_fastcgi", &[p], None));
                }
                show.push(node("file_server", &[], None));
                self.below(&mut d, show);
            }
            "redirect" => {
                // the path goes along if the target has none of its own
                let u = self.to[0].trim_end_matches('/');
                let bare = u.parse::<http::Uri>().is_ok_and(|p| p.path() == "/");
                let to = format!("{u}{}", if bare { "{uri}" } else { "" });
                d.push(node("redir", &[&to], None));
            }
            k => d.push(node(k, &[], None)),
        }
        SiteBlock {
            addresses: vec![self.address.clone()],
            directives: d,
            // not in the file, so building the config again leaves it out and adds it anew
            line: 0,
            file: FROM.into(),
        }
    }
}

fn host_of(a: &str) -> String {
    let (_, rest) = a.split_once("://").unwrap_or(("", a));
    rest.to_ascii_lowercase()
}

/// The web interface is a plugin, and that may have been removed since.
fn no_page(s: &Site) -> Option<String> {
    let build = || crate::ui::Ui::build(&node("ui", &[], None));
    let e = (s.kind == "ui").then(build)?.err()?;
    Some(e.replace(&format!("{FROM}:0: "), ""))
}

/// The saved sites as a config has them. One whose address the file has too is left out.
pub fn blocks(all: &[Site], doc: &[SiteBlock], global: &GlobalOptions) -> Vec<SiteBlock> {
    let missing = |s: &Site| {
        let mut names = s.tunnels();
        let gone = names.find(|n| !global.tunnels.iter().any(|t| t.name == *n));
        gone.map(str::to_string)
    };
    let taken: Vec<String> = doc
        .iter()
        .flat_map(|s| s.addresses.iter().map(|a| host_of(a)))
        .collect();
    let mut out = Vec::new();
    for s in all.iter().filter(|s| !s.off) {
        if taken.contains(&host_of(&s.address)) {
            tracing::warn!(
                "the saved site {} is in the Nginrfile too, that one counts",
                s.address
            );
        } else if let Err(e) = s.check(global.admin.as_deref()) {
            tracing::error!("the saved site {} is left out: {e}", s.address);
        } else if let Some(e) = no_page(s) {
            tracing::error!("the saved site {} is left out: {e}", s.address);
        } else if let Some(t) = missing(s) {
            tracing::error!(
                "the saved site {} is left out: there is no tunnel {t} anymore",
                s.address
            );
        } else {
            out.push(s.block());
        }
    }
    out
}

/// The addresses that are in the file, or come from containers.
fn others(rt: &Runtime) -> Vec<&SiteBlock> {
    rt.doc.sites.iter().filter(|s| &*s.file != FROM).collect()
}

pub fn show(server: &Server) -> Result<Value, String> {
    let rt = server.current.load_full();
    let saved = crate::saved::Saved::load(&rt.global.storage)?;
    let certs = crate::tls::STORE.names();
    let has = |a: &str| {
        let host = parse_address(a).map(|p| p.host).unwrap_or_default();
        certs.contains(&host)
    };
    let mine: Vec<Value> = saved
        .sites
        .iter()
        .map(|s| {
            let mut v = json!(s);
            // a hash is not for reading either
            v["login"] = s.login.as_ref().map(|l| json!({"user": l.user})).into();
            v["certificate"] = has(&s.address).into();
            v["url"] = crate::ai::manage::url(&rt, &s.address).into();
            v
        })
        .collect();
    let file: Vec<Value> = others(&rt)
        .iter()
        .flat_map(|s| s.addresses.iter().map(move |a| (s, a)))
        .map(|(s, a)| {
            let what: Vec<&str> = s.directives.iter().map(|d| d.name.as_str()).collect();
            json!({"address": a, "has": what, "certificate": has(a),
                "url": crate::ai::manage::url(&rt, a),
                "from": if s.line == 0 { &*s.file } else { "config" }})
        })
        .collect();
    let tunnels = home::status().into_iter();
    let tunnels = tunnels.map(|(name, up)| json!({"name": name, "up": up}));
    Ok(json!({"sites": mine, "others": file, "ai": with_ai(&rt),
        "tunnels": tunnels.collect::<Vec<_>>(),
        // the page offers only what this nginr knows
        "balance": WAYS}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct New {
    address: String,
    kind: String,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    balance: Option<String>,
    /// Only from the command line. Without it all stays as it was.
    #[serde(default)]
    more: Option<More>,
    #[serde(default)]
    firewall: bool,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    rate: Option<String>,
    #[serde(default)]
    login: Option<NewLogin>,
    #[serde(default)]
    off: bool,
    /// Whoever asks shows the key of a new tunnel, which nobody can read again.
    #[serde(default)]
    shows_key: bool,
    /// The address it had until now. Without it this is a new site.
    #[serde(default)]
    was: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLogin {
    user: String,
    /// Empty: as it was.
    #[serde(default)]
    password: String,
}

pub async fn put(server: &Arc<Server>, by: By, body: &[u8]) -> Result<Value, String> {
    let n: New = serde_json::from_slice(body)
        .map_err(|e| format!("the request is not valid, at column {}", e.column()))?;
    let rt = server.current.load_full();
    let address = n.address.trim().trim_end_matches('/').to_ascii_lowercase();
    let old = crate::saved::Saved::load(&rt.global.storage)?;
    let old = n.was.as_ref().and_then(|w| {
        let mut all = old.sites.into_iter();
        all.find(|s| s.address == *w)
    });
    if n.was.is_some() && old.is_none() {
        return Err("this site is not there any more".into());
    }
    // the rest of it belongs to what it was, and not to another kind of site
    let same = old.as_ref().filter(|o| o.kind == n.kind);
    if by == By::Page {
        let changed = n.more.is_some() || (n.kind == "files" && same.is_none_or(|o| o.to != n.to));
        if changed {
            return Err("folders are only added on the server, with `nginr site add`".into());
        }
        let port = |o: &&Site| o.address == address && o.to == n.to;
        if matches!(n.kind.as_str(), "stream" | "mail") && same.filter(port).is_none() {
            return Err("ports are only opened on the server, with `nginr site add`".into());
        }
        if n.kind == "ui" && same.is_none() {
            return Err("this is only opened on the server, with `nginr ui open`".into());
        }
    }
    let more = n.more.or_else(|| same.map(|o| o.more.clone()));
    let login = match n.login {
        None => None,
        Some(l) if l.password.is_empty() => {
            let same = old.and_then(|o| o.login).filter(|o| o.user == l.user);
            Some(same.ok_or("the login needs a password")?)
        }
        Some(l) => Some(Login {
            hash: hash(l.password).await?,
            user: l.user,
        }),
    };
    let mut new = Site {
        address,
        kind: n.kind,
        to: n.to.iter().map(|t| t.trim().to_string()).collect(),
        balance: n.balance,
        more: more.unwrap_or_default(),
        firewall: n.firewall,
        allow: n.allow,
        rate: n.rate.filter(|r| !r.is_empty()),
        login,
        off: n.off,
    };
    new.check(rt.global.admin.as_deref())?;
    if let Some(e) = no_page(&new) {
        return Err(e);
    }
    if by == By::Command && new.kind == "files" && !std::path::Path::new(&new.to[0]).is_dir() {
        return Err(format!(
            "nginr finds no folder {}, or may not look into it",
            new.to[0]
        ));
    }
    if !matches!(new.kind.as_str(), "proxy" | "stream" | "mail") || new.to.len() < 2 {
        new.balance = None;
    }
    let same = |a: &String| host_of(a) == host_of(&new.address);
    if others(&rt).iter().any(|s| s.addresses.iter().any(same)) {
        return Err(format!("{} is in the Nginrfile already", new.address));
    }
    let address = new.address.clone();
    let was = n.was;
    let shows = n.shows_key;
    let made = change(server, |s, _| {
        s.sites.retain(|o| Some(&o.address) != was.as_ref());
        if s.sites
            .iter()
            .any(|o| host_of(&o.address) == host_of(&new.address))
        {
            return Err(format!("there is a site {} already", new.address));
        }
        if s.sites.len() >= 1000 {
            return Err("that are too many sites".into());
        }
        let mut made = Vec::new();
        for name in new.tunnels() {
            let has = s.tunnels.iter().any(|t| t.name == name);
            if has || rt.global.tunnels.iter().any(|t| t.name == name) {
                continue;
            }
            if new.kind == "stream" {
                // a port has no name that the other side could call
                return Err(format!(
                    "there is no tunnel {name} yet. Make it with an address that leads here, such as `nginr tunnel add {name}.example.com {}`",
                    new.address
                ));
            }
            if !shows {
                return Err(format!(
                    "there is no tunnel {name}. `nginr tunnel add {} --name {name}` on the server makes one and shows its key",
                    new.address
                ));
            }
            let (key, t) = home::create(name)?;
            s.tunnels.push(t);
            made.push(json!({"name": name, "key": key}));
        }
        s.sites.push(new);
        s.sites.sort_by(|a, b| a.address.cmp(&b.address));
        tidy(s);
        Ok(made)
    })
    .await?;
    let rt = server.current.load();
    Ok(json!({"url": crate::ai::manage::url(&rt, &address), "tunnels": made}))
}

/// The key of a tunnel ends with the last site that it was made for.
fn tidy(s: &mut Saved) {
    let sites = &s.sites;
    s.tunnels
        .retain(|t| sites.iter().any(|o| o.tunnels().any(|n| n == t.name)));
}

pub async fn remove(server: &Arc<Server>, address: &str) -> Result<Value, String> {
    change(server, |s, _| {
        let n = s.sites.len();
        s.sites.retain(|o| o.address != address);
        match n != s.sites.len() {
            true => {
                tidy(s);
                Ok(json!({"removed": address}))
            }
            false => Err(format!(
                "there is no site {} that was added by a command. What the Nginrfile has is changed there",
                clean(address)
            )),
        }
    })
    .await
}

/// bcrypt looks at 72 bytes and no more.
pub async fn hash(password: String) -> Result<String, String> {
    if password.len() > 72 {
        return Err("the password is too long, 72 letters are enough".into());
    }
    let r = tokio::task::spawn_blocking(move || bcrypt::hash(password, 12)).await;
    r.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_meant() {
        for a in [
            "app.example.com",
            "*.example.com",
            ":8080",
            "http://a.local:8080",
            "a-b.c",
        ] {
            assert_eq!(good_address(a), Ok(()), "{a}");
        }
        for a in [
            "",
            " ",
            "a b",
            "a {",
            "a\nb",
            "{env.X}",
            "a.com, b.com",
            "tcp/:22",
            "udp/:53",
            "*",
            "a.*.com",
            "https://",
            "a.com/x",
            "$X",
            "\"a\"",
        ] {
            assert!(good_address(a).is_err(), "{a}");
        }
        for a in ["tcp/:22", "udp/:51820", "tcp/10.0.0.1:53", "tcp/[::1]:53"] {
            assert_eq!(good_port(a), Ok(()), "{a}");
        }
        for a in [
            "",
            ":22",
            "tcp/",
            "tcp/:0",
            "tcp/:99999",
            "tcp/a.com:22",
            "tcp//x:1",
            "tcp/:1 {",
            "egress/:1",
            "tcp/:1-9",
        ] {
            assert!(good_port(a).is_err(), "{a}");
        }
        assert_eq!(good_mail("mail/mail.example.com"), Ok(()));
        for a in [
            "mail/",
            "mail.example.com",
            "mail/a b",
            "mail/*.a.com",
            "mail/a.com:1",
            "mail/a.com {",
        ] {
            assert!(good_mail(a).is_err(), "{a}");
        }
        for u in ["10.0.0.5", "tls://mail.inside", "starttls://a"] {
            assert_eq!(good_mail_server(u), Ok(()), "{u}");
        }
        for u in [
            "",
            "a:143",
            "http://a",
            "tls://",
            "tunnel/home",
            "a b",
            "a {",
            "{env.X}",
        ] {
            assert!(good_mail_server(u).is_err(), "{u}");
        }
        let admin = Some("localhost:2019");
        for u in [
            "localhost:3000",
            "app:80",
            "10.0.0.5:8080",
            "[::1]:3000",
            "https://a.com",
            "tunnel/home",
            "tunnel/home/blog",
        ] {
            assert_eq!(good_upstream(u, admin), Ok(()), "{u}");
        }
        for u in [
            "tunnel/",
            "/srv/www",
            "tunnel/a b",
            "tunnel/../x",
            "tunnel/home:80",
            "",
            "app",
            "unix//var/run/docker.sock",
            "a:1/x",
            "a b:1",
            "{env.X}:1",
            "u:p@a:1",
            "localhost:2019",
            "127.0.0.1:2019",
            "127.1.2.3:2019",
            "[::1]:2019",
            "0.0.0.0:2019",
            "[::ffff:127.0.0.1]:2019",
            "http://localhost:2019",
            "x.localhost:2019",
            "localhost.:2019",
        ] {
            assert!(good_upstream(u, admin).is_err(), "{u}");
        }
        for u in [
            "{env.X}",
            "/x",
            "javascript:x",
            "https://a.com/{uri}",
            "https://u:p@a",
        ] {
            assert!(good_target(u).is_err(), "{u}");
        }
    }

    #[test]
    fn folders_and_paths() {
        for f in ["/srv/www", "/srv/my site", "/"] {
            assert_eq!(good_folder(f), Ok(()), "{f}");
        }
        for f in [
            "",
            "www",
            "./www",
            "/srv/../etc",
            "/srv/{env.HOME}",
            "/a\nb",
            "unix//a",
        ] {
            assert!(good_folder(f).is_err(), "{f}");
        }
        for p in ["/api", "/api/v2", "/a-b_c.d"] {
            assert_eq!(good_path(p), Ok(()), "{p}");
        }
        for p in [
            "", "/", "api", "/api/", "/a//b", "/a/../b", "/*", "/a b", "/{x}", "@a",
        ] {
            assert!(good_path(p).is_err(), "{p}");
        }
        for p in ["unix//run/php/php-fpm.sock", "127.0.0.1:9000", "php:9000"] {
            assert_eq!(good_php(p, None), Ok(()), "{p}");
        }
        for p in [
            "",
            "unix/",
            "unix/run",
            "unix//a b",
            "https://a",
            "tunnel/home",
            "php",
        ] {
            assert!(good_php(p, None).is_err(), "{p}");
        }
    }
}
