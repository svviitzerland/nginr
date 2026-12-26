//! One path of an app, and the rules that come of it.

use super::options::{Common, Notes, refs};
use super::{Rule, Share, Stream, Tls, block, check_path, hurry, nobody, node, set, steady, weigh};
use crate::config::parser::Node;

/// How requests are shared with a second version of an app.
pub(crate) struct Canary {
    weight: u32,
    of: u32,
    header: Option<(String, Option<String>, bool)>,
    cookie: Option<String>,
}

impl Canary {
    pub fn of(n: &Notes) -> Result<Canary, String> {
        let header = match n.plain("canary-by-header")? {
            None => None,
            Some(h) => {
                let exact = n.plain("canary-by-header-value")?.map(str::to_string);
                let like = n.get("canary-by-header-pattern").map(str::to_string);
                let regex = exact.is_none() && like.is_some();
                Some((h.to_string(), exact.or(like), regex))
            }
        };
        let of = n.number("canary-weight-total")?.unwrap_or(100).max(1);
        Ok(Canary {
            weight: n.number("canary-weight")?.unwrap_or(0).min(of),
            of,
            header,
            cookie: n.plain("canary-by-cookie")?.map(str::to_string),
        })
    }
}

/// The proxy for these pods, or what is said when there are none.
fn proxy(c: &Common, shares: &[Share]) -> Node {
    let (mut ups, weighted) = weigh(shares);
    if ups.is_empty() {
        ups = c.spare.clone();
    }
    if ups.is_empty() {
        return nobody();
    }
    let mut opts = c.proxy.clone();
    if !c.watch {
        opts.push(steady());
    }
    if weighted && !opts.iter().any(|o| o.name == "lb_policy") {
        opts.push(set("lb_policy", &["round_robin"]));
    }
    let mut transport = c.transport.clone();
    let copies = ups.iter().filter(|u| !u.starts_with("weight=")).count();
    hurry(copies, &mut opts, &mut transport);
    if !transport.is_empty() {
        opts.push(block("transport", &["http"], transport));
    }
    let to: Vec<String> = ups
        .iter()
        .map(|u| match u.starts_with("weight=") {
            true => u.clone(),
            false => format!("{}{u}", c.scheme),
        })
        .collect();
    let mut n = node("reverse_proxy", &refs(&to), None);
    if !opts.is_empty() {
        n.block = Some(opts);
    }
    n
}

pub(crate) struct Way<'a> {
    /// Of what it comes from, for the log.
    pub name: &'a str,
    /// None for all others.
    pub host: Option<String>,
    pub path: &'a str,
    pub exact: bool,
    /// Where the app is.
    pub main: Vec<String>,
    pub second: Option<(&'a Canary, Vec<String>)>,
    pub tls: Tls,
    /// For the same name with or without its www.
    pub www: Tls,
    /// Plain HTTP is sent to HTTPS, and nobody has said which certificate that has.
    pub forced: bool,
}

impl Way<'_> {
    pub fn rules(self, cm: &Common) -> Result<Vec<Rule>, String> {
        let (host, p) = (&self.host, self.path);
        let regex = cm.regex || cm.rewrite.as_ref().is_some_and(|r| r.contains('$'));
        check_path(p, regex)?;
        let exact = self.exact && !regex;
        let base = match exact || regex {
            true => p,
            false => p.trim_end_matches('/'),
        };
        let below = format!("{base}/*");
        let from_start = format!("(?is)^{}", p.trim_start_matches('^'));
        let conds = if regex {
            regex::Regex::new(&from_start).map_err(|e| format!("the path '{p}': {e}"))?;
            match p {
                "/" => vec![],
                _ => vec![set("path_regexp", &[&from_start])],
            }
        } else {
            match (exact, base) {
                (true, b) => vec![set("path_case", &[b])],
                (_, "") => vec![],
                (_, b) => vec![set("path_case", &[b, &below])],
            }
        };

        // from here on what the app sees
        let mut inner = cm.before.clone();
        if (self.tls == Tls::None || self.forced) && cm.force {
            // something in front of nginr does the TLS
            inner.insert(0, block("@plain", &[], vec![set("protocol", &["http"])]));
            inner.insert(1, set("redir", &["@plain", "https://{host}{uri}", "308"]));
        }
        if let Some(to) = &cm.rewrite {
            let whole = format!("{from_start}.*$");
            match regex {
                true => inner.push(set("uri", &["path_regexp", &whole, &groups(to)])),
                false => inner.push(set("rewrite", &["*", to])),
            }
        } else if cm.strip && !base.is_empty() && !regex {
            inner.push(set("uri", &["strip_prefix", base]));
        }

        let end = |shares: &[Share]| cm.instead.clone().unwrap_or_else(|| proxy(cm, shares));
        let rule = |extra: Vec<Node>, last: Node, rank: usize| Rule {
            name: self.name.to_string(),
            host: host.clone(),
            port: None,
            // `/a/` takes `/a` too, and an exact `/a` counts more
            len: base.len().max(1),
            exact,
            rank,
            born: String::new(),
            owner: None,
            conds: conds.iter().cloned().chain(extra).collect(),
            nodes: inner.iter().cloned().chain([last]).collect(),
            imports: cm.imports.clone(),
            tls: self.tls.clone(),
            http_too: cm.http_too || self.forced,
            client_ca: cm.client_ca.clone(),
        };

        let mut new = Vec::new();
        if cm.instead.is_some() {
            new.push(rule(vec![], end(&[]), 0));
        } else {
            let main = self.main;
            let mut shares = vec![(1, main.clone())];
            if let Some((k, ups)) = self.second {
                let is = |n: Node, ups: &Vec<String>, rank| {
                    rule(vec![n], end(&[(1, ups.clone())]), rank)
                };
                // what a request says about itself counts more than chance
                match &k.header {
                    Some((h, None, _)) => {
                        new.push(is(set("header", &[h, "always"]), &ups, 4));
                        new.push(is(set("header", &[h, "never"]), &main, 3));
                    }
                    Some((h, Some(v), false)) => new.push(is(set("header", &[h, v]), &ups, 4)),
                    Some((h, Some(v), true)) => {
                        regex::Regex::new(v).map_err(|e| format!("canary: {e}"))?;
                        new.push(is(set("header_regexp", &[h, v]), &ups, 4));
                    }
                    None => {}
                }
                if let Some(name) = &k.cookie {
                    let name = regex::escape(name);
                    let like = |v: &str| {
                        let re = format!(r"(?:^|;\s*){name}={v}(?:;|$)");
                        set("header_regexp", &["Cookie", &re])
                    };
                    new.push(is(like("always"), &ups, 2));
                    new.push(is(like("never"), &main, 1));
                }
                shares = vec![(k.of - k.weight, main), (k.weight, ups)];
            }
            new.push(rule(vec![], end(&shares), 0));
        }
        if cm.www
            && let Some(h) = host
            && !h.starts_with("*.")
        {
            let other = match h.strip_prefix("www.") {
                Some(bare) => bare.to_string(),
                None => format!("www.{h}"),
            };
            let to = format!("{{scheme}}://{h}{{uri}}");
            let mut r = rule(vec![], set("redir", &[&to, "308"]), 0);
            // an app that has this name itself comes first
            (r.tls, r.conds, r.len) = (self.www.clone(), vec![], 0);
            r.nodes = r.nodes.split_off(r.nodes.len() - 1);
            r.host = Some(other);
            new.push(r);
        }
        Ok(new)
    }
}

/// TLS for a name goes to the app unread, and plain HTTP is sent to it. `port` is the one for
/// HTTPS.
pub(crate) fn through(name: &str, host: String, ups: &[String], port: u16) -> (Stream, Rule) {
    let stream = Stream {
        name: name.to_string(),
        address: format!("tcp/:{port}"),
        sni: Some(host.clone()),
        nodes: vec![match ups.is_empty() {
            true => set("close", &[]),
            false => node("proxy", &refs(ups), Some(vec![steady()])),
        }],
    };
    let rule = Rule {
        name: name.to_string(),
        host: Some(host),
        port: None,
        len: 1,
        exact: false,
        rank: 0,
        born: String::new(),
        owner: None,
        conds: vec![],
        nodes: vec![set("redir", &["https://{host}{uri}", "308"])],
        imports: vec![],
        tls: Tls::None,
        http_too: false,
        client_ca: None,
    };
    (stream, rule)
}

/// `$1x` is the first group and an x, not a group called `1x`.
fn groups(to: &str) -> String {
    let re = regex::Regex::new(r"\$(\d)").expect("a constant");
    re.replace_all(to, "$${$1}").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::options::vars;

    #[test]
    fn values() {
        let is = |s: &str, want: Option<&str>| assert_eq!(vars(s).as_deref(), want, "{s}");
        is(
            "https://$host/x?rd=$escaped_request_uri",
            Some("https://{hostport}/x?rd={orig_uri_escaped}"),
        );
        is("$http_x_user$arg_a", Some("{header.x-user}{query.a}"));
        is("$secret", None);
        is("{env.HOME}", None);
        assert_eq!(groups("/a/$2x$1"), "/a/${2}x${1}");
    }

    #[test]
    fn shares() {
        let ups = |n: usize, l: &str| (0..n).map(|i| format!("{l}{i}")).collect::<Vec<_>>();
        // nine of ten to three pods, one of ten to one
        let (all, weighted) = weigh(&[(90, ups(3, "a")), (10, ups(1, "b"))]);
        assert!(weighted);
        let w: Vec<u64> = all
            .iter()
            .filter_map(|s| s.strip_prefix("weight=")?.parse().ok())
            .collect();
        assert_eq!((w[0] * 3, w.len()), (w[3] * 9, 4), "{all:?}");
        assert_eq!(
            weigh(&[(1, ups(2, "a")), (0, ups(2, "b"))]),
            (ups(2, "a"), false)
        );
        assert_eq!(weigh(&[(1, vec![])]).0.len(), 0);
    }
}
