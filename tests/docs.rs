//! Every config in the guides has to load. A block marked ```nginr is a whole file.

use std::path::Path;

fn blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for l in text.lines() {
        let t = l.trim_start();
        match &mut cur {
            None if t == "```nginr" => cur = Some((l.len() - t.len(), String::new())),
            Some((_, b)) if t.starts_with("```") => {
                out.push(std::mem::take(b));
                cur = None;
            }
            Some((indent, b)) => {
                *b += l.get(*indent..).unwrap_or("");
                *b += "\n";
            }
            None => {}
        }
    }
    out
}

#[test]
fn configs_in_the_docs_load() {
    nginr::init_crypto();
    for k in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"] {
        // SAFETY: the other tests of this file read no variables.
        unsafe { std::env::set_var(k, "x") };
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("README.md"), root.join("site/llms.txt")];
    for dir in ["docs", "docs/migrate"] {
        let all = std::fs::read_dir(root.join(dir)).unwrap();
        let all = all.map(|e| e.unwrap().path());
        files.extend(all.filter(|p| p.extension().is_some_and(|e| e == "md")));
    }
    let place = regex::Regex::new("<your [a-z]+ key>").unwrap();
    let mut n = 0;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        // the places where somebody puts a key
        let text = place.replace_all(&text, "0123456789abcdef0123456789abcdef");
        for b in blocks(&text.replace("{$CF_TOKEN}", "x")) {
            if let Err(e) = nginr::config::build::load_str(&b, "Nginrfile") {
                panic!("{}: {e}\n{b}", f.display());
            }
            n += 1;
        }
    }
    assert!(n >= 14, "only {n} configs found");
}

/// A link to a file of this repository leads somewhere.
#[test]
fn links_in_the_docs_work() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let link = regex::Regex::new(r#"\]\(([^)\s]+)\)|(?:href|src)="([^"]+)""#).unwrap();
    let mut n = 0;
    for dir in ["", "docs", "docs/migrate"] {
        for e in std::fs::read_dir(root.join(dir)).unwrap() {
            let f = e.unwrap().path();
            if f.extension().is_none_or(|e| e != "md") {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            for c in link.captures_iter(&text) {
                let to = c.get(1).or(c.get(2)).unwrap().as_str();
                if to.contains("://") || to.starts_with("mailto:") {
                    continue;
                }
                let (file, part) = to.split_once('#').unwrap_or((to, ""));
                let target = match file {
                    "" => f.clone(),
                    file => f.parent().unwrap().join(file),
                };
                assert!(target.exists(), "{}: {to}", f.display());
                if !part.is_empty() {
                    let text = std::fs::read_to_string(&target).unwrap();
                    let heads = text.lines().filter(|l| l.starts_with('#'));
                    let mut ids = heads.map(|h| {
                        let h = h.trim_start_matches('#').trim().to_lowercase();
                        let keep = |c: &char| c.is_alphanumeric() || " -_".contains(*c);
                        h.chars().filter(keep).collect::<String>().replace(' ', "-")
                    });
                    assert!(ids.any(|i| i == part), "{}: {to}", f.display());
                }
                n += 1;
            }
        }
    }
    assert!(n >= 30, "only {n} links found");
}

/// Every guide has the format that CONTRIBUTING.md describes.
#[test]
fn guides_have_one_format() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let title = |l: &&str| l.starts_with("## ");
    for (dir, back) in [
        ("docs", "[← All guides](README.md)"),
        ("docs/platforms", "[← All guides](../README.md)"),
        ("docs/migrate", "[← All guides](../README.md)"),
    ] {
        for e in std::fs::read_dir(root.join(dir)).unwrap() {
            let f = e.unwrap().path();
            if f.extension().is_none_or(|e| e != "md") {
                continue;
            }
            let name = f.strip_prefix(root).unwrap().display().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            let mut code = false;
            let mut prose = Vec::new();
            for l in text.lines() {
                if let Some(lang) = l.trim_start().strip_prefix("```") {
                    code = !code;
                    assert!(!code || !lang.is_empty(), "{name}: a block has no language");
                } else if !code {
                    prose.push(l);
                }
            }
            assert!(prose[0].starts_with("# "), "{name}: no title");
            let intro = prose[2].chars().next().unwrap_or('#');
            assert!(!"#|>-<".contains(intro), "{name}: no introduction");
            for (i, l) in prose.iter().enumerate() {
                assert!(!l.trim_start().starts_with("* "), "{name}: {l}");
                let item = l.trim_start().starts_with("- ");
                assert!(!item || !l.ends_with('.'), "{name}: {l}");
                if l.starts_with("|---") || l.starts_with("|:--") {
                    let empty = prose[i - 1].split('|').any(|c| c == " ");
                    assert!(!empty, "{name}: a column has no title");
                }
            }
            let heads: Vec<&str> = prose.iter().copied().filter(title).collect();
            let at = |h: &str| heads.iter().position(|x| *x == h);
            assert!(
                at("## Set it up").is_none_or(|i| i == 0),
                "{name}: set it up"
            );
            assert!(
                at("## Limits").is_none_or(|i| i + 1 == heads.len()),
                "{name}: limits"
            );
            if name == "docs/README.md" {
                continue;
            }
            assert!(text.trim_end().ends_with(back), "{name}: no link back");
            if dir == "docs/migrate" && !name.ends_with("README.md") {
                assert!(at("## Side by side").is_some(), "{name}: side by side");
                assert_eq!(heads.last(), Some(&"## What nginr can not do (yet)"));
            }
        }
    }
}

/// What an AI is told to read is there, on the website or in this repository.
#[test]
fn links_for_ai_work() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("site/llms.txt")).unwrap();
    // these two are made from the docs when the website is published
    let made = ["llms-full.txt", "docs/index.html.md"];
    let link = regex::Regex::new(r"https://[^)\s]+").unwrap();
    let mut n = 0;
    for m in link.find_iter(&text) {
        let (dir, file) = if let Some(f) = m
            .as_str()
            .strip_prefix("https://raw.githubusercontent.com/svviitzerland/nginr/main/")
        {
            (root.to_owned(), f)
        } else if let Some(f) = m
            .as_str()
            .strip_prefix("https://svviitzerland.github.io/nginr/")
        {
            (root.join("site"), f)
        } else {
            continue;
        };
        assert!(made.contains(&file) || dir.join(file).exists(), "{file}");
        n += 1;
    }
    assert!(n >= 15, "only {n} links found");
}

/// The one-liners in the tables, each put into a site of its own.
#[test]
fn one_liners_in_the_tables_load() {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("blocked.txt");
    std::fs::write(&list, "192.0.2.1\n").unwrap();
    let hash = "$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG";
    let site = [
        "encode",
        "root * /srv/www",
        "file_server",
        "file_server browse",
        "try_files {path} /index.html",
        "reverse_proxy /api/* app:80",
        "handle_path /api/* {\nreverse_proxy app:80\n}",
        "reverse_proxy a:80 b:80 {\nlb_policy least_conn\n}",
        "reverse_proxy a:80 max_conns=100 {\nlb_policy uri_hash\nlb_retries 3\n}",
        "reverse_proxy a:80 b:80 {\nlb_policy ip_hash\n}",
        "reverse_proxy a:80 b:80 {\nlb_policy cookie session\n}",
        "reverse_proxy a:80 {\ntransport http {\ndial_timeout 5s\nresponse_header_timeout 60s\n}\n}",
        "redir https://new.com{uri} permanent",
        "redir /old /new permanent",
        "@old path_regexp r ^/old/(.*)$\nrewrite @old /new/{re.r.1}",
        "header X-Frame-Options DENY",
        "header Strict-Transport-Security \"max-age=31536000\"",
        "request_body {\nmax_size 10MB\n}",
        "rate_limit 10r/s burst 20",
        "basic_auth {\nalice HASH\n}",
        "forward_auth auth:4180 {\nuri /auth\n}",
        "forward_auth authelia:9091 {\nuri /api/authz/forward-auth\n}",
        "allow 10.0.0.0/8\ndeny all",
        "deny file LIST",
        "cache {\nttl 10m\n}",
        "php_fastcgi unix//run/php/php-fpm.sock",
        "metrics",
        "status",
        "ban 10 in 1m for 1h",
        "waf",
        "respond 404",
        "uri strip_prefix /api",
        "handle_errors 404 {\nrewrite * /404.html\nfile_server\n}",
        "tls {\ndns cloudflare x\n}",
        "tls {\ndns httpreq https://my-service\n}",
    ];
    let global = [
        "max_connections_per_ip 50",
        "max_connections 20000",
        "trusted_proxies 10.0.0.0/8",
        "proxy_protocol 10.0.0.0/8",
        "acme_dns cloudflare x",
        "crowdsec http://crowdsec:8080 x",
        "servers {\ntimeouts {\nread_header 30s\n}\n}",
    ];
    let sites = site.iter().map(|s| format!("a.com {{\n{s}\n}}\n"));
    let globals = global
        .iter()
        .map(|g| format!("{{\n{g}\n}}\na.com {{\nrespond x\n}}\n"));
    for src in sites.chain(globals) {
        let src = src
            .replace("HASH", hash)
            .replace("LIST", &list.display().to_string());
        if let Err(e) = nginr::config::build::load_str(&src, "Nginrfile") {
            panic!("{e}\n{src}");
        }
    }
}
