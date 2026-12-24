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
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("README.md")];
    for e in std::fs::read_dir(root.join("docs/migrate")).unwrap() {
        files.push(e.unwrap().path());
    }
    let mut n = 0;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for b in blocks(&text.replace("{$CF_TOKEN}", "x")) {
            if let Err(e) = nginr::config::build::load_str(&b, "Nginrfile") {
                panic!("{}: {e}\n{b}", f.display());
            }
            n += 1;
        }
    }
    assert!(n >= 14, "only {n} configs found");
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
