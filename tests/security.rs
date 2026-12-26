//! Request smuggling and translation attacks that have hit other proxies, replayed against
//! both the fast lane and the full pipeline. The backend records every request line it is
//! handed: a request the client hid inside another must never show up there.

use nginr::server::Server;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

async fn start(global: &str, src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let tmp = tempfile::tempdir().unwrap();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}}}\n{src}",
        tmp.path().display()
    );
    std::mem::forget(tmp);
    let rt = nginr::config::build::load_str(&src, "test")
        .unwrap_or_else(|e| panic!("config: {e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    s
}

async fn raw(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    // an answer that ends with the connection is waited for, however busy the machine is
    let ends = req.windows(17).any(|w| w == b"Connection: close");
    let limit = Duration::from_millis(if ends { 10_000 } else { 700 });
    loop {
        match tokio::time::timeout(limit, s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A backend that parses requests the strict way (Content-Length only, anything after a
/// request is the next request) and records each head it sees.
async fn recorder() -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let need = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        // a chunked body ends at its last chunk
                        let chunked = text[..end]
                            .to_ascii_lowercase()
                            .contains("transfer-encoding: chunked");
                        let need = if chunked {
                            match text[end + 4..].find("0\r\n\r\n") {
                                Some(at) => at + 5,
                                None => usize::MAX / 2,
                            }
                        } else {
                            need
                        };
                        if buf.len() >= end + 4 + need {
                            log.lock().unwrap().push(text[..end].to_string());
                            buf.drain(..end + 4 + need);
                            let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                            if s.write_all(reply.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                    }
                    match s.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    (port, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn hidden_requests_never_reach_the_upstream() {
    let hidden = "GET /hidden HTTP/1.1\r\nHost: x\r\n\r\n";
    let attacks: Vec<(&str, String)> = vec![
        (
            "length and chunked together",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"
            ),
        ),
        (
            "chunked hidden behind a second coding",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, identity\r\nContent-Length: {}\r\n\r\n0\r\n\r\n{hidden}",
                5 + hidden.len()
            ),
        ),
        (
            "misspelled chunked",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\nContent-Length: {}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "two transfer-encoding fields",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"
            ),
        ),
        (
            "two lengths",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: {}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "signed length",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: +{}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "space before the colon",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length : {}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "folded header line",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n Content-Length: {}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "HTTP/1.0 with chunked",
            format!(
                "POST /a HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"
            ),
        ),
        (
            "connection header naming the length",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nConnection: content-length\r\nContent-Length: {}\r\n\r\n{hidden}",
                hidden.len()
            ),
        ),
        (
            "upgrade that the upstream does not accept",
            format!(
                "GET /a HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n{hidden}"
            ),
        ),
        (
            "chunk size with junk",
            format!(
                "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0x0\r\n\r\n{hidden}"
            ),
        ),
        (
            "bare line feeds",
            format!("POST /a HTTP/1.1\nHost: x\nContent-Length: 0\n\n{hidden}"),
        ),
    ];
    for fast in [true, false] {
        let (up, seen) = recorder().await;
        let port = free_port();
        let lane = if fast { "" } else { "\tfast_lane off\n" };
        let _s = start(
            lane,
            &format!(":{port} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        for (name, attack) in &attacks {
            seen.lock().unwrap().clear();
            let answer = raw(port, attack.as_bytes()).await;
            let heads = seen.lock().unwrap().clone();
            // The request after the first one is either a real second request, which the
            // proxy forwards as its own request with its own forwarding headers, or it
            // was refused. What must never happen: the upstream finding it inside a body.
            for h in &heads {
                if h.starts_with("GET /hidden") {
                    assert!(
                        h.to_ascii_lowercase().contains("x-forwarded-for:"),
                        "{name} (fast lane {fast}): the upstream parsed a hidden request\n{h}\n--\n{answer}"
                    );
                }
            }
            // and the proxy and the upstream agree on how many requests there were
            let answers = answer.matches("HTTP/1.1 ").count();
            assert!(
                heads.len() <= answers.max(1),
                "{name} (fast lane {fast}): {} upstream requests, {answers} answers\n{heads:#?}\n--\n{answer}",
                heads.len()
            );
        }
    }
}

async fn status(port: u16, req: &str) -> u16 {
    raw(port, req.as_bytes())
        .await
        .get(9..12)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

async fn get(port: u16, path: &str) -> u16 {
    get_with(port, path, "").await
}

async fn get_with(port: u16, path: &str, extra: &str) -> u16 {
    status(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: t\r\n{extra}Connection: close\r\n\r\n"),
    )
    .await
}

fn site_files() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (p, text) in [
        ("index.html", "home"),
        ("admin/x.txt", "secret"),
        (".git/config", "g"),
        (".env", "K=1"),
        (".well-known/a.txt", "ok"),
    ] {
        let p = d.path().join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    d
}

/// Every spelling of a protected path is protected.
#[tokio::test(flavor = "multi_thread")]
async fn another_spelling_of_a_path_is_the_same_path() {
    let d = site_files();
    let root = d.path().display();
    let hash = bcrypt::hash("pw", 4).unwrap();
    let (auth, loc, re, strip) = (free_port(), free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{auth} {{\n\troot * {root}\n\tbasic_auth /admin/* {{\n\t\ta {hash}\n\t}}\n\tfile_server\n}}\n\
             :{loc} {{\n\troot * {root}\n\tlocation /admin/ {{\n\t\tdeny all\n\t}}\n\tlocation / {{\n\t\tfile_server\n\t}}\n}}\n\
             :{re} {{\n\troot * {root}\n\t@a path_regexp ^/admin/\n\trespond @a no 403\n\tfile_server\n}}\n\
             :{strip} {{\n\thandle_path /api/* {{\n\t\trespond {{path}}\n\t}}\n}}\n"
        ),
    )
    .await;
    for p in [
        "/admin/x.txt",
        "/%61dmin/x.txt",
        "//admin/x.txt",
        "/./admin/x.txt",
        "/admin%2fx.txt",
        "/a/../admin/x.txt",
        "/a/%2e%2e/admin/x.txt",
        "/ADMIN/x.txt",
    ] {
        assert_eq!(get(auth, p).await, 401, "basic_auth {p}");
        // nginx locations are case sensitive
        if p != "/ADMIN/x.txt" {
            assert_eq!(get(loc, p).await, 403, "location {p}");
            assert_eq!(get(re, p).await, 403, "path_regexp {p}");
        }
    }
    // Tomcat reads `..;` as `..`, others as a name: no rule could be right for both
    for p in [
        "/x/..;/admin/x.txt",
        "/x/..;a=b/admin/x.txt",
        "/x/%2e%2e%3b/admin/x.txt",
    ] {
        assert_eq!(get(auth, p).await, 400, "{p}");
        assert_eq!(get(loc, p).await, 400, "{p}");
    }
    assert_eq!(get(strip, "/api/a;v=1/..b;c").await, 200);
    let (up, seen) = recorder().await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    assert_eq!(get(p, "/x/..;/admin").await, 400);
    assert_eq!(get(p, "/x/a;b/admin?..;/").await, 200);
    assert!(!seen.lock().unwrap().join("\n").contains("/x/..;"));
    assert_eq!(get(auth, "/index.html").await, 200);
    assert_eq!(get(loc, "/index.html").await, 200);
    let r = raw(
        strip,
        b"GET /%61pi/a%20b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.ends_with("/a%20b"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn access_rules_keep_their_order() {
    let (a, b, c, d) = (free_port(), free_port(), free_port(), free_port());
    let list = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(list.path(), "# bad\n10.0.0.0/8 ; x\n127.0.0.0/8\n").unwrap();
    let _s = start(
        "",
        &format!(
            ":{a} {{\n\tdeny 127.0.0.1\n\tallow all\n\trespond in\n}}\n\
             :{b} {{\n\tallow 127.0.0.1\n\thandle /private/* {{\n\t\tdeny all\n\t\trespond in\n\t}}\n\trespond in\n}}\n\
             :{c} {{\n\tdeny file {}\n\trespond in\n}}\n\
             :{d} {{\n\tallow 127.0.0.1\n\tdeny all\n\trespond in\n}}\n",
            list.path().display()
        ),
    )
    .await;
    assert_eq!(get(a, "/").await, 403);
    assert_eq!(get(b, "/").await, 200);
    assert_eq!(get(b, "/private/x").await, 403);
    assert_eq!(get(c, "/").await, 403);
    assert_eq!(get(d, "/").await, 200);
}

/// `allow` for a path keeps everyone else out of it, whatever else the block denies.
#[tokio::test(flavor = "multi_thread")]
async fn an_allow_for_a_path_stays_closed() {
    let (a, b, c, d) = (free_port(), free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{a} {{\n\tallow /admin/* 10.0.0.0/8\n\tdeny 203.0.113.7\n\trespond in\n}}\n\
             :{b} {{\n\t@adm path /admin/*\n\tdeny /x/* all\n\tallow @adm 10.0.0.0/8\n\trespond in\n}}\n\
             :{c} {{\n\tallow /admin/* 127.0.0.1\n\tdeny 203.0.113.7\n\trespond in\n}}\n\
             :{d} {{\n\tdeny /admin/* 203.0.113.7\n\tallow /admin/* 10.0.0.0/8\n\tallow 10.0.0.0/8\n\trespond in\n}}\n"
        ),
    )
    .await;
    for p in [a, b] {
        assert_eq!(get(p, "/admin/x").await, 403);
        assert_eq!(get(p, "/").await, 200);
    }
    assert_eq!(get(b, "/x/y").await, 403);
    assert_eq!(get(c, "/admin/x").await, 200);
    // a `deny` for the same place, and one next to an `allow` for all: the rest gets in
    assert_eq!(get(d, "/admin/x").await, 200);
    assert_eq!(get(d, "/").await, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn dotfiles_are_not_served() {
    let d = site_files();
    let (p, open) = (free_port(), free_port());
    let root = d.path().display();
    let _s = start(
        "",
        &format!(
            ":{p} {{\n\troot * {root}\n\tfile_server\n}}\n:{open} {{\n\troot * {root}\n\tfile_server {{\n\t\tdotfiles\n\t}}\n}}\n"
        ),
    )
    .await;
    for f in ["/.git/config", "/.env", "/%2eenv", "/admin/../.env"] {
        assert_eq!(get(p, f).await, 404, "{f}");
    }
    assert_eq!(get(p, "/.well-known/a.txt").await, 200);
    assert_eq!(get(open, "/.env").await, 200);
}

/// A client that hangs up in the middle of a request leaves nothing behind: not a cache
/// key that can never be filled again, not a place in `max_conns`.
#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_request_leaves_nothing_behind() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 {
                        return;
                    }
                    if String::from_utf8_lossy(&b[..n]).contains("/slow") {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                    let r = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok";
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (cache, full, fast) = (free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{cache} {{\n\tcache\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{full} {{\n\treverse_proxy localhost:{up} max_conns=2 {{\n\t\theader_up X-A b\n\t}}\n}}\n\
             :{fast} {{\n\treverse_proxy http://127.0.0.1:{up} max_conns=20\n}}\n"
        ),
    )
    .await;
    for port in [cache, full, fast] {
        for _ in 0..3 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(900)).await;
    let ask = async |port: u16| {
        raw(
            port,
            b"GET /slow HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await
    };
    assert_eq!(get(full, "/x").await, 200);
    assert_eq!(get(fast, "/x").await, 200);
    ask(cache).await;
    assert!(ask(cache).await.contains("X-Cache: HIT"));
    let open = || -> usize {
        nginr::proxy::upstream::status_all()
            .iter()
            .filter(|u| u.address.ends_with(&format!(":{up}")))
            .map(|u| u.num_requests)
            .sum()
    };
    for _ in 0..100 {
        if open() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(open(), 0);
}

/// The port in Host reaches the upstream, so it has to be part of the cache key.
#[tokio::test(flavor = "multi_thread")]
async fn cache_is_not_poisoned_by_the_host_port() {
    let (up, _) = recorder().await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let ask = async |host: &str| {
        raw(
            p,
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
    };
    assert!(ask("a.test:666").await.contains("X-Cache: MISS"));
    assert!(ask("a.test").await.contains("X-Cache: MISS"));
    assert!(ask("a.test").await.contains("X-Cache: HIT"));
}

/// Behind a trusted proxy each client has its own limits, and a client can not pick one.
#[tokio::test(flavor = "multi_thread")]
async fn limits_follow_the_real_client() {
    let (p, q) = (free_port(), free_port());
    let site =
        |p| format!(":{p} {{\n\trate_limit 2r/h\n\tdeny 7.7.7.7\n\trespond {{client_ip}}\n}}\n");
    let _s = start("\ttrusted_proxies 127.0.0.1\n", &site(p)).await;
    let _t = start("", &site(q)).await;
    let ask =
        async |port, ip: &str| get_with(port, "/", &format!("X-Forwarded-For: {ip}\r\n")).await;
    for i in 1..6 {
        assert_eq!(ask(p, &format!("6.6.6.6, 9.9.9.{i}")).await, 200);
    }
    assert_eq!(ask(p, "9.9.9.1").await, 200);
    assert_eq!(ask(p, "1.1.1.1, 9.9.9.1").await, 429);
    assert_eq!(ask(p, "7.7.7.7").await, 403);
    // nobody is trusted here: the header changes nothing
    assert_eq!(ask(q, "7.7.7.7").await, 200);
    assert_eq!(ask(q, "8.8.8.8").await, 200);
    assert_eq!(ask(q, "8.8.8.9").await, 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn password_guessing_is_limited_and_banned() {
    let hash = bcrypt::hash("pw", 4).unwrap();
    let (p, q) = (free_port(), free_port());
    let auth = format!("\tbasic_auth {{\n\t\ta {hash}\n\t}}\n\trespond in\n");
    // two clients, so the shared ban table does not reach the other tests
    let _s = start(
        "\ttrusted_proxies 127.0.0.1\n",
        &format!(":{p} {{\n{auth}\trate_limit 3r/h\n}}\n:{q} {{\n\tban 3 in 1m for 1s\n{auth}}}\n"),
    )
    .await;
    let bad = "Authorization: Basic YTp4\r\n";
    let good = "Authorization: Basic YTpwdw==\r\n";
    for want in [401, 401, 401, 429] {
        assert_eq!(get_with(p, "/", bad).await, want);
    }
    let from = |ip: &str, auth: &str| format!("X-Forwarded-For: {ip}\r\n{auth}");
    for want in [401, 401, 401, 403] {
        assert_eq!(get_with(q, "/", &from("5.5.5.5", bad)).await, want);
    }
    // the right password does not help during a ban, and others are not affected
    assert_eq!(get_with(q, "/", &from("5.5.5.5", good)).await, 403);
    assert_eq!(get_with(q, "/", &from("5.5.5.6", good)).await, 200);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(get_with(q, "/", &from("5.5.5.5", good)).await, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn waf_stops_attacks_before_the_upstream() {
    let (up, seen) = recorder().await;
    let d = site_files();
    let (fast, full, files, detect) = (free_port(), free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{fast} {{\n\twaf {{\n\t\tmax_body 4KB\n\t\tblock_bots ai\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{full} {{\n\twaf {{\n\t\tmax_body 4KB\n\t\tblock_bots ai\n\t}}\n\treverse_proxy 127.0.0.1:{up} {{\n\t\theader_up X-A b\n\t}}\n}}\n\
             :{files} {{\n\twaf\n\troot * {}\n\tfile_server\n}}\n\
             :{detect} {{\n\twaf detect\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
            d.path().display()
        ),
    )
    .await;
    let post = |ct: &str, extra: &str, b: &str| {
        format!(
            "POST /ok HTTP/1.1\r\nHost: t\r\nContent-Type: {ct}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    };
    let form = "application/x-www-form-urlencoded";
    for port in [fast, full] {
        assert_eq!(get(port, "/ok?q=hello+world").await, 200);
        for bad in [
            "/bad?id=1'+or+'1'='1",
            "/bad?q=%3Cscript%3E",
            "/bad/..%2f..%2fetc/passwd",
            "/.git/config",
        ] {
            assert_eq!(get(port, bad).await, 403, "{bad}");
        }
        assert_eq!(
            get_with(port, "/bad", "User-Agent: sqlmap/1\r\n").await,
            403
        );
        assert_eq!(
            get_with(port, "/bad", "User-Agent: GPTBot/1\r\n").await,
            403
        );
        assert_eq!(
            get_with(port, "/bad", "Cookie: a=1' or '1'='1\r\n").await,
            403
        );
        assert_eq!(
            get_with(port, "/bad", "X-A: ${jndi:ldap://x/y}\r\n").await,
            403
        );
        assert_eq!(status(port, &post(form, "", "a=b&c=d")).await, 200);
        assert_eq!(status(port, &post(form, "", "a=%3Cscript%3E")).await, 403);
        // longer than what is inspected: refused, not waved through
        let long = format!("a={}&b=%3Cscript%3E", "x".repeat(8000));
        assert_eq!(status(port, &post(form, "", &long)).await, 413);
        // an encoding that can not be undone
        let e = post(form, "Content-Encoding: secret\r\n", "a=b");
        assert_eq!(status(port, &e).await, 413);
    }
    assert_eq!(get(files, "/index.html").await, 200);
    assert_eq!(get(files, "/index.html?q=%3Cscript%3E").await, 403);
    assert_eq!(get(detect, "/seen?q=%3Cscript%3E").await, 200);
    let seen = seen.lock().unwrap().join("\n");
    assert!(!seen.contains("/bad"), "{seen}");
    assert!(seen.contains("/seen"));
}

/// Attacks behind a long first part, and uploads that have to arrive unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn waf_reads_uploads_to_the_end() {
    let (up, seen) = recorder().await;
    let (block, detect) = (free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{block} {{\n\twaf {{\n\t\tmax_body 4KB\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{detect} {{\n\twaf detect {{\n\t\tmax_body 4KB\n\t\tblock_bots ai\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
    )
    .await;
    let part = |head: &str, v: &str| {
        format!("--X\r\nContent-Disposition: form-data; {head}\r\n\r\n{v}\r\n")
    };
    let post = |b: &str| {
        format!(
            "POST /up HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    };
    let photo = part("name=f; filename=a.jpg", &"p".repeat(200_000));
    let good = format!("{photo}{}--X--\r\n", part("name=t", "hello"));
    let xss = format!(
        "{photo}{}--X--\r\n",
        part("name=t", "<script>alert(1)</script>")
    );
    let php = format!("{photo}{}--X--\r\n", part("name=g; filename=a.php", "x"));
    let long = format!("{}--X--\r\n", part("name=t", &"x".repeat(9000)));
    assert_eq!(status(block, &post(&good)).await, 200);
    for bad in [&xss, &php, &long] {
        // found while the upload was passing, it is cut off with a 400
        assert!([400, 403, 413].contains(&status(block, &post(bad)).await));
        assert_eq!(status(detect, &post(bad)).await, 200);
    }
    assert_eq!(
        get_with(detect, "/bot", "User-Agent: GPTBot/1\r\n").await,
        200
    );
    assert!(seen.lock().unwrap().join("\n").contains("/bot"));
}

#[tokio::test(flavor = "multi_thread")]
async fn decoded_paths_and_rule_positions() {
    let d = site_files();
    let (suffix, route, prefix, files) = (free_port(), free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{suffix} {{\n\t@s path *.x\n\trespond @s no 418\n\trespond yes\n}}\n\
             :{route} {{\n\troute {{\n\t\tdeny /blocked all\n\t\trewrite /public /admin\n\t\tdeny /admin all\n\t\trespond secret\n\t}}\n}}\n\
             :{prefix} {{\n\thandle_path /caf\u{e9}/* {{\n\t\trespond {{path}}\n\t}}\n}}\n\
             :{files} {{\n\tban 2 in 1m for 1h {{\n\t\tstatus 200\n\t}}\n\troot * {}\n\tfile_server\n}}\n",
            d.path().display()
        ),
    )
    .await;
    // the suffix starts inside a character
    assert_eq!(get(suffix, "/%C3%A9a").await, 200);
    assert_eq!(get(suffix, "/%C3%A9.X").await, 418);
    for (path, want) in [
        ("/blocked", 403),
        ("/admin", 403),
        ("/public", 403),
        ("/x", 200),
    ] {
        assert_eq!(get(route, path).await, want, "{path}");
    }
    let r = raw(
        prefix,
        b"GET /caf%C3%A9/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.ends_with("\r\n\r\n/x"), "{r}");
    let codes = [
        get(files, "/index.html").await,
        get(files, "/index.html").await,
        get(files, "/index.html").await,
    ];
    assert_eq!(codes, [200, 200, 403]);
}

/// A limit per user must not see the user as empty, wherever it is written.
#[tokio::test(flavor = "multi_thread")]
async fn user_limits_run_after_login() {
    let p = free_port();
    let hash = bcrypt::hash("pw", 4).unwrap();
    let _s = start(
        "",
        &format!(
            ":{p} {{\n\trate_limit 1/m {{\n\t\tkey {{user}}\n\t}}\n\tbasic_auth {{\n\t\tann {hash}\n\t\tbob {hash}\n\t}}\n\trespond ok\n}}\n"
        ),
    )
    .await;
    for _ in 0..3 {
        assert_eq!(get(p, "/").await, 401);
    }
    // ann:pw and bob:pw
    for user in ["YW5uOnB3", "Ym9iOnB3"] {
        let h = format!("Authorization: Basic {user}\r\n");
        assert_eq!(get_with(p, "/", &h).await, 200);
        assert_eq!(get_with(p, "/", &h).await, 429);
    }
}

/// The body of an answer.
async fn text(port: u16, path: &str, extra: &str) -> (u16, String) {
    let r = raw(
        port,
        format!("GET {path} HTTP/1.1\r\nHost: t\r\n{extra}Connection: close\r\n\r\n").as_bytes(),
    )
    .await;
    let code = r.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = r.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (code, body.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn host_names_stay_names() {
    let d = tempfile::tempdir().unwrap();
    for (p, t) in [("sites/a.test/x.txt", "a"), ("private/x.txt", "secret")] {
        let p = d.path().join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, t).unwrap();
    }
    for global in ["", "\tfast_lane off\n"] {
        let (p, h) = (free_port(), free_port());
        let _s = start(
            global,
            &format!(
                ":{p} {{\n\troot * {0}/sites/{{host}}\n\tfile_server\n}}\n\
                 :{h} {{\n\troot * {0}/sites/{{header.X-Site}}\n\tfile_server\n}}\n",
                d.path().display()
            ),
        )
        .await;
        let ask = |host: &str| {
            format!("GET /x.txt HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
        };
        assert_eq!(status(p, &ask("a.test")).await, 200);
        assert_eq!(status(p, &ask("A.test.:80")).await, 200);
        for bad in [
            "../private",
            "..",
            "a.test/../../private",
            ".",
            "a..test",
            "a\\b",
        ] {
            assert_eq!(status(p, &ask(bad)).await, 400, "{bad}");
        }
        assert_eq!(get_with(h, "/x.txt", "X-Site: a.test\r\n").await, 200);
        assert_eq!(get_with(h, "/x.txt", "X-Site: ../private\r\n").await, 404);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_hold_for_other_names_of_a_file() {
    let d = tempfile::tempdir().unwrap();
    for n in ["secret.html", "dump.sql", "dir/k.txt", "err.html"] {
        let p = d.path().join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "0123456789").unwrap();
    }
    let root = d.path().display();
    for global in ["", "\tfast_lane off\n"] {
        let (plain, rules, tries, hide, errs) = (
            free_port(),
            free_port(),
            free_port(),
            free_port(),
            free_port(),
        );
        let _s = start(
            global,
            &format!(
                ":{plain} {{\n\troot * {root}\n\tfile_server\n}}\n\
                 :{rules} {{\n\troot * {root}\n\t@sql path *.sql\n\trespond @sql no 403\n\tfile_server\n}}\n\
                 :{tries} {{\n\troot * {root}\n\tdeny /secret.html all\n\ttry_files {{path}} {{path}}.html\n\tfile_server\n}}\n\
                 :{hide} {{\n\troot * {root}\n\tfile_server {{\n\t\thide dir\n\t\tbrowse\n\t}}\n}}\n\
                 :{errs} {{\n\troot * {root}\n\t@login path /login\n\terror @login 401\n\thandle_errors 404 {{\n\t\trewrite * /err.html\n\t\tfile_server\n\t}}\n\tfile_server\n}}\n"
            ),
        )
        .await;
        assert_eq!(get(plain, "/dump.sql").await, 200);
        for p in ["/dump.sql/", "/dump.sql/."] {
            assert_eq!(get(plain, p).await, 404, "{p}");
            assert!([403, 404].contains(&get(rules, p).await), "{p}");
        }
        assert_eq!(get(tries, "/err").await, 200);
        assert_eq!(get(tries, "/secret.html").await, 403);
        assert_eq!(get(tries, "/secret").await, 403);
        assert_eq!(get(hide, "/dir/k.txt").await, 404);
        let (code, list) = text(hide, "/", "").await;
        assert!(code == 200 && list.contains("err.html") && !list.contains("dir"));
        // an error page for 404 only, whole, with the status of the error
        assert_eq!(
            text(errs, "/none", "Range: bytes=0-3\r\nIf-None-Match: *\r\n").await,
            (404, "0123456789".into())
        );
        assert_eq!(text(errs, "/login", "").await, (401, String::new()));
    }
    let bad = "{\n\tadmin off\n}\n:1 {\n\thandle /a* {\n\t\thandle_errors {\n\t\t\trespond x\n\t\t}\n\t}\n}\n";
    assert!(nginr::config::build::load_str(bad, "t").is_err());
}

/// A backend that answers with the given fields and says which cookie it saw.
async fn cookie_echo(fields: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let who = head
                    .lines()
                    .find_map(|l| l.strip_prefix("cookie: ").or(l.strip_prefix("x-user: ")))
                    .unwrap_or("nobody");
                let r = format!(
                    "HTTP/1.1 200 OK\r\n{fields}Content-Length: {}\r\nConnection: close\r\n\r\n{who}",
                    who.len()
                );
                let _ = s.write_all(r.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cache_keeps_nothing_private() {
    for fields in [
        "Cache-Control: max-age=60\r\nCache-Control: private\r\n",
        "Cache-Control: max-age=60\r\nVary: Accept-Encoding\r\nVary: Cookie\r\n",
        "Cache-Control: private=\"x\",max-age=60\r\n",
    ] {
        let up = cookie_echo(fields).await;
        let p = free_port();
        let _s = start(
            "",
            &format!(":{p} {{\n\tcache {{\n\t\tttl 5m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        assert_eq!(text(p, "/", "Cookie: alice\r\n").await.1, "alice");
        assert_eq!(text(p, "/", "").await.1, "nobody", "{fields}");
    }
    let up = cookie_echo("").await;
    let (inner, user, open) = (free_port(), free_port(), free_port());
    let hash = bcrypt::hash("pw", 4).unwrap();
    let _s = start(
        "\ttrusted_proxies 127.0.0.1/32\n",
        &format!(
            ":{inner} {{\n\tcache {{\n\t\tttl 5m\n\t}}\n\thandle {{\n\t\tallow 10.0.0.0/8\n\t\tdeny all\n\t\treverse_proxy 127.0.0.1:{up}\n\t}}\n}}\n\
             :{user} {{\n\tbasic_auth {{\n\t\tann {hash}\n\t\tbob {hash}\n\t}}\n\trequest_header -Authorization\n\trequest_header X-User {{user}}\n\tcache {{\n\t\tttl 5m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{open} {{\n\tcache {{\n\t\tttl 5m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
    )
    .await;
    assert_eq!(
        get_with(inner, "/", "X-Forwarded-For: 10.1.1.1\r\n").await,
        200
    );
    assert_eq!(
        get_with(inner, "/", "X-Forwarded-For: 8.8.8.8\r\n").await,
        403
    );
    for (cred, name) in [("YW5uOnB3", "ann"), ("Ym9iOnB3", "bob")] {
        let h = format!("Authorization: Basic {cred}\r\n");
        assert_eq!(text(user, "/", &h).await.1, name);
    }
    // a visitor with a cookie may be logged in, so that page is not for the next one
    assert_eq!(text(open, "/", "Cookie: first\r\n").await.1, "first");
    assert_eq!(text(open, "/", "").await.1, "nobody");
    // what everyone gets is still cached, and visitors with a cookie get it too
    assert_eq!(text(open, "/", "Cookie: second\r\n").await.1, "nobody");

    // the app says that it is for all, or the key tells visitors apart
    let up = cookie_echo("Cache-Control: max-age=60\r\n").await;
    let plain = cookie_echo("").await;
    let (said, keyed) = (free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{said} {{\n\tcache\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{keyed} {{\n\tcache {{\n\t\tttl 5m\n\t\tkey {{uri}}{{cookie.id}}\n\t}}\n\treverse_proxy 127.0.0.1:{plain}\n}}\n"
        ),
    )
    .await;
    assert_eq!(text(said, "/", "Cookie: first\r\n").await.1, "first");
    assert_eq!(text(said, "/", "").await.1, "first");
    for (cookie, want) in [
        ("id=1; n=1", "id=1; n=1"),
        ("id=1; n=2", "id=1; n=1"),
        ("id=2", "id=2"),
    ] {
        assert_eq!(
            text(keyed, "/", &format!("Cookie: {cookie}\r\n")).await.1,
            want
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn placeholders_carry_no_syntax() {
    let (up, seen) = recorder().await;
    let (p, q) = (free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{p} {{\n\t@u path_regexp u ^/u/([^/]+)\n\trequest_header X-From {{header.X-In}}\n\trewrite @u /i?u={{re.u.1}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{q} {{\n\trespond \"{{query.m}} there\"\n}}\n"
        ),
    )
    .await;
    get_with(p, "/%75/a%26admin=1", "X-In: here\r\n").await;
    let log = seen.lock().unwrap().join("\n").to_lowercase();
    assert!(log.contains("get /i?u=a%26admin%3d1 "), "{log}");
    assert!(log.contains("x-from: here"), "{log}");
    let r = raw(
        q,
        b"GET /?m=%3Cscript%3E HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.to_lowercase().contains("content-type: text/plain"), "{r}");
}

/// A backend for the ways an upstream and a client can get out of step. It keeps its
/// connections open and answers by path.
async fn moody() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let mut b = [0u8; 4096];
                        match s.read(&mut b).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                    buf.drain(..end);
                    if head.contains(" /never ") {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    if head.contains(" /tunnel ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
                            .await;
                        let mut b = [0u8; 64];
                        while let Ok(n) = s.read(&mut b).await
                            && n > 0
                        {
                            let _ = s.write_all(&b[..n]).await;
                        }
                        return;
                    }
                    if head.contains(" /continue ") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.parse().ok())
                            .unwrap();
                        let _ = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                        while buf.len() < len {
                            let mut b = [0u8; 4096];
                            match s.read(&mut b).await {
                                Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                                _ => return,
                            }
                        }
                        buf.clear();
                    }
                    // the head it saw, so tests can look at what arrived
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}",
                        head.len()
                    );
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_frees_its_place() {
    let up = moody().await;
    for opts in ["", " {\n\t\theader_up X-A b\n\t}"] {
        let p = free_port();
        let _s = start(
            "",
            &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up} max_conns=2{opts}\n}}\n"),
        )
        .await;
        for _ in 0..2 {
            let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
            c.write_all(b"GET /never HTTP/1.1\r\nHost: t\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(get(p, "/ok").await, 200, "{opts}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unfinished_body_holds_up_nobody_else() {
    let up = moody().await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up} {{\n\t\theader_up X-A b\n\t}}\n}}\n"),
    )
    .await;
    let mut open = Vec::new();
    for _ in 0..24 {
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        c.write_all(
            b"POST /early HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n",
        )
        .await
        .unwrap();
        open.push(c);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..24 {
        let r = tokio::time::timeout(Duration::from_secs(3), get(p, "/ok")).await;
        assert_eq!(r.expect("held up"), 200);
    }
    // a body that is not one is the client's fault, not the upstream's
    let bad = "POST /a HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\n";
    assert_eq!(status(p, bad).await, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn interim_answers_do_not_stop_an_upload() {
    let up = moody().await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(b"POST /continue HTTP/1.1\r\nHost: t\r\nContent-Length: 200000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        c.write_all(&[b'x'; 10_000]).await.unwrap();
    }
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
        .await
        .expect("an answer")
        .unwrap();
    assert!(String::from_utf8_lossy(&out).contains("HTTP/1.1 200 OK"));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_config_sets_reaches_the_upstream() {
    let up = moody().await;
    let p = free_port();
    let _s = start(
        "\ttrusted_proxies 127.0.0.1/32\n",
        &format!(":{p} {{\n\trequest_header X-Level low\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let ask = |fields: &str| format!("GET /x HTTP/1.1\r\nHost: t\r\n{fields}\r\n");
    let r = raw(
        p,
        ask("Connection: close, X-Level\r\nX-Level: high\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-For: 203.0.113.9\r\n").as_bytes(),
    )
    .await;
    assert!(r.contains("x-level: low"), "{r}");
    assert!(
        r.contains("x-forwarded-for: 6.6.6.6, 203.0.113.9, 127.0.0.1"),
        "{r}"
    );
    // HTTP/2 inside a tunnel would pass every rule unseen
    let r = raw(
        p,
        ask("Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n")
            .as_bytes(),
    )
    .await;
    assert!(
        r.contains("200 OK") && !r.contains("upgrade") && !r.contains("http2-settings"),
        "{r}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_lets_tunnels_finish() {
    let up = moody().await;
    let p = free_port();
    let s = start(
        "\tgrace_period 5s\n",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(
        b"GET /tunnel HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let mut b = [0u8; 512];
    let n = c.read(&mut b).await.unwrap();
    assert!(b[..n].starts_with(b"HTTP/1.1 101"));
    s.trigger_shutdown();
    let stop = tokio::spawn({
        let s = s.clone();
        async move { s.wait_shutdown().await }
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!stop.is_finished());
    c.write_all(b"still here").await.unwrap();
    let n = c.read(&mut b).await.unwrap();
    assert_eq!(&b[..n], b"still here");
    drop(c);
    tokio::time::timeout(Duration::from_secs(3), stop)
        .await
        .expect("stops once the tunnel is closed")
        .unwrap();
}

#[test]
fn a_cut_off_config_is_refused() {
    for bad in ["garbage {{{", ":80 {\n\trespond x\n", "{\n\tadmin off\n"] {
        assert!(nginr::config::build::load_str(bad, "t").is_err(), "{bad}");
    }
}
