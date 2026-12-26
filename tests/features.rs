//! The directives that talk to something else: an auth service, PHP-FPM, CrowdSec, Docker,
//! a balancer, a browser. Each of them is played by a small stand-in here.

use nginr::server::Server;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::{Start, free_port};

async fn start_in(dir: &Path, global: &str, src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}}}\n{src}",
        dir.display()
    );
    let mut tries = 0;
    loop {
        let rt = nginr::config::build::load_str(&src, "test")
            .unwrap_or_else(|e| panic!("config: {e}\n{src}"));
        let s = Server::new(rt, None);
        match s.start().await {
            Ok(()) => return s,
            // a process another test starts right now may hold the port for a moment
            Err(e) if e.contains("in use") && tries < 20 => tries += 1,
            Err(e) => panic!("{e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A server in a process of its own, for what a process has only one of.
struct Child {
    proc: tokio::process::Child,
    _dir: tempfile::TempDir,
}

impl Child {
    fn signal(&self, sig: i32) {
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(self.proc.id().unwrap() as i32, sig) };
    }
}

fn spawn(file: &Path) -> tokio::process::Child {
    let mut c = tokio::process::Command::from(common::nginr());
    c.args(["run", "--config"])
        .arg(file)
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true);
    common::alone(|| c.spawn()).unwrap()
}

async fn up(port: u16) {
    until("the server is up", async || {
        TcpStream::connect(("127.0.0.1", port)).await.is_ok()
    })
    .await
}

async fn process(port: u16, global: &str, src: &str) -> Child {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Nginrfile");
    let head = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}}}\n",
        dir.path().display()
    );
    std::fs::write(&file, head + src).unwrap();
    let proc = spawn(&file);
    up(port).await;
    Child { proc, _dir: dir }
}

async fn start(global: &str, src: &str) -> Arc<Server> {
    let tmp = tempfile::tempdir().unwrap().keep();
    start_in(&tmp, global, src).await
}

async fn raw(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// GET with more header lines, each ending in CRLF.
async fn get(port: u16, path: &str, more: &str) -> String {
    let r = format!("GET {path} HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n{more}\r\n");
    raw(port, r.as_bytes()).await
}

/// A server that answers each request through `f`, which gets the head and the body.
async fn backend(f: impl Fn(&str, &str) -> String + Send + Sync + 'static) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let f = Arc::new(f);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let f = f.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 8192];
                loop {
                    let t = String::from_utf8_lossy(&buf).into_owned();
                    if let Some((head, body)) = t.split_once("\r\n\r\n") {
                        let len = head
                            .to_ascii_lowercase()
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                            .unwrap_or(0);
                        if body.len() >= len {
                            let r = f(head, &body[..len]);
                            buf.drain(..head.len() + 4 + len);
                            if s.write_all(r.as_bytes()).await.is_err() {
                                return;
                            }
                            continue;
                        }
                    }
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
            });
        }
    });
    port
}

fn reply(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

/// Answers with the request line and headers it got.
async fn echo() -> u16 {
    backend(|head, body| reply("200 OK", "", &format!("{head}\n\n{body}"))).await
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never happened: {what}");
}

/// NTLM and Kerberos log a connection in, not a request. A connection somebody logged in
/// on must not serve anybody else.
#[tokio::test(flavor = "multi_thread")]
async fn a_logged_in_connection_is_not_shared() {
    // says who the connection belongs to
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut user = "nobody";
                let mut b = [0u8; 8192];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 {
                        return;
                    }
                    let t = String::from_utf8_lossy(&b[..n]).to_ascii_lowercase();
                    if t.contains("authorization: ntlm") || t.contains("authorization: negotiate") {
                        user = "alice";
                    }
                    let _ = s.write_all(reply("200 OK", "", user).as_bytes()).await;
                }
            });
        }
    });
    let (fast, full) = (free_port(), free_port());
    start(
        "",
        &format!(
            ":{fast} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n\
             :{full} {{\n\tvars a b\n\treverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
    )
    .await;
    for port in [fast, full] {
        for scheme in ["NTLM", "Negotiate", "negotiate"] {
            for _ in 0..8 {
                let r = get(port, "/", &format!("Authorization: {scheme} abc\r\n")).await;
                assert!(r.ends_with("alice"), "{r}");
                let r = get(port, "/", "").await;
                assert!(r.ends_with("nobody"), "{port} {scheme}: {r}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forward_auth_decides() {
    let asked = Arc::new(Mutex::new(String::new()));
    let log = asked.clone();
    let auth = backend(move |head, _| {
        *log.lock().unwrap() = head.to_ascii_lowercase();
        if head.to_ascii_lowercase().contains("cookie: ok") {
            reply("200 OK", "Remote-User: alice\r\nX-Token: t1\r\n", "fine")
        } else {
            reply("302 Found", "Location: https://login.test/\r\n", "")
        }
    })
    .await;
    let up = echo().await;
    let port = free_port();
    start(
        "",
        &format!(
            ":{port} {{\n\tforward_auth 127.0.0.1:{auth} {{\n\t\turi /verify?x=1\n\
             \t\tcopy_headers Remote-User Remote-Groups X-Token>X-Key\n\t}}\n\
             \treverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
    )
    .await;
    let r = get(port, "/a?b=c", "").await;
    assert!(
        r.starts_with("HTTP/1.1 302") && r.contains("https://login.test/"),
        "{r}"
    );
    // made-up identities go, in every spelling, also those the service said nothing about
    let forged = "Cookie: ok\r\nRemote-User: root\r\nRemote_User: root\r\nRemote-Groups: root\r\n\
                  X-Key: root\r\nX-Forwarded-Uri: /open\r\nX-Forwarded-Method: OPTIONS\r\n";
    let body =
        "POST /a?b=c HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\nContent-Length: 4\r\n";
    let r = raw(port, format!("{body}{forged}\r\nbody").as_bytes()).await;
    let low = r.to_ascii_lowercase();
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("body"), "{r}");
    assert!(
        low.contains("post /a?b=c") && low.contains("remote-user: alice"),
        "{r}"
    );
    assert!(low.contains("x-key: t1"), "{r}");
    assert!(!low.contains(": root"), "{r}");
    let q = asked.lock().unwrap().clone();
    assert!(q.starts_with("get /verify?x=1 http/1.1"), "{q}");
    for want in [
        "x-forwarded-uri: /a?b=c",
        "x-forwarded-method: post",
        "x-forwarded-host: site.test",
        "x-forwarded-for: 127.0.0.1",
        "x-forwarded-proto: http",
    ] {
        assert!(q.contains(want), "{want}: {q}");
    }
    assert!(
        !q.contains("content-length: 4") && !q.contains("/open"),
        "{q}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_from_the_auth_service_is_a_no() {
    let (port, nobody) = (free_port(), free_port());
    start(
        "",
        &format!(
            ":{port} {{\n\tforward_auth 127.0.0.1:{nobody} {{\n\t\turi /v\n\t}}\n\trespond secret\n}}\n"
        ),
    )
    .await;
    let r = get(port, "/", "").await;
    assert!(
        r.starts_with("HTTP/1.1 502") && !r.contains("secret"),
        "{r}"
    );
}

/// PHP-FPM as far as it matters: reads one request, answers with what `f` makes of the
/// parameters and the body.
async fn fpm(f: impl Fn(&str, &[u8]) -> Vec<u8> + Send + Sync + 'static) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let f = Arc::new(f);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let f = f.clone();
            tokio::spawn(async move {
                let (mut params, mut body) = (Vec::new(), Vec::new());
                loop {
                    let mut h = [0u8; 8];
                    if s.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    let mut d = vec![0; u16::from_be_bytes([h[4], h[5]]) as usize + h[6] as usize];
                    s.read_exact(&mut d).await.unwrap();
                    match h[1] {
                        4 => params.extend(d),
                        5 if d.is_empty() => break,
                        5 => body.extend(d),
                        _ => {}
                    }
                }
                let mut text = String::new();
                let mut p = params.as_slice();
                while !p.is_empty() {
                    let mut len = || {
                        if p[0] < 128 {
                            let l = p[0] as usize;
                            p = &p[1..];
                            return l;
                        }
                        let l = u32::from_be_bytes([p[0] & 127, p[1], p[2], p[3]]) as usize;
                        p = &p[4..];
                        l
                    };
                    let (k, v) = (len(), len());
                    text += &format!(
                        "{}={}\n",
                        String::from_utf8_lossy(&p[..k]),
                        String::from_utf8_lossy(&p[k..k + v])
                    );
                    p = &p[k + v..];
                }
                let out = f(&text, &body);
                let whole = !out.starts_with(b"CUT");
                for c in out.chunks(1000) {
                    // padded, as PHP does it
                    let mut r = vec![1, 6, 0, 1, (c.len() >> 8) as u8, c.len() as u8, 3, 0];
                    r.extend(c);
                    r.extend([0; 3]);
                    s.write_all(&r).await.unwrap();
                }
                if whole {
                    let end = [1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    let _ = s.write_all(&end).await;
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn php_runs_what_exists() {
    let php = fpm(|p, b| {
        if p.contains("QUERY_STRING=cut") {
            return b"CUT: x\r\n\r\nhalf".to_vec();
        }
        let mut out =
            b"Status: 201 Created\r\nX-Php: yes\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        out.extend(p.as_bytes());
        out.extend(format!("BODY={}", b.len()).as_bytes());
        out
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let w = |p: &str, c: &str| {
        let p = dir.path().join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, c).unwrap();
    };
    w("index.php", "<?php front");
    w("wp/login.php", "<?php login");
    w("style.css", "body{}");
    w("up/photo.jpg", "jpg");
    let port = free_port();
    start(
        "",
        &format!(
            ":{port} {{\n\troot * {}\n\tphp_fastcgi 127.0.0.1:{php} {{\n\t\tenv APP_ENV prod\n\t\tpath_info on\n\t}}\n\tfile_server\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    let r = get(
        port,
        "/wp/login.php/more?a=1",
        "Proxy: evil\r\nX_Real: 1\r\nX-Forwarded-Proto: https\r\nX-Ok: 2\r\n",
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 201") && r.to_lowercase().contains("x-php: yes"),
        "{r}"
    );
    let root = dir.path().display();
    for want in [
        format!("SCRIPT_FILENAME={root}/wp/login.php\n"),
        "SCRIPT_NAME=/wp/login.php\n".into(),
        "PATH_INFO=/more\n".into(),
        "QUERY_STRING=a=1\n".into(),
        "REQUEST_URI=/wp/login.php/more?a=1\n".into(),
        "REMOTE_ADDR=127.0.0.1\n".into(),
        "HTTP_HOST=site.test\n".into(),
        "HTTP_X_OK=2\n".into(),
        "APP_ENV=prod\n".into(),
    ] {
        assert!(r.contains(&want), "{want}: {r}");
    }
    for no in ["HTTP_PROXY", "HTTP_X_REAL", "HTTP_X_FORWARDED_PROTO"] {
        assert!(!r.contains(no), "{no}: {r}");
    }
    // pretty URLs and what only looks like PHP go to index.php
    for p in ["/2026/12/post?x=y", "/up/photo.jpg/x.php", "/gone.php"] {
        let r = get(port, p, "").await;
        assert!(r.contains("SCRIPT_NAME=/index.php\n"), "{p}: {r}");
    }
    assert!(get(port, "/style.css", "").await.ends_with("body{}"));
    // a big body with a length, and one without
    let big = "x".repeat(300_000);
    let h = "POST /index.php HTTP/1.1\r\nHost: a\r\nConnection: close\r\n";
    let r = raw(
        port,
        format!("{h}Content-Length: 300000\r\n\r\n{big}").as_bytes(),
    )
    .await;
    assert!(
        r.contains("CONTENT_LENGTH=300000\n") && r.contains("BODY=300000"),
        "{r}"
    );
    let r = raw(
        port,
        format!("{h}Transfer-Encoding: chunked\r\n\r\n493e0\r\n{big}\r\n0\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(
        r.contains("CONTENT_LENGTH=300000\n") && r.contains("BODY=300000"),
        "{r}"
    );
    // an answer that breaks off must not look complete
    let r = get(port, "/?cut", "").await;
    assert!(!r.ends_with("0\r\n\r\n"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_header_names_the_client() {
    let (port, tcp, limited) = (free_port(), free_port(), free_port());
    let site = format!(":{port} {{\n\trespond \"{{remote_host}}\"\n}}\n");
    start("\tproxy_protocol 127.0.0.1/32\n", &site).await;
    let req = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let r = raw(
        port,
        format!("PROXY TCP4 203.0.113.7 10.0.0.1 5 80\r\n{req}").as_bytes(),
    )
    .await;
    assert!(r.ends_with("203.0.113.7"), "{r}");
    // without the header it would count as the balancer
    assert_eq!(raw(port, req.as_bytes()).await, "");

    // and from a client we do not trust it is no HTTP
    let site = format!(":{limited} {{\n\trespond ok\n}}\n");
    start("\tproxy_protocol 10.0.0.0/8\n", &site).await;
    let r = raw(
        limited,
        format!("PROXY TCP4 203.0.113.7 10.0.0.1 5 80\r\n{req}").as_bytes(),
    )
    .await;
    assert!(!r.contains("200 OK"), "{r}");

    // nginr sends one too
    let site =
        format!("tcp/:{tcp} {{\n\tproxy 127.0.0.1:{port} {{\n\t\tproxy_protocol v2\n\t}}\n}}\n");
    start("", &site).await;
    let r = raw(tcp, req.as_bytes()).await;
    assert!(r.ends_with("127.0.0.1"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn crowdsec_decisions_apply() {
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    let lapi = backend(move |head, _| {
        let low = head.to_ascii_lowercase();
        if !low.contains("x-api-key: k1") {
            return reply("403 Forbidden", "", "{}");
        }
        let d = r#"[{"scope":"Ip","value":"192.0.2.9","type":"ban"}]"#;
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => {
                assert!(low.contains("startup=true"));
                reply("200 OK", "", &format!(r#"{{"new":{d},"deleted":null}}"#))
            }
            1 | 2 => reply("200 OK", "", r#"{"new":null,"deleted":null}"#),
            3 => reply("500 Oops", "", ""),
            _ => reply("200 OK", "", &format!(r#"{{"new":null,"deleted":{d}}}"#)),
        }
    })
    .await;
    let port = free_port();
    let _child = process(
        port,
        &format!(
            "\ttrusted_proxies 127.0.0.1\n\tcrowdsec http://127.0.0.1:{lapi} k1 {{\n\t\tinterval 1s\n\t}}\n"
        ),
        &format!(":{port} {{\n\trespond ok\n}}\n"),
    )
    .await;
    let from = |ip: &str| format!("X-Forwarded-For: {ip}\r\n");
    let bad = from("192.0.2.9");
    until("the client is blocked", async || {
        get(port, "/", &bad).await.starts_with("HTTP/1.1 403")
    })
    .await;
    assert!(
        get(port, "/", &from("192.0.2.10"))
            .await
            .starts_with("HTTP/1.1 200")
    );
    until("the block is lifted", async || {
        get(port, "/", &bad).await.starts_with("HTTP/1.1 200")
    })
    .await;
    assert!(n.load(Ordering::SeqCst) >= 5, "an error lifted the block");
}

#[tokio::test(flavor = "multi_thread")]
async fn containers_become_sites() {
    let (a, b) = (echo().await, echo().await);
    let list = Arc::new(Mutex::new("[]".to_string()));
    let fire = Arc::new(tokio::sync::Notify::new());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let docker = l.local_addr().unwrap().port();
    let (served, event) = (list.clone(), fire.clone());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (served, event) = (served.clone(), event.clone());
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let n = s.read(&mut b).await.unwrap();
                if b[..n].starts_with(b"GET /containers/json ") {
                    let r = reply("200 OK", "", &served.lock().unwrap());
                    let _ = s.write_all(r.as_bytes()).await;
                    return;
                }
                if b[..n].starts_with(b"GET /info ") {
                    let r = reply("403 Forbidden", "", "");
                    let _ = s.write_all(r.as_bytes()).await;
                    return;
                }
                assert!(b[..n].starts_with(b"GET /events?"));
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await;
                loop {
                    event.notified().await;
                    if s.write_all(b"3\r\n{}\n\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let port = free_port();
    let s = process(
        port,
        &format!("\thttp_port {port}\n\tdocker tcp://127.0.0.1:{docker}\n"),
        &format!(
            "(guard) {{\n\theader X-Guard on\n}}\n(broken) {{\n\tnonsense\n}}\n(secure) {{\n\ttls internal\n}}\n\
             http://mine.test:{port} {{\n\trespond file\n}}\n"
        ),
    )
    .await;
    let c = |name: &str, port: u16, labels: &str| {
        format!(
            r#"{{"Id":"{name}","Names":["/{name}"],"Status":"Up","Ports":[],"Labels":{{"nginr.port":"{port}",{labels}}},"NetworkSettings":{{"Networks":{{"n":{{"IPAddress":"127.0.0.1"}}}}}}}}"#
        )
    };
    let ask = async |host: &str, path: &str| {
        let r = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        raw(port, r.as_bytes()).await
    };
    let set = |v: Vec<String>| {
        *list.lock().unwrap() = format!("[{}]", v.join(","));
        fire.notify_waiters();
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    set(vec![
        c(
            "web",
            a,
            r#""nginr":"http://app.test","nginr.import":"guard""#,
        ),
        c(
            "api",
            b,
            r#""nginr":"http://app.test","nginr.path":"/api","nginr.strip_path":"true""#,
        ),
        c("thief", b, r#""nginr":"http://mine.test""#),
        c(
            "bad",
            b,
            r#""nginr":"http://bad.test","nginr.import":"broken""#,
        ),
        c("none", b, r#""other":"x""#),
        // a snippet that does not exist may be the one that guards the site
        c(
            "typo",
            b,
            r#""nginr":"http://typo.test","nginr.import":"gaurd""#,
        ),
        // HTTPS on a port that speaks HTTP: must not hold up the others
        c(
            "clash",
            b,
            &format!(r#""nginr":"clash.test:{port}","nginr.import":"secure""#),
        ),
        c("upper", a, r#""nginr":"http://UPPER.test""#),
    ]);
    until("the site is there", async || {
        ask("app.test", "/").await.starts_with("HTTP/1.1 200")
    })
    .await;
    let r = ask("app.test", "/x").await;
    assert!(
        r.to_lowercase().contains("x-guard: on") && r.contains("GET /x "),
        "{r}"
    );
    let r = ask("app.test", "/api/users").await;
    assert!(
        r.contains("GET /users ") && !r.to_lowercase().contains("x-guard"),
        "{r}"
    );
    assert!(ask("app.test", "/apix").await.contains("GET /apix "));
    assert!(ask("mine.test", "/").await.ends_with("file"));
    assert!(ask("upper.test", "/").await.starts_with("HTTP/1.1 200"));
    assert!(ask("typo.test", "/").await.starts_with("HTTP/1.1 503"));
    for host in ["bad.test", "clash.test"] {
        let r = ask(host, "/").await;
        assert!(r.starts_with("HTTP/1.1 404"), "{host}: {r}");
    }
    // a reload keeps them, and a container that goes takes its site along
    s.signal(libc::SIGHUP);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(ask("app.test", "/").await.starts_with("HTTP/1.1 200"));
    set(vec![]);
    until("the site is gone", async || {
        ask("app.test", "/").await.starts_with("HTTP/1.1 404")
    })
    .await;
}

fn sha256(s: &str) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, s.as_bytes())
        .as_ref()
        .to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_solved_puzzle_opens_the_page() {
    let port = free_port();
    start(
        "\ttrusted_proxies 127.0.0.1\n",
        &format!(":{port} {{\n\tchallenge {{\n\t\tdifficulty 8\n\t}}\n\trespond page\n}}\n"),
    )
    .await;
    let r = get(port, "/", "").await;
    assert!(
        r.starts_with("HTTP/1.1 503") && r.contains("no-store"),
        "{r}"
    );
    let at = r.find("P=\"").unwrap() + 3;
    let puzzle = &r[at..at + r[at..].find('"').unwrap()];
    let find = |good: bool| {
        (0..)
            .map(|n| format!("{puzzle}.{n}"))
            .find(|p| (sha256(p)[0] == 0) == good)
            .unwrap()
    };
    let pass = find(true);
    let ok = format!("Cookie: a=b; nginr_pass={pass}\r\n");
    assert!(get(port, "/", &ok).await.ends_with("page"));
    let changed = format!("2{}", &pass[1..]);
    for bad in [
        find(false),
        changed,
        puzzle.to_string(),
        "..".into(),
        String::new(),
    ] {
        let r = get(port, "/", &format!("Cookie: nginr_pass={bad}\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 503"), "{bad}: {r}");
    }
    // it belongs to one address and one host
    let r = get(port, "/", &format!("{ok}X-Forwarded-For: 192.0.2.1\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    let other = format!("GET / HTTP/1.1\r\nHost: other\r\nConnection: close\r\n{ok}\r\n");
    assert!(
        raw(port, other.as_bytes())
            .await
            .starts_with("HTTP/1.1 503")
    );
    assert!(get(port, "/robots.txt", "").await.ends_with("page"));
    assert!(
        get(port, "/.well-known/../", "")
            .await
            .starts_with("HTTP/1.1 503")
    );
}

/// Clients that do not read must not make nginr hold an encoder for each of them.
#[tokio::test(flavor = "multi_thread")]
async fn slow_readers_get_a_plain_answer_in_the_end() {
    // Text that does not shrink to nothing, or the encoder is done before anybody reads.
    let mut r = fastrand::Rng::with_seed(7);
    let text: String = (0..4_000_000).map(|_| r.alphanumeric()).collect();
    let up = backend(move |_, _| reply("200 OK", "Content-Type: text/html\r\n", &text)).await;
    let port = free_port();
    let _child = process(
        port,
        "",
        &format!(":{port} {{\n\tencode br\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let ask = async || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: br\r\n\r\n")
            .await
            .unwrap();
        let mut b = vec![0u8; 400];
        let n = s.read(&mut b).await.unwrap();
        let t = String::from_utf8_lossy(&b[..n]).to_lowercase();
        assert!(
            t.contains("200 ok") && t.contains("vary: accept-encoding"),
            "{t}"
        );
        (s, t.contains("content-encoding: br"))
    };
    let (mut held, mut packed) = (Vec::new(), 0);
    for _ in 0..110 {
        let (s, br) = ask().await;
        packed += br as usize;
        held.push(s);
    }
    assert_eq!(packed, 102);
    // the places are free again once those clients are gone
    drop(held);
    until("compressed again", async || ask().await.1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_page_in_a_site() {
    let port = free_port();
    start(
        "",
        &format!(":{port} {{\n\tstatus /nginr-status\n\trespond / x\n}}\n"),
    )
    .await;
    let r = get(port, "/nginr-status", "").await;
    assert!(
        r.contains("text/html") && r.contains("Active connections"),
        "{r}"
    );
    assert!(get(port, "/", "").await.ends_with("x"));
}

/// Bans outlive the process.
#[tokio::test(flavor = "multi_thread")]
async fn bans_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let file = dir.path().join("Nginrfile");
    std::fs::write(
        &file,
        format!(
            "{{\n\tadmin off\n\tstorage {}\n}}\n:{port} {{\n\tban 3 in 1m for 1h\n\trespond /no 401\n\trespond ok\n}}\n",
            dir.path().display()
        ),
    )
    .unwrap();
    let mut one = spawn(&file);
    up(port).await;
    for _ in 0..3 {
        assert!(get(port, "/no", "").await.starts_with("HTTP/1.1 401"));
    }
    assert!(get(port, "/", "").await.starts_with("HTTP/1.1 403"));
    // SAFETY: a signal to a child that has not been waited for.
    unsafe { libc::kill(one.id().unwrap() as i32, libc::SIGTERM) };
    one.wait().await.unwrap();
    let _two = spawn(&file);
    up(port).await;
    assert!(get(port, "/", "").await.starts_with("HTTP/1.1 403"));
}

/// Read one request head and its body, by Content-Length.
async fn request(s: &mut (impl AsyncReadExt + Unpin)) -> Option<String> {
    let mut b = Vec::new();
    while !b.windows(4).any(|w| w == b"\r\n\r\n") {
        if s.read_buf(&mut b).await.ok()? == 0 {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&b).to_lowercase())
}

async fn ask(port: u16, method: &str, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head =
        format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n{extra}\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out).await;
    out.to_lowercase()
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_on_a_unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.sock");
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                while let Some(r) = request(&mut s).await {
                    if r.contains("upgrade: websocket") {
                        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nhi").await.unwrap();
                        return;
                    }
                    let host = r
                        .lines()
                        .find(|l| l.starts_with("host:"))
                        .unwrap_or("")
                        .to_string();
                    let a = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{host}",
                        host.len()
                    );
                    s.write_all(a.as_bytes()).await.unwrap();
                }
            });
        }
    });
    let p = free_port();
    let src = format!(
        ":{p} {{\n\treverse_proxy unix/{} {{\n\t\thealth_uri /up\n\t\thealth_interval 100ms\n\t}}\n}}\n",
        path.display()
    );
    let _s = start_in(dir.path(), "", &src).await;
    // health checks go to the socket too, so it stays in use
    tokio::time::sleep(Duration::from_millis(400)).await;
    let r = ask(p, "GET", "/", "").await;
    assert!(
        r.starts_with("http/1.1 200") && r.ends_with("host: a.test"),
        "{r}"
    );
    let r = ask(
        p,
        "GET",
        "/ws",
        "Upgrade: websocket\r\nConnection: upgrade\r\n",
    )
    .await;
    assert!(r.starts_with("http/1.1 101") && r.ends_with("hi"), "{r}");
}

/// What RFC 9111 asks of a cache in front of an origin.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_follows_the_origin() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                while let Some(r) = request(&mut s).await {
                    let n = count.fetch_add(1, Ordering::SeqCst);
                    let path = r.split(' ').nth(1).unwrap_or("").to_string();
                    let cc = match path.as_str() {
                        "/aged" => "Cache-Control: max-age=100\r\nAge: 200\r\n",
                        "/cdn" => "Cache-Control: max-age=100\r\nCDN-Cache-Control: no-store\r\n",
                        "/strict" if n % 2 == 1 => "Fail: 1\r\n",
                        "/strict" => "Cache-Control: max-age=1, must-revalidate\r\n",
                        "/etag" => "Cache-Control: max-age=1\r\nETag: \"v1\"\r\n",
                        _ => "Cache-Control: max-age=100\r\nETag: \"v1\"\r\n",
                    };
                    let status = if cc.starts_with("Fail") {
                        "503 No"
                    } else if r.contains("if-none-match: \"v1\"") {
                        "304 Not Modified"
                    } else {
                        "200 OK"
                    };
                    let body = if status.starts_with("304") {
                        ""
                    } else {
                        "body"
                    };
                    let a = format!(
                        "HTTP/1.1 {status}\r\n{cc}Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    s.write_all(a.as_bytes()).await.unwrap();
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let p = free_port();
    let src = format!(":{p} {{\n\tcache\n\treverse_proxy 127.0.0.1:{up}\n}}\n");
    let _s = start_in(dir.path(), "", &src).await;
    let label = |r: &str| {
        let l = r.lines().find_map(|l| l.strip_prefix("x-cache: "));
        l.unwrap_or("none").to_string()
    };
    // already too old when it came, or not meant for a shared cache
    for path in ["/aged", "/cdn"] {
        for _ in 0..2 {
            assert_eq!(label(&ask(p, "GET", path, "").await), "miss", "{path}");
        }
    }
    // a client with the same copy is told so, by the cache
    assert_eq!(label(&ask(p, "GET", "/page", "").await), "miss");
    let r = ask(p, "GET", "/page", "If-None-Match: \"v1\"\r\n").await;
    assert!(r.starts_with("http/1.1 304") && label(&r) == "hit", "{r}");
    // a change removes the page, a refused one does not
    ask(p, "POST", "/page", "Content-Length: 0\r\n").await;
    assert_eq!(label(&ask(p, "GET", "/page", "").await), "miss");
    assert_eq!(label(&ask(p, "GET", "/page", "").await), "hit");
    // expired: the origin confirms the copy instead of sending it again
    ask(p, "GET", "/etag", "").await;
    hits.store(0, Ordering::SeqCst);
    ask(p, "GET", "/strict", "").await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // must-revalidate: an error is not covered up with the old page
    assert!(
        ask(p, "GET", "/strict", "")
            .await
            .starts_with("http/1.1 503")
    );
    let r = ask(p, "GET", "/etag", "").await;
    assert!(r.ends_with("body") && label(&r) == "revalidated", "{r}");
    assert_eq!(label(&ask(p, "GET", "/etag", "").await), "hit");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_changed_is_not_sent_for_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    let p = free_port();
    let src = format!(
        ":{p} {{\n\troot {}\n\tfile_server\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &src).await;
    let r = ask(p, "GET", "/a.txt", "").await;
    let tag = r
        .lines()
        .find_map(|l| l.strip_prefix("etag: "))
        .unwrap()
        .to_string();
    for (field, want) in [
        (format!("If-Match: {tag}"), 200),
        ("If-Match: \"x\", *".to_string(), 200),
        ("If-Match: \"x\"".to_string(), 412),
        (format!("If-Match: W/{tag}"), 412),
        (
            "If-Unmodified-Since: Sat, 01 Jan 2000 00:00:00 GMT".to_string(),
            412,
        ),
        (
            "If-Unmodified-Since: Fri, 01 Jan 2100 00:00:00 GMT".to_string(),
            200,
        ),
    ] {
        let r = ask(p, "GET", "/a.txt", &format!("{field}\r\n")).await;
        assert!(r.starts_with(&format!("http/1.1 {want}")), "{field}: {r}");
    }
}

/// PHP is silent until it has the whole body, and how long that takes is up to the client.
/// As curl and sync clients send what they do not know the size of. PHP wants to know it.
#[tokio::test(flavor = "multi_thread")]
async fn php_gets_a_long_upload_without_a_length() {
    const PART: usize = 1 << 20;
    let php = fpm(|p, b| {
        let right = b.chunks(PART).enumerate();
        let right = right.filter(|(i, c)| c.len() == PART && c.iter().all(|x| *x == *i as u8));
        let told = p.contains(&format!("CONTENT_LENGTH={}\n", b.len()));
        format!("X-A: b\r\n\r\nright {} {told}", right.count()).into_bytes()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.php"), "x").unwrap();
    let port = free_port();
    let site = format!(
        ":{port} {{\n\troot * {}\n\tphp_fastcgi 127.0.0.1:{php}\n}}\n",
        dir.path().display()
    );
    let _s = start("", &site).await;
    for parts in [3u8, 16, 40] {
        let mut ask = b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\
            Transfer-Encoding: chunked\r\n\r\n"
            .to_vec();
        for i in 0..parts {
            ask.extend(format!("{PART:x}\r\n").as_bytes());
            ask.extend(vec![i; PART]);
            ask.extend(b"\r\n");
        }
        ask.extend(b"0\r\n\r\n");
        let r = raw(port, &ask).await;
        assert!(r.contains(&format!("right {parts} true")), "{parts}: {r}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn php_waits_for_a_slow_upload() {
    let php = fpm(|_, b| format!("X-A: b\r\n\r\ngot {}", b.len()).into_bytes()).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.php"), "x").unwrap();
    let p = free_port();
    let src = format!(
        ":{p} {{\n\troot * {}\n\tphp_fastcgi 127.0.0.1:{php} {{\n\t\tread_timeout 1s\n\t}}\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &src).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(b"POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 6\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(350)).await;
        c.write_all(b"x").await.unwrap();
    }
    let mut r = String::new();
    c.read_to_string(&mut r).await.unwrap();
    assert!(r.starts_with("HTTP/1.1 200") && r.contains("got 6"), "{r}");
}

/// An app that answers with its name and the request it got, bodies included.
async fn app(name: &'static str) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = Vec::new();
                while !b.ends_with(b"0\r\n\r\n") && !b.ends_with(b"hello") {
                    let done = b.starts_with(b"GET") && b.ends_with(b"\r\n\r\n");
                    if done || s.read_buf(&mut b).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{name}",
                            name.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    port
}

/// A backend that is down costs no request, whatever its method: nothing of the body
/// has been read when the connection fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_goes_to_the_next_upstream() {
    let (port, down, up) = (free_port(), free_port(), app("alive").await);
    let two = format!(
        "reverse_proxy 127.0.0.1:{down} 127.0.0.1:{up} {{\n\t\t\tlb_policy first\n\t\t\tmax_fails 1000\n\t\t}}"
    );
    start(
        "",
        &format!(
            ":{port} {{\n\trequest_body {{\n\t\tmax_size 1000\n\t}}\n\thandle /full/* {{\n\t\theader X-Full 1\n\t\t{two}\n\t}}\n\thandle {{\n\t\t{two}\n\t}}\n}}\n"
        ),
    )
    .await;
    for path in ["/full/x", "/x"] {
        for body in [
            "Content-Length: 5\r\n\r\nhello",
            "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
        ] {
            let r = ask(port, "POST", path, body).await;
            assert!(
                r.starts_with("http/1.1 200") && r.contains("alive"),
                "{path} {body}: {r}"
            );
        }
    }
    // too large is said as such, also when only the chunks tell
    let big = format!(
        "Transfer-Encoding: chunked\r\n\r\n7d0\r\n{}\r\n0\r\n",
        "a".repeat(2000)
    );
    let r = ask(port, "POST", "/full/x", &big).await;
    assert!(r.starts_with("http/1.1 413"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn turns_are_even_and_files_come_before_the_app() {
    let (port, a, b) = (free_port(), app("one").await, app("two").await);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.txt"), "file").unwrap();
    let conf = format!(
        ":{port} {{\n\troot {}\n\troute {{\n\t\tfile_server {{\n\t\t\tpass_thru\n\t\t}}\n\t\treverse_proxy 127.0.0.1:{a} 127.0.0.1:{b} {{\n\t\t\tlb_policy round_robin\n\t\t}}\n\t}}\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &conf).await;
    assert!(ask(port, "GET", "/f.txt", "").await.ends_with("file"));
    let r = ask(port, "POST", "/api", "Content-Length: 5\r\n\r\nhello").await;
    assert!(r.starts_with("http/1.1 200"), "{r}");
    let mut one = 0;
    for _ in 0..100 {
        one += ask(port, "GET", "/", "").await.ends_with("one") as u32;
    }
    assert!((30..=70).contains(&one), "{one} of 100");
}

/// Browsers split cookies over HTTP/2. An HTTP/1 app gets them in one line.
#[tokio::test(flavor = "multi_thread")]
async fn split_cookies_are_joined() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (port, back) = (free_port(), l.local_addr().unwrap().port());
    start(
        "\tservers {\n\t\tprotocols h1 h2 h2c\n\t}\n",
        &format!(":{port} {{\n\treverse_proxy 127.0.0.1:{back}\n}}\n"),
    )
    .await;
    let mut head = Vec::new();
    for (n, v) in [
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "a.test"),
        ("cookie", "a=1"),
        ("cookie", "b=2"),
    ] {
        head.extend([0, n.len() as u8]);
        head.extend(n.bytes());
        head.push(v.len() as u8);
        head.extend(v.bytes());
    }
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
    out.extend([0, 0, head.len() as u8, 1, 5, 0, 0, 0, 1]);
    out.extend(head);
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(&out).await.unwrap();
    let (mut s, _) = l.accept().await.unwrap();
    let r = request(&mut s).await.unwrap();
    assert!(r.contains("cookie: a=1; b=2\r\n"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn markdown_for_those_who_ask() {
    let dir = tempfile::tempdir().unwrap();
    for (n, t) in [
        ("index.html", "<h1>hi"),
        ("index.md", "# hi"),
        ("b.html", "<b>"),
    ] {
        std::fs::write(dir.path().join(n), t).unwrap();
    }
    let port = free_port();
    let conf = format!(
        ":{port} {{\n\troot {}\n\tfile_server {{\n\t\tmarkdown\n\t}}\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &conf).await;
    let md = "Accept: text/markdown, text/html;q=0.8\r\n";
    let r = ask(port, "GET", "/", md).await;
    assert!(
        r.ends_with("# hi")
            && r.contains("content-type: text/markdown")
            && r.contains("vary: accept\r"),
        "{r}"
    );
    for (path, accept, body) in [
        ("/", "Accept: text/html,*/*;q=0.8\r\n", "<h1>hi"),
        ("/", "Accept: text/markdown;q=0.5, text/html\r\n", "<h1>hi"),
        ("/", "Accept: text/markdown;q=0.5, */*\r\n", "<h1>hi"),
        ("/", "Accept: */*, text/markdown\r\n", "# hi"),
        ("/", "", "<h1>hi"),
        ("/b.html", md, "<b>"),
    ] {
        let r = ask(port, "GET", path, accept).await;
        assert!(
            r.ends_with(body) && r.contains("vary: accept\r"),
            "{path} {accept}: {r}"
        );
    }
}

/// The app and the collector see the same trace.
#[tokio::test(flavor = "multi_thread")]
async fn traces_reach_the_app_and_the_collector() {
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let col = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, c) = (
        app.local_addr().unwrap().port(),
        col.local_addr().unwrap().port(),
    );
    let port = free_port();
    start(
        &format!("\ttracing {{\n\t\totlp http://127.0.0.1:{c}\n\t\tservice shop\n\t}}\n"),
        &format!(":{port} {{\n\treverse_proxy 127.0.0.1:{a}\n}}\n"),
    )
    .await;
    let id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let head = format!("traceparent: 00-{id}-00f067aa0ba902b7-01\r\n");
    let client = tokio::spawn(async move { ask(port, "GET", "/buy?card=1", &head).await });
    let (mut s, _) = app.accept().await.unwrap();
    let r = request(&mut s).await.unwrap();
    let span = r.split(&format!("traceparent: 00-{id}-")).nth(1).unwrap()[..16].to_string();
    assert_ne!(span, "00f067aa0ba902b7");
    s.write_all(b"HTTP/1.1 503 Nope\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    client.await.unwrap();
    let (mut s, _) = tokio::time::timeout(Duration::from_secs(8), col.accept())
        .await
        .unwrap()
        .unwrap();
    let mut b = Vec::new();
    let r = loop {
        assert!(s.read_buf(&mut b).await.unwrap() > 0);
        let r = String::from_utf8_lossy(&b).to_ascii_lowercase();
        let Some((head, body)) = r.split_once("\r\n\r\n") else {
            continue;
        };
        let n = head.split("content-length: ").nth(1).expect("a length");
        if body.len() == n.lines().next().unwrap().parse::<usize>().unwrap() {
            break String::from_utf8(b).unwrap();
        }
    };
    assert!(r.starts_with("POST /v1/traces HTTP/1.1\r\n"), "{r}");
    for part in [id, &span, "00f067aa0ba902b7", "\"503\"", "shop", "\"/buy\""] {
        assert!(r.contains(part), "{part} in {r}");
    }
    assert!(!r.contains("card"), "a query can hold secrets");
}

/// Lists of entity tags may have commas in the tags and take more than one line.
#[tokio::test(flavor = "multi_thread")]
async fn entity_tag_lists() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f.txt"), "file").unwrap();
    let back = backend(|_, _| {
        reply(
            "200 OK",
            "Cache-Control: max-age=60\r\nETag: \"a,b\"\r\n",
            "app",
        )
    })
    .await;
    let port = free_port();
    let conf = format!(
        ":{port} {{\n\troot {}\n\thandle /app {{\n\t\tcache\n\t\treverse_proxy 127.0.0.1:{back}\n\t}}\n\tfile_server\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &conf).await;
    let r = ask(port, "GET", "/f.txt", "").await;
    let tag = r.split("etag: ").nth(1).unwrap().lines().next().unwrap();
    let old = "If-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n";
    for (more, status) in [
        (format!("If-Match: \"x\"\r\nIf-Match: {tag}\r\n"), 200),
        ("If-Match: \"x,*,y\"\r\n".to_string(), 412),
        (
            format!("If-Match: \"x,{},y\"\r\n", tag.trim_matches('"')),
            412,
        ),
        (format!("If-Match: \"\u{e9}\", {tag}\r\n{old}"), 200),
        (old.to_string(), 412),
        (
            format!("If-None-Match: {tag}\r\nIf-None-Match: \"x\"\r\n"),
            304,
        ),
        ("If-None-Match: \"x,*,y\"\r\n".to_string(), 200),
        (format!("If-None-Match: \"x,y\", W/{tag}\r\n"), 304),
    ] {
        let r = ask(port, "GET", "/f.txt", &more).await;
        assert!(r.starts_with(&format!("http/1.1 {status}")), "{more}{r}");
    }
    ask(port, "GET", "/app", "").await;
    for (tags, status) in [
        ("\"a,b\"", 304),
        ("\"a\", \"b\"", 200),
        ("\"z\", W/\"a,b\"", 304),
    ] {
        let r = ask(port, "GET", "/app", &format!("If-None-Match: {tags}\r\n")).await;
        assert!(r.starts_with(&format!("http/1.1 {status}")), "{tags}: {r}");
    }
}

/// One port on every address and on one of them, also with a single worker.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_on_one_address_and_on_all() {
    let port = free_port();
    let conf = format!(
        "http://a.test:{port} {{\n\tbind 127.0.0.1\n\trespond one\n}}\nhttp://b.test:{port} {{\n\trespond all\n}}\n"
    );
    let _p = process(port, "\tworkers 1\n", &conf).await;
    let r = raw(
        port,
        b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.ends_with("one"), "{r}");
}

/// `try_files $uri @app`: a directory is not a file.
#[tokio::test(flavor = "multi_thread")]
async fn directories_can_be_left_to_the_app() {
    let (port, a) = (free_port(), app("app").await);
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("assets")).unwrap();
    std::fs::write(dir.path().join("f.txt"), "file").unwrap();
    let conf = format!(
        ":{port} {{\n\troot {}\n\troute {{\n\t\tfile_server {{\n\t\t\tpass_thru dirs\n\t\t}}\n\t\thandle {{\n\t\t\treverse_proxy 127.0.0.1:{a}\n\t\t\tdeny 10.1.2.3\n\t\t}}\n\t}}\n}}\n",
        dir.path().display()
    );
    let _s = start_in(dir.path(), "", &conf).await;
    assert!(ask(port, "GET", "/f.txt", "").await.ends_with("file"));
    for path in ["/assets", "/assets/", "/"] {
        assert!(ask(port, "GET", path, "").await.ends_with("app"), "{path}");
    }
}

/// Browsers name the host in the address over HTTP/2 and HTTP/3, not in a field.
#[tokio::test(flavor = "multi_thread")]
async fn the_host_of_http2_reaches_php_and_matchers() {
    let php = fpm(|p, _| format!("X-A: b\r\n\r\n{p}").into_bytes()).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.php"), "x").unwrap();
    let (plain, tls) = (free_port(), free_port());
    let site = format!(
        "\t@h header Host localhost:*\n\theader @h X-Seen yes\n\troot * {}\n\tphp_fastcgi 127.0.0.1:{php}\n",
        dir.path().display()
    );
    start(
        &format!("\thttp_port {}\n\thttps_port {tls}\n\tservers {{\n\t\tprotocols h1 h2 h2c\n\t}}\n", free_port()),
        &format!("http://localhost:{plain} {{\n{site}}}\nhttps://localhost:{tls} {{\n\ttls internal\n{site}}}\n"),
    )
    .await;
    let mut cfg =
        nginr::proxy::transport::tls_client_config(&nginr::proxy::transport::TransportCfg {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tcp = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    php_host(tcp, format!("https://localhost:{tls}")).await;
    let tcp = TcpStream::connect(("127.0.0.1", plain)).await.unwrap();
    php_host(tcp, format!("http://localhost:{plain}")).await;
}

async fn php_host<S>(io: S, base: String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut c, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(conn);
    let r = http::Request::get(format!("{base}/a?")).body(()).unwrap();
    let r = c.send_request(r, true).unwrap().0.await.unwrap();
    assert!(r.headers().contains_key("x-seen"), "{base}");
    let mut body = r.into_body();
    let mut all = Vec::new();
    while let Some(b) = body.data().await {
        all.extend(b.unwrap());
    }
    let all = String::from_utf8(all).unwrap();
    let host = base.split_once("//").unwrap().1;
    assert!(
        all.contains(&format!("HTTP_HOST={host}\n")),
        "{base}: {all}"
    );
    assert_eq!(all.matches("HTTP_HOST=").count(), 1);
}

/// A converted nginx config runs the same scripts as before, and never sends one as text.
#[tokio::test(flavor = "multi_thread")]
async fn php_from_an_nginx_config() {
    let php = fpm(|p, _| {
        let name = p.lines().find(|l| l.starts_with("SCRIPT_NAME="));
        format!("X-A: b\r\n\r\nran {}", name.unwrap_or("?")).into_bytes()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    for f in ["index.php", "other.php", "sub/index.php", "a.css"] {
        std::fs::write(dir.path().join(f), "source").unwrap();
    }
    let any = "location / { try_files $uri $uri/ /index.php?$args; }
               location ~ \\.php$ { add_header X-A 1; fastcgi_pass PHP; }";
    let one = "location / { try_files $uri /index.php$is_args$args; }
               location ~ ^/index\\.php(/|$) { fastcgi_pass PHP; internal; }";
    let last = "location / { rewrite ^/(.+)$ /index.php last; }
                location ~ \\.php$ { client_max_body_size 5m; fastcgi_pass PHP; }";
    for (site, asks) in [
        (
            any,
            vec![
                ("/", "ran SCRIPT_NAME=/index.php"),
                ("/none?a=b", "ran SCRIPT_NAME=/index.php"),
                ("/other.php", "ran SCRIPT_NAME=/other.php"),
                ("/sub/", "ran SCRIPT_NAME=/sub/index.php"),
                ("/sub", "ran SCRIPT_NAME=/sub/index.php"),
                ("/a.css", "source"),
            ],
        ),
        (
            one,
            vec![
                ("/", "ran SCRIPT_NAME=/index.php"),
                ("/none", "ran SCRIPT_NAME=/index.php"),
                ("/other.php", ""),
                ("/a.css", "source"),
            ],
        ),
        (last, vec![("/some/page", "ran SCRIPT_NAME=/index.php")]),
    ] {
        let port = free_port();
        let conf = format!(
            "server {{ listen {port}; root {}; index index.php index.html; {} }}",
            dir.path().display(),
            site.replace("PHP", &format!("127.0.0.1:{php}"))
        );
        let c = nginr::nginx_import::convert(&conf).unwrap();
        start("", &c.nginrfile).await;
        for (path, want) in asks {
            let r = reqwest::get(format!("http://127.0.0.1:{port}{path}"))
                .await
                .unwrap();
            let body = r.text().await.unwrap();
            assert_eq!(body.trim(), want, "{path}\n{}", c.nginrfile);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn addresses_from_an_nginx_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "a").unwrap();
    let root = dir.path().display();
    let port = free_port();
    let conf = format!(
        "server {{ listen {port}; root {root}; add_header X-F outer;
           rewrite ^/old/(.*)$ /new/$1 permanent; rewrite ^/in/(.*)$ /now/$1 last;
           location /now/ {{ return 200 $uri; }}
           location = /robots.txt {{ alias {root}/a.txt; }}
           location ~ ^/f/(.*)$ {{ alias {root}/$1; add_header X-F inner; }}
           location /app {{ try_files /a.txt =404; }}
           add_header Link one; add_header Link two; }}"
    );
    let c = nginr::nginx_import::convert(&conf).unwrap();
    start("", &c.nginrfile).await;
    let ask = |p: &'static str| get(port, p, "");
    let r = ask("/old/x/y").await.to_lowercase();
    assert!(
        r.contains(" 301 ") && r.contains("location: /new/x/y"),
        "{r}\n{}",
        c.nginrfile
    );
    assert!(ask("/in/x").await.ends_with("/now/x"));
    assert!(ask("/robots.txt").await.ends_with("\r\n\r\na"));
    let r = ask("/f/a.txt").await.to_lowercase();
    assert!(r.contains("x-f: inner") && !r.contains("outer"), "{r}");
    let r = ask("/app/x").await.to_lowercase();
    assert!(r.contains("x-f: outer") && r.ends_with("\r\n\r\na"), "{r}");
    assert!(r.contains("link: one") && r.contains("link: two"), "{r}");
}

/// What a Caddyfile says has to mean the same here.
#[tokio::test(flavor = "multi_thread")]
async fn rules_from_a_caddyfile() {
    let port = free_port();
    start(
        "",
        &format!(
            ":{port} {{
	@adm {{
		path /adm/*
		path /root/*
		method GET
		method POST
	}}
	@out not {{
		path /out /adm/* /root/* /q /none /h
	}}
	@q query a=1 b=2
	@h {{
		path /h
		header !X-Key
	}}
	respond ok 200
	respond @adm adm 403
	respond @out out 403
	respond @q q
	respond @h h
}}
"
        ),
    )
    .await;
    for (path, want) in [
        ("/adm/x", "adm"),
        ("/root/x", "adm"),
        ("/else", "out"),
        ("/out", "ok"),
        ("/q?a=1&b=2", "q"),
        ("/q?a=1", "ok"),
        ("/h", "h"),
    ] {
        let r = reqwest::get(format!("http://127.0.0.1:{port}{path}"));
        assert_eq!(r.await.unwrap().text().await.unwrap(), want, "{path}");
    }
    let port = free_port();
    start(
        "",
        &format!(":{port} {{\n\tallow 10.0.0.0/8\n\trespond in\n}}\n"),
    )
    .await;
    let r = reqwest::get(format!("http://127.0.0.1:{port}/"));
    assert_eq!(r.await.unwrap().status(), 403);
}

/// The order of a Caddyfile, and the ways to write one that people use.
#[tokio::test(flavor = "multi_thread")]
async fn a_caddyfile_means_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for (f, text) in [
        ("site/f.txt", "site"),
        ("site/dl/f.txt", "wrong"),
        ("site/sub/x.txt", "hidden"),
        ("dl/dl/f.txt", "dl"),
        ("inc/a/x.conf", "header X-A a"),
        ("inc/b/x.conf", "header X-B b"),
        ("inc/b/.x.conf.swp", "nonsense {"),
    ] {
        std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
        std::fs::write(d.join(f), text).unwrap();
    }
    let up = echo().await;
    let (p, q, with) = (free_port(), free_port(), free_port());
    let d = d.display();
    let src = format!(
        r#"(sn) {{
	header X-S {{args[1]}}
	@{{args[0]}} path {{args[2:]}}
	{{block}}
}}
http://other.test:{p},
http://site.test:{p} {{
	import {d}/inc/*/?.conf
	import sn some 1 /s1 /s2 {{
		respond @some block
	}}
	{{$NGINR_T_LINES:header X-E e}}
	{{$NGINR_T_NOTHING}}
	root * {d}/site
	root /dl/* {d}/dl
	vars v general
	vars /v* v longer
	rewrite /r1 /r2
	rewrite /r2 /r3
	@one path /two/*
	@both path /two/b/* /zzz/*
	handle @one {{
		respond one
	}}
	handle @both {{
		respond both
	}}
	respond /r* {{path}}
	respond /v* {{vars.v}}
	respond /a%20b spaced
	respond /text <<END
		  <p>
		END 203
	@num path_regexp ^/num/(\d+)$
	respond @num "{{re.1}} {{re.num.1}}"
	respond /x/* "{{file.base}} {{file.ext}} {{path.1}}"
	redir /old /new permanent
	error /err boom 403
	handle_errors {{
		respond "{{err.status_code}} {{err.status_text}} {{err.message}}"
	}}
	file_server {{
		hide sub/*
	}}
}}
http://site.test:{q} {{
	php_fastcgi 127.0.0.1:1
	reverse_proxy /app/* 127.0.0.1:{up}
}}
:{with} {{
	@near remote_ip {{$NGINR_T_NETS:10.0.0.0/8 127.0.0.1/32}}
	respond @near near
}}
"#
    );
    start("", &src).await;
    let r = get(p, "/f.txt", "").await.to_lowercase();
    for h in ["x-a: a", "x-b: b", "x-s: 1", "x-e: e"] {
        assert!(r.contains(h), "{h}\n{r}");
    }
    for (path, want) in [
        ("/f.txt", "\r\nsite"),
        ("/dl/f.txt", "\r\ndl"),
        ("/s2", "\r\nblock"),
        ("/r1", "\r\n/r2"),
        ("/two/b/c", "\r\none"),
        ("/v", "\r\nlonger"),
        ("/a%20b", "\r\nspaced"),
        ("/text", "\r\n  <p>"),
        ("/num/42", "\r\n42 42"),
        ("/x/y/a.tar.gz", "\r\na.tar .gz y"),
        ("/err", "\r\n403 Forbidden boom"),
    ] {
        let r = get(p, path, "").await;
        assert!(r.ends_with(want), "{path}\n{r}");
    }
    assert!(get(p, "/text", "").await.contains(" 203 "));
    assert!(get(p, "/old", "").await.contains(" 301 "));
    assert!(!get(p, "/sub/x.txt", "").await.contains("hidden"));
    assert!(get(with, "/", "").await.ends_with("near"));
    assert!(get(q, "/app/x", "").await.contains(" 200 "));
}

/// `example.com, :80` answers to every name, and what is sent to HTTPS keeps its method.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_and_all_others() {
    let (p, http, https) = (free_port(), free_port(), free_port());
    start(
        &format!("http_port {http}\nhttps_port {https}\n"),
        &format!(
            "http://one.test:{p}, http://:{p} {{\n\trespond one\n}}
http://two.test:{p} {{\n\trespond two\n}}
site.test {{\n\ttls internal\n\trespond ok\n}}\n"
        ),
    )
    .await;
    let ask = async |host: &str| {
        let r = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        raw(p, r.as_bytes()).await
    };
    assert!(ask("one.test").await.ends_with("one"));
    assert!(ask("two.test").await.ends_with("two"));
    assert!(ask("other.test").await.ends_with("one"));
    let r = get(http, "/x", "").await;
    assert!(
        r.contains(" 308 ") && r.contains(&format!("https://site.test:{https}/x")),
        "{r}"
    );
}

/// `systemctl reload` works without the admin API, and finds one that listens elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn reload_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("Nginrfile");
    let (port, admin) = (free_port(), free_port());
    for how in ["off".to_string(), format!("127.0.0.1:{admin}")] {
        let write = |text: &str| {
            let head = format!(
                "{{\n\tadmin {how}\n\tstorage {}\n}}\n",
                dir.path().display()
            );
            std::fs::write(&file, format!("{head}:{port} {{\n\t{text}\n}}\n")).unwrap();
        };
        write("respond old");
        let mut proc = spawn(&file);
        up(port).await;
        let pid = proc.id().unwrap().to_string();
        let reload = || {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nginr"));
            c.args(["reload", "--config"]).arg(&file);
            if how == "off" {
                c.env("MAINPID", &pid);
            }
            c.run()
        };
        write("respond new");
        let o = reload();
        assert!(o.status.success(), "{how} {o:?}");
        until("the new config", async || {
            get(port, "/", "").await.ends_with("new")
        })
        .await;
        write("nonsense");
        assert!(!reload().status.success(), "{how}");
        assert!(get(port, "/", "").await.ends_with("new"));
        proc.kill().await.unwrap();
    }
}
