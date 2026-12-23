//! End-to-end tests: real listeners, real upstreams, real HTTP clients.

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nginr::server::Server;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::free_port;

async fn start(src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let tmp = tempfile::tempdir().unwrap();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\n{src}",
        tmp.path().display()
    );
    std::mem::forget(tmp);
    let rt = nginr::config::build::load_str(&src, "test")
        .unwrap_or_else(|e| panic!("config: {e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    s
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// A tiny backend that reports who it is and counts hits; optional delay.
async fn backend(name: &'static str, delay_ms: u64, hits: Arc<AtomicUsize>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let hits = hits.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let xff = req
                            .headers()
                            .get("x-forwarded-for")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = format!("{name}|{}|{}|{xff}|{host}", req.method(), req.uri());
                        let mut r = hyper::Response::new(Full::new(Bytes::from(body)));
                        if req.uri().path() == "/cacheable" {
                            r.headers_mut()
                                .insert("cache-control", "public, max-age=60".parse().unwrap());
                        }
                        if req.uri().path() == "/fail" {
                            *r.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        Ok::<_, std::convert::Infallible>(r)
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn respond_headers_placeholders() {
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\theader X-Powered-By nginr\n\theader -Server\n\trespond /hello \"hi {{query.name}} from {{path}}\" 201\n\trespond /json `{{\"ok\":true}}`\n}}\n"
    ))
    .await;
    let c = client();
    let r = c
        .get(format!("http://127.0.0.1:{p}/hello?name=Ana"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.headers()["x-powered-by"], "nginr");
    assert!(r.headers().get("server").is_none());
    assert_eq!(r.text().await.unwrap(), "hi Ana from /hello");
    let r = c
        .get(format!("http://127.0.0.1:{p}/json"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-type"], "application/json");
    // nothing matched → 404
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/nope"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn file_server_features() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(dir.path().join("big.txt"), "0123456789".repeat(1000)).unwrap();
    std::fs::write(dir.path().join("app.js"), "console.log(1)").unwrap();
    std::fs::write(dir.path().join("app.js.gz"), "GZDATA").unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("sub/a.txt"), "a").unwrap();
    std::fs::write(dir.path().join(".env"), "SECRET").unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\troot * {}\n\tfile_server browse {{\n\t\tprecompressed gzip\n\t\thide .env\n\t}}\n}}\n",
        dir.path().display()
    ))
    .await;
    let c = client();
    let base = format!("http://127.0.0.1:{p}");
    let r = c.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let etag = r.headers()["etag"].to_str().unwrap().to_string();
    assert_eq!(r.text().await.unwrap(), "<h1>home</h1>");
    // conditional
    let r = c
        .get(format!("{base}/"))
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 304);
    // range
    let r = c
        .get(format!("{base}/big.txt"))
        .header("range", "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.headers()["content-range"], "bytes 10-19/10000");
    assert_eq!(r.text().await.unwrap(), "0123456789");
    // precompressed sidecar
    let r = c
        .get(format!("{base}/app.js"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-encoding"], "gzip");
    assert_eq!(r.text().await.unwrap(), "GZDATA");
    // directory redirect + listing
    let r = c.get(format!("{base}/sub")).send().await.unwrap();
    assert_eq!(r.status(), 308);
    let r = c.get(format!("{base}/sub/")).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("a.txt"));
    // hidden + traversal
    assert_eq!(
        c.get(format!("{base}/.env")).send().await.unwrap().status(),
        404
    );
    let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", p))
        .await
        .unwrap();
    raw.write_all(b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = String::new();
    raw.read_to_string(&mut buf).await.unwrap();
    assert!(buf.starts_with("HTTP/1.1 404"), "{buf}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_proxy_lb_failover_and_headers() {
    let (h1, h2) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let b1 = backend("b1", 0, h1.clone()).await;
    let b2 = backend("b2", 0, h2.clone()).await;
    let dead = free_port();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\treverse_proxy 127.0.0.1:{b1} 127.0.0.1:{b2} 127.0.0.1:{dead} {{\n\t\tlb_policy round_robin\n\t\tlb_retries 2\n\t\theader_up X-Extra yes\n\t\theader_down X-Proxied 1\n\t}}\n}}\n"
    ))
    .await;
    let c = client();
    for _ in 0..12 {
        let r = c
            .get(format!("http://127.0.0.1:{p}/x?y=1"))
            .header("host", "site.test")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "failover should hide the dead upstream");
        assert_eq!(r.headers()["x-proxied"], "1");
        let body = r.text().await.unwrap();
        let parts: Vec<&str> = body.split('|').collect();
        assert_eq!(parts[1], "GET");
        assert_eq!(parts[2], "/x?y=1");
        assert_eq!(parts[3], "127.0.0.1", "X-Forwarded-For set to client IP");
        assert_eq!(parts[4], "site.test", "Host preserved for http upstreams");
    }
    let (a, b) = (h1.load(Ordering::SeqCst), h2.load(Ordering::SeqCst));
    assert_eq!(a + b, 12);
    assert!(a >= 4 && b >= 4, "load spread: {a} / {b}");
    let st = nginr::proxy::upstream::status_all();
    let d = st
        .iter()
        .find(|u| u.address.ends_with(&format!(":{dead}")))
        .unwrap();
    assert!(d.passive_down, "dead upstream should be marked down");
}

#[tokio::test(flavor = "multi_thread")]
async fn spoofed_xff_is_replaced() {
    let b = backend("b", 0, Arc::new(AtomicUsize::new(0))).await;
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{b}\n}}\n")).await;
    let body = client()
        .get(format!("http://127.0.0.1:{p}/"))
        .header("x-forwarded-for", "6.6.6.6")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body.split('|').nth(3).unwrap(), "127.0.0.1");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_upstream_gives_502_and_handle_errors() {
    let dead = free_port();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\treverse_proxy 127.0.0.1:{dead}\n\thandle_errors {{\n\t\trespond \"oops {{err.status_code}}\"\n\t}}\n}}\n"
    ))
    .await;
    let r = client()
        .get(format!("http://127.0.0.1:{p}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 502);
    assert_eq!(r.text().await.unwrap(), "oops 502");
}

#[tokio::test(flavor = "multi_thread")]
async fn nginx_location_semantics() {
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\
         \tlocation = /exact {{\n\t\trespond exact\n\t}}\n\
         \tlocation ^~ /static/ {{\n\t\trespond static\n\t}}\n\
         \tlocation ~* \\.(png|jpg)$ {{\n\t\trespond \"image {{vars.1}}\"\n\t}}\n\
         \tlocation /api/ {{\n\t\trespond api\n\t}}\n\
         \tlocation / {{\n\t\trespond root\n\t}}\n}}\n"
    ))
    .await;
    let c = client();
    let get = |path: &str| {
        let c = c.clone();
        let url = format!("http://127.0.0.1:{p}{path}");
        async move { c.get(url).send().await.unwrap().text().await.unwrap() }
    };
    assert_eq!(get("/exact").await, "exact");
    assert_eq!(get("/exact/more").await, "root");
    assert_eq!(
        get("/static/a.png").await,
        "static",
        "^~ stops regex search"
    );
    assert_eq!(
        get("/api/a.PNG").await,
        "image PNG",
        "regex beats plain prefix"
    );
    assert_eq!(get("/api/users").await, "api");
    assert_eq!(get("/other").await, "root");
}

#[tokio::test(flavor = "multi_thread")]
async fn handle_and_handle_path() {
    let b = backend("api", 0, Arc::new(AtomicUsize::new(0))).await;
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\thandle_path /api/* {{\n\t\treverse_proxy 127.0.0.1:{b}\n\t}}\n\thandle /admin* {{\n\t\trespond admin 403\n\t}}\n\thandle {{\n\t\trespond fallback\n\t}}\n}}\n"
    ))
    .await;
    let c = client();
    let body = c
        .get(format!("http://127.0.0.1:{p}/api/users/1"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        body.split('|').nth(2).unwrap(),
        "/users/1",
        "prefix stripped"
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/admin"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/zzz"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "fallback"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn encode_gzip_and_zstd() {
    let p = free_port();
    let big = "hello world ".repeat(500);
    let _s = start(&format!(
        ":{p} {{\n\tencode zstd gzip\n\trespond \"{big}\"\n}}\n"
    ))
    .await;
    let c = client();
    let r = c
        .get(format!("http://127.0.0.1:{p}/"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-encoding"], "gzip");
    assert!(
        r.headers()["vary"]
            .to_str()
            .unwrap()
            .contains("Accept-Encoding")
    );
    let bytes = r.bytes().await.unwrap();
    assert!(bytes.len() < big.len() / 10);
    let r = c
        .get(format!("http://127.0.0.1:{p}/"))
        .header("accept-encoding", "br, zstd")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-encoding"], "zstd");
    let r = c
        .get(format!("http://127.0.0.1:{p}/"))
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("content-encoding").is_none());
    assert_eq!(r.text().await.unwrap(), big);
}

#[tokio::test(flavor = "multi_thread")]
async fn basic_auth_and_access_rules() {
    let hash = bcrypt::hash("s3cret", 4).unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\tbasic_auth /private/* {{\n\t\talice {hash}\n\t}}\n\tdeny 127.0.0.2\n\trespond \"user={{user}}\"\n}}\n"
    ))
    .await;
    let c = client();
    let url = format!("http://127.0.0.1:{p}/private/x");
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    assert_eq!(
        c.get(&url)
            .basic_auth("alice", Some("wrong"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let r = c
        .get(&url)
        .basic_auth("alice", Some("s3cret"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "user=alice");
}

#[tokio::test(flavor = "multi_thread")]
async fn access_allow_deny_first_match() {
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\tallow 10.0.0.0/8\n\tdeny all\n\trespond ok\n}}\n"
    ))
    .await;
    assert_eq!(
        client()
            .get(format!("http://127.0.0.1:{p}/"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let q = free_port();
    let _s2 = start(&format!(
        ":{q} {{\n\tallow 127.0.0.1\n\tdeny all\n\trespond ok\n}}\n"
    ))
    .await;
    assert_eq!(
        client()
            .get(format!("http://127.0.0.1:{q}/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_429() {
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\trate_limit 5r/m\n\trespond ok\n}}\n")).await;
    let c = client();
    let mut codes = vec![];
    for _ in 0..8 {
        codes.push(
            c.get(format!("http://127.0.0.1:{p}/"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
        );
    }
    assert_eq!(&codes[..5], &[200; 5]);
    assert_eq!(codes[7], 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_hit_and_lock_prevents_stampede() {
    let hits = Arc::new(AtomicUsize::new(0));
    let b = backend("c", 300, hits.clone()).await;
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\tcache {{\n\t\tzone t1\n\t}}\n\treverse_proxy 127.0.0.1:{b}\n}}\n"
    ))
    .await;
    let c = client();
    let url = format!("http://127.0.0.1:{p}/cacheable");
    // 20 concurrent misses → exactly one origin fetch
    let mut tasks = vec![];
    for _ in 0..20 {
        let c = c.clone();
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            c.get(url).send().await.unwrap().status()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "cache lock must coalesce concurrent misses"
    );
    let r = c.get(&url).send().await.unwrap();
    assert_eq!(r.headers()["x-cache"], "HIT");
    // uncacheable path goes to origin each time
    c.get(format!("http://127.0.0.1:{p}/nocache"))
        .send()
        .await
        .unwrap();
    c.get(format!("http://127.0.0.1:{p}/nocache"))
        .send()
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn hot_reload_keeps_listener() {
    let p = free_port();
    let s = start(&format!(":{p} {{\n\trespond v1\n}}\n")).await;
    let c = client();
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "v1"
    );
    let q = free_port();
    let rt = nginr::config::build::load_str(
        &format!("{{\n\tadmin off\n}}\n:{p} {{\n\trespond v2\n}}\n:{q} {{\n\trespond new\n}}\n"),
        "t",
    )
    .unwrap();
    s.apply(rt).await.unwrap();
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "v2"
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{q}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "new"
    );
    // a bad config is rejected and the old one keeps serving
    assert!(nginr::config::build::load_str(":1 {\n\tbogus\n}\n", "t").is_err());
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "v2"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn https_with_internal_ca_and_h2() {
    let p = free_port();
    let _s = start(&format!(
        "https://localhost:{p} {{\n\trespond \"secure {{scheme}} {{proto}}\"\n}}\n"
    ))
    .await;
    let c = client();
    let r = c
        .get(format!("https://localhost:{p}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_2);
    assert_eq!(r.text().await.unwrap(), "secure https HTTP/2.0");
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects() {
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\tredir /old /new permanent\n\tredir /tmp https://example.com{{uri}}\n\trespond ok\n}}\n")).await;
    let c = client();
    let r = c
        .get(format!("http://127.0.0.1:{p}/old"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 308);
    assert_eq!(r.headers()["location"], "/new");
    let r = c
        .get(format!("http://127.0.0.1:{p}/tmp?a=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "https://example.com/tmp?a=1");
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_style_upgrade_through_proxy() {
    // upstream: accepts Upgrade and echoes bytes back
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = s.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(req.to_ascii_lowercase().contains("upgrade: echo"), "{req}");
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
        )
        .await
        .unwrap();
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            s.write_all(&buf[..n]).await.unwrap();
        }
    });
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", p))
        .await
        .unwrap();
    c.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = c.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101"));
    c.write_all(b"ping-123").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping-123");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_stream_proxy() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up: SocketAddr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                let n = s.read(&mut b).await.unwrap();
                s.write_all(&[b"echo:".as_slice(), &b[..n]].concat())
                    .await
                    .unwrap();
            });
        }
    });
    let p = free_port();
    let _s = start(&format!("tcp/127.0.0.1:{p} {{\n\tproxy {up}\n}}\n")).await;
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", p))
        .await
        .unwrap();
    c.write_all(b"abc").await.unwrap();
    let mut b = vec![0u8; 64];
    let n = c.read(&mut b).await.unwrap();
    assert_eq!(&b[..n], b"echo:abc");
}

#[tokio::test(flavor = "multi_thread")]
async fn try_files_spa_fallback() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "SPA").unwrap();
    std::fs::write(dir.path().join("real.txt"), "real").unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\troot * {}\n\ttry_files {{path}} /index.html\n\tfile_server\n}}\n",
        dir.path().display()
    ))
    .await;
    let c = client();
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/real.txt"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "real"
    );
    assert_eq!(
        c.get(format!("http://127.0.0.1:{p}/some/route"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "SPA"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn virtual_hosts_on_one_port() {
    let p = free_port();
    let _s = start(&format!(
        "http://a.test:{p} {{\n\trespond A\n}}\nhttp://*.b.test:{p} {{\n\trespond B\n}}\n:{p} {{\n\trespond default\n}}\n"
    ))
    .await;
    let c = client();
    let get = |h: &'static str| {
        let c = c.clone();
        async move {
            c.get(format!("http://127.0.0.1:{p}/"))
                .header("host", h)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        }
    };
    assert_eq!(get("a.test").await, "A");
    assert_eq!(get("x.b.test").await, "B");
    assert_eq!(get("zzz.test").await, "default");
}

/// Reloading is not allowed to cost a single request: clients keep opening connections and
/// sending requests on idle ones while the config is swapped over and over, and a tunnel
/// opened before the first reload still carries data after the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reloads_under_load_lose_nothing() {
    // upstream: answers plain requests, and echoes bytes after an Upgrade
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut tunnel = false;
                // bytes of a request head that has not fully arrived yet
                let mut pending: Vec<u8> = Vec::new();
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    if tunnel {
                        if s.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    pending.extend_from_slice(&buf[..n]);
                    let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let req = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
                    pending.drain(..end + 4);
                    let reply: &[u8] = if req.contains("upgrade: echo") {
                        tunnel = true;
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nup"
                    };
                    if s.write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    let (p, q) = (free_port(), free_port());
    let config = |n: usize| {
        format!(
            ":{p} {{\n\theader X-Gen {n}\n\troot * {}\n\tfile_server\n}}\n:{q} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
            dir.path().display()
        )
    };
    let s = start(&config(0)).await;

    let mut tunnel = tokio::net::TcpStream::connect(("127.0.0.1", q))
        .await
        .unwrap();
    tunnel
        .write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let head = read_response(&mut tunnel).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let mut jobs = Vec::new();
    for worker in 0..8 {
        let (stop, done) = (stop.clone(), done.clone());
        jobs.push(tokio::spawn(async move {
            let (port, want) = if worker % 2 == 0 {
                (p, "alpha")
            } else {
                (q, "up")
            };
            let mut failures = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                // a new connection, then a few requests on it with pauses in between
                let Ok(mut c) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
                    failures.push("connect refused".to_string());
                    continue;
                };
                for _ in 0..4 {
                    if c.write_all(b"GET /a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
                        .await
                        .is_err()
                    {
                        failures.push("write failed".into());
                        break;
                    }
                    match read_response(&mut c).await {
                        Ok(text) => {
                            if !text.starts_with("HTTP/1.1 200") || !text.ends_with(want) {
                                failures.push(format!("bad answer: {text}"));
                            }
                            done.fetch_add(1, Ordering::Relaxed);
                        }
                        other => {
                            failures.push(format!("no answer: {other:?}"));
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            failures
        }));
    }
    for n in 1..=150 {
        let src = format!("{{\n\tadmin off\n}}\n{}", config(n));
        let rt = nginr::config::build::load_str(&src, "t").unwrap();
        s.apply(rt).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let mut failures = Vec::new();
    for j in jobs {
        failures.extend(j.await.unwrap());
    }
    assert!(
        failures.is_empty(),
        "{} failures, first: {}",
        failures.len(),
        failures[0]
    );
    assert!(
        done.load(Ordering::Relaxed) > 500,
        "{} requests",
        done.load(Ordering::Relaxed)
    );

    // the last config is the one serving
    let text = raw_get(p, "/a.txt").await;
    assert!(text.to_ascii_lowercase().contains("x-gen: 150"), "{text}");
    // and the tunnel from before the first reload is still open
    tunnel.write_all(b"still-here").await.unwrap();
    let echo = &mut buf[..b"still-here".len()];
    tokio::time::timeout(Duration::from_secs(5), tunnel.read_exact(echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo, b"still-here");
}

/// Read one whole response: the head, then as many body bytes as Content-Length says.
async fn read_response<S: tokio::io::AsyncRead + Unpin>(c: &mut S) -> std::io::Result<String> {
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    let read = async {
        loop {
            if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if got.len() >= end + 4 + len {
                    return Ok(());
                }
            }
            match c.read(&mut buf).await? {
                0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                n => got.extend_from_slice(&buf[..n]),
            }
        }
    };
    match tokio::time::timeout(Duration::from_secs(5), read).await {
        Ok(Ok(())) => Ok(String::from_utf8_lossy(&got).into_owned()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

async fn raw_get(port: u16, path: &str) -> String {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// A server that stops (or hands over to a new binary) answers every request that was on
/// its way and says `Connection: close` before it closes a connection.
#[tokio::test(flavor = "multi_thread")]
async fn draining_loses_no_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.txt"), "hello").unwrap();
    let (up, files, proxy, full) = (free_port(), free_port(), free_port(), free_port());
    nginr::init_crypto();
    let start = async |src: String| {
        let rt = nginr::config::build::load_str(&src, "test").unwrap();
        let s = nginr::server::Server::new(rt, None);
        s.start().await.unwrap();
        s
    };
    let head = format!("{{\n\tadmin off\n\tstorage {}\n}}\n", d.path().display());
    let _up = start(format!("{head}:{up} {{\n\trespond hello\n}}\n")).await;
    let s = start(format!(
        "{head}:{files} {{\n\troot * {}\n\tfile_server\n}}\n:{proxy} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n:{full} {{\n\trespond hello\n}}\n",
        d.path().display()
    ))
    .await;
    let mut clients = Vec::new();
    for i in 0..30 {
        let port = [files, proxy, full][i % 3];
        clients.push(tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let mut n = 0;
            loop {
                let sent = c.write_all(b"GET /a.txt HTTP/1.1\r\nHost: t\r\n\r\n").await;
                assert!(sent.is_ok(), "client {i}: closed without notice after {n}");
                let mut got = Vec::new();
                while !got.ends_with(b"\r\n\r\nhello") {
                    let mut b = [0u8; 2048];
                    let k = c.read(&mut b).await.unwrap_or(0);
                    assert!(k > 0, "client {i}: request {n} was lost");
                    got.extend_from_slice(&b[..k]);
                }
                n += 1;
                let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
                if text.contains("\r\nconnection: close\r\n") {
                    return n;
                }
                tokio::time::sleep(std::time::Duration::from_millis(i as u64 % 4)).await;
            }
        }));
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    s.trigger_shutdown();
    let end = std::time::Duration::from_secs(5);
    for c in clients {
        let n = tokio::time::timeout(end, c).await.unwrap().unwrap();
        assert!(n > 1);
    }
    tokio::time::timeout(end, s.wait_shutdown()).await.unwrap();
}
