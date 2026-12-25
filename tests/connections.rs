//! Connections that wait, move, or end at an unusual moment.

use nginr::server::Server;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

mod common;
use common::free_port;

/// Sends a request down the full pipeline.
const FULL: &str = "\theader X-Uri {http.request.uri}\n";

fn load(dir: &Path, global: &str, src: &str) -> nginr::config::build::Runtime {
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}}}\n{src}",
        dir.display()
    );
    nginr::config::build::load_str(&src, "test").unwrap_or_else(|e| panic!("{e}\n{src}"))
}

async fn start(global: &str, src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let s = Server::new(load(&dir, global, src), None);
    s.start().await.unwrap();
    s
}

fn limits(idle: &str, head: &str) -> String {
    format!(
        "\tservers {{\n\t\tprotocols h1 h2 h2c\n\t\ttimeouts {{\n\t\t\tidle {idle}\n\t\t\tread_header {head}\n\t\t}}\n\t}}\n"
    )
}

async fn head(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    while !out.ends_with(b"\r\n\r\n") {
        match s.read_u8().await {
            Ok(b) => out.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8(out).unwrap()
}

/// An app that does `f` with every connection, given the number of the connection.
async fn app<F, R>(f: F) -> u16
where
    F: Fn(usize, TcpStream) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(f(n, s));
            n += 1;
        }
    });
    port
}

async fn in_time<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), f)
        .await
        .expect("in time")
}

async fn get(port: u16, more: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = format!("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{more}\r\n");
    s.write_all(r.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = in_time(s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_may_refuse_an_upload_before_it_is_there() {
    for stays in [false, true] {
        let up = app(move |_, mut s| async move {
            if !head(&mut s).await.starts_with("POST") {
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                return;
            }
            sleep(Duration::from_millis(200)).await;
            let no = "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig";
            let _ = s.write_all(no.as_bytes()).await;
            if stays {
                sleep(Duration::from_secs(20)).await;
            }
        })
        .await;
        for more in ["", FULL] {
            let port = free_port();
            let _s = start(
                "",
                &format!(":{port} {{\n{more}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
            )
            .await;
            let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (mut r, mut w) = s.into_split();
            tokio::spawn(async move {
                let ask = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 30000000\r\n\r\n";
                let _ = w.write_all(ask.as_bytes()).await;
                let _ = w.write_all(&vec![b'x'; 30_000_000]).await;
                sleep(Duration::from_secs(5)).await;
            });
            let mut b = [0; 12];
            in_time(r.read_exact(&mut b)).await.unwrap();
            assert_eq!(&b, b"HTTP/1.1 413", "stays {stays}, {more}");
            // and that was no failure of the app
            assert!(get(port, "").await.starts_with("HTTP/1.1 200"));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_websocket_does_not_get_the_page_from_the_cache() {
    let up = app(|_, mut s| async move {
        let ws = head(&mut s).await.to_ascii_lowercase().contains("upgrade: websocket");
        let r = match ws {
            true => "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            false => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npage",
        };
        let _ = s.write_all(r.as_bytes()).await;
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    get(port, "").await;
    assert!(get(port, "").await.contains("X-Cache: HIT"));
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ask =
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    s.write_all(ask.as_bytes()).await.unwrap();
    let r = in_time(head(&mut s)).await;
    assert!(r.starts_with("HTTP/1.1 101"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn one_takes_the_place_of_a_visitor_who_left() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let up = app(move |_, mut s| {
        let seen = seen.clone();
        async move {
            head(&mut s).await;
            seen.fetch_add(1, Ordering::SeqCst);
            sleep(Duration::from_millis(700)).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    first
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    sleep(Duration::from_millis(150)).await;
    let all: Vec<_> = (0..10)
        .map(|_| tokio::spawn(async move { get(port, "").await }))
        .collect();
    sleep(Duration::from_millis(200)).await;
    drop(first);
    for a in all {
        assert!(a.await.unwrap().ends_with("ok"));
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_handshake_that_hangs_is_an_app_that_is_down() {
    let hangs = app(|_, s| async move {
        sleep(Duration::from_secs(20)).await;
        drop(s);
    })
    .await;
    let (port, tls) = (free_port(), free_port());
    let _app = start(
        &format!("\thttp_port {}\n\thttps_port {tls}\n", free_port()),
        &format!("https://localhost:{tls} {{\n\ttls internal\n\trespond well\n}}\n"),
    )
    .await;
    let _s = start(
        "",
        &format!(
            ":{port} {{\n\treverse_proxy https://127.0.0.1:{hangs} https://localhost:{tls} {{\n\t\tlb_policy first\n\t\theader_up Host localhost\n\t\ttransport http {{\n\t\t\ttls_insecure_skip_verify\n\t\t\tdial_timeout 500ms\n\t\t}}\n\t}}\n}}\n"
        ),
    )
    .await;
    let t = Instant::now();
    let r = get(port, "").await;
    assert!(r.ends_with("well"), "{r}");
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_goes_on_when_its_listener_moves() {
    nginr::init_crypto();
    let (fast, full) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let src = |bind: &str| {
        format!(":{fast} {{\n{bind}\trespond ok\n}}\n:{full} {{\n{bind}{FULL}\trespond ok\n}}\n")
    };
    let s = Server::new(load(dir.path(), "", &src("")), None);
    s.start().await.unwrap();
    let mut open = Vec::new();
    for port in [fast, full] {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        ask(&mut c).await;
        open.push(c);
    }
    s.apply(load(dir.path(), "", &src("\tbind 127.0.0.1\n")))
        .await
        .unwrap();
    for c in &mut open {
        for _ in 0..2 {
            ask(c).await;
        }
    }
}

/// A request on a connection that stays open, answered with `ok`.
async fn ask(c: &mut TcpStream) {
    c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let h = in_time(head(c)).await;
    assert!(h.starts_with("HTTP/1.1 200"), "{h}");
    let mut b = [0; 2];
    in_time(c.read_exact(&mut b)).await.unwrap();
}

/// How long until the other side closes.
async fn closes(c: &mut TcpStream) -> Duration {
    let t = Instant::now();
    let _ = in_time(c.read_to_end(&mut Vec::new())).await;
    t.elapsed()
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_for_a_request_is_not_waiting_for_its_head() {
    // says something at once and again after a time longer than all limits
    let up = app(|_, mut s| async move {
        head(&mut s).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
            .await;
        sleep(Duration::from_millis(3500)).await;
        let _ = s.write_all(b"k").await;
        sleep(Duration::from_secs(5)).await;
    })
    .await;
    let (page, slow) = (free_port(), free_port());
    let _s = start(
        &limits("2500ms", "600ms"),
        &format!(":{page} {{\n{FULL}\trespond ok\n}}\n:{slow} {{\n{FULL}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let idle = async {
        let mut c = TcpStream::connect(("127.0.0.1", page)).await.unwrap();
        ask(&mut c).await;
        sleep(Duration::from_millis(1300)).await;
        ask(&mut c).await;
        let t = closes(&mut c).await;
        assert!(
            t > Duration::from_millis(2000) && t < Duration::from_secs(4),
            "{t:?}"
        );
    };
    let half = async {
        let mut c = TcpStream::connect(("127.0.0.1", page)).await.unwrap();
        ask(&mut c).await;
        c.write_all(b"GET / HTTP/1.1\r\nHo").await.unwrap();
        let t = closes(&mut c).await;
        assert!(t < Duration::from_millis(2000), "{t:?}");
    };
    let answer = async {
        let mut c = TcpStream::connect(("127.0.0.1", slow)).await.unwrap();
        ask(&mut c).await;
    };
    tokio::join!(idle, half, answer);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paused_download_does_not_end_the_others() {
    let up = app(|_, mut s| async move {
        head(&mut s).await;
        sleep(Duration::from_millis(3500)).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("video"), vec![b'v'; 5_000_000]).unwrap();
    let (plain, tls) = (free_port(), free_port());
    let site = format!(
        "\thandle /slow {{\n\t\treverse_proxy 127.0.0.1:{up}\n\t}}\n\thandle {{\n\t\troot * {}\n\t\tfile_server\n\t}}\n",
        dir.path().display()
    );
    let _s = start(
        &format!("\thttp_port {}\n\thttps_port {tls}\n{}", free_port(), limits("1s", "1s")),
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
    let own = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    let hyper = TcpStream::connect(("127.0.0.1", plain)).await.unwrap();
    tokio::join!(
        paused(own, format!("https://localhost:{tls}")),
        paused(hyper, format!("http://localhost:{plain}"))
    );
}

async fn paused<S>(io: S, base: String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut c, conn) = h2::client::handshake(io).await.unwrap();
    tokio::spawn(conn);
    let get = |p: &str| http::Request::get(format!("{base}{p}")).body(()).unwrap();
    let (video, _) = c.send_request(get("/video"), true).unwrap();
    // the window is never opened again
    let _video = in_time(video).await.unwrap();
    let (slow, _) = c.send_request(get("/slow"), true).unwrap();
    let r = in_time(slow)
        .await
        .unwrap_or_else(|e| panic!("{base}: {e}"));
    assert_eq!(r.status(), 200, "{base}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_balancer_may_speak_for_itself() {
    let port = free_port();
    let _s = start(
        "\tproxy_protocol 127.0.0.1/32\n",
        &format!(":{port} {{\n\trespond \"{{remote_host}}\"\n}}\n"),
    )
    .await;
    let mut v2 = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    v2.extend([0x20, 0, 0, 0]);
    for first in [b"PROXY UNKNOWN\r\n".to_vec(), v2] {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(&first).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        in_time(s.read_to_string(&mut out)).await.unwrap();
        assert!(out.ends_with("127.0.0.1"), "{out}");
    }
}

/// A certificate for `localhost` and its key, as files. Returns the certificate.
fn cert(dir: &Path, name: &str) -> Vec<u8> {
    let c = rcgen::generate_simple_self_signed(["moves.test".to_string()]).unwrap();
    std::fs::write(dir.join(format!("{name}.crt")), c.cert.pem()).unwrap();
    std::fs::write(
        dir.join(format!("{name}.key")),
        c.signing_key.serialize_pem(),
    )
    .unwrap();
    c.cert.der().to_vec()
}

async fn shown(port: u16) -> Vec<u8> {
    shown_for(port, "moves.test").await
}

async fn shown_for(port: u16, name: &'static str) -> Vec<u8> {
    let cfg = nginr::proxy::transport::tls_client_config(&nginr::proxy::transport::TransportCfg {
        insecure: true,
        ..Default::default()
    })
    .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(name).unwrap();
    let s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reload_brings_its_certificates_or_changes_nothing() {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (one, two) = (cert(d, "one"), cert(d, "two"));
    let (port, http) = (free_port(), free_port());
    let global = format!("\thttp_port {http}\n\thttps_port {port}\n");
    let src = |crt: &str, key: &str, more: &str| {
        let d = d.display();
        load(
            dir.path(),
            &global,
            &format!(
                "https://moves.test:{port} {{\n\ttls {d}/{crt}.crt {d}/{key}.key\n\trespond ok\n}}\n{more}"
            ),
        )
    };
    let s = Server::new(src("one", "one", ""), None);
    s.start().await.unwrap();
    assert!(shown(port).await == one);
    // a key of another certificate
    assert!(s.apply(src("two", "one", "")).await.is_err());
    assert!(shown(port).await == one);
    // a reload that fails for another reason
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = taken.local_addr().unwrap().port();
    let more = format!("http://moves.test:{at} {{\n\tbind 127.0.0.1\n\trespond ok\n}}\n");
    assert!(s.apply(src("two", "two", &more)).await.is_err());
    assert!(shown(port).await == one);
    s.apply(src("two", "two", "")).await.unwrap();
    assert!(shown(port).await == two);
    // and one that is gone from the configuration is not shown any more
    let own = format!("https://moves.test:{port} {{\n\ttls internal\n\trespond ok\n}}\n");
    s.apply(load(d, &global, &own)).await.unwrap();
    let now = shown(port).await;
    assert!(now != one && now != two);
}

/// An app that gives each path one answer, and how often it was asked.
async fn pages(f: fn(&str) -> String) -> (u16, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let port = app(move |_, mut s| {
        let seen = seen.clone();
        async move {
            let h = head(&mut s).await;
            seen.fetch_add(1, Ordering::SeqCst);
            let r = f(h.split(' ').nth(1).unwrap_or(""));
            let _ = s.write_all(r.as_bytes()).await;
        }
    })
    .await;
    (port, count)
}

async fn raw(port: u16, r: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(r.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = in_time(s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn plain(path: &str, more: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{more}\r\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_of_a_cached_page() {
    let (up, count) = pages(|_| {
        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nLast-Modified: Thu, 24 Dec 2026 10:00:00 GMT\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789".into()
    })
    .await;
    let port = free_port();
    let cache = "\tcache {\n\t\tttl 1m\n\t}\n";
    let _s = start(
        "",
        &format!(":{port} {{\n{cache}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    raw(port, &plain("/", "")).await;
    for (more, status, body) in [
        ("Range: bytes=2-4\r\n", 206, "234"),
        ("Range: bytes=-3\r\n", 206, "789"),
        ("Range: bytes=20-\r\n", 416, ""),
        ("Range: bytes=2-4\r\nIf-Range: \"v1\"\r\n", 206, "234"),
        (
            "Range: bytes=2-4\r\nIf-Range: Thu, 24 Dec 2026 10:00:00 GMT\r\n",
            206,
            "234",
        ),
        // what the client has is of an older page
        (
            "Range: bytes=2-4\r\nIf-Range: \"v0\"\r\n",
            200,
            "0123456789",
        ),
    ] {
        let r = raw(port, &plain("/", more)).await;
        assert!(r.starts_with(&format!("HTTP/1.1 {status}")), "{more}{r}");
        assert!(r.ends_with(&format!("\r\n\r\n{body}")), "{more}{r}");
        if status == 206 {
            let len = format!("content-length: {}\r\n", body.len());
            assert!(r.to_lowercase().contains(&len), "{r}");
            assert!(r.to_lowercase().contains("/10\r\n"), "{r}");
        }
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_zone_tells_apps_apart() {
    let (a, _) =
        pages(|_| "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\na".into())
            .await;
    let (b, _) =
        pages(|_| "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb".into())
            .await;
    let port = free_port();
    let part = |n: &str, up: u16| {
        format!(
            "\thandle_path /{n}/* {{\n\t\tcache {{\n\t\t\tttl 1m\n\t\t\tzone z\n\t\t}}\n\t\treverse_proxy 127.0.0.1:{up}\n\t}}\n"
        )
    };
    let _s = start(
        "",
        &format!(":{port} {{\n{}{}}}\n", part("a", a), part("b", b)),
    )
    .await;
    for (n, hit) in [("a", false), ("b", false), ("a", true), ("b", true)] {
        let r = raw(port, &plain(&format!("/{n}/x"), "")).await;
        assert!(r.ends_with(&format!("\r\n\r\n{n}")), "{r}");
        assert_eq!(r.contains("X-Cache: HIT"), hit, "{r}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_waits_for_a_page_that_is_not_kept() {
    let up = app(|_, mut s| async move {
        head(&mut s).await;
        sleep(Duration::from_millis(600)).await;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\tcache\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    get(port, "").await;
    let t = Instant::now();
    let all: Vec<_> = (0..5)
        .map(|_| tokio::spawn(async move { get(port, "").await }))
        .collect();
    for a in all {
        assert!(a.await.unwrap().ends_with("ok"));
    }
    assert!(
        t.elapsed() < Duration::from_millis(1100),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_may_say_often_that_it_is_still_busy() {
    let (up, _) = pages(|_| {
        let busy = "HTTP/1.1 102 Processing\r\n\r\n".repeat(50);
        format!("{busy}HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    })
    .await;
    for more in ["", FULL] {
        let port = free_port();
        let _s = start(
            "",
            &format!(":{port} {{\n{more}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        let r = get(port, "").await;
        assert!(r.contains("HTTP/1.1 200") && r.ends_with("ok"), "{r}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_could_be_read_in_two_ways_goes_no_further() {
    let (up, count) = pages(|p| match p {
        "/two" => "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\nConnection: close\r\n\r\nok".into(),
        "/coded" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n".into(),
        "/ws" => "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n".into(),
        _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
    })
    .await;
    for more in ["", FULL] {
        let port = free_port();
        let _s = start(
            "",
            &format!(
                ":{port} {{\n{more}\treverse_proxy 127.0.0.1:{up} {{\n\t\tmax_fails 0\n\t}}\n}}\n"
            ),
        )
        .await;
        for path in ["/two", "/coded", "/ws"] {
            let r = raw(port, &plain(path, "")).await;
            assert!(r.starts_with("HTTP/1.1 502"), "{more}{path}: {r}");
        }
        let before = count.load(Ordering::SeqCst);
        for (ask, status) in [
            ("GET / HTTP/1.1\r\nConnection: close\r\n\r\n", 400),
            (
                "GET ! HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
                400,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                501,
            ),
        ] {
            let r = raw(port, ask).await;
            assert!(r.starts_with(&format!("HTTP/1.1 {status}")), "{ask}{r}");
        }
        assert_eq!(count.load(Ordering::SeqCst), before);
        let r = raw(port, "GET / HTTP/1.0\r\n\r\n").await;
        assert!(r.contains(" 200 "), "{r}");
    }
}

/// An app that speaks only HTTP/2, and says which name and which path it was asked for.
async fn h2_app() -> u16 {
    app(|_, s| async move {
        let mut c = h2::server::handshake(s).await.unwrap();
        while let Some(Ok((r, mut answer))) = c.accept().await {
            let field = r.headers().contains_key("host");
            let said = format!("{} {field}", r.uri());
            let mut body = answer
                .send_response(http::Response::new(()), false)
                .unwrap();
            body.send_data(said.into(), true).unwrap();
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_app_is_told_the_name_of_the_site() {
    let up = h2_app().await;
    let (port, renamed) = (free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{port} {{\n\treverse_proxy h2c://127.0.0.1:{up}\n}}\n:{renamed} {{\n\treverse_proxy h2c://127.0.0.1:{up} {{\n\t\theader_up Host inner.test\n\t}}\n}}\n"
        ),
    )
    .await;
    let ask = "GET /a?b HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n";
    for _ in 0..2 {
        let r = raw(port, ask).await;
        assert!(r.contains("http://shop.test/a?b false"), "{r}");
    }
    let r = raw(renamed, ask).await;
    assert!(r.contains("http://inner.test/a?b false"), "{r}");
}

/// An app allows only so many streams on one connection. Calls that stay open must not keep
/// the next one waiting.
#[tokio::test(flavor = "multi_thread")]
async fn an_http2_app_with_full_connections_gets_another() {
    let up = app(|_, s| async move {
        let mut c = h2::server::Builder::new()
            .max_concurrent_streams(2)
            .handshake::<_, bytes::Bytes>(s)
            .await
            .unwrap();
        let mut open = Vec::new();
        while let Some(Ok((r, mut answer))) = c.accept().await {
            let mut body = answer
                .send_response(http::Response::new(()), false)
                .unwrap();
            let stays = r.uri().path() == "/stay";
            body.send_data("hi".into(), !stays).unwrap();
            open.push(body);
        }
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\treverse_proxy h2c://127.0.0.1:{up}\n}}\n"),
    )
    .await;
    // more than all workers together could hold with one connection each
    let mut calls = Vec::new();
    for i in 0..100 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET /stay HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut b = [0; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await;
        assert!(n.is_ok_and(|n| n.unwrap() > 0), "call {i} got no answer");
        calls.push(s);
    }
    assert!(get(port, "").await.contains(" 200 "));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http2_app_that_restarts_is_found_again() {
    // closes each connection after one answer
    let up = app(|_, s| async move {
        let mut c = h2::server::handshake(s).await.unwrap();
        if let Some(Ok((_, mut answer))) = c.accept().await {
            let mut body = answer
                .send_response(http::Response::new(()), false)
                .unwrap();
            body.send_data("ok".into(), true).unwrap();
        }
        c.graceful_shutdown();
        while c.accept().await.is_some() {}
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\treverse_proxy h2c://127.0.0.1:{up}\n}}\n"),
    )
    .await;
    for i in 0..20 {
        let r = get(port, "").await;
        assert!(r.contains(" 200 ") && r.contains("ok"), "{i}: {r}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_address_of_a_request_counts_more_than_its_host() {
    let port = free_port();
    let _s = start(
        "",
        &format!("http://a.test:{port} {{\n\trespond \"a {{host}}\"\n}}\nhttp://b.test:{port} {{\n\trespond \"b {{host}}\"\n}}\n"),
    )
    .await;
    let ask = |more: &str| {
        format!("GET http://a.test:{port}/ HTTP/1.1\r\n{more}Connection: close\r\n\r\n")
    };
    let r = raw(port, &ask("Host: b.test\r\n")).await;
    assert!(r.ends_with("a a.test"), "{r}");
    let r = raw(port, &ask("Host: a.test\r\nHost: b.test\r\n")).await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tls_app_that_is_asked_by_another_name() {
    let tls = free_port();
    let _app = start(
        &format!("\thttp_port {}\n\thttps_port {tls}\n", free_port()),
        &format!("https://localhost:{tls} {{\n\ttls internal\n\trespond \"outer {{proto}}\"\n}}\nhttps://inner.test:{tls} {{\n\ttls internal\n\trespond \"inner {{host}} {{proto}}\"\n}}\n"),
    )
    .await;
    for (more, says) in [
        ("", "outer HTTP/2"),
        (
            "\t\theader_up Host inner.test\n",
            "inner inner.test HTTP/1.1",
        ),
    ] {
        let port = free_port();
        let _s = start(
            "",
            &format!(":{port} {{\n\treverse_proxy https://localhost:{tls} {{\n{more}\t\ttransport http {{\n\t\t\ttls_insecure_skip_verify\n\t\t}}\n\t}}\n}}\n"),
        )
        .await;
        for _ in 0..2 {
            let r = get(port, "").await;
            assert!(r.contains(says), "{r}");
        }
    }
    // the same for gRPC, which needs HTTP/2
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\treverse_proxy https://localhost:{tls} {{\n\t\theader_up Host inner.test\n\t\ttransport http {{\n\t\t\ttls_insecure_skip_verify\n\t\t}}\n\t}}\n}}\n"),
    )
    .await;
    let r = raw(port, &plain("/", "Content-Type: application/grpc\r\n")).await;
    assert!(r.contains("inner inner.test HTTP/2"), "{r}");
}

/// A site without a name shows the certificate it was given, whatever name is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_for_a_site_without_a_name() {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let own = cert(dir.path(), "own");
    let port = free_port();
    let _s = start(
        &format!("\thttp_port {}\n\thttps_port {port}\n", free_port()),
        &format!(
            "https://inner.test:{port} {{\n\ttls internal\n\trespond b\n}}\nhttps://:{port} {{\n\ttls {0}/own.crt {0}/own.key\n\trespond a\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    // not a name of another test here, they share the certificates
    assert!(shown_for(port, "nobody.test").await == own);
}

/// Many apps end TLS without a word. An answer without a length is complete then, and one
/// that promised more is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_tls_app_that_hangs_up_without_a_word() {
    nginr::init_crypto();
    let c = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(c.signing_key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![c.cert.der().clone()], key)
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let up = app(move |_, s| {
        let tls = tls.clone();
        async move {
            let mut s = tls.accept(s).await.unwrap();
            let mut b = [0; 4096];
            let n = s.read(&mut b).await.unwrap();
            let ask = String::from_utf8_lossy(&b[..n]).into_owned();
            let more = match ask.split(' ').nth(1).unwrap() {
                "/open" => "\r\nall of it",
                "/length" => "Content-Length: 99\r\n\r\npart",
                _ => "Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
            };
            let all = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{more}");
            s.write_all(all.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        }
    })
    .await;
    let port = free_port();
    let _s = start(
        "",
        &format!(":{port} {{\n\treverse_proxy https://localhost:{up} {{\n\t\ttransport http {{\n\t\t\ttls_insecure_skip_verify\n\t\t}}\n\t}}\n}}\n"),
    )
    .await;
    let c = reqwest::Client::builder().no_proxy().build().unwrap();
    for (path, whole) in [("open", true), ("length", false), ("chunks", false)] {
        let r = c.get(format!("http://127.0.0.1:{port}/{path}")).send();
        let text = match r.await {
            Ok(r) => r.text().await,
            Err(e) => Err(e),
        };
        assert_eq!(text.is_ok(), whole, "{path}: {text:?}");
        assert!(!whole || text.unwrap() == "all of it");
    }
}

/// The answer to an upload that is refused reaches a client that sends all of it first.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_not_lost_behind_the_upload() {
    let up = app(|_, mut s| async move {
        head(&mut s).await;
        let no = "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig";
        s.write_all(no.as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        // nginr is the one to be tested
        let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
    })
    .await;
    let (fast, full, own) = (free_port(), free_port(), free_port());
    let _s = start(
        "",
        &format!(
            ":{fast} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n:{full} {{\n{FULL}\treverse_proxy 127.0.0.1:{up}\n}}\n:{own} {{\n\trequest_body {{\n\t\tmax_size 1KB\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
    )
    .await;
    let body = vec![b'x'; 3_000_000];
    for port in [fast, full, own] {
        for i in 0..5 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let ask = format!(
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            s.write_all(ask.as_bytes()).await.unwrap();
            for part in body.chunks(100_000) {
                let r = s.write_all(part).await;
                assert!(r.is_ok(), "{port} of {fast} {full} {own}, {i}: {r:?}");
                sleep(Duration::from_millis(1)).await;
            }
            let h = in_time(head(&mut s)).await;
            assert!(h.starts_with("HTTP/1.1 413"), "{i}: {h}");
        }
    }
}

/// Clients that ask before they send a body hear that they may, over HTTP/2 as well.
#[tokio::test(flavor = "multi_thread")]
async fn an_http2_upload_that_asks_first() {
    let up = app(|_, mut s| async move {
        head(&mut s).await;
        let mut b = [0; 5];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    })
    .await;
    let port = free_port();
    let _s = start(
        &format!("\thttp_port {}\n\thttps_port {port}\n", free_port()),
        &format!("https://localhost:{port} {{\n\ttls internal\n\thandle /no {{\n\t\trespond 403\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut cfg =
        nginr::proxy::transport::tls_client_config(&nginr::proxy::transport::TransportCfg {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let (mut c, conn) = h2::client::handshake(tls.connect(name, tcp).await.unwrap())
        .await
        .unwrap();
    tokio::spawn(conn);
    for (path, length, told) in [("", true, true), ("", false, true), ("no", true, false)] {
        let mut r = http::Request::post(format!("https://localhost:{port}/{path}"))
            .header("expect", "100-continue");
        if length {
            r = r.header("content-length", "5");
        }
        c = c.ready().await.unwrap();
        let (mut answer, mut body) = c.send_request(r.body(()).unwrap(), false).unwrap();
        if told {
            let first = std::future::poll_fn(|cx| answer.poll_informational(cx));
            assert_eq!(in_time(first).await.unwrap().unwrap().status(), 100);
            body.send_data("hello".into(), true).unwrap();
        }
        let answer = in_time(answer).await.unwrap();
        assert_eq!(answer.status(), if told { 200 } else { 403 });
        assert!(answer.headers().contains_key("content-length"));
    }
}

/// Trailers are for whoever is at the other end.
#[tokio::test(flavor = "multi_thread")]
async fn trailers_pass_in_both_directions() {
    let up = app(|_, mut s| async move {
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") || !got.windows(5).any(|w| w == b"\r\n0\r\n") {
            got.push(s.read_u8().await.unwrap());
        }
        let there = String::from_utf8(got).unwrap().to_lowercase();
        let there = there.contains("x-sum: 7");
        let r = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\nX-There: {there}\r\n\r\n2\r\nok\r\n0\r\nX-End: 8\r\n\r\n");
        s.write_all(r.as_bytes()).await.unwrap();
    })
    .await;
    for lane in ["", FULL] {
        let port = free_port();
        let _s = start(
            "",
            &format!(":{port} {{\n{lane}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        let r = raw(port, "POST / HTTP/1.1\r\nHost: a\r\nTE: trailers\r\nConnection: close, TE\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n2\r\nhi\r\n0\r\nX-Sum: 7\r\n\r\n").await;
        let r = r.to_lowercase();
        assert!(
            r.contains("x-there: true") && r.contains("trailer: x-end") && r.contains("x-end: 8"),
            "{r}"
        );
    }
}
