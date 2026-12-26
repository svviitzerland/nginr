//! HTTP/3 over real QUIC connections.

use bytes::{Buf, Bytes};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;
use common::free_port;

type Client = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn start(port: u16, body: &str) -> Arc<nginr::server::Server> {
    let s =
        nginr::server::Server::new(config(&format!("https://localhost:{port}"), "", body), None);
    s.start().await.unwrap();
    s
}

fn config(site: &str, timeouts: &str, body: &str) -> nginr::config::build::Runtime {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n\tgrace_period 3s\n\tservers {{\n\t\tprotocols h1 h2 h3\n\t\ttimeouts {{\n\t\t\tread_header 1s\n{timeouts}\t\t}}\n\t}}\n}}\n{site} {{\n{body}\n}}\n",
        dir.display()
    );
    nginr::config::build::load_str(&src, "test").unwrap()
}

async fn connect(port: u16) -> (Client, quinn::Endpoint) {
    connect_with(port, Default::default()).await
}

async fn connect_with(port: u16, t: quinn::TransportConfig) -> (Client, quinn::Endpoint) {
    let (conn, ep) = quic_with(port, t).await;
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (send, ep)
}

/// A bare QUIC connection, to send what a proper client never would.
async fn quic(port: u16) -> (quinn::Connection, quinn::Endpoint) {
    quic_with(port, Default::default()).await
}

async fn quic_with(
    port: u16,
    transport: quinn::TransportConfig,
) -> (quinn::Connection, quinn::Endpoint) {
    #[derive(Debug)]
    struct Any(Arc<rustls::crypto::CryptoProvider>);
    use rustls::client::danger::*;
    impl ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            unreachable!()
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls::pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let a = &self.0.signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(m, c, d, a)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any(p)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    cfg.transport_config(Arc::new(transport));
    ep.set_default_client_config(cfg);
    let conn = ep
        .connect(([127, 0, 0, 1], port).into(), "localhost")
        .unwrap()
        .await
        .unwrap();
    (conn, ep)
}

async fn ask(
    c: &mut Client,
    method: &str,
    url: String,
    fields: &[(&str, &str)],
    body: &[&[u8]],
) -> Result<(http::Response<()>, Vec<u8>), String> {
    let mut r = http::Request::builder().method(method).uri(url);
    for (n, v) in fields {
        r = r.header(*n, *v);
    }
    let mut s = c
        .send_request(r.body(()).unwrap())
        .await
        .map_err(|e| e.to_string())?;
    for b in body {
        // the server may answer, and stop reading, before it has everything
        let _ = s.send_data(Bytes::copy_from_slice(b)).await;
    }
    let _ = s.finish().await;
    let resp = s.recv_response().await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Some(mut d) = s.recv_data().await.map_err(|e| e.to_string())? {
        out.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    Ok((resp, out))
}

/// An HTTP/1 app that answers with the request as it got it.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = Vec::new();
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), s.read_buf(&mut b)).await
                {
                    if n == 0 {
                        break;
                    }
                }
                let h = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    b.len()
                );
                let _ = s.write_all(&[h.as_bytes(), &b].concat()).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_many_streams() {
    let dir = tempfile::tempdir().unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.path().join("big"), &big).unwrap();
    std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
    let port = free_port();
    start(
        port,
        &format!("\troot {}\n\tfile_server", dir.path().display()),
    )
    .await;
    let u = |p: &str| format!("https://localhost:{port}{p}");
    let (mut c, _q) = connect(port).await;

    let (r, b) = ask(&mut c, "GET", u("/a.txt"), &[], &[]).await.unwrap();
    assert_eq!((r.status().as_u16(), &b[..]), (200, &b"hello"[..]));
    assert_eq!(r.headers()["server"], "nginr");
    assert_eq!(r.headers()["content-length"], "5");
    assert!(r.headers().contains_key("date"));
    assert_eq!(
        r.headers()["alt-svc"].to_str().unwrap(),
        format!("h3=\":{port}\"; ma=86400")
    );
    let (r, b) = ask(&mut c, "HEAD", u("/a.txt"), &[], &[]).await.unwrap();
    assert_eq!(
        (r.headers()["content-length"].as_bytes(), b.len()),
        (&b"5"[..], 0)
    );
    let (r, b) = ask(&mut c, "GET", u("/big"), &[("range", "bytes=5-9")], &[])
        .await
        .unwrap();
    assert_eq!((r.status().as_u16(), &b[..]), (206, &big[5..10]));
    let (r, _) = ask(&mut c, "GET", u("/none"), &[], &[]).await.unwrap();
    assert_eq!(r.status(), 404);

    let mut all = tokio::task::JoinSet::new();
    for i in 0..40 {
        let (mut c, big, url) = (c.clone(), big.clone(), u("/big"));
        all.spawn(async move {
            let (r, b) = ask(&mut c, "GET", url, &[], &[]).await.unwrap();
            assert!(r.status() == 200 && b == big, "stream {i}");
        });
    }
    while let Some(r) = all.join_next().await {
        r.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_reach_an_http1_app_whole() {
    let (port, app) = (free_port(), echo().await);
    start(
        port,
        &format!("\trequest_body {{\n\t\tmax_size 1000\n\t}}\n\treverse_proxy 127.0.0.1:{app}"),
    )
    .await;
    let u = |p: &str| format!("https://localhost:{port}{p}");
    let (mut c, _q) = connect(port).await;
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap().to_lowercase();

    let split = [("cookie", "a=1"), ("cookie", "b=2")];
    let (_, b) = ask(&mut c, "GET", u("/x?y=1"), &split, &[]).await.unwrap();
    let b = text(b);
    assert!(b.starts_with("get /x?y=1 http/1.1\r\n"), "{b}");
    assert!(b.contains("cookie: a=1; b=2\r\n"), "{b}");
    assert!(b.contains("x-forwarded-proto: https"), "{b}");
    assert!(
        !b.contains("transfer-encoding"),
        "a GET without a body\n{b}"
    );

    let parts: &[&[u8]] = &[b"hel", b"lo"];
    let (_, b) = ask(&mut c, "POST", u("/"), &[("content-length", "5")], parts)
        .await
        .unwrap();
    let b = text(b);
    assert!(
        b.contains("content-length: 5\r\n") && b.ends_with("\r\n\r\nhello"),
        "{b}"
    );
    let (_, b) = ask(&mut c, "POST", u("/"), &[], parts).await.unwrap();
    let b = text(b);
    assert!(b.contains("chunked") && b.ends_with("0\r\n\r\n"), "{b}");

    // a length that is not true must not shift where the app sees the next request
    // a length that is not true never reaches the app
    for (n, body) in [("3", parts), ("9", parts)] {
        let r = ask(&mut c, "POST", u("/"), &[("content-length", n)], body).await;
        assert!(r.is_err(), "length {n}: {r:?}");
    }
    for bad in [("transfer-encoding", "chunked"), ("connection", "x")] {
        let r = ask(&mut c, "GET", u("/"), &[bad], &[]).await;
        assert!(r.is_err(), "{bad:?}: {r:?}");
    }
    let big = vec![b'a'; 5000];
    let (r, _) = ask(&mut c, "POST", u("/"), &[], &[&big]).await.unwrap();
    assert_eq!(r.status(), 413);
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_answers_what_is_open_and_does_not_wait_for_the_idle() {
    let port = free_port();
    let app = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let back = app.local_addr().unwrap().port();
    let s = start(port, &format!("\treverse_proxy 127.0.0.1:{back}")).await;
    let (_idle, q1) = connect(port).await;
    let (mut c, _q2) = connect(port).await;
    let url = format!("https://localhost:{port}/");
    let r = tokio::spawn(async move { ask(&mut c, "GET", url, &[], &[]).await });
    let (mut a, _) = app.accept().await.unwrap();
    s.trigger_shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // whoever comes now is told so at once and goes on with HTTP/2 or the next process
    let late = q1.connect(([127, 0, 0, 1], port).into(), "localhost");
    let late = tokio::time::timeout(Duration::from_millis(500), late.unwrap()).await;
    assert!(matches!(
        late.expect("no answer"),
        Err(quinn::ConnectionError::ConnectionClosed(_))
    ));
    a.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
        .await
        .unwrap();
    let (r, b) = r.await.unwrap().unwrap();
    assert_eq!((r.status().as_u16(), &b[..]), (200, &b"done"[..]));
    let t = std::time::Instant::now();
    s.wait_shutdown().await;
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
}

/// A phone that leaves the Wi-Fi goes on from another address. The kernel then brings its
/// packets to any of the workers.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_may_change_its_address() {
    let port = free_port();
    start(port, "\trespond {remote_port}").await;
    let url = format!("https://localhost:{port}/");
    let (mut c, ep) = connect(port).await;
    for i in 0..20 {
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            ask(&mut c, "GET", url.clone(), &[], &[]),
        );
        let (_, b) = r.await.unwrap_or_else(|_| panic!("move {i}")).unwrap();
        let from = ep.local_addr().unwrap().port().to_string();
        assert_eq!(b, from.as_bytes(), "the app sees where the client is now");
        ep.rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
    }
}

/// `POST` with `content-length: 0` and `GET` for https://localhost/ as one HEADERS frame.
const POST: &[u8] = b"\x01\x11\x00\x00\xd4\xd7\xc1\x50\x09localhost\xc4";
const GET: &[u8] = b"\x01\x10\x00\x00\xd1\xd7\xc1\x50\x09localhost";

#[tokio::test(flavor = "multi_thread")]
async fn abuse_ends() {
    let port = free_port();
    start(port, "\trespond ok").await;
    // the request that the rest of this test takes apart
    let (q, _e) = quic(port).await;
    let (mut tx, mut rx) = q.open_bi().await.unwrap();
    tx.write_all(GET).await.unwrap();
    tx.finish().unwrap();
    let r = rx.read_to_end(1000).await.unwrap();
    assert!(r.ends_with(b"\x00\x02ok"), "{r:?}");

    // a length of nothing that ends at once is complete
    let (mut tx, mut rx) = q.open_bi().await.unwrap();
    tx.write_all(POST).await.unwrap();
    tx.finish().unwrap();
    let r = tokio::time::timeout(Duration::from_millis(800), rx.read_to_end(1000)).await;
    assert!(r.expect("it hangs").unwrap().ends_with(b"\x00\x02ok"));

    // half a request is not waited for longer than `read_header`
    let (mut tx, mut rx) = q.open_bi().await.unwrap();
    tx.write_all(&GET[..9]).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(4), rx.read_to_end(1000)).await;
    assert!(r.expect("still open").is_err());

    // requests that are cancelled at once cost the client its connection
    let flood = async {
        while let Ok((mut tx, mut rx)) = q.open_bi().await {
            let _ = tx.write_all(GET).await;
            let _ = tx.reset(0x10cu32.into());
            let _ = rx.stop(0x10cu32.into());
        }
    };
    tokio::time::timeout(Duration::from_secs(20), flood)
        .await
        .expect("a flood goes on");
    match q.closed().await {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code.into_inner(), 0x107)
        }
        e => panic!("{e}"),
    }
    // and nobody else notices
    let (mut c, _e) = connect(port).await;
    let url = format!("https://localhost:{port}/");
    let (r, _) = ask(&mut c, "GET", url, &[], &[]).await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_bodies_in_both_directions() {
    // an app that sends the body back while it still arrives
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = l.local_addr().unwrap().port();
    const N: usize = 5_000_000;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = Vec::new();
                let at = loop {
                    if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    s.read_buf(&mut b).await.unwrap();
                };
                let h = format!("HTTP/1.1 200 OK\r\nContent-Length: {N}\r\n\r\n");
                s.write_all(h.as_bytes()).await.unwrap();
                s.write_all(&b[at..]).await.unwrap();
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let port = free_port();
    start(port, &format!("\treverse_proxy 127.0.0.1:{app}")).await;
    let (mut c, _e) = connect(port).await;
    let body: Vec<u8> = (0..N as u32).map(|i| (i % 249) as u8).collect();
    let r = http::Request::post(format!("https://localhost:{port}/"))
        .header("content-length", N)
        .body(())
        .unwrap();
    let (mut tx, mut rx) = c.send_request(r).await.unwrap().split();
    let sent = Bytes::from(body.clone());
    let up = tokio::spawn(async move {
        for i in (0..N).step_by(70_000) {
            tx.send_data(sent.slice(i..(i + 70_000).min(N)))
                .await
                .unwrap();
        }
        tx.finish().await.unwrap();
    });
    assert_eq!(rx.recv_response().await.unwrap().status(), 200);
    let mut got = Vec::new();
    while let Some(mut d) = rx.recv_data().await.unwrap() {
        got.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    up.await.unwrap();
    assert!(got == body, "{} bytes came back", got.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_site_says_and_a_reload_changes() {
    let (a, b) = (free_port(), free_port());
    let site = format!("https://localhost:{a} https://localhost:{b}");
    let body = "\theader /own Alt-Svc mine\n\theader /none -Alt-Svc\n\trespond /empty text 204\n\trespond ok";
    let s = nginr::server::Server::new(config(&site, "", body), None);
    s.start().await.unwrap();
    let (mut c, _q) = connect(a).await;
    let mut get = async |p: &str| {
        let url = format!("https://localhost:{a}{p}");
        ask(&mut c, "GET", url, &[], &[]).await.unwrap()
    };
    let (r, _) = get("/").await;
    let all = r.headers()["alt-svc"].to_str().unwrap();
    for p in [a, b] {
        assert!(all.contains(&format!("h3=\":{p}\"")), "{all}");
    }
    assert_eq!(get("/own").await.0.headers()["alt-svc"], "mine");
    assert!(!get("/none").await.0.headers().contains_key("alt-svc"));
    let (r, b) = get("/empty").await;
    assert_eq!((r.status().as_u16(), b.len()), (204, 0));

    // a new idle timeout is for the connections that come after it
    let (old, _e) = quic(a).await;
    s.apply(config(&site, "\t\t\tidle 1s\n", body))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (new, _e) = quic(a).await;
    let end = tokio::time::timeout(Duration::from_secs(4), new.closed()).await;
    end.expect("the old timeout is still in use");
    assert!(old.close_reason().is_none());
}

/// A client may ask for a hundred large answers and take none of them. What is read ahead
/// for it has to have a limit for the whole connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_takes_nothing_is_not_read_ahead_for() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SENT: AtomicUsize = AtomicUsize::new(0);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            // the system buffers little, so that what is sent is what nginr has taken
            let _ = socket2::SockRef::from(&s).set_send_buffer_size(4096);
            tokio::spawn(async move {
                let mut b = [0; 4096];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n")
                    .await;
                while let Ok(n) = s.write(&b).await {
                    SENT.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    let port = free_port();
    let _s = start(port, &format!("\treverse_proxy 127.0.0.1:{up}")).await;
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window(1024u32.into());
    let (mut c, _ep) = connect_with(port, t).await;
    let mut open = Vec::new();
    for _ in 0..100 {
        let r = http::Request::get(format!("https://localhost:{port}/x"));
        let mut s = c.send_request(r.body(()).unwrap()).await.unwrap();
        s.finish().await.unwrap();
        open.push(s);
    }
    let (mut before, started) = (0, std::time::Instant::now());
    loop {
        assert!(started.elapsed().as_secs() < 20, "no end: {before} bytes");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = SENT.load(Ordering::SeqCst);
        if now == before && now > 0 {
            break;
        }
        before = now;
    }
    let system = 100 * common::swallowed().await;
    println!(
        "taken: {} KB, the system: {} KB",
        before >> 10,
        system >> 10
    );
    let ours = before.saturating_sub(system);
    assert!(ours < 25 << 20, "{ours} bytes for a client that reads none");
}

/// An app whose answer depends on the path, byte for byte. It counts its connections.
async fn odd_app() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut b = Vec::new();
                loop {
                    let Some(end) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match s.read_buf(&mut b).await {
                            Ok(n) if n > 0 => continue,
                            _ => return,
                        }
                    };
                    let req = String::from_utf8(b.drain(..end + 4).collect()).unwrap();
                    let path = req.split(' ').nth(1).unwrap();
                    let big = "0123456789".repeat(40_000);
                    // each part goes out on its own
                    let (parts, close): (Vec<String>, bool) = match path {
                        "/len" => (vec!["HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-One: A\r\nx-one: b\r\nServer: app\r\n\r\nhello".into()], false),
                        "/late" => (vec!["HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".into(), "he".into(), "llo".into()], false),
                        "/big" => (vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}", big.len())], false),
                        "/chunks" => (vec!["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x=y\r\nlo\r\n0\r\n\r\n".into()], false),
                        "/slow-chunks" => (vec!["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nh".into(), "el\r".into(), "\n2\r\nlo\r\n0\r\n".into(), "\r\n".into()], false),
                        "/trailers" => (vec!["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n2\r\nhi\r\n0\r\nX-Sum: 42\r\nConnection: x\r\nContent-Length: 7\r\n\r\n".into()], false),
                        "/close" => (vec!["HTTP/1.1 200 OK\r\n\r\n".into(), "until ".into(), "the end".into()], true),
                        "/early" => (vec!["HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()], false),
                        "/empty" => (vec!["HTTP/1.1 204 No Content\r\n\r\n".into()], false),
                        "/same" => (vec!["HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\nContent-Length: 9\r\n\r\n".into()], false),
                        "/named" => (vec!["HTTP/1.1 418 Hm\r\nConnection: X-Hop, close\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\nX-Kept: 1\r\nContent-Length: 0\r\n\r\n".into()], true),
                        "/two-lengths" => (vec!["HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc".into()], true),
                        "/nonsense" => (vec!["what is this\r\n\r\n".into()], true),
                        "/gone" => (vec![], true),
                        "/cut" => (vec!["HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n".into(), "only this".into()], true),
                        "/cut-chunks" => (vec!["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nab".into()], true),
                        "/bad-chunks" => (vec!["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\nzz\r\n".into()], true),
                        _ => (vec![format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{req}", req.len())], false),
                    };
                    for p in parts {
                        if s.write_all(p.as_bytes()).await.is_err() {
                            return;
                        }
                        if p.len() < 200 {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                        }
                    }
                    if close {
                        return;
                    }
                }
            });
        }
    });
    (port, count)
}

/// The short way to an upstream must not be told apart from the full pipeline.
#[tokio::test(flavor = "multi_thread")]
async fn a_shortcut_to_an_app_answers_like_the_full_pipeline() {
    let (app, _) = odd_app().await;
    let (fast, full) = (free_port(), free_port());
    let proxy = format!("\treverse_proxy 127.0.0.1:{app}");
    start(fast, &proxy).await;
    // `vars` is nothing the short way knows
    start(full, &format!("\tvars a b\n{proxy}")).await;
    let ((mut a, _q), (mut b, _r)) = (connect(fast).await, connect(full).await);
    let h2 = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();
    let paths = "len late big chunks slow-chunks trailers close early empty same named \
                 two-lengths nonsense gone cut cut-chunks bad-chunks other?a=b";
    let fields = [
        ("cookie", "a=1"),
        ("cookie", "b=2"),
        ("x-forwarded-for", "6.6.6.6"),
        ("x-forwarded-proto", "gopher"),
        ("accept", "*/*"),
        ("te", "trailers"),
    ];
    let known = |h: &http::HeaderMap, port: u16| {
        let mut l: Vec<_> = h
            .iter()
            // an error over HTTP/2 says that it is empty on one way only
            .filter(|(n, v)| *n != "date" && !(*n == "content-length" && *v == "0"))
            .map(|(n, v)| format!("{n}: {}", v.to_str().unwrap()).replace(&port.to_string(), "P"))
            .collect();
        assert!(h.contains_key("date"));
        l.sort();
        l
    };
    // the app may be told the same things in another order
    let body = |b: &[u8], port: u16| {
        let s = String::from_utf8_lossy(b).replace(&port.to_string(), "P");
        let mut l: Vec<_> = s.to_ascii_lowercase().lines().map(String::from).collect();
        if s.starts_with("GET /") {
            l.sort();
        }
        l
    };
    for p in paths.split_whitespace() {
        for method in ["GET", "HEAD"] {
            // a HEAD has no body, and this app sends one anyway
            if method == "HEAD" && p != "same" && p != "empty" {
                continue;
            }
            let mut got = Vec::new();
            for (c, port) in [(&mut a, fast), (&mut b, full)] {
                let url = format!("https://localhost:{port}/{p}");
                let r = ask(c, method, url, &fields, &[]).await;
                got.push(r.map_or(None, |(r, b)| {
                    Some((r.status(), known(r.headers(), port), body(&b, port)))
                }));
            }
            assert_eq!(got[0], got[1], "HTTP/3 {method} {p}");
            assert_eq!(
                got[0].is_none(),
                p.contains("cut") || p.contains("bad"),
                "{p}"
            );

            let mut got = Vec::new();
            for port in [fast, full] {
                let mut r = h2.request(
                    method.parse().unwrap(),
                    format!("https://localhost:{port}/{p}"),
                );
                for (n, v) in fields {
                    r = r.header(n, v);
                }
                let r = r.send().await.unwrap();
                assert_eq!(r.version(), http::Version::HTTP_2);
                let head = (r.status(), known(r.headers(), port));
                got.push(r.bytes().await.ok().map(|b| (head, body(&b, port))));
            }
            assert_eq!(got[0], got[1], "HTTP/2 {method} {p}");
            let broken = p.contains("cut") || p.contains("bad");
            assert_eq!(got[0].is_none(), broken, "HTTP/2 {p}");
        }
    }
    // what the app was told
    let u = format!("https://localhost:{fast}/x?y=%20z");
    let (_, b) = ask(&mut a, "GET", u, &fields, &[]).await.unwrap();
    let b = String::from_utf8(b).unwrap().to_lowercase();
    assert!(b.starts_with("get /x?y=%20z http/1.1\r\n"), "{b}");
    assert_eq!(
        b.matches("host: ").count(),
        2,
        "Host and X-Forwarded-Host\n{b}"
    );
    assert!(b.contains("cookie: a=1; b=2\r\n"), "{b}");
    assert!(b.contains("x-forwarded-for: 127.0.0.1\r\n"), "{b}");
    assert!(b.contains("x-forwarded-proto: https\r\n"), "{b}");
    assert!(!b.contains("6.6.6.6") && !b.contains("gopher"), "{b}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shortcut_carries_trailers_reuses_connections_and_lets_go() {
    let (app, _) = odd_app().await;
    let port = free_port();
    start(port, &format!("\treverse_proxy 127.0.0.1:{app}")).await;
    let (mut c, _q) = connect(port).await;
    let r = http::Request::get(format!("https://localhost:{port}/trailers"));
    let mut s = c.send_request(r.body(()).unwrap()).await.unwrap();
    s.finish().await.unwrap();
    s.recv_response().await.unwrap();
    while s.recv_data().await.unwrap().is_some() {}
    let t = s.recv_trailers().await.unwrap().unwrap();
    assert_eq!((t["x-sum"].as_bytes(), t.len()), (&b"42"[..], 1), "{t:?}");

    // one worker has this client, and it asks for one thing at a time
    let (app, count) = odd_app().await;
    let port = free_port();
    start(port, &format!("\treverse_proxy 127.0.0.1:{app}")).await;
    let h2 = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();
    for p in ["len", "chunks", "late", "slow-chunks", "trailers", "early"].repeat(5) {
        let r = h2.get(format!("https://localhost:{port}/{p}")).send().await;
        let r = r.unwrap();
        assert_eq!(
            (r.status().as_u16(), r.version()),
            (200, http::Version::HTTP_2)
        );
        r.bytes().await.unwrap();
    }
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // an app that is not there, and one that is, behind the same site
    let (port, dead) = (free_port(), free_port());
    start(
        port,
        &format!("\treverse_proxy 127.0.0.1:{dead} 127.0.0.1:{app} {{\n\t\tlb_policy first\n\t\tlb_retries 1\n\t}}"),
    )
    .await;
    let (mut c, _q) = connect(port).await;
    let u = format!("https://localhost:{port}/len");
    let (r, b) = ask(&mut c, "GET", u, &[], &[]).await.unwrap();
    assert_eq!((r.status().as_u16(), &b[..]), (200, &b"hello"[..]));
    let port = free_port();
    start(port, &format!("\treverse_proxy 127.0.0.1:{dead}")).await;
    let (mut c, _q) = connect(port).await;
    let u = format!("https://localhost:{port}/");
    let (r, _) = ask(&mut c, "GET", u, &[], &[]).await.unwrap();
    assert_eq!(r.status(), 502);

    // an app that never answers must not keep a client's request alive after it left
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (app, port) = (l.local_addr().unwrap().port(), free_port());
    start(port, &format!("\treverse_proxy 127.0.0.1:{app}")).await;
    let (mut c, q) = connect(port).await;
    let r = http::Request::get(format!("https://localhost:{port}/"));
    let mut s = c.send_request(r.body(()).unwrap()).await.unwrap();
    s.finish().await.unwrap();
    let (mut up, _) = l.accept().await.unwrap();
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        assert!(up.read_buf(&mut buf).await.unwrap() > 0);
    }
    drop((s, c));
    q.close(0u32.into(), b"");
    let end = tokio::time::timeout(Duration::from_secs(5), up.read_buf(&mut buf)).await;
    assert!(matches!(end, Ok(Ok(0)) | Ok(Err(_))), "{end:?}");
}

/// Whoever leaves in the middle of an answer still had it: `ban` counts it and the log
/// tells of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_early_is_counted_and_logged() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                // the rest never comes
                let head = b"HTTP/1.1 401 No\r\nContent-Length: 9\r\n\r\nno";
                let _ = s.write_all(head).await;
                let _ = s.read_buf(&mut buf).await;
            });
        }
    });
    for h3 in [true, false] {
        let port = free_port();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        nginr::http::handlers::ban::lift(None);
        let site = format!(
            "\tban 2 in 1m for 1h\n\tlog {{\n\t\toutput file {}\n\t}}\n\treverse_proxy 127.0.0.1:{app}",
            log.display()
        );
        start(port, &site).await;
        let url = format!("https://localhost:{port}/");
        let mut got = Vec::new();
        for _ in 0..3 {
            // the answer is dropped with its body unread, and the connection with it
            got.push(if h3 {
                let (mut c, _q) = connect(port).await;
                let r = http::Request::get(&url).body(()).unwrap();
                let mut s = c.send_request(r).await.unwrap();
                s.finish().await.unwrap();
                s.recv_response().await.unwrap().status().as_u16()
            } else {
                let c = reqwest::Client::builder()
                    .danger_accept_invalid_certs(true)
                    .no_proxy()
                    .build()
                    .unwrap();
                c.get(&url).send().await.unwrap().status().as_u16()
            });
        }
        assert_eq!(got, [401, 401, 403], "HTTP/3: {h3}");
        let mut text = String::new();
        for _ in 0..100 {
            text = std::fs::read_to_string(&log).unwrap_or_default();
            if text.matches("401").count() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(text.matches("401").count() >= 2, "HTTP/3: {h3}\n{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_matcher_finds_the_host() {
    let port = free_port();
    let body = "\t@h header Host localhost:*\n\trespond @h seen\n\trespond \"not seen\"";
    let _s = start(port, body).await;
    let (mut c, _ep) = connect(port).await;
    let (_, b) = ask(
        &mut c,
        "GET",
        format!("https://localhost:{port}/"),
        &[],
        &[],
    )
    .await
    .unwrap();
    assert_eq!(b, b"seen");
}

/// Calls that go both ways, as in gRPC: the client says nothing until it has heard something.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_waits_for_the_answer_before_it_sends() {
    let port = free_port();
    let _s = start(port, "\trespond early").await;
    let (mut c, _ep) = connect(port).await;
    let r = http::Request::post(format!("https://localhost:{port}/"))
        .body(())
        .unwrap();
    let talk = async {
        let mut s = c.send_request(r).await.unwrap();
        s.recv_response().await.unwrap().status()
    };
    let status = tokio::time::timeout(Duration::from_secs(5), talk).await;
    assert_eq!(status.expect("an answer in time"), 200);
}

/// Clients that ask before they send a body hear that they may.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_asks_first() {
    let up = echo().await;
    let port = free_port();
    let _s = start(port, &format!("\treverse_proxy 127.0.0.1:{up}")).await;
    let (mut c, _ep) = connect(port).await;
    let r = http::Request::post(format!("https://localhost:{port}/"))
        .header("expect", "100-continue")
        .header("content-length", "5")
        .body(())
        .unwrap();
    let talk = async {
        let mut s = c.send_request(r).await.unwrap();
        assert_eq!(s.recv_response().await.unwrap().status(), 100);
        s.send_data(Bytes::from_static(b"hello")).await.unwrap();
        s.finish().await.unwrap();
        let r = s.recv_response().await.unwrap().status();
        // all of it, and nothing waits for room that is there
        while s.recv_data().await.unwrap().is_some() {}
        r
    };
    let status = tokio::time::timeout(Duration::from_secs(5), talk).await;
    assert_eq!(status.expect("an answer in time"), 200);
}

/// Nobody shows a certificate over QUIC, so a site that wants one does not answer there.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_for_certain_clients_stays_closed() {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, p.self_signed(&key).unwrap().pem()).unwrap();
    for mode in ["require_and_verify", "verify_if_given"] {
        let port = free_port();
        let _s = start(
            port,
            &format!(
                "tls internal {{\nclient_auth {{\nmode {mode}\ntrust_pool file {}\n}}\n}}\nrespond secret",
                ca.display()
            ),
        )
        .await;
        let (mut c, _ep) = connect(port).await;
        let url = format!("https://localhost:{port}/");
        let (r, b) = ask(&mut c, "GET", url, &[], &[]).await.unwrap();
        assert_eq!(r.status(), 421);
        assert!(!b.windows(6).any(|w| w == b"secret"));
    }
}

/// Clients send frames that mean nothing, so that servers stay used to them. Many requests
/// with one each are not an attack.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_client_may_send_unknown_frames() {
    let port = free_port();
    let _s = start(port, "tls internal\nrespond ok").await;
    let (c, _ep) = connect(port).await;
    let all = (0..16).map(|_| {
        let c = c.clone();
        tokio::spawn(async move {
            for _ in 0..150 {
                // each clone sends one with its first request
                let url = format!("https://localhost:{port}/");
                let r = ask(&mut c.clone(), "GET", url, &[], &[]).await;
                assert_eq!(r.unwrap().1, b"ok");
            }
        })
    });
    for t in all.collect::<Vec<_>>() {
        t.await.unwrap();
    }
}
