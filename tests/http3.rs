//! HTTP/3 over real QUIC connections.

use bytes::{Buf, Bytes};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

type Client = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn start(port: u16, body: &str) -> Arc<nginr::server::Server> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n\tgrace_period 3s\n\tservers {{\n\t\tprotocols h1 h2 h3\n\t}}\n}}\nhttps://localhost:{port} {{\n{body}\n}}\n",
        dir.display()
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let s = nginr::server::Server::new(rt, None);
    s.start().await.unwrap();
    s
}

async fn connect(port: u16) -> (Client, quinn::Connection) {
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
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = ep
        .connect(([127, 0, 0, 1], port).into(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (send, conn)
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
    // too short is an error, and of what is too long the app gets the announced part
    let (r, _) = ask(&mut c, "POST", u("/"), &[("content-length", "9")], parts)
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let (r, b) = ask(&mut c, "POST", u("/"), &[("content-length", "3")], parts)
        .await
        .unwrap();
    assert!(r.status() == 400 || text(b).ends_with("\r\n\r\nhel"));
    for bad in [("transfer-encoding", "chunked"), ("connection", "x")] {
        let (r, _) = ask(&mut c, "GET", u("/"), &[bad], &[]).await.unwrap();
        assert_eq!(r.status(), 400, "{bad:?}");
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
    let (_idle, _q1) = connect(port).await;
    let (mut c, _q2) = connect(port).await;
    let url = format!("https://localhost:{port}/");
    let r = tokio::spawn(async move { ask(&mut c, "GET", url, &[], &[]).await });
    let (mut a, _) = app.accept().await.unwrap();
    s.trigger_shutdown();
    tokio::time::sleep(Duration::from_millis(300)).await;
    a.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
        .await
        .unwrap();
    let (r, b) = r.await.unwrap().unwrap();
    assert_eq!((r.status().as_u16(), &b[..]), (200, &b"done"[..]));
    let t = std::time::Instant::now();
    s.wait_shutdown().await;
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
}
