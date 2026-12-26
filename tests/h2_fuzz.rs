//! Throws damaged and hostile HTTP/2 frame sequences at the server's own HTTP/2 engine over
//! real TLS connections. Nothing may panic, hang a worker or stop the server from answering.

mod common;
use nginr::server::Server;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static PANICKED: AtomicBool = AtomicBool::new(false);

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let n = payload.len() as u32;
    out.extend_from_slice(&n.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// A header block for `GET https://localhost<path>`.
fn request(path: &str, extra: &[u8]) -> Vec<u8> {
    let mut b = vec![0x82, 0x87, 0x41, 9];
    b.extend_from_slice(b"localhost");
    b.extend_from_slice(&[0x04, path.len() as u8]);
    b.extend_from_slice(path.as_bytes());
    b.extend_from_slice(extra);
    b
}

/// One connection's worth of traffic: mostly well formed, damaged in places.
fn script(rng: &mut fastrand::Rng) -> Vec<u8> {
    let mut out = Vec::new();
    if rng.u8(..20) == 0 {
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n");
    } else {
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
    let mut settings = Vec::new();
    for _ in 0..rng.usize(..4) {
        settings.extend_from_slice(&rng.u16(..8).to_be_bytes());
        let v = *rng
            .choice(&[0u32, 1, 100, 16384, 65535, 1 << 24, u32::MAX >> 1, u32::MAX])
            .unwrap();
        settings.extend_from_slice(&v.to_be_bytes());
    }
    frame(&mut out, 4, 0, 0, &settings);
    let mut next = 1u32;
    for _ in 0..rng.usize(1..40) {
        let stream = match rng.u8(..6) {
            0 => 0,
            1 => rng.u32(..12),
            2 => next.saturating_sub(2),
            _ => {
                next += 2;
                next - 2
            }
        };
        let junk: Vec<u8> = (0..rng.usize(..24)).map(|_| rng.u8(..)).collect();
        match rng.u8(..16) {
            0..=4 => {
                let path = *rng
                    .choice(&["/", "/a.txt", "/big.bin", "/missing", "/a.txt?x=1"])
                    .unwrap();
                let flags = *rng.choice(&[0x05u8, 0x04, 0x01, 0x00, 0x25, 0x0d]).unwrap();
                frame(&mut out, 1, flags, stream, &request(path, &[]));
            }
            5 => {
                // a block split across CONTINUATION frames, or one that never ends
                let block = request("/a.txt", &[]);
                let cut = rng.usize(..block.len());
                frame(&mut out, 1, 0x01, stream, &block[..cut]);
                if rng.bool() {
                    frame(&mut out, 9, 0x04, stream, &block[cut..]);
                }
            }
            6 => frame(&mut out, 0, rng.u8(..2), stream, &junk),
            7 => {
                let inc = *rng
                    .choice(&[0u32, 1, 65535, u32::MAX >> 1, u32::MAX])
                    .unwrap();
                frame(&mut out, 8, 0, stream, &inc.to_be_bytes());
            }
            8 => frame(&mut out, 3, 0, stream, &rng.u32(..16).to_be_bytes()),
            9 => frame(&mut out, 6, rng.u8(..2), 0, &[7; 8]),
            10 => frame(&mut out, 2, 0, stream, &[0, 0, 0, stream as u8, 16]),
            11 => frame(&mut out, 7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]),
            12 => frame(&mut out, 4, rng.u8(..2), rng.u32(..2), &junk),
            13 => frame(&mut out, 1, 0x05, stream, &junk),
            14 => {
                // a length that lies about what follows
                let mut f = Vec::new();
                frame(&mut f, rng.u8(..12), rng.u8(..), stream, &junk);
                f[rng.usize(..3)] = rng.u8(..);
                out.extend_from_slice(&f);
            }
            _ => frame(&mut out, rng.u8(..), rng.u8(..), stream, &junk),
        }
    }
    out
}

fn connector() -> tokio_rustls::TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Send one request (a prepared header block) on stream 1 and collect the frames that
/// come back for it: (type, payload).
async fn exchange(port: u16, block: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut s = connector().connect(name, tcp).await.unwrap();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 4, 0, 0, &[]);
    frame(&mut out, 1, 0x05, 1, block);
    s.write_all(&out).await.unwrap();
    s.flush().await.unwrap();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    let mut frames = Vec::new();
    let mut at = 0;
    while at + 9 <= got.len() {
        let len = u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize;
        let stream = u32::from_be_bytes([got[at + 5], got[at + 6], got[at + 7], got[at + 8]]);
        if at + 9 + len > got.len() {
            break;
        }
        if stream == 1 {
            frames.push((got[at + 3], got[at + 9..at + 9 + len].to_vec()));
        }
        at += 9 + len;
    }
    frames
}

/// A literal header field, never indexed.
fn field(name: &str, value: &str) -> Vec<u8> {
    let mut b = vec![0x10, name.len() as u8];
    b.extend_from_slice(name.as_bytes());
    b.push(value.len() as u8);
    b.extend_from_slice(value.as_bytes());
    b
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_request_names_one_host() {
    nginr::init_crypto();
    // a backend that sends the request head back as the body
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                // the whole head, however many reads it takes to arrive
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") && n < buf.len() {
                    match s.read(&mut buf[n..]).await {
                        Ok(m) if m > 0 => n += m,
                        _ => break,
                    }
                }
                let reply =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(reply.as_bytes()).await;
                let _ = s.write_all(&buf[..n]).await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    let store = tempfile::tempdir().unwrap();
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\nhttps://localhost:{port} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
        store.path().display(),
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let server = Server::new(rt, None);
    server.start().await.unwrap();

    const HEADERS: u8 = 1;
    const DATA: u8 = 0;
    const RST_STREAM: u8 = 3;
    // the plain request is answered, and split cookies reach the backend as one line
    let cookies = [field("cookie", "a=1"), field("cookie", "b=2")].concat();
    let frames = exchange(port, &request("/x", &cookies)).await;
    assert!(frames.iter().any(|(t, _)| *t == HEADERS), "{frames:?}");
    let body: Vec<u8> = frames
        .iter()
        .filter(|(t, _)| *t == DATA)
        .flat_map(|(_, p)| p.clone())
        .collect();
    let body = String::from_utf8_lossy(&body).to_ascii_lowercase();
    assert!(body.contains("cookie: a=1; b=2\r\n"), "{body}");
    assert_eq!(body.matches("cookie:").count(), 1, "{body}");

    for (what, extra) in [
        (
            "a Host that disagrees with :authority",
            field("host", "other.test"),
        ),
        (
            "two Host fields",
            [field("host", "localhost"), field("host", "localhost")].concat(),
        ),
    ] {
        let frames = exchange(port, &request("/x", &extra)).await;
        assert!(
            frames.iter().any(|(t, _)| *t == RST_STREAM),
            "{what}: {frames:?}"
        );
        assert!(
            !frames.iter().any(|(t, _)| *t == HEADERS),
            "{what}: {frames:?}"
        );
    }
    // userinfo in :authority
    let mut block = vec![0x82, 0x87, 0x41, 14];
    block.extend_from_slice(b"user@localhost");
    block.extend_from_slice(&[0x04, 2]);
    block.extend_from_slice(b"/x");
    let frames = exchange(port, &block).await;
    assert!(
        frames.iter().any(|(t, _)| *t == RST_STREAM),
        "userinfo: {frames:?}"
    );
    // an agreeing Host is fine
    let frames = exchange(port, &request("/x", &field("host", "LOCALHOST"))).await;
    assert!(frames.iter().any(|(t, _)| *t == HEADERS), "{frames:?}");
}

/// A request whose announced body never arrives is given up on after `read_body`, even
/// while pings keep the connection busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_never_arrives_is_given_up_on() {
    nginr::init_crypto();
    let store = tempfile::tempdir().unwrap();
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n\tservers {{\n\t\ttimeouts {{\n\t\t\tread_body 1s\n\t\t}}\n\t}}\n}}\nhttps://localhost:{port} {{\n\treverse_proxy 127.0.0.1:9\n}}\n",
        store.path().display(),
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let server = Server::new(rt, None);
    server.start().await.unwrap();

    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut s = connector().connect(name, tcp).await.unwrap();
    // POST with one byte of body announced, and the stream left open
    let mut block = vec![0x83, 0x87, 0x41, 9];
    block.extend_from_slice(b"localhost");
    block.extend_from_slice(&[0x04, 2]);
    block.extend_from_slice(b"/x");
    block.extend_from_slice(&field("content-length", "1"));
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 4, 0, 0, &[]);
    frame(&mut out, 1, 0x04, 1, &block);
    s.write_all(&out).await.unwrap();
    s.flush().await.unwrap();

    let started = std::time::Instant::now();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 1 << 14];
    let mut reset = false;
    let mut ping_at = started;
    while !reset && started.elapsed() < Duration::from_secs(5) {
        // a ping every 200 ms: traffic on the connection, none on the stream
        if std::time::Instant::now() >= ping_at {
            ping_at += Duration::from_millis(200);
            let mut ping = Vec::new();
            frame(&mut ping, 6, 0, 0, &[0; 8]);
            s.write_all(&ping).await.unwrap();
            s.flush().await.unwrap();
        }
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(100), s.read(&mut buf)).await
        {
            assert!(n > 0, "the connection was closed, not the stream");
            got.extend_from_slice(&buf[..n]);
        }
        let mut at = 0;
        while at + 9 <= got.len() {
            let len = u32::from_be_bytes([0, got[at], got[at + 1], got[at + 2]]) as usize;
            let stream = u32::from_be_bytes([got[at + 5], got[at + 6], got[at + 7], got[at + 8]]);
            assert_ne!(got[at + 3], 7, "the connection was shut down");
            if at + 9 + len > got.len() {
                break;
            }
            if got[at + 3] == 3 && stream == 1 {
                assert_eq!(&got[at + 9..at + 9 + len], &[0, 0, 0, 8], "not CANCEL");
                reset = true;
            }
            at += 9 + len;
        }
    }
    assert!(reset, "the stalled request was never reset");
    // only the stream is gone: the connection still answers a ping
    let mut ping = Vec::new();
    frame(&mut ping, 6, 0, 0, b"survives");
    s.write_all(&ping).await.unwrap();
    s.flush().await.unwrap();
    let mut tail = Vec::new();
    let alive = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match s.read(&mut buf).await {
                Ok(n) if n > 0 => tail.extend_from_slice(&buf[..n]),
                _ => return false,
            }
            if tail.windows(8).any(|w| w == b"survives") {
                return true;
            }
        }
    })
    .await;
    assert_eq!(alive, Ok(true), "the connection did not survive the reset");
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "reset before the limit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_frames_do_not_break_the_server() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICKED.store(true, Ordering::SeqCst);
        hook(info);
    }));
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "home").unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![1u8; 300_000]).unwrap();
    let store = tempfile::tempdir().unwrap();
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\nhttps://localhost:{port} {{\n\troot * {}\n\tfile_server\n}}\n",
        store.path().display(),
        dir.path().display()
    );
    let rt = nginr::config::build::load_str(&src, "test").unwrap();
    let server = Server::new(rt, None);
    server.start().await.unwrap();

    let tls = connector();

    let answered = Arc::new(AtomicUsize::new(0));
    let mut jobs = Vec::new();
    for worker in 0..8u64 {
        let (tls, answered) = (tls.clone(), answered.clone());
        jobs.push(tokio::spawn(async move {
            let mut rng = fastrand::Rng::with_seed(0x6832 + worker);
            for _ in 0..60 {
                let bytes = script(&mut rng);
                let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let name = ServerName::try_from("localhost").unwrap();
                let Ok(mut s) = tls.connect(name, tcp).await else {
                    continue;
                };
                // in pieces, so frames arrive split at random places
                let mut at = 0;
                while at < bytes.len() {
                    let n = rng.usize(1..=(bytes.len() - at).min(200));
                    if s.write_all(&bytes[at..at + n]).await.is_err() {
                        break;
                    }
                    at += n;
                }
                let _ = s.flush().await;
                let mut buf = vec![0u8; 1 << 16];
                let mut got = 0usize;
                loop {
                    match tokio::time::timeout(Duration::from_millis(60), s.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => got += n,
                        _ => break,
                    }
                    assert!(got < 64 << 20, "the server keeps sending");
                }
                if got > 0 {
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for j in jobs {
        j.await.unwrap();
    }
    assert!(answered.load(Ordering::Relaxed) > 100);

    // the server is unharmed: a normal client gets a normal answer
    let c = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    for _ in 0..20 {
        let r = c
            .get(format!("https://localhost:{port}/a.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.version(), reqwest::Version::HTTP_2);
        assert_eq!(r.text().await.unwrap(), "alpha");
    }
    assert!(!PANICKED.load(Ordering::SeqCst), "a task panicked");
}

/// How much a client may send ahead decides how fast an upload from far away is. The window
/// has to open up while the upstream takes what comes, and stay bounded when it does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_window_grows_with_an_upload_that_is_read() {
    nginr::init_crypto();
    let store = tempfile::tempdir().unwrap();
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = up.local_addr().unwrap();
    // reads everything on the first connection and nothing on the second
    tokio::spawn(async move {
        let (mut a, _) = up.accept().await.unwrap();
        tokio::spawn(async move {
            let mut b = vec![0; 1 << 16];
            while a.read(&mut b).await.is_ok_and(|n| n > 0) {}
        });
        let _b = up.accept().await.unwrap();
        std::future::pending::<()>().await
    });
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\nhttps://localhost:{port} {{\n\treverse_proxy {to}\n}}\n",
        store.path().display(),
    );
    let server = Server::new(nginr::config::build::load_str(&src, "test").unwrap(), None);
    server.start().await.unwrap();
    let mut granted = Vec::new();
    for _ in 0..2 {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let s = connector().connect(name, tcp).await.unwrap();
        let (mut r, mut w) = tokio::io::split(s);
        let mut block = vec![0x83, 0x87, 0x41, 9];
        block.extend_from_slice(b"localhost");
        block.extend_from_slice(&[0x04, 2]);
        block.extend_from_slice(b"/x");
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        frame(&mut out, 4, 0, 0, &[]);
        frame(&mut out, 1, 0x04, 1, &block);
        w.write_all(&out).await.unwrap();
        // use up every window that is granted, and note the largest one
        let (mut window, mut largest, mut sent) = (65_535usize, 65_535usize, 0usize);
        while sent < 40 << 20 {
            let mut out = Vec::new();
            while window > 0 {
                let n = window.min(16384);
                frame(&mut out, 0, 0, 1, &vec![0; n]);
                window -= n;
                sent += n;
            }
            w.write_all(&out).await.unwrap();
            w.flush().await.unwrap();
            while window == 0 {
                let mut h = [0u8; 9];
                let next = tokio::time::timeout(Duration::from_secs(2), r.read_exact(&mut h));
                match next.await {
                    Ok(r) => r.expect("the connection ended"),
                    Err(_) => break,
                };
                let mut p = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
                r.read_exact(&mut p).await.unwrap();
                assert!(h[3] != 3 && h[3] != 7, "refused: {h:?} {p:?}");
                if h[3] == 8 && h[8] == 1 {
                    window += u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
                }
            }
            if window == 0 {
                break;
            }
            largest = largest.max(window);
        }
        granted.push((largest, sent));
    }
    assert!(
        granted[0].0 >= 1 << 20 && granted[0].1 >= 40 << 20,
        "{granted:?}"
    );
    // what the system buffers on the way comes on top of the window
    assert!(granted[1].1 < 24 << 20, "{granted:?}");
}

/// A client may ask for a hundred large answers and take none of them. What is read ahead
/// for it has to have a limit for the whole connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_takes_nothing_is_not_read_ahead_for() {
    static SENT: AtomicUsize = AtomicUsize::new(0);
    nginr::init_crypto();
    let store = tempfile::tempdir().unwrap();
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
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
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n}}\nhttps://localhost:{port} {{\n\treverse_proxy {to}\n}}\n",
        store.path().display(),
    );
    let server = Server::new(nginr::config::build::load_str(&src, "test").unwrap(), None);
    server.start().await.unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut s = connector().connect(name, tcp).await.unwrap();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 4, 0, 0, &[0, 4, 0, 0, 0, 0]);
    let mut block = vec![0x82, 0x87, 0x41, 9];
    block.extend_from_slice(b"localhost");
    block.extend_from_slice(&[0x04, 2]);
    block.extend_from_slice(b"/x");
    for i in 0..100 {
        frame(&mut out, 1, 0x05, 1 + 2 * i, &block);
    }
    s.write_all(&out).await.unwrap();
    s.flush().await.unwrap();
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

/// Downloads that nobody reads end after the idle limit, however often the client says that
/// it is still there.
#[tokio::test(flavor = "multi_thread")]
async fn pings_do_not_keep_stalled_downloads() {
    nginr::init_crypto();
    let store = tempfile::tempdir().unwrap();
    std::fs::write(store.path().join("big"), vec![b'x'; 2_000_000]).unwrap();
    let (tls, plain) = (common::free_port(), common::free_port());
    let dir = store.path().display();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {dir}\n\thttp_port {plain}\n\tservers {{\n\t\tprotocols h1 h2 h2c\n\t\ttimeouts {{\n\t\t\tidle 2s\n\t\t\tread_header 2s\n\t\t}}\n\t}}\n}}\n\
         https://localhost:{tls} {{\n\troot {dir}\n\tfile_server\n}}\n\
         http://localhost:{plain} {{\n\troot {dir}\n\tfile_server\n}}\n"
    );
    let server = Server::new(nginr::config::build::load_str(&src, "test").unwrap(), None);
    server.start().await.unwrap();

    async fn lasts<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut s: S) -> Duration {
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        frame(&mut out, 4, 0, 0, &[0, 4, 0, 0, 0, 0]);
        for i in 0..5 {
            frame(&mut out, 1, 0x05, 1 + 2 * i, &request("/big", &[]));
        }
        s.write_all(&out).await.unwrap();
        s.flush().await.unwrap();
        let mut ping = Vec::new();
        frame(&mut ping, 6, 0, 0, b"12345678");
        let (t0, mut b) = (std::time::Instant::now(), vec![0; 65536]);
        while t0.elapsed() < Duration::from_secs(8) {
            if s.write_all(&ping).await.is_err() || s.flush().await.is_err() {
                break;
            }
            let end = t0.elapsed() + Duration::from_millis(400);
            while let Some(left) = end.checked_sub(t0.elapsed()) {
                let r = tokio::time::timeout(left, s.read(&mut b)).await;
                if let Ok(Ok(0) | Err(_)) = r {
                    return t0.elapsed();
                }
            }
        }
        t0.elapsed()
    }
    let tcp = |port| TcpStream::connect(("127.0.0.1", port));
    let name = ServerName::try_from("localhost").unwrap();
    let t = connector().connect(name, tcp(tls).await.unwrap()).await;
    let (a, b) = tokio::join!(lasts(t.unwrap()), lasts(tcp(plain).await.unwrap()));
    assert!(a < Duration::from_secs(5), "over TLS: {a:?}");
    assert!(b < Duration::from_secs(5), "h2c: {b:?}");
}

/// An app that takes its time is not a client that does not read: with an idle limit that
/// is shorter than the answer, the answer still arrives.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_app_is_waited_for() {
    nginr::init_crypto();
    let store = tempfile::tempdir().unwrap();
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = app.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = app.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.read(&mut [0; 4096]).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhalf")
                    .await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = s.write_all(b"done").await;
            });
        }
    });
    let port = common::free_port();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n\tservers {{\n\t\tprotocols h1 h2c\n\t\ttimeouts {{\n\t\t\tidle 1s\n\t\t\tread_header 1s\n\t\t}}\n\t}}\n}}\n\
         http://localhost:{port} {{\n\treverse_proxy {to}\n}}\n",
        store.path().display()
    );
    let server = Server::new(nginr::config::build::load_str(&src, "test").unwrap(), None);
    server.start().await.unwrap();
    let c = reqwest::Client::builder()
        .http2_prior_knowledge()
        .no_proxy()
        .build()
        .unwrap();
    let r = c.get(format!("http://localhost:{port}/")).send().await;
    assert_eq!(r.unwrap().text().await.unwrap(), "halfdone");
}
