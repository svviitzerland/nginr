//! The fast lane (nginr's own HTTP/1.1 and HTTP/2 engines) end to end, on real sockets.

use nginr::server::Server;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

async fn start(src: &str) -> Arc<Server> {
    start_with("", src).await
}

/// Like `start`, with extra lines for the global options block.
async fn start_with(global: &str, src: &str) -> Arc<Server> {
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

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// Send raw bytes, read until the peer closes (or two quiet seconds pass).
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

/// True when the server closed this connection without answering: the end of the stream
/// or a reset, in time. A connection left open and silent is not a refusal.
async fn refused(s: &mut TcpStream) -> bool {
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let mut buf = [0u8; 256];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

async fn raw(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A raw HTTP/1.1 backend: answers each request on a connection with `reply(request)`.
/// With `one_shot` it closes after one response without saying so, like an upstream
/// whose keep-alive timeout just fired.
async fn raw_backend(one_shot: bool, reply: fn(&str) -> String) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    // a request is complete when its head and declared body are in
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
                        if buf.len() >= end + 4 + need {
                            let req = String::from_utf8_lossy(&buf[..end + 4 + need]).into_owned();
                            buf.drain(..end + 4 + need);
                            if s.write_all(reply(&req).as_bytes()).await.is_err() || one_shot {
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
    port
}

fn echo(req: &str) -> String {
    let line = req.lines().next().unwrap_or("");
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let xff = req
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("x-forwarded-for:"))
        .unwrap_or("");
    let b = format!("{line}|{}|{xff}", body.len());
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nKeep-Alive: timeout=5\r\nX-Up: yes\r\n\r\n{b}",
        b.len()
    )
}

fn chunked(_: &str) -> String {
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\nX-T: 1\r\n\r\n"
        .into()
}

fn ambiguous(_: &str) -> String {
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!".into()
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_static_pipelining_and_conditionals() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    std::fs::write(dir.path().join("index.html"), "<h1>home</h1>").unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
        dir.path().display()
    ))
    .await;
    // three requests in one write: three answers, in order, then close
    let out = raw(
        p,
        b"GET /a.txt HTTP/1.1\r\nHost: x\r\n\r\nHEAD /a.txt HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 3, "{out}");
    assert_eq!(out.matches("alpha").count(), 1, "{out}");
    assert!(out.ends_with("<h1>home</h1>"), "{out}");
    assert!(out.contains("Connection: close"));
    assert!(out.contains("Server: nginr"));

    let etag = out
        .lines()
        .find_map(|l| l.strip_prefix("ETag: "))
        .unwrap()
        .to_string();
    let out = raw(
        p,
        format!(
            "GET /a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 304 Not Modified"), "{out}");
    assert!(!out.contains("Content-Length"), "{out}");
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_hands_over_what_it_does_not_serve() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "0123456789").unwrap();
    std::fs::write(dir.path().join(".env"), "SECRET").unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
        dir.path().display()
    ))
    .await;
    // fast request, then a range (full pipeline), then another request on the same
    // connection: nothing is lost at the handover
    let out = raw(
        p,
        b"GET /a.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=2-4\r\n\r\nGET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    assert!(out.contains("HTTP/1.1 206 Partial Content"), "{out}");
    assert!(
        out.to_ascii_lowercase()
            .contains("content-range: bytes 2-4/10"),
        "{out}"
    );
    assert!(out.ends_with("0123456789"), "{out}");

    // traversal and odd paths never reach the fast cache
    for path in ["/../a.txt", "/%2e%2e/a.txt", "/a.txt/../.env", "//a.txt"] {
        let out = raw(
            p,
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        assert!(!out.contains("SECRET"), "{path}: {out}");
    }
    // ambiguous framing is refused, not guessed at
    let out = raw(
        p,
        b"GET /a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n",
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_compressed_variants_are_cached_and_follow_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("data.json");
    std::fs::write(&file, "{\"k\":\"v\"}".repeat(200)).unwrap();
    let p = free_port();
    let _s = start(&format!(
        ":{p} {{\n\troot * {}\n\tencode gzip\n\tfile_server\n}}\n",
        dir.path().display()
    ))
    .await;
    let get = || async {
        raw(
            p,
            b"GET /data.json HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await
    };
    let first = get().await;
    assert!(first.contains("Content-Encoding: gzip"), "{first}");
    assert!(first.contains("Vary: Accept-Encoding"), "{first}");
    assert!(first.contains("ETag: W/\""), "{first}");
    let len = |s: &str| -> usize {
        s.lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    assert!(len(&first) < 500, "compressed: {}", len(&first));
    // without Accept-Encoding the identity form is served
    let plain = raw(
        p,
        b"GET /data.json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(len(&plain), 1800);
    assert!(!plain.contains("Content-Encoding"));

    // the cache notices a changed file
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(&file, "[1,2,3]".repeat(400)).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let c = client();
    let mut body = String::new();
    for _ in 0..8 {
        // every worker has its own cache
        body = c
            .get(format!("http://127.0.0.1:{p}/data.json"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "[1,2,3]".repeat(400));
    }
    assert!(!body.is_empty());
    let second = get().await;
    assert!(second.contains("Content-Encoding: gzip"), "{second}");
    assert_ne!(len(&second), len(&first));
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_proxy_bodies_reuse_and_stale_connections() {
    let up = raw_backend(false, echo).await;
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    let body = "x".repeat(70_000);
    let req = format!(
        "POST /in HTTP/1.1\r\nHost: site\r\nContent-Length: {}\r\nX-Forwarded-For: 6.6.6.6\r\nKeep-Alive: 5\r\n\r\n{body}GET /two HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let out = raw(p, req.as_bytes()).await;
    assert!(out.contains("POST /in HTTP/1.1|70000|"), "{out}");
    assert!(out.contains("GET /two HTTP/1.1|0|"), "{out}");
    // spoofed forwarding headers are replaced, hop-by-hop ones are dropped
    assert!(out.contains("X-Forwarded-For: 127.0.0.1"), "{out}");
    assert!(!out.contains("6.6.6.6"), "{out}");
    assert!(!out.contains("Keep-Alive"), "{out}");
    assert!(out.contains("X-Up: yes"), "{out}");

    // an upstream that silently closes idle connections costs no request
    let up = raw_backend(true, echo).await;
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    let c = client();
    for i in 0..20 {
        let r = c
            .get(format!("http://127.0.0.1:{p}/n{i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.text().await.unwrap().starts_with(&format!("GET /n{i} ")));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_proxy_response_framing() {
    let up = raw_backend(false, chunked).await;
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    let c = client();
    for _ in 0..3 {
        let r = c
            .get(format!("http://127.0.0.1:{p}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.text().await.unwrap(), "hello world");
    }
    // a response with two different lengths is never forwarded
    let up = raw_backend(false, ambiguous).await;
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    let r = c
        .get(format!("http://127.0.0.1:{p}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 502);
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_files_and_bridged_requests() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    let big: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.path().join("big.bin"), &big).unwrap();
    let up = raw_backend(false, echo).await;
    let (p, q) = (free_port(), free_port());
    let _s = start(&format!(
        "https://localhost:{p} {{\n\troot * {}\n\tfile_server\n}}\nhttps://localhost:{q} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
        dir.path().display()
    ))
    .await;
    let c = client();
    let base = format!("https://localhost:{p}");
    let r = c.get(format!("{base}/a.txt")).send().await.unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_2);
    assert_eq!(r.headers()["server"], "nginr");
    let etag = r.headers()["etag"].clone();
    assert_eq!(r.text().await.unwrap(), "alpha");
    let r = c
        .get(format!("{base}/a.txt"))
        .header("if-none-match", etag)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 304);
    // larger than every default window: flow control has to work
    let mut jobs = Vec::new();
    for _ in 0..6 {
        let (c, url) = (c.clone(), format!("{base}/big.bin"));
        jobs.push(tokio::spawn(async move {
            c.get(url).send().await.unwrap().bytes().await.unwrap()
        }));
    }
    for j in jobs {
        assert_eq!(&j.await.unwrap()[..], &big[..]);
    }
    // not a plain hit: answered by the full pipeline over the same connection
    let r = c.get(format!("{base}/missing")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .get(format!("{base}/a.txt"))
        .header("range", "bytes=1-3")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.text().await.unwrap(), "lph");

    // request bodies, small (held and checked first) and large (streamed)
    for n in [10usize, 300_000] {
        let r = c
            .post(format!("https://localhost:{q}/up"))
            .body(vec![b'z'; n])
            .send()
            .await
            .unwrap();
        assert_eq!(r.version(), reqwest::Version::HTTP_2);
        let t = r.text().await.unwrap();
        assert!(t.starts_with(&format!("POST /up HTTP/1.1|{n}|")), "{t}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_proxy_early_answer_reaches_a_paused_upload() {
    // an upstream that rejects on the head alone, without reading the body
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
                    .await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n")).await;
    // the client sends ten bytes of a large body and then stalls
    let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    s.write_all(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n0123456789")
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    // the answer arrives, and the connection is closed because the body was never read
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await {
            Ok(Ok(0)) => break true,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            _ => break false,
        }
    };
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 413"), "{out}");
    assert!(closed, "connection stays open with an unread body");
}

#[tokio::test(flavor = "multi_thread")]
async fn h1_slow_second_request_times_out() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![b'x'; 100_000]).unwrap();
    let p = free_port();
    let _s = start_with(
        "\tservers {\n\t\ttimeouts {\n\t\t\tread_header 1s\n\t\t}\n\t}\n",
        &format!(
            ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    // a full request for a large file, then the start of a second one in the same write
    let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    s.write_all(b"GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\nGET /big.bin HTT")
        .await
        .unwrap();
    let mut total = 0;
    let mut buf = [0u8; 65536];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(0)) => break true,
            Ok(Ok(n)) => total += n,
            _ => break false,
        }
    };
    assert!(total > 100_000, "first response incomplete: {total}");
    assert!(closed, "half a request kept the connection open");
}

#[tokio::test(flavor = "multi_thread")]
async fn client_that_stops_reading_is_cut_off() {
    tokio::join!(stops_reading(""), stops_reading("\tfast_lane off\n"));
}

async fn stops_reading(lane: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![b'x'; 1_000_000]).unwrap();
    let p = free_port();
    let _s = start_with(
        &format!("{lane}\tservers {{\n\t\ttimeouts {{\n\t\t\twrite 1s\n\t\t}}\n\t}}\n"),
        &format!(
            ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    // ask for far more than any socket buffer holds, and read none of it
    let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    let req = b"GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n".repeat(40);
    s.write_all(&req).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut total = 0usize;
    let mut buf = vec![0u8; 1 << 16];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break true,
            Ok(Ok(n)) => total += n,
            Err(_) => break false,
        }
    };
    assert!(closed, "{lane:?}: the stalled connection is still open");
    assert!(total < 40_000_000, "{lane:?}: everything was sent: {total}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_per_address_are_limited() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    let p = free_port();
    let _s = start_with(
        "\tmax_connections_per_ip 2\n",
        &format!(
            ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
            dir.path().display()
        ),
    )
    .await;
    async fn get(s: &mut TcpStream) -> bool {
        if s.write_all(b"GET /a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .is_err()
        {
            return false;
        }
        let mut buf = [0u8; 1024];
        matches!(
            tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await,
            Ok(Ok(n)) if n > 0
        )
    }
    let mut a = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    let mut b = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    assert!(get(&mut a).await && get(&mut b).await);
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    assert!(refused(&mut c).await, "a third connection was not closed");
    // a slot frees up when a connection closes
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut d = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    assert!(get(&mut d).await);
}

/// An upstream that says how long it keeps idle connections (as Node does) and then closes
/// them: requests spaced just past that moment must not hit the dying connection.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_keep_alive_timeout_is_honored() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CONNS: AtomicUsize = AtomicUsize::new(0);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            CONNS.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    // close two seconds after going idle, like `Keep-Alive: timeout=2`
                    match tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => {}
                        _ => return,
                    }
                    let reply =
                        "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=2\r\nContent-Length: 2\r\n\r\nok";
                    if s.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let p = free_port();
    let _s = start_with(
        "\tworkers 1\n",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    // POST is never replayed, so a race with the upstream's close would surface as a 502
    for gap in [0u64, 300, 1200, 1900, 1950, 2000, 2050, 1100] {
        tokio::time::sleep(Duration::from_millis(gap)).await;
        c.write_all(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let head = read_response(&mut c).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "after {gap} ms: {head}");
    }
    // connections were reused while fresh and replaced once they neared the timeout
    let conns = CONNS.load(Ordering::SeqCst);
    assert!((2..=7).contains(&conns), "{conns} upstream connections");
}

/// A backend for the tests below: `first` goes out when a request arrives, then the
/// connection stays open and silent.
async fn stalling_backend(first: &'static [u8]) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let _ = s.write_all(first).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    port
}

fn idle_proxy(port: u16, up: u16, extra: &str) -> String {
    format!(
        ":{port} {{\n{extra}\treverse_proxy 127.0.0.1:{up} {{\n\t\ttransport http {{\n\t\t\tread_idle_timeout 400ms\n\t\t}}\n\t}}\n}}\n"
    )
}

/// An upstream that sends only an interim response and then goes silent has committed
/// nothing: the client gets a 504, not a dropped connection.
#[tokio::test(flavor = "multi_thread")]
async fn silence_after_an_interim_response_is_a_504() {
    let up = stalling_backend(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n").await;
    let p = free_port();
    let _s = start(&idle_proxy(p, up, "")).await;
    let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let head = read_response(&mut c).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 504"), "{head}");
}

/// A response head that arrives in pieces is a slow upstream, not a silent one: each
/// piece comes well inside the idle limit, though the whole head takes longer than it.
/// True on both lanes. And an upstream that says nothing at all is still given up on.
#[tokio::test(flavor = "multi_thread")]
async fn a_head_that_trickles_in_is_not_silence() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                for part in [
                    &b"HTTP/1.1 200 OK\r\n"[..],
                    b"X-One: 1\r\n",
                    b"X-Two: 2\r\n",
                    b"Content-Length: 2\r\n\r\nok",
                ] {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let _ = s.write_all(part).await;
                }
            });
        }
    });
    let silent = stalling_backend(b"").await;
    for global in ["\tfast_lane off\n", ""] {
        let p = free_port();
        let _s = start_with(global, &idle_proxy(p, up, "")).await;
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let got = read_response(&mut c).await.unwrap();
        assert!(
            got.starts_with("HTTP/1.1 200") && got.ends_with("ok"),
            "with {global:?}: {got}"
        );

        let p = free_port();
        let _s = start_with(global, &idle_proxy(p, silent, "")).await;
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let got = read_response(&mut c).await.unwrap();
        assert!(got.starts_with("HTTP/1.1 504"), "with {global:?}: {got}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "with {global:?}: gave up after {:?}",
            started.elapsed()
        );
    }
}

/// A response that stops halfway is still in the access log, with the status the client
/// was sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_response_cut_short_is_still_logged() {
    let up = stalling_backend(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab").await;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let p = free_port();
    let extra = format!("\tlog {{\n\t\toutput file {}\n\t}}\n", log.display());
    let _s = start(&idle_proxy(p, up, &extra)).await;
    let got = raw(p, b"GET /cut HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(
        got.starts_with("HTTP/1.1 200") && got.ends_with("ab"),
        "{got}"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let lines = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        lines.contains("/cut") && lines.contains("\"status\":200"),
        "{lines}"
    );
}

/// An upgraded connection keeps its place in the per-address limit while the tunnel is
/// open, even though the HTTP connection that carried the upgrade is finished.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_keeps_its_connection_slot() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
                    )
                    .await;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let p = free_port();
    let _s = start_with(
        "\tmax_connections_per_ip 1\n",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let mut tunnel = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    tunnel
        .write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
        .await
        .unwrap();
    let head = read_response(&mut tunnel).await.unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // the tunnel is the one connection this address may have
    let mut second = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
    assert!(
        refused(&mut second).await,
        "a second connection was not closed beside the tunnel"
    );
    // the tunnel still works, and closing it frees the slot
    tunnel.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tunnel.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let got = raw(p, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
    assert!(
        got.starts_with("HTTP/1.1"),
        "no answer after the tunnel closed"
    );
}

/// Connections to an upstream move to the worker on whose CPU their packets arrive. No
/// request may notice, and connections must not be opened over and over.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn upstream_connections_change_workers_unnoticed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // not the address that connections to it come from, so it does not count as local
    let l = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    let opened = Arc::new(AtomicUsize::new(0));
    let count = opened.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut b = Vec::new();
                while matches!(s.read_buf(&mut b).await, Ok(n) if n > 0) {
                    if b.ends_with(b"\r\n\r\n") {
                        let path = String::from_utf8_lossy(&b);
                        let path = path.split(' ').nth(1).unwrap().to_string();
                        let r =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", path.len());
                        if s.write_all((r + &path).as_bytes()).await.is_err() {
                            return;
                        }
                        b.clear();
                    }
                }
            });
        }
    });
    let p = free_port();
    let _s = start(&format!(":{p} {{\n\treverse_proxy 127.0.0.2:{up}\n}}\n")).await;
    let mut all = tokio::task::JoinSet::new();
    for c in 0..64 {
        all.spawn(async move {
            let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
            for i in 0..200 {
                let r = format!("GET /{c}-{i} HTTP/1.1\r\nHost: x\r\n\r\n");
                s.write_all(r.as_bytes()).await.unwrap();
                let got = read_response(&mut s).await.unwrap();
                assert!(got.starts_with("HTTP/1.1 200"), "{got}");
                assert!(got.ends_with(&format!("\r\n\r\n/{c}-{i}")), "{got}");
            }
        });
    }
    while let Some(r) = all.join_next().await {
        r.unwrap();
    }
    let n = opened.load(Ordering::Relaxed);
    assert!(n < 1000, "{n} connections for 64 clients");
}
