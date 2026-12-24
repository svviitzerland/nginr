//! What a server in production meets sooner or later: clients on slow links, upstreams that
//! restart or break off, reloads under state, and files that change while they are served.
//! Proxy tests run on both lanes, because a difference between the two is a bug as well.

use nginr::server::Server;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

const LANES: [&str; 2] = ["", "\tfast_lane off\n"];

fn config(dir: &Path, lane: &str, src: &str) -> nginr::config::build::Runtime {
    nginr::init_crypto();
    let dir = dir.display();
    let src = format!("{{\n\tadmin off\n\tstorage {dir}\n{lane}}}\n{src}");
    nginr::config::build::load_str(&src, "test").unwrap_or_else(|e| panic!("{e}\n{src}"))
}

async fn start(lane: &str, src: &str) -> Arc<Server> {
    let dir = tempfile::tempdir().unwrap().keep();
    let s = Server::new(config(&dir, lane, src), None);
    s.start().await.unwrap();
    s
}

/// Everything up to the end of the connection.
async fn raw(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

async fn get(port: u16, path: &str, more: &str) -> String {
    raw(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n{more}\r\n"),
    )
    .await
}

/// Reads a request with its body. None when the connection ends first.
async fn request(s: &mut TcpStream) -> Option<String> {
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        let t = String::from_utf8_lossy(&got).into_owned();
        if let Some((head, body)) = t.split_once("\r\n\r\n") {
            let len = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if body.len() >= len {
                return Some(t);
            }
        }
        match s.read(&mut b).await {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => return None,
        }
    }
}

/// An upstream that hands every connection to `f`.
async fn upstream<F: Future<Output = ()> + Send>(
    f: impl Fn(TcpStream, usize) -> F + Clone + Send + 'static,
) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        for n in 0.. {
            let Ok((s, _)) = l.accept().await else { return };
            let f = f.clone();
            tokio::spawn(async move { f(s, n).await });
        }
    });
    port
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// `response_header_timeout` is about the upstream. A client that needs longer than that to
/// send its body is no reason to give up, or to take the upstream out of service.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_upload_is_not_the_fault_of_the_upstream() {
    let up = upstream(|mut s, _| async move {
        while let Some(r) = request(&mut s).await {
            if !r.starts_with("GET /silent") {
                let _ = s.write_all(OK).await;
            }
        }
    })
    .await;
    for lane in LANES {
        let p = free_port();
        let _s = start(
            lane,
            &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up} {{\n\t\ttransport http {{\n\t\t\tresponse_header_timeout 1s\n\t\t}}\n\t}}\n}}\n"),
        )
        .await;
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        c.write_all(
            b"POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 6\r\n\r\n",
        )
        .await
        .unwrap();
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(350)).await;
            c.write_all(b"x").await.unwrap();
        }
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{lane:?}: {out}");
        // and the limit still holds for an upstream that says nothing
        let t = Instant::now();
        let r = get(p, "/silent", "").await;
        assert!(r.starts_with("HTTP/1.1 504"), "{lane:?}: {r}");
        assert!(t.elapsed() < Duration::from_secs(4), "{lane:?}");
    }
}

/// After a burst the extra connections to the upstream are closed when their time is up,
/// not when some later request happens to find them.
#[tokio::test(flavor = "multi_thread")]
async fn idle_upstream_connections_are_closed() {
    static OPEN: AtomicUsize = AtomicUsize::new(0);
    let up = upstream(|mut s, _| async move {
        OPEN.fetch_add(1, Ordering::SeqCst);
        while request(&mut s).await.is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nKeep-Alive: timeout=2\r\nContent-Length: 2\r\n\r\nok",
                )
                .await;
        }
        OPEN.fetch_sub(1, Ordering::SeqCst);
    })
    .await;
    for lane in LANES {
        let p = free_port();
        let _s = start(
            lane,
            &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        let burst: Vec<_> = (0..20)
            .map(|_| tokio::spawn(async move { get(p, "/", "").await }))
            .collect();
        for r in burst {
            assert!(r.await.unwrap().ends_with("ok"));
        }
        assert!(
            OPEN.load(Ordering::SeqCst) > 0,
            "{lane:?}: nothing is reused"
        );
        let t = Instant::now();
        while OPEN.load(Ordering::SeqCst) > 0 {
            assert!(
                t.elapsed() < Duration::from_secs(12),
                "{lane:?}: still open"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The upstream closes a kept connection in the moment it is used again. Nobody has to know.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_closed_under_a_request_is_replaced() {
    let up = upstream(|mut s, _| async move {
        if request(&mut s).await.is_some() {
            let _ = s.write_all(OK).await;
            let _ = request(&mut s).await;
        }
    })
    .await;
    for lane in LANES {
        let p = free_port();
        let _s = start(
            lane,
            &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
        )
        .await;
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        for i in 0..4 {
            c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
                .await
                .unwrap();
            let mut b = [0u8; 1024];
            let n = c.read(&mut b).await.unwrap();
            let r = String::from_utf8_lossy(&b[..n]);
            assert!(r.starts_with("HTTP/1.1 200"), "{lane:?} request {i}: {r}");
        }
    }
}

/// One app that restarts, and nothing to fail over to: waiting for it is the whole point.
#[tokio::test(flavor = "multi_thread")]
async fn a_single_upstream_is_tried_again() {
    for lane in LANES {
        for option in ["lb_retries 12", "lb_try_duration 5s"] {
            let (p, up) = (free_port(), free_port());
            let _s = start(
                lane,
                &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{up} {{\n\t\t{option}\n\t}}\n}}\n"),
            )
            .await;
            let r = tokio::spawn(async move { get(p, "/", "").await });
            tokio::time::sleep(Duration::from_millis(700)).await;
            let l = TcpListener::bind(("127.0.0.1", up)).await.unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    if request(&mut s).await.is_some() {
                        let _ = s.write_all(OK).await;
                    }
                }
            });
            let r = r.await.unwrap();
            assert!(r.starts_with("HTTP/1.1 200"), "{lane:?} {option}: {r}");
        }
    }
}

/// An answer that breaks off must never look complete, or the client keeps half a file.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_answer_does_not_look_whole() {
    let up = upstream(|mut s, _| async move {
        let Some(r) = request(&mut s).await else {
            return;
        };
        let a: &[u8] = match r.starts_with("GET /chunked") {
            true => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n",
            false => b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf",
        };
        let _ = s.write_all(a).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    })
    .await;
    for lane in LANES {
        for more in ["", "\tencode gzip\n"] {
            let p = free_port();
            let _s = start(
                lane,
                &format!(":{p} {{\n{more}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
            )
            .await;
            let r = get(p, "/sized", "").await;
            assert!(
                r.contains("ontent-") && !r.contains("ength: 4\r"),
                "{lane:?}: {r}"
            );
            assert!(r.ends_with("half"), "{lane:?} {more:?}: {r}");
            let r = get(p, "/chunked", "").await;
            assert!(r.contains("half"), "{lane:?} {more:?}: {r}");
            assert!(!r.ends_with("0\r\n\r\n"), "{lane:?} {more:?}: {r}");
        }
    }
}

/// Lines that move in the config must not cost the cache or the counts of `rate_limit`, and
/// a config that is wrong must not cost anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_reload_keeps_what_was_learned() {
    static SEEN: AtomicUsize = AtomicUsize::new(0);
    let up = upstream(|mut s, _| async move {
        while request(&mut s).await.is_some() {
            SEEN.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(OK).await;
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (p, q) = (free_port(), free_port());
    let site = format!(
        ":{p} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n:{q} {{\n\trate_limit 2r/h\n\trespond fine\n}}\n"
    );
    let file = dir.path().join("Nginrfile");
    let head = format!("{{\n\tadmin off\n\tstorage {}\n}}\n", dir.path().display());
    std::fs::write(&file, format!("{head}{site}")).unwrap();
    nginr::init_crypto();
    let rt = nginr::config::build::load_file(&file).unwrap();
    let s = Server::new(rt, Some(file.clone()));
    s.start().await.unwrap();
    assert!(get(p, "/", "").await.contains("MISS"));
    for want in ["200", "200", "429"] {
        let r = get(q, "/", "").await;
        assert!(r.starts_with(&format!("HTTP/1.1 {want}")), "{r}");
    }
    for i in 1..4 {
        std::fs::write(&file, format!("{head}{}{site}", "# moved\n".repeat(i))).unwrap();
        s.reload_from_file().await.unwrap();
        assert!(get(p, "/", "").await.contains("HIT"), "after reload {i}");
        assert!(get(q, "/", "").await.starts_with("HTTP/1.1 429"));
    }
    std::fs::write(&file, format!("{head}:{p} {{\n\tbogus\n}}\n")).unwrap();
    assert!(s.reload_from_file().await.is_err());
    assert!(get(p, "/", "").await.contains("HIT"));
    assert_eq!(SEEN.load(Ordering::SeqCst), 1);
}

/// A copy in the cache is for everyone it is handed to.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_hands_out_only_what_a_client_can_read() {
    let up = upstream(|mut s, _| async move {
        while let Some(r) = request(&mut s).await {
            let a: &[u8] = match r.to_ascii_lowercase().contains("deflate") {
                true => b"HTTP/1.1 200 OK\r\nVary: Accept-Encoding\r\nContent-Encoding: deflate\r\nContent-Length: 2\r\n\r\nzz",
                false => b"HTTP/1.1 200 OK\r\nVary: Accept-Encoding\r\nContent-Length: 2\r\n\r\nok",
            };
            let _ = s.write_all(a).await;
        }
    })
    .await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    assert!(
        get(p, "/", "Accept-Encoding: deflate\r\n")
            .await
            .ends_with("zz")
    );
    assert!(get(p, "/", "").await.ends_with("ok"));
    let r = get(p, "/", "").await;
    assert!(r.contains("HIT") && r.ends_with("ok"), "{r}");
}

/// Events are read as they happen, with a cache in front of the app too.
#[tokio::test(flavor = "multi_thread")]
async fn events_arrive_while_the_stream_is_open() {
    let up = upstream(|mut s, _| async move {
        if let Some(r) = request(&mut s).await {
            let kind = match r.starts_with("GET /events") {
                true => "text/event-stream",
                false => "application/x-ndjson",
            };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\ndata: 1\n\n");
            let _ = s.write_all(head.as_bytes()).await;
            tokio::time::sleep(Duration::from_secs(8)).await;
        }
    })
    .await;
    for lane in LANES {
        for more in ["", "\tencode gzip\n", "\tcache {\n\t\tttl 1m\n\t}\n"] {
            let p = free_port();
            let _s = start(
                lane,
                &format!(":{p} {{\n{more}\treverse_proxy 127.0.0.1:{up}\n}}\n"),
            )
            .await;
            for path in ["/events", "/lines"] {
                let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
                c.write_all(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut got = Vec::new();
                let first = async {
                    while !got.windows(7).any(|w| w == b"data: 1") {
                        assert!(c.read_buf(&mut got).await.unwrap() > 0);
                    }
                };
                tokio::time::timeout(Duration::from_secs(4), first)
                    .await
                    .unwrap_or_else(|_| panic!("{lane:?} {more:?} {path}: the event is held back"));
            }
        }
    }
}

/// A deploy replaces a large file: the next answer is the old file or the new one, never
/// the name and length of one with the bytes of the other.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_file_is_replaced_as_a_whole() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("app.js");
    let p = free_port();
    std::fs::write(&file, "A".repeat(2_000_000)).unwrap();
    let src = format!(
        ":{p} {{\n\troot * {}\n\tfile_server\n}}\n",
        dir.path().display()
    );
    for lane in LANES {
        std::fs::write(&file, "A".repeat(2_000_000)).unwrap();
        let s = start(lane, &src).await;
        // one connection, and so one worker with what it remembers of the file
        let mut c = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        for (len, byte) in [(2_000_000, b'A'), (3_000_000, b'B')] {
            if byte == b'B' {
                let new = dir.path().join("new");
                std::fs::write(&new, "B".repeat(len)).unwrap();
                std::fs::rename(&new, &file).unwrap();
            }
            c.write_all(b"GET /app.js HTTP/1.1\r\nHost: t\r\n\r\n")
                .await
                .unwrap();
            let mut got = Vec::new();
            let end = loop {
                assert!(c.read_buf(&mut got).await.unwrap() > 0);
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
            assert!(
                head.contains(&format!("content-length: {len}\r")),
                "{lane:?}: {head}"
            );
            while got.len() < end + len {
                assert!(c.read_buf(&mut got).await.unwrap() > 0);
            }
            assert!(got[end..].iter().all(|b| *b == byte), "{lane:?}");
        }
        drop(c);
        s.trigger_shutdown();
        s.wait_shutdown().await;
    }
}

/// A page that is written slowly reaches its first reader at that pace, and the next one
/// from the cache. One that breaks off is not kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_page_is_passed_on_and_kept() {
    let up = upstream(|mut s, _| async move {
        let Some(r) = request(&mut s).await else {
            return;
        };
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n";
        let _ = s.write_all(head).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let _ = s.write_all(b"4\r\nlast\r\n").await;
        if !r.starts_with("GET /broken") {
            let _ = s.write_all(b"0\r\n\r\n").await;
        }
    })
    .await;
    let p = free_port();
    let _s = start(
        "",
        &format!(":{p} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n"),
    )
    .await;
    let r = get(p, "/", "").await;
    assert!(
        r.contains("MISS") && r.contains("first") && r.contains("last"),
        "{r}"
    );
    let r = get(p, "/", "").await;
    assert!(r.contains("HIT") && r.ends_with("firstlast"), "{r}");
    for _ in 0..2 {
        let r = get(p, "/broken", "").await;
        assert!(r.contains("MISS") && !r.ends_with("0\r\n\r\n"), "{r}");
    }
}
