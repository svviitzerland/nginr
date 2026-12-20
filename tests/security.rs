//! Request smuggling and translation attacks that have hit other proxies, replayed against
//! both the fast lane and the full pipeline. The backend records every request line it is
//! handed: a request the client hid inside another must never show up there.

use nginr::server::Server;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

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
    loop {
        match tokio::time::timeout(Duration::from_millis(700), s.read(&mut buf)).await {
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

#[tokio::test(flavor = "multi_thread")]
async fn silent_upstream_is_given_up_on() {
    // accepts, reads, never answers
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        }
    });
    for fast in [true, false] {
        let port = free_port();
        let lane = if fast { "" } else { "\tfast_lane off\n" };
        let _s = start(
            lane,
            &format!(
                ":{port} {{\n\treverse_proxy 127.0.0.1:{up} {{\n\t\ttransport http {{\n\t\t\tread_idle_timeout 1s\n\t\t}}\n\t}}\n}}\n"
            ),
        )
        .await;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("fast lane {fast}: still waiting on a silent upstream"))
            .unwrap();
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(head.starts_with("HTTP/1.1 504"), "fast lane {fast}: {head}");
    }
}
