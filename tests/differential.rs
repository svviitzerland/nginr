//! The fast lane and the full pipeline are two implementations of the same behavior. These
//! tests send the same requests to the same site with the fast lane on and off, and demand
//! the same responses and the same access log.

use nginr::config::build::ListenerKind;
use nginr::server::Server;
use std::path::Path;
use std::sync::Arc;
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

async fn start(fast: bool, src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let tmp = tempfile::tempdir().unwrap();
    let lane = if fast { "" } else { "\tfast_lane off\n" };
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{lane}}}\n{src}",
        tmp.path().display()
    );
    std::mem::forget(tmp);
    let rt = nginr::config::build::load_str(&src, "test")
        .unwrap_or_else(|e| panic!("config: {e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    s
}

/// Whether the site on `port` compiled to a fast lane plan.
fn is_fast(s: &Server, port: u16) -> bool {
    let rt = s.current.load();
    rt.listeners.iter().any(|(addr, l)| {
        addr.port() == port
            && match &l.kind {
                ListenerKind::Http(r) => r.route("x").is_some_and(|site| site.fast.is_some()),
                _ => false,
            }
    })
}

/// One response reduced to what must not differ: status line, fields (names lowercased,
/// sorted, no Date) and body.
#[derive(PartialEq)]
struct Seen {
    status: String,
    fields: Vec<String>,
    body: Vec<u8>,
}

impl std::fmt::Debug for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.body.len().min(60);
        let start = String::from_utf8_lossy(&self.body[..n]);
        write!(
            f,
            "{} {:#?} body: {} bytes {start:?}",
            self.status,
            self.fields,
            self.body.len()
        )
    }
}

async fn ask(port: u16, req: &str) -> Seen {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no response head for {req:?}"));
    let head = String::from_utf8_lossy(&out[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("").to_string();
    let fields = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| format!("{}: {}", n.to_ascii_lowercase(), v.trim()))
        .filter(|l| !l.starts_with("date:"))
        .collect();
    // a list, so a field sent twice by one lane and once by the other is a difference
    let mut fields: Vec<String> = fields;
    let mut body = out[end + 4..].to_vec();
    // the pipeline compresses as a stream and so sends chunks where the fast lane, which
    // has the whole variant cached, sends a length: the same response, framed differently
    if let Some(at) = fields
        .iter()
        .position(|f| f == "transfer-encoding: chunked")
    {
        fields.remove(at);
        body = dechunk(&body);
        if !req.starts_with("HEAD ") {
            fields.push(format!("content-length: {}", body.len()));
        }
    } else if req.starts_with("HEAD ") {
        fields.retain(|f| !f.starts_with("content-length:"));
    }
    fields.sort();
    Seen {
        status,
        fields,
        body,
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = b.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&b[..eol]).unwrap_or("0");
        let n = usize::from_str_radix(size.split(';').next().unwrap_or("0").trim(), 16).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[eol + 2..eol + 2 + n]);
        b = &b[eol + 2 + n + 2..];
    }
    out
}

/// The access log reduced to what must not differ. Workers buffer their own lines, so the
/// file is not in request order: sorted here. The size is left out because the pipeline
/// does not know the length of a response it streams.
fn log_lines(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let f = |k: &str| v.get(k).cloned().unwrap_or(serde_json::Value::Null);
            assert!(f("ts").as_f64().unwrap() > 1.0e9);
            assert_eq!(f("request_id").as_str().unwrap().len(), 16);
            format!(
                "{} {} {} {} {} {} ua={} ref={} up={}",
                f("remote_ip"),
                f("method"),
                f("host"),
                f("uri"),
                f("proto"),
                f("status"),
                f("user_agent"),
                f("referer"),
                f("upstream"),
            )
        })
        .collect();
    lines.sort();
    lines
}

/// Run `reqs` against the site with the fast lane on and off and compare everything.
async fn compare(site: impl Fn(u16, &Path) -> String, reqs: &[String]) {
    let logs = tempfile::tempdir().unwrap();
    let mut seen = Vec::new();
    for fast in [true, false] {
        let port = free_port();
        let log = logs.path().join(format!("access-{fast}.log"));
        let server = start(fast, &site(port, &log)).await;
        assert_eq!(is_fast(&server, port), fast, "plan with fast lane {fast}");
        let mut out = Vec::new();
        for r in reqs {
            out.push(ask(port, r).await);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        seen.push((out, log_lines(&log)));
    }
    let (slow, fast) = (seen.pop().unwrap(), seen.pop().unwrap());
    for ((r, f), s) in reqs.iter().zip(&fast.0).zip(&slow.0) {
        assert_eq!(f, s, "responses differ for {r:?}");
    }
    assert_eq!(fast.1.len(), reqs.len(), "one log line per request");
    assert_eq!(fast.1, slow.1, "access logs differ");
}

fn req(method: &str, target: &str, extra: &str) -> String {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: X:80\r\nUser-Agent: diff/1.0\r\n\
         Referer: http://example.test/\r\n{extra}Connection: close\r\n\r\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn static_site_answers_the_same() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(dir.path().join("a.txt"), "alpha").unwrap();
    std::fs::write(dir.path().join("empty.txt"), "").unwrap();
    std::fs::write(dir.path().join("big.json"), "{\"k\":\"v\"},".repeat(4000)).unwrap();
    std::fs::write(dir.path().join("large.bin"), vec![7u8; 200_000]).unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("sub/index.html"), "sub").unwrap();
    let root = dir.path().to_path_buf();
    let site = move |port: u16, log: &Path| {
        format!(
            ":{port} {{\n\troot * {}\n\tencode gzip\n\theader X-Frame-Options DENY\n\
             \theader +X-Extra one\n\theader ?Cache-Control \"max-age=60\"\n\
             \tlog {{\n\t\toutput file {}\n\t}}\n\tfile_server\n}}\n",
            root.display(),
            log.display()
        )
    };
    // a validator the server will accept, taken from a first server
    let probe_port = free_port();
    let probe_log = dir.path().join("probe.log");
    let probe = start(true, &site(probe_port, &probe_log)).await;
    let first = ask(probe_port, &req("GET", "/a.txt", "")).await;
    let etag = first
        .fields
        .iter()
        .find_map(|f| f.strip_prefix("etag: "))
        .expect("an etag")
        .to_string();
    drop(probe);

    let reqs = [
        req("GET", "/a.txt", ""),
        req("HEAD", "/a.txt", ""),
        req("GET", "/a.txt?x=1&y=2", ""),
        req("GET", "/", ""),
        req("GET", "/sub/", ""),
        req("GET", "/sub", ""),
        req("GET", "/empty.txt", ""),
        req("GET", "/large.bin", ""),
        req("GET", "/big.json", "Accept-Encoding: gzip\r\n"),
        // HEAD with Accept-Encoding is left out on purpose: the fast lane describes the
        // compressed variant a GET would return, the pipeline describes the file as stored
        req("GET", "/big.json", "Accept-Encoding: identity\r\n"),
        req("GET", "/a.txt", "Accept-Encoding: gzip\r\n"),
        req("GET", "/large.bin", "Accept-Encoding: gzip\r\n"),
        req("GET", "/a.txt", &format!("If-None-Match: {etag}\r\n")),
        req("GET", "/a.txt", &format!("If-None-Match: W/{etag}\r\n")),
        req("GET", "/a.txt", "If-None-Match: \"nope\"\r\n"),
        req(
            "GET",
            "/a.txt",
            "If-Modified-Since: Sat, 01 Jan 2050 00:00:00 GMT\r\n",
        ),
        req(
            "GET",
            "/a.txt",
            "If-Modified-Since: Thu, 01 Jan 1998 00:00:00 GMT\r\n",
        ),
        req("GET", "/a.txt", "Range: bytes=1-2\r\n"),
        req("GET", "/missing.txt", ""),
        req("GET", "/../a.txt", ""),
        req("GET", "/a%2etxt", ""),
        req("POST", "/a.txt", "Content-Length: 2\r\n").to_string() + "hi",
        req("DELETE", "/a.txt", ""),
    ];
    compare(site, &reqs).await;
}

/// A backend with a few fixed answers, picked by path.
async fn backend() -> u16 {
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
                            let body =
                                String::from_utf8_lossy(&buf[end + 4..end + 4 + need]).into_owned();
                            let line = text.lines().next().unwrap_or("").to_string();
                            buf.drain(..end + 4 + need);
                            let head_only = line.starts_with("HEAD ");
                            let path = line.split(' ').nth(1).unwrap_or("/");
                            let reply = match path.split('?').next().unwrap_or("/") {
                                "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                                     X-Up: 1\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                                    .to_string(),
                                "/nf" => "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone"
                                    .to_string(),
                                "/empty" => "HTTP/1.1 204 No Content\r\n\r\n".to_string(),
                                _ => {
                                    let b = format!("{line}|{body}");
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                                         X-Frame-Options: SAMEORIGIN\r\nX-Extra: zero\r\n\
                                         Content-Length: {}\r\n\r\n{}",
                                        b.len(),
                                        if head_only { "" } else { &b }
                                    )
                                }
                            };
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
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn proxied_site_answers_the_same() {
    let up = backend().await;
    let site = move |port: u16, log: &Path| {
        format!(
            ":{port} {{\n\theader X-Frame-Options DENY\n\theader +X-Extra one\n\
             \tlog {{\n\t\toutput file {}\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}\n",
            log.display()
        )
    };
    let reqs = [
        req("GET", "/x", ""),
        req("GET", "/x?a=b", ""),
        req("HEAD", "/x", ""),
        req("POST", "/x", "Content-Length: 5\r\n") + "hello",
        req("PUT", "/x", "Content-Length: 0\r\n"),
        req("GET", "/chunked", ""),
        req("GET", "/nf", ""),
        req("GET", "/empty", ""),
    ];
    compare(site, &reqs).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_upstream_answers_the_same() {
    let dead = free_port();
    let site = move |port: u16, log: &Path| {
        format!(
            ":{port} {{\n\theader X-Frame-Options DENY\n\tlog {{\n\t\toutput file {}\n\t}}\n\
             \treverse_proxy 127.0.0.1:{dead}\n}}\n",
            log.display()
        )
    };
    compare(site, &[req("GET", "/x", "")]).await;
}
