//! A bit of everything a server does all day. As a test it only has to be answered. For a
//! release it is what the compiler learns from: `.github/scripts/build.sh` runs it with
//! more requests against a build that counts how often each part of the code is used.
//!
//! NGINR_LOAD       the program to use instead of the one built for the tests
//! NGINR_LOAD_TIMES how much more of everything
//! NGINR_LOAD_ONLY  only the parts with this in their name

use bytes::{Buf, Bytes};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::{Start, free_port};

const AT_ONCE: usize = 32;

/// Runs `f` for `n` requests over a number of connections.
async fn many<F, R>(name: &str, n: usize, f: F)
where
    F: Fn(usize) -> R + Send + Sync + 'static,
    R: Future<Output = Result<(), String>> + Send,
{
    if std::env::var("NGINR_LOAD_ONLY").is_ok_and(|o| !name.contains(&o)) {
        return;
    }
    let times = std::env::var("NGINR_LOAD_TIMES").map_or(1, |t| t.parse().unwrap());
    let (n, next, f) = (n * times, Arc::new(AtomicUsize::new(0)), Arc::new(f));
    let t = Instant::now();
    let all = (0..AT_ONCE).map(|_| {
        let (next, f) = (next.clone(), f.clone());
        tokio::spawn(async move {
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= n {
                    return Ok(());
                }
                f(i).await?;
            }
        })
    });
    for one in all.collect::<Vec<_>>() {
        one.await
            .unwrap()
            .unwrap_or_else(|e: String| panic!("{name}: {e}"));
    }
    println!("{name}: {n} in {:.1?}", t.elapsed());
}

/// The app behind it, over kept connections.
async fn app() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(answer(s));
        }
    });
    port
}

async fn answer(mut s: TcpStream) -> Option<()> {
    let row = r#"{"id":1024,"name":"somebody","mail":"a@example.com","tags":["a","b"]},"#;
    let json = format!("[{}0]", row.repeat(40));
    let chat = r#"{"id":"c","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"a few words to answer with"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;
    let mut buf = Vec::new();
    s.set_nodelay(true).ok()?;
    loop {
        let head = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break String::from_utf8_lossy(&buf[..at]).to_ascii_lowercase();
            }
            (s.read_buf(&mut buf).await.ok()? > 0).then_some(())?;
        };
        let len = head.lines().find_map(|l| l.strip_prefix("content-length:"));
        let len: usize = len.map_or(0, |l| l.trim().parse().unwrap());
        while buf.len() < head.len() + 4 + len {
            (s.read_buf(&mut buf).await.ok()? > 0).then_some(())?;
        }
        let body = String::from_utf8_lossy(&buf[head.len() + 4..][..len]).into_owned();
        buf.drain(..head.len() + 4 + len);
        let whole = |kind: &str, b: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            )
        };
        let r = if head.contains("/chat/completions") && body.contains("\"stream\":true") {
            let mut r = String::from(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            );
            for i in 0..20 {
                let e = format!(
                    "data: {{\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"word {i} \"}},\"finish_reason\":null}}]}}\n\n"
                );
                r += &format!("{:x}\r\n{e}\r\n", e.len());
            }
            let end = "data: {\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            r + &format!("{:x}\r\n{end}\r\n0\r\n\r\n", end.len())
        } else if head.contains("/chat/completions") {
            whole("application/json", chat)
        } else if head.contains("/json") {
            whole("application/json", &json)
        } else if head.contains("/chunks") {
            let part = format!("{:x}\r\n{row}\r\n", row.len());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n",
                part.repeat(10)
            )
        } else {
            whole("text/plain", "ok")
        };
        s.write_all(r.as_bytes()).await.ok()?;
    }
}

fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
}

async fn fine(r: reqwest::RequestBuilder, status: u16) -> Result<(), String> {
    let mut r = r.send().await.map_err(|e| format!("{e:?}"))?;
    if r.status() != status {
        return Err(format!("{} {}", r.url(), r.status()));
    }
    while r.chunk().await.map_err(|e| format!("{e:?}"))?.is_some() {}
    Ok(())
}

type H3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn h3(port: u16) -> (H3, quinn::Endpoint) {
    let mut tls =
        nginr::proxy::transport::tls_client_config(&nginr::proxy::transport::TransportCfg {
            insecure: true,
            ..Default::default()
        })
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
    let conn = ep.connect(([127, 0, 0, 1], port).into(), "localhost");
    let conn = h3_quinn::Connection::new(conn.unwrap().await.unwrap());
    let (mut driver, send) = h3::client::new(conn).await.unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (send, ep)
}

/// Stops the program so that it ends by itself: only then it writes down what it counted.
struct Running(std::process::Child);
impl Running {
    fn stop(&mut self) -> Option<std::process::ExitStatus> {
        // SAFETY: it is our child and has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        self.0.wait().ok()
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn all_day() {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display();
    let www = dir.path().join("www");
    std::fs::create_dir_all(www.join("sub")).unwrap();
    let text = "<p>Some words that can be made smaller, as those of a page can.</p>\n";
    for (name, size) in [
        ("small.txt", 1024),
        ("page.html", 16 * 1024),
        ("big.bin", 1 << 20),
    ] {
        let body: String = text.chars().cycle().take(size).collect();
        std::fs::write(www.join(name), body).unwrap();
    }
    std::fs::write(www.join("sub/index.html"), text).unwrap();
    let app = app().await;
    let (tls, plain, proxy, ai) = (free_port(), free_port(), free_port(), free_port());
    let lanes: [u16; 4] = std::array::from_fn(|_| free_port());
    let [files, through, files_tls, through_tls] = lanes;
    // most sites are as short as the first four, and those are for the fast lane. In the
    // others there is always something it leaves to the rest
    let conf = format!(
        r#"{{
	admin off
	storage {d}/data
	http_port {}
	grace_period 2s
	servers {{
		protocols h1 h2 h3
	}}
}}
http://localhost:{files} {{
	root * {d}/www
	file_server
}}
http://localhost:{through} {{
	reverse_proxy 127.0.0.1:{app}
}}
https://localhost:{files_tls} {{
	tls internal
	root * {d}/www
	encode zstd br gzip
	file_server
}}
https://localhost:{through_tls} {{
	tls internal
	reverse_proxy 127.0.0.1:{app} 127.0.0.1:{app}
}}
https://localhost:{tls} {{
	tls internal
	root * {d}/www
	handle /app/* {{
		reverse_proxy 127.0.0.1:{app}
	}}
	file_server
}}
http://localhost:{plain} {{
	root * {d}/www
	log {{
		output file {d}/access.log
	}}
	header X-Frame-Options DENY
	header -Server
	@old path_regexp old ^/old/(.*)$
	rewrite @old /{{re.old.1}}
	redir /gone /small.txt 301
	handle /limited {{
		rate_limit 1000000r/s
		respond "hello {{host}} {{method}}"
	}}
	handle /private {{
		deny all
	}}
	handle /cached/* {{
		cache {{
			ttl 10s
		}}
		reverse_proxy 127.0.0.1:{app}
	}}
	handle /zip/* {{
		uri strip_prefix /zip
		encode zstd br gzip
		file_server
	}}
	handle {{
		try_files {{path}} {{path}}/ /small.txt
		file_server
	}}
}}
http://localhost:{proxy} {{
	waf
	reverse_proxy 127.0.0.1:{app} 127.0.0.1:{app} {{
		lb_policy least_conn
		header_up X-Real-IP {{client_ip}}
		header_down -Server
	}}
}}
http://localhost:{ai} {{
	ai {{
		public
		model m up/m
		provider up http://127.0.0.1:{app}
	}}
}}
"#,
        free_port()
    );
    // without it the compiler takes what is used most for something nobody uses
    let rt = nginr::config::build::load_str(&conf, "test").unwrap();
    for (a, l) in &rt.listeners {
        if let nginr::config::build::ListenerKind::Http(r) = &l.kind {
            assert_eq!(r.fast, lanes.contains(&a.port()), "{a}");
        }
    }
    drop(rt);
    let file = dir.path().join("Nginrfile");
    std::fs::write(&file, &conf).unwrap();
    let mut c = match std::env::var_os("NGINR_LOAD") {
        Some(p) => std::process::Command::new(p),
        None => common::nginr(),
    };
    let mut server = Running(c.arg("run").arg("--config").arg(&file).start());
    for i in 0.. {
        if TcpStream::connect(("127.0.0.1", ai)).await.is_ok() {
            break;
        }
        assert!(i < 200, "it does not start with\n{conf}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let h1 = client().http1_only().build().unwrap();
    let h2 = client().build().unwrap();
    let get = |c: &reqwest::Client, port: u16, path: &str| {
        let safe = [tls, files_tls, through_tls].contains(&port);
        let s = if safe { "https" } else { "http" };
        let (c, url) = (c.clone(), format!("{s}://localhost:{port}{path}"));
        move || c.get(&url)
    };
    for (name, port, path, n) in [
        ("lane file", files, "/small.txt", 200),
        ("lane page", files, "/page.html", 40),
        ("lane big", files, "/big.bin", 2),
        ("lane app", through, "/app/x?a=b", 200),
        ("lane json", through, "/app/json", 40),
        ("lane chunks", through, "/app/chunks", 20),
        ("lane file tls", files_tls, "/small.txt", 100),
        ("lane page tls", files_tls, "/page.html", 40),
        ("lane app tls", through_tls, "/app/x", 100),
        ("lane json tls", through_tls, "/app/json", 40),
    ] {
        let r = get(&h1, port, path);
        many(name, n, move |_| fine(r(), 200)).await;
    }
    for (name, port) in [("lane upload", through), ("lane upload tls", through_tls)] {
        let r = get(&h1, port, "/app/post");
        let up = move |_| fine(r().body("x".repeat(300)), 200);
        many(name, 20, up).await;
    }
    for (name, c) in [("h1", &h1), ("h2", &h2)] {
        let r = get(c, tls, "/small.txt");
        many(&format!("{name} file"), 100, move |_| fine(r(), 200)).await;
        let r = get(c, tls, "/app/x");
        many(&format!("{name} app"), 50, move |_| fine(r(), 200)).await;
        let r = get(c, tls, "/app/json");
        many(&format!("{name} json"), 20, move |_| fine(r(), 200)).await;
        let r = get(c, tls, "/big.bin");
        many(&format!("{name} big"), 2, move |_| fine(r(), 200)).await;
        let r = get(c, tls, "/app/post");
        let up = move |_| fine(r().body("x".repeat(300)), 200);
        many(&format!("{name} upload"), 10, up).await;
    }
    // a new connection for each
    let r = move |_| {
        let c = client().build().unwrap();
        async move { fine(c.get(format!("https://localhost:{tls}/small.txt")), 200).await }
    };
    many("handshake", 5, r).await;

    for (name, port, path, n, status) in [
        ("plain file", plain, "/small.txt", 100, 200),
        ("plain page", plain, "/page.html", 20, 200),
        ("plain folder", plain, "/sub/", 10, 200),
        ("plain fallback", plain, "/nothing", 10, 200),
        ("plain rewrite", plain, "/old/small.txt", 10, 200),
        ("plain redirect", plain, "/gone", 5, 301),
        ("plain refused", plain, "/private", 5, 403),
        ("plain handler", plain, "/limited", 60, 200),
        ("plain cached", plain, "/cached/json", 20, 200),
        ("plain big", plain, "/big.bin", 2, 200),
        ("proxy app", proxy, "/app/x?a=b", 60, 200),
        ("proxy json", proxy, "/app/json", 20, 200),
        ("proxy chunks", proxy, "/app/chunks", 10, 200),
    ] {
        let r = get(&h1, port, path);
        many(name, n, move |_| fine(r(), status)).await;
    }
    let r = get(&h1, proxy, "/app/post");
    many("proxy upload", 10, move |_| {
        fine(r().body("x".repeat(300)), 200)
    })
    .await;
    let r = get(&h1, plain, "/small.txt");
    let part = move |_| fine(r().header("Range", "bytes=10-99"), 206);
    many("plain range", 5, part).await;
    // packing takes far more steps than all around it, and would count for more than the rest
    let r = get(&h1, plain, "/zip/page.html");
    let zip = move |i: usize| {
        let how = ["gzip", "br", "zstd"][i % 3];
        fine(r().header("Accept-Encoding", how), 200)
    };
    many("plain packed", 1, zip).await;

    for (name, more, n) in [("chat", "", 20), ("chat stream", ",\"stream\":true", 10)] {
        for path in ["/v1/chat/completions", "/v1/messages"] {
            let (c, url) = (h1.clone(), format!("http://localhost:{ai}{path}"));
            let body = format!(
                r#"{{"model":"m","max_tokens":100,"messages":[{{"role":"user","content":"{}"}}]{more}}}"#,
                "some words ".repeat(50)
            );
            let r = move |_| {
                let json = "application/json";
                fine(
                    c.post(&url).header("Content-Type", json).body(body.clone()),
                    200,
                )
            };
            many(name, n, r).await;
        }
    }

    let mut conns = Vec::new();
    for _ in 0..4 {
        conns.push(h3(tls).await);
    }
    for (name, path, n) in [
        ("h3 file", "/small.txt", 100),
        ("h3 app", "/app/x", 50),
        ("h3 json", "/app/json", 20),
        ("h3 big", "/big.bin", 2),
    ] {
        let url = format!("https://localhost:{tls}{path}");
        let conns: Vec<H3> = conns.iter().map(|c| c.0.clone()).collect();
        let ask = move |i: usize| {
            let (mut c, url) = (conns[i % conns.len()].clone(), url.clone());
            async move {
                let r = http::Request::get(url).body(()).unwrap();
                let mut s = c.send_request(r).await.map_err(|e| e.to_string())?;
                s.finish().await.map_err(|e| e.to_string())?;
                let r = s.recv_response().await.map_err(|e| e.to_string())?;
                while let Some(mut d) = s.recv_data().await.map_err(|e| e.to_string())? {
                    d.advance(d.remaining());
                }
                match r.status().as_u16() {
                    200 => Ok(()),
                    s => Err(format!("{s}")),
                }
            }
        };
        many(name, n, ask).await;
    }
    drop(conns);
    let end = server.stop().unwrap();
    assert!(end.success(), "{end}");
}
