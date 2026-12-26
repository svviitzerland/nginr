//! Copies of requests, shares of them, second tries, and what TLS on both sides needs.

use nginr::server::Server;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

mod common;
use common::free_port;

struct Up(Arc<Server>);

impl Drop for Up {
    fn drop(&mut self) {
        self.0.trigger_shutdown();
    }
}

fn load(src: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let src = format!("{{\n\tadmin off\n\tstorage {}\n}}\n{src}", dir.display());
    nginr::config::build::load_str(&src, "test")
}

async fn start(src: &str) -> Up {
    let s = Server::new(load(src).unwrap_or_else(|e| panic!("{e}\n{src}")), None);
    s.start().await.unwrap();
    Up(s)
}

type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Answers with what `says` makes of the head, and remembers all of a request.
async fn app(says: impl Fn(&str, usize) -> String + Send + Sync + 'static) -> (u16, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Seen::default();
    let (all, says) = (seen.clone(), Arc::new(says));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (all, says) = (all.clone(), says.clone());
            tokio::spawn(async move { serve(s, all, &*says).await });
        }
    });
    (port, seen)
}

async fn serve(
    mut s: impl AsyncReadExt + AsyncWriteExt + Unpin,
    all: Seen,
    says: &(impl Fn(&str, usize) -> String + ?Sized),
) {
    let mut b = Vec::new();
    loop {
        let end = loop {
            if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if s.read_buf(&mut b).await.unwrap_or(0) == 0 {
                return;
            }
        };
        let head = String::from_utf8_lossy(&b[..end]).to_lowercase();
        b.drain(..end);
        let len = head.split("content-length: ").nth(1);
        let len: usize = len.map_or(0, |l| l.split('\r').next().unwrap().parse().unwrap());
        let chunked = head.contains("transfer-encoding: chunked");
        while b.len() < len || chunked && !b.ends_with(b"0\r\n\r\n") {
            if s.read_buf(&mut b).await.unwrap_or(0) == 0 {
                all.lock().push((format!("BROKEN {head}"), b));
                return;
            }
        }
        let n = {
            let mut all = all.lock();
            all.push((head.clone(), std::mem::take(&mut b)));
            all.len()
        };
        let r = says(&head, n);
        if s.write_all(r.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn answer(status: u16, more: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n{more}\r\n{body}",
        body.len()
    )
}

async fn raw(port: u16, ask: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(ask.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let all = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out));
    let _ = all.await.expect("an answer in time");
    String::from_utf8_lossy(&out).into_owned()
}

async fn ask(port: u16, how: &str, path: &str, more: &str, body: &str) -> String {
    let len = match body.is_empty() {
        true => String::new(),
        false => format!("Content-Length: {}\r\n", body.len()),
    };
    raw(
        port,
        &format!(
            "{how} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n{len}{more}\r\n{body}"
        ),
    )
    .await
}

async fn get(port: u16, path: &str) -> String {
    ask(port, "GET", path, "", "").await
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "waited for {what}");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn copies() {
    let (a, _) = app(|_, _| answer(200, "", "a")).await;
    let (b, copies) = app(|_, _| answer(500, "", "broken")).await;
    let (c, some) = app(|_, _| answer(200, "", "c")).await;
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\tmirror 127.0.0.1:{b}\n\tmirror /some 127.0.0.1:{c} {{\n\t\tpercent 25\n\t}}\n\treverse_proxy 127.0.0.1:{a}\n}}\n"
    ))
    .await;
    let r = ask(port, "POST", "/x?y=1", "X-One: 1\r\n", "hello").await;
    assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("\r\na"), "{r}");
    until("the copy", || copies.lock().len() == 1).await;
    let (head, body) = copies.lock()[0].clone();
    assert!(
        head.starts_with("post /x?y=1 ")
            && head.contains("x-one: 1\r\n")
            && head.contains("host: a.test\r\n"),
        "{head}"
    );
    assert_eq!(body, b"hello");
    // a client that breaks off leaves no whole request there
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"POST /half HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100\r\n\r\nhalf")
        .await
        .unwrap();
    sleep(Duration::from_millis(200)).await;
    drop(s);
    until("the end of the half", || copies.lock().len() == 2).await;
    assert!(copies.lock()[1].0.starts_with("BROKEN"));
    // a part of them
    for _ in 0..200 {
        get(port, "/some").await;
    }
    sleep(Duration::from_millis(300)).await;
    let n = some.lock().len();
    assert!((20..=85).contains(&n), "{n} of 200");
    // nobody there: the first app does not notice
    let port = free_port();
    let dead = free_port();
    let _s = start(&format!(
        ":{port} {{\n\tmirror 127.0.0.1:{dead}\n\treverse_proxy 127.0.0.1:{a}\n}}\n"
    ))
    .await;
    assert!(get(port, "/").await.ends_with("\r\na"));
    assert!(load("http://a.test {\n\tmirror a:1 {\n\t\tpercent 101\n\t}\n}\n").is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn shares() {
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\tsplit {{\n\t\t3 {{\n\t\t\theader X-Way one\n\t\t\trespond one\n\t\t}}\n\t\t1 {{\n\t\t\trewrite /new\n\t\t\trespond \"two {{path}}\"\n\t\t}}\n\t\t0 {{\n\t\t\trespond never\n\t\t}}\n\t}}\n}}\n"
    ))
    .await;
    let (mut one, mut two) = (0, 0);
    for _ in 0..400 {
        let r = get(port, "/").await;
        match r.rsplit("\r\n").next().unwrap() {
            "one" => {
                assert!(r.to_lowercase().contains("x-way: one"));
                one += 1;
            }
            "two /new" => two += 1,
            o => panic!("{o}"),
        }
    }
    assert!((240..360).contains(&one) && two > 40, "{one} {two}");
    for bad in [
        "split",
        "split {\n0 {\nrespond a\n}\n}",
        "split {\nx {\nrespond a\n}\n}",
        "split {\n1\n}",
    ] {
        assert!(
            load(&format!("http://a.test {{\n{bad}\n}}\n")).is_err(),
            "{bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn second_tries() {
    // the first answers of each are not good
    let bad_until = |good: usize| {
        move |_: &str, n: usize| match n < good {
            true => answer(503, "", "busy"),
            false => answer(200, "", "fine"),
        }
    };
    let site = |port: u16, app: u16, more: &str| {
        format!(":{port} {{\n\treverse_proxy 127.0.0.1:{app} {{\n{more}\t}}\n}}\n")
    };
    let on = "\t\tlb_retry_on 502 503\n\t\tlb_try_interval 10ms\n";
    let (a, seen) = app(bad_until(3)).await;
    let port = free_port();
    let _s = start(&site(
        port,
        a,
        &format!("{on}\t\tlb_retries 2\n\t\tlb_backoff 100ms\n"),
    ))
    .await;
    let t = Instant::now();
    assert!(get(port, "/").await.ends_with("fine"));
    // 100 and 200 ms
    assert!(
        t.elapsed() >= Duration::from_millis(300),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(seen.lock().len(), 3);
    // what is left after the last try is the answer
    let (a, seen) = app(bad_until(9)).await;
    let port = free_port();
    let _s = start(&site(
        port,
        a,
        &format!("{on}\t\tlb_retries 1\n\t\tbuffer_requests\n"),
    ))
    .await;
    let r = get(port, "/").await;
    assert!(r.starts_with("HTTP/1.1 503") && r.ends_with("busy"), "{r}");
    assert_eq!(seen.lock().len(), 2);
    // a body that is held can be sent again, and all of it
    ask(port, "PUT", "/", "", "a body").await;
    assert_eq!(seen.lock().len(), 4);
    assert!(seen.lock()[2..].iter().all(|(_, b)| b == b"a body"));
    // never twice what could do something twice
    ask(port, "POST", "/", "", "a body").await;
    assert_eq!(seen.lock().len(), 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn bodies_that_are_held() {
    let (a, seen) = app(|_, _| answer(200, "", "a")).await;
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\trequest_body /small 5\n\treverse_proxy 127.0.0.1:{a} {{\n\t\tbuffer_requests 10\n\t}}\n}}\n"
    ))
    .await;
    // the app hears nothing until all of a small one is there
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = "POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
    s.write_all(format!("{head}5\r\nhello\r\n").as_bytes())
        .await
        .unwrap();
    sleep(Duration::from_millis(200)).await;
    assert!(seen.lock().is_empty());
    s.write_all(b"0\r\n\r\n").await.unwrap();
    until("the request", || seen.lock().len() == 1).await;
    assert_eq!(seen.lock()[0].1, b"hello");
    assert!(seen.lock()[0].0.contains("content-length: 5"));
    // a larger one is not cut
    let large = "0123456789".repeat(20_000);
    ask(port, "POST", "/", "", &large).await;
    assert_eq!(seen.lock()[1].1, large.as_bytes());
    let chunks = format!("{head}{:x}\r\n{large}\r\n0\r\n\r\n", large.len());
    raw(port, &chunks).await;
    let got = seen.lock()[2].1.clone();
    assert!(got.len() >= large.len() && got.ends_with(b"0\r\n\r\n"));
    let r = raw(
        port,
        &format!(
            "{}6\r\nhello!\r\n0\r\n\r\n",
            head.replace("POST / ", "POST /small ")
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 413"), "{r}");
    assert_eq!(seen.lock().len(), 3);
}

/// An app that takes no more of an upload is given up after `write_timeout`.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_stand_still() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut all = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            all.push(s);
        }
    });
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\treverse_proxy 127.0.0.1:{a} {{\n\t\ttransport http {{\n\t\t\twrite_timeout 300ms\n\t\t}}\n\t}}\n}}\n"
    ))
    .await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100000000\r\n\r\n")
        .await
        .unwrap();
    let (mut r, mut w) = s.split();
    let t = Instant::now();
    let send = async {
        while w.write_all(&[0; 65536]).await.is_ok() {}
        std::future::pending::<()>().await
    };
    let mut b = [0; 12];
    tokio::select! {
        _ = send => {}
        n = r.read_exact(&mut b) => { n.unwrap(); }
    }
    assert_eq!(&b, b"HTTP/1.1 504");
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn other_pages_for_errors() {
    let port = free_port();
    let (a, _) = app(|h, _| match h.contains("/bad") {
        true => answer(503, "", "a"),
        false if h.contains("/login") => {
            answer(404, "WWW-Authenticate: Basic\r\nRetry-After: 7\r\n", "a")
        }
        false => answer(200, "", "a"),
    })
    .await;
    let (b, seen) = app(|_, _| answer(200, "x-page: b\r\n", "page")).await;
    let log = tempfile::tempdir().unwrap().keep().join("log");
    let _s = start(&format!(
        ":{port} {{\n\tlog {{\n\t\toutput file {}\n\t}}\n\tskip_log /quiet\n\tintercept 404 5xx {{\n\t\treverse_proxy 127.0.0.1:{b} {{\n\t\t\theader_up X-Code {{err.status_code}}\n\t\t}}\n\t}}\n\treverse_proxy 127.0.0.1:{a}\n}}\n",
        log.display()
    ))
    .await;
    assert!(get(port, "/good").await.ends_with("\r\na"));
    let r = ask(port, "POST", "/bad", "", "hello").await;
    assert!(r.starts_with("HTTP/1.1 503") && r.ends_with("page"), "{r}");
    let (head, body) = seen.lock()[0].clone();
    assert!(
        head.starts_with("get /bad ") && head.contains("x-code: 503"),
        "{head}"
    );
    assert!(
        body.is_empty() && !head.contains("content-length: 5"),
        "{head}"
    );
    // what an answer asks for is still there, and it is no page of its own
    let r = get(port, "/login").await;
    assert!(
        r.starts_with("HTTP/1.1 404")
            && r.contains("Www-Authenticate: Basic")
            && r.contains("Retry-After: 7"),
        "{r}"
    );
    get(port, "/quiet").await;
    get(port, "/last").await;
    until("the log", || {
        std::fs::read_to_string(&log).is_ok_and(|l| l.contains("/last"))
    })
    .await;
    let l = std::fs::read_to_string(&log).unwrap();
    assert!(l.contains("/bad") && !l.contains("/quiet"), "{l}");
    for bad in ["intercept 404", "intercept 200 {\nabort\n}"] {
        assert!(load(&format!("http://a.test {{\n{bad}\n}}\n")).is_err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limit_for_all_tries() {
    let port = free_port();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap().port();
    let _s = start(&format!(
        ":{port} {{\n\treverse_proxy 127.0.0.1:{at} {{\n\t\trequest_timeout 300ms\n\t\ttransport http {{\n\t\t\tresponse_header_timeout 200ms\n\t\t}}\n\t\tlb_retries 20\n\t}}\n}}\n"
    ))
    .await;
    let t = Instant::now();
    assert!(get(port, "/").await.starts_with("HTTP/1.1 504"));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_at_once() {
    let port = free_port();
    let (a, _) = app(|_, _| answer(200, "", "a")).await;
    let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = slow.local_addr().unwrap().port();
    let (go, _) = tokio::sync::broadcast::channel::<()>(1);
    let start_now = go.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = slow.accept().await {
            let mut go = go.subscribe();
            tokio::spawn(async move {
                // the head at once, the rest later
                s.read_u8().await.unwrap();
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n")
                    .await
                    .unwrap();
                go.recv().await.unwrap();
                s.write_all(b"x").await.unwrap();
            });
        }
    });
    let _s = start(&format!(
        ":{port} {{\n\tlimit_conn 2\n\treverse_proxy /slow 127.0.0.1:{at}\n\treverse_proxy 127.0.0.1:{a}\n}}\n"
    ))
    .await;
    let two = [0, 1].map(|_| tokio::spawn(async move { get(port, "/slow").await }));
    until("both", || start_now.receiver_count() == 2).await;
    assert!(get(port, "/").await.starts_with("HTTP/1.1 429"));
    start_now.send(()).unwrap();
    for one in two {
        assert!(one.await.unwrap().ends_with("\r\nx"));
    }
    assert!(get(port, "/").await.ends_with("\r\na"));
    for bad in ["limit_conn", "limit_conn 0", "limit_conn a"] {
        assert!(
            load(&format!("http://a.test {{\n{bad}\n}}\n")).is_err(),
            "{bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cookies_that_keep_clients() {
    let (a, _) = app(|_, _| answer(200, "", "a")).await;
    let site = |more: &str| {
        let port = free_port();
        (
            port,
            format!(
                ":{port} {{\n\treverse_proxy 127.0.0.1:{a} {{\n\t\tlb_policy sticky srv {{\n{more}\n\t\t}}\n\t}}\n}}\n"
            ),
        )
    };
    let all = "path /app\nmax_age 1h\nsame_site none\nsecure\ndomain example.com";
    for (more, want) in [
        (
            all,
            "; Path=/app; HttpOnly; SameSite=None; Max-Age=3600; Domain=example.com; Secure",
        ),
        (
            "same_site strict\nsecure off",
            "; Path=/; HttpOnly; SameSite=Strict",
        ),
        ("same_site lax", "; Path=/; HttpOnly; SameSite=Lax"),
    ] {
        let (port, src) = site(more);
        let _s = start(&src).await;
        let r = get(port, "/").await;
        assert!(r.contains(&format!("{want}\r\n")), "{r}");
    }
    for bad in [
        "path app",
        "path \"/a;b\"",
        "same_site all",
        "secure yes",
        "domain a;b",
        "color red",
    ] {
        assert!(load(&site(bad).1).is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_lets_in() {
    let (auth, seen) = app(|head, _| match head.contains("authorization: let me in") {
        true => answer(200, "Set-Cookie: s=2\r\nX-User: jo\r\n", ""),
        false => answer(403, "", "no"),
    })
    .await;
    let (a, asked) = app(|_, _| answer(200, "Set-Cookie: own=1\r\n", "a")).await;
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\tforward_auth 127.0.0.1:{auth} {{\n\t\turi /check/\n\t\tadd_path\n\t\tmethod post\n\t\tsend_headers X-Shown\n\t\tcopy_headers X-User\n\t\tcopy_cookies\n\t}}\n\treverse_proxy 127.0.0.1:{a}\n}}\n"
    ))
    .await;
    assert!(get(port, "/").await.starts_with("HTTP/1.1 403"));
    assert!(asked.lock().is_empty());
    let more = "Authorization: let me in\r\nX-Shown: 1\r\nX-Secret: 2\r\nX-User: eve\r\n";
    let r = ask(port, "GET", "/a?b=c", more, "").await;
    assert!(r.contains("own=1\r\n") && r.contains("s=2\r\n"), "{r}");
    let (head, _) = seen.lock()[1].clone();
    assert!(head.starts_with("post /check/a?b=c "), "{head}");
    assert!(
        head.contains("x-shown: 1") && !head.contains("x-secret"),
        "{head}"
    );
    let (head, _) = asked.lock()[0].clone();
    assert!(
        head.contains("x-user: jo\r\n") && !head.contains("eve"),
        "{head}"
    );
    // some services say no with another 2xx
    let (auth, _) = app(|head, _| match head.starts_with("get /yes") {
        true => answer(200, "", ""),
        false => answer(202, "", ""),
    })
    .await;
    for (uri, more, want) in [
        ("/yes", "only_200", "200"),
        ("/no", "only_200", "403"),
        ("/no", "", "200"),
    ] {
        let port = free_port();
        let _s = start(&format!(
            ":{port} {{\n\tforward_auth 127.0.0.1:{auth} {{\n\t\turi {uri}\n\t\t{more}\n\t}}\n\trespond in\n}}\n"
        ))
        .await;
        let r = get(port, "/").await;
        assert!(
            r.starts_with(&format!("HTTP/1.1 {want}")),
            "{uri} {more}: {r}"
        );
    }
    // a field that says where a request ends
    for bad in [
        "copy_headers Content-Length",
        "copy_headers X>Host",
        "method",
    ] {
        let src =
            format!("http://a.test {{\n\tforward_auth a:1 {{\n\t\turi /\n\t\t{bad}\n\t}}\n}}\n");
        assert!(load(&src).is_err(), "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pattern_for_the_query() {
    let port = free_port();
    let _s = start(&format!(
        ":{port} {{\n\t@n query_regexp id ^[0-9]+$\n\trespond @n number\n\trespond other\n}}\n"
    ))
    .await;
    for (path, want) in [
        ("/?id=12", "number"),
        ("/?x=1&id=%31", "number"),
        ("/?id=1a", "other"),
        ("/", "other"),
    ] {
        assert!(get(port, path).await.ends_with(want), "{path}");
    }
    assert!(load("http://a.test {\n@n query_regexp id\nrespond @n x\n}\n").is_err());
}

struct Pki {
    dir: std::path::PathBuf,
    by: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl Pki {
    fn new() -> Pki {
        let dir = tempfile::tempdir().unwrap().keep();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = p.self_signed(&key).unwrap();
        std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        let by = rcgen::Issuer::new(p, key);
        Pki { dir, by }
    }

    /// The files of a certificate for these names.
    fn make(&self, name: &str, sans: Vec<rcgen::SanType>, cn: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.subject_alt_names = sans;
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let c = p.signed_by(&key, &self.by).unwrap();
        let at = |e: &str| self.dir.join(format!("{name}.{e}")).display().to_string();
        std::fs::write(at("crt"), c.pem()).unwrap();
        std::fs::write(at("key"), key.serialize_pem()).unwrap();
        (at("crt"), at("key"))
    }

    fn path(&self) -> String {
        self.dir.join("ca.pem").display().to_string()
    }
}

fn dns(n: &str) -> rcgen::SanType {
    rcgen::SanType::DnsName(n.try_into().unwrap())
}

/// TLS that ends at a `tcp/` site: the app gets what is in it.
#[tokio::test(flavor = "multi_thread")]
async fn tls_for_a_plain_app() {
    let pki = Pki::new();
    let (crt, key) = pki.make("db", vec![dns("db.test")], "db");
    let (a, _) = app(|_, _| answer(200, "connection: close\r\n", "plain")).await;
    let (all, named) = (free_port(), free_port());
    let _s = start(&format!(
        "tcp/:{all} {{\n\ttls {crt} {key}\n\tproxy 127.0.0.1:{a}\n}}\n\
         tcp/:{named} {{\n\tsni db.test {{\n\t\ttls {crt} {key}\n\t\tproxy 127.0.0.1:{a}\n\t}}\n\tsni own.test {{\n\t\ttls internal\n\t\tproxy 127.0.0.1:{a}\n\t}}\n}}\n"
    ))
    .await;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(pki.path()).unwrap()).unwrap();
    let client = |host: &str, port: u16, ca: Option<reqwest::Certificate>| {
        let b = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .resolve(host, ([127, 0, 0, 1], port).into());
        match ca {
            Some(c) => b.add_root_certificate(c),
            None => b.danger_accept_invalid_certs(true),
        }
        .build()
        .unwrap()
    };
    for port in [all, named] {
        let c = client("db.test", port, Some(ca.clone()));
        let r = c
            .get(format!("https://db.test:{port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.text().await.unwrap(), "plain");
    }
    let c = client("own.test", named, None);
    let r = c
        .get(format!("https://own.test:{named}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "plain");
    // plain HTTP is no way in
    let mut s = TcpStream::connect(("127.0.0.1", all)).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut b = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(12), s.read_to_end(&mut b)).await;
    assert!(!String::from_utf8_lossy(&b).contains("plain"));
    let rt = load("tcp/:9443 {\n\tsni a.test {\n\t\ttls\n\t\tproxy a:1\n\t}\n}\n").unwrap();
    assert_eq!(rt.certs.acme, ["a.test"]);
    for bad in [
        "tls\nproxy a:1",
        "tls internal\nproxy a:1",
        "sni *.a.test {\ntls\nproxy a:1\n}",
        "tls /no.crt /no.key\nproxy a:1",
        "sni a.test {\ntls\nclose\n}",
        "tls\nsni a.test {\nproxy a:1\n}",
    ] {
        assert!(
            load(&format!("tcp/:9443 {{\n{bad}\n}}\n")).is_err(),
            "{bad}"
        );
    }
}

/// What the certificate of an app has to say.
#[tokio::test(flavor = "multi_thread")]
async fn names_of_an_app() {
    let pki = Pki::new();
    let uri = "spiffe://test/ns/a";
    let sans = vec![
        dns("app.test"),
        rcgen::SanType::URI(uri.try_into().unwrap()),
    ];
    let (crt, key) = pki.make("app", sans, "app");
    let inner = free_port();
    let _inner = start(&format!(
        "https://app.test:{inner}, https://sni.test:{inner} {{\n\ttls {crt} {key}\n\trespond \"in {{proto}}\"\n}}\n"
    ))
    .await;
    let other = Pki::new();
    for (ca, more, good) in [
        (&pki, "", false), // the name asked for is one that it does not have
        (&pki, "tls_verify_names app.test", true),
        (&pki, "tls_verify_names no.test app.test", true),
        (&pki, "tls_verify_names no.test", false),
        (&pki, &*format!("tls_verify_names {uri}"), true),
        (&pki, "tls_verify_names spiffe://test/ns/b", false),
        (&other, "tls_verify_names app.test", false),
        (&other, &*format!("tls_verify_names {uri}"), false),
        (
            &pki,
            "tls_verify_names app.test\n\t\t\ttls_protocols tls1.2",
            true,
        ),
        (
            &pki,
            "tls_verify_names app.test\n\t\t\ttls_protocols tls1.3",
            true,
        ),
    ] {
        let port = free_port();
        let _s = start(&format!(
            ":{port} {{\n\treverse_proxy https://127.0.0.1:{inner} {{\n\t\theader_up Host app.test\n\t\ttransport http {{\n\t\t\ttls_server_name sni.test\n\t\t\ttls_trust_pool file {}\n\t\t\t{more}\n\t\t}}\n\t}}\n}}\n",
            ca.path()
        ))
        .await;
        let r = get(port, "/").await;
        assert_eq!(r.starts_with("HTTP/1.1 200"), good, "{more}: {r}");
    }
    for bad in [
        "tls_verify_names",
        "tls_verify_names a/b",
        "tls_protocols tls1.1",
        "tls_protocols",
    ] {
        let src = format!(
            "http://a.test {{\n\treverse_proxy https://a:1 {{\n\t\ttransport http {{\n\t\t\t{bad}\n\t\t}}\n\t}}\n}}\n"
        );
        assert!(load(&src).is_err(), "{bad}");
    }
}

/// The name in the certificate of a client.
#[tokio::test(flavor = "multi_thread")]
async fn names_of_a_client() {
    let pki = Pki::new();
    let (crt, key) = pki.make("site", vec![dns("in.test")], "site");
    let port = free_port();
    let _s = start(&format!(
        "https://in.test:{port} {{\n\ttls {crt} {key} {{\n\t\tclient_auth {{\n\t\t\tmode verify_if_given\n\t\t\ttrust_pool file {}\n\t\t}}\n\t}}\n\t@jo tls_client_subject CN=jo(,|$)\n\trespond @jo jo{{tls_client_certificate_pem_escaped}}\n\trespond somebody\n}}\n",
        pki.path()
    ))
    .await;
    for (cn, want) in [
        (Some("jo"), "jo"),
        (Some("john"), "somebody"),
        (None, "somebody"),
    ] {
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .resolve("in.test", ([127, 0, 0, 1], port).into());
        if let Some(cn) = cn {
            let (c, k) = pki.make("client", vec![dns("client.test")], cn);
            let pem = [std::fs::read(c).unwrap(), std::fs::read(k).unwrap()].concat();
            b = b.identity(reqwest::Identity::from_pem(&pem).unwrap());
        }
        let r = b
            .build()
            .unwrap()
            .get(format!("https://in.test:{port}/"))
            .send()
            .await;
        let r = r.unwrap().text().await.unwrap();
        assert!(r.starts_with(want), "{cn:?}: {r}");
        assert_eq!(
            r.contains("-----BEGIN%20CERTIFICATE-----"),
            want == "jo",
            "{r}"
        );
    }
}
