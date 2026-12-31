//! What people miss most when they come from nginx: `map`, other text in pages, links that
//! run out, files the app decides about, uWSGI and SCGI. And a rest for an app that fails.

mod common;
use common::free_port;
use nginr::server::Server;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn load(src: &str) -> Result<nginr::config::build::Runtime, String> {
    nginr::init_crypto();
    let dir = tempfile::tempdir().unwrap().keep();
    let head = format!("{{\n\tadmin off\n\tstorage {}\n}}\n", dir.display());
    nginr::config::build::load_str(&(head + src), "test")
}

async fn start(src: &str) -> Arc<Server> {
    let s = Server::new(load(src).unwrap_or_else(|e| panic!("{e}")), None);
    s.start().await.unwrap();
    s
}

async fn get(port: u16, path: &str, more: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = format!("GET {path} HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n{more}\r\n");
    s.write_all(r.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// Reads until `whole` says it has all, sends `answer` in the pieces given and closes.
async fn app(
    whole: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
    answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static,
) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let both = Arc::new((whole, answer));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let both = both.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                while !(both.0)(&got) {
                    if s.read_buf(&mut got).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                for p in (both.1)(&got) {
                    let _ = s.write_all(&p).await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            });
        }
    });
    port
}

async fn http(answer: impl Fn(&str) -> Vec<Vec<u8>> + Send + Sync + 'static) -> u16 {
    app(
        |b| b.windows(4).any(|w| w == b"\r\n\r\n"),
        move |b| answer(&String::from_utf8_lossy(b)),
    )
    .await
}

fn body(r: &str) -> &str {
    r.split_once("\r\n\r\n").map_or("", |(_, b)| b)
}

/// Without the lengths of the pieces.
fn joined(r: &str) -> String {
    let (head, mut b) = r.split_once("\r\n\r\n").unwrap();
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return b.to_string();
    }
    let mut out = String::new();
    while let Some((n, rest)) = b.split_once("\r\n") {
        let n = usize::from_str_radix(n, 16).unwrap();
        out += &rest[..n];
        b = rest.get(n + 2..).unwrap_or("");
    }
    out
}

fn answer(kind: &str, body: &str) -> Vec<u8> {
    let len = body.len();
    format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len}\r\nETag: \"a\"\r\nConnection: close\r\n\r\n{body}").into_bytes()
}

#[tokio::test]
async fn a_map() {
    let one = http(|_| vec![answer("text/plain", "one")]).await;
    let two = http(|_| vec![answer("text/plain", "two")]).await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{
	map {{query.to}} {{backend}} {{
		a 127.0.0.1:{one}
		b 127.0.0.1:{two}
	}}
	map {{path}} {{kind}} {{lang}} {{
		/x exact -
		~^/(..)/(?<rest>.*)$ page $1:${{rest}}
		default none en
	}}
	@page vars {{kind}} page
	@none vars_regexp {{kind}} ^no(ne)$
	handle /app {{
		reverse_proxy {{backend}}
	}}
	handle @page {{
		respond \"page {{lang}}\"
	}}
	handle @none {{
		respond \"{{re.1}} {{kind}} {{vars.lang}}\"
	}}
	respond \"{{kind}} {{lang}}\"
}}"
    ))
    .await;
    for (path, want) in [
        ("/x", "exact en"),
        ("/id/a/b", "page id:a/b"),
        ("/other", "ne none en"),
        ("/app?to=a", "one"),
        ("/app?to=b", "two"),
    ] {
        assert_eq!(body(&get(port, path, "").await), want, "{path}");
    }
    // nobody chooses an address that is not in the list
    let r = get(port, &format!("/app?to=127.0.0.1:{one}"), "").await;
    assert!(r.starts_with("HTTP/1.1 502"), "{r}");
}

#[tokio::test]
async fn a_map_and_what_is_around_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("one")).unwrap();
    std::fs::write(dir.path().join("one/a.txt"), "file one").unwrap();
    std::fs::write(dir.path().join("index.html"), "index").unwrap();
    std::fs::write(dir.path().join("f.txt"), "f").unwrap();
    let up = http(|_| vec![answer("text/plain", "app")]).await;
    let hash = bcrypt::hash("pw", 4).unwrap();
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{
	handle /app/* {{
		map /app/* {{path}} {{backend}} {{
			any_case
			/APP/x 127.0.0.1:{up}
		}}
		reverse_proxy {{backend}}
	}}
	handle /files/* {{
		root * {{folder}}
		uri strip_prefix /files
		map {{query.of}} {{folder}} {{
			one {0}/one
		}}
		file_server
	}}
	handle /me {{
		map {{user}} {{plan}} {{
			ann gold
			default none
		}}
		basic_auth {{
			ann {hash}
		}}
		respond \"{{plan}}\"
	}}
	handle /set {{
		map {{vars.a}} {{b}} {{
			1 yes
			default no
		}}
		vars a 1
		respond \"{{b}}\"
	}}
	handle /last {{
		map {{path}} {{b}} {{
			default mapped
		}}
		vars a {{b}}
		vars a final
		respond \"{{vars.a}}\"
	}}
	handle /two {{
		vars sub one
		root * /nowhere
		root * {0}/{{vars.sub}}
		rewrite * /a.txt
		file_server
	}}
	handle /nested {{
		vars who {{header.X-Who}}
		cache {{
			ttl 1m
			key {{path}}{{vars.who}}
		}}
		handle {{
			cache {{
				ttl 1m
			}}
			@ann vars who ann
			respond @ann \"secret\"
			respond \"open\"
		}}
	}}
	handle /folder/* {{
		map {{header.X-Who}} {{folder}} {{
			bob two
			default one
		}}
		root * {0}/{{folder}}
		cache {{
			ttl 1m
		}}
		uri strip_prefix /folder
		file_server
	}}
	handle /tier {{
		@beta header X-Who bob
		vars tier std
		vars @beta tier beta
		request_header X-Tier {{vars.tier}}
		cache {{
			ttl 1m
		}}
		respond \"{{header.X-Tier}}\"
	}}
	handle /gold/* {{
		map {{user}} {{role}} {{
			default nobody
		}}
		basic_auth {{
			ann {hash}
		}}
		@g header X-Gold 1
		root * /nowhere
		root /gold/* {0}/one
		root @g {0}/{{role}}
		uri strip_prefix /gold
		file_server
	}}
	handle /later {{
		map {{vars.a}} {{b}} {{
			1 yes
			default no
		}}
		vars a 1
		vars c {{b}}
		respond \"{{vars.c}}\"
	}}
	handle {{
		vars a b
		root * {0}
		root /home/* {0}/{{user}}
		basic_auth /home/* {{
			one {hash}
		}}
		try_files {{path}} /index.html
		file_server
	}}
	handle /shared {{
		cache {{
			ttl 1m
		}}
		map {{header.X-Who}} {{who}} {{
			~^(.*)$ \"for $1\"
		}}
		respond \"{{who}}\"
	}}
	handle /keyed {{
		cache {{
			ttl 1m
			key {{path}}{{who}}
		}}
		map {{header.X-Who}} {{who}} {{
			~^(.*)$ \"for $1\"
		}}
		respond \"{{who}}\"
	}}
}}",
        dir.path().display()
    ))
    .await;
    assert_eq!(body(&get(port, "/app/x", "").await), "app");
    assert_eq!(
        body(&get(port, "/files/a.txt?of=one", "").await),
        "file one"
    );
    // without a folder there is nothing, and not the files of the machine
    for p in ["/files/etc/hosts", "/files/Cargo.toml"] {
        let r = get(port, p, "").await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
    }
    let r = get(port, "/me", "Authorization: Basic YW5uOnB3\r\n").await;
    assert_eq!(body(&r), "gold", "{r}");
    assert_eq!(body(&get(port, "/set", "").await), "yes");
    assert_eq!(body(&get(port, "/later", "").await), "yes");
    assert_eq!(body(&get(port, "/last", "").await), "final");
    assert_eq!(body(&get(port, "/two", "").await), "file one");
    std::fs::create_dir_all(dir.path().join("two")).unwrap();
    std::fs::write(dir.path().join("two/a.txt"), "file two").unwrap();
    for (path, bob, ann) in [
        ("/folder/a.txt", "file two", "file one"),
        ("/tier", "beta", "std"),
    ] {
        for (who, want) in [("ann", ann), ("bob", bob), ("ann", ann)] {
            let r = get(port, path, &format!("X-Who: {who}\r\n")).await;
            assert_eq!(body(&r), want, "{r}");
        }
    }
    let ann = "Authorization: Basic YW5uOnB3\r\n";
    assert_eq!(body(&get(port, "/gold/a.txt", ann).await), "file one");
    // the key of the outer cache says nothing about the inner one
    for (who, want) in [("ann", "secret"), ("bob", "open"), ("ann", "secret")] {
        let r = get(port, "/nested", &format!("X-Who: {who}\r\n")).await;
        assert_eq!(body(&r), want, "{r}");
    }
    // a folder for each user takes nothing from the others
    assert_eq!(body(&get(port, "/f.txt", "").await), "f");
    assert_eq!(body(&get(port, "/none", "").await), "index");
    for path in ["/shared", "/keyed"] {
        for who in ["ann", "bob"] {
            let r = get(port, path, &format!("X-Who: {who}\r\n")).await;
            assert_eq!(body(&r), format!("for {who}"), "{path}");
        }
    }
}

#[tokio::test]
async fn half_an_answer() {
    let up = app(
        |b| b.len() > 4,
        |_| vec![b"Status: 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec()],
    )
    .await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{\n\tcache {{\n\t\tttl 1m\n\t}}\n\tuwsgi 127.0.0.1:{up}\n}}"
    ))
    .await;
    for _ in 0..2 {
        let r = get(port, "/", "").await.to_ascii_lowercase();
        assert!(!r.contains("content-length: 3"), "{r}");
        assert!(!r.contains("hit"), "{r}");
    }
}

#[tokio::test]
async fn other_text_for_some_pages() {
    let up = http(|r| {
        assert!(!r.to_ascii_lowercase().contains("if-none-match"), "{r}");
        let kind = match r.starts_with("GET /j") {
            true => "application/json",
            false => "Text/HTML; charset=utf-8",
        };
        vec![answer(kind, "FOO foo Foo")]
    })
    .await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{
	replace {{
		any_case
		types=text/html
		foo \"{{header.X-Name}}\"
	}}
	reverse_proxy 127.0.0.1:{up}
}}"
    ))
    .await;
    let r = get(port, "/", "X-Name: b\r\nIf-None-Match: W/\"a\"\r\n").await;
    assert_eq!(joined(&r), "b b b", "{r}");
    assert!(!r.to_ascii_lowercase().contains("etag"), "{r}");
    assert_eq!(body(&get(port, "/j", "").await), "FOO foo Foo");
    assert!(load("http://:80 {\nreplace * @b\nreplace @a @b\n}").is_ok());
}

#[test]
fn what_is_refused() {
    for (text, want) in [
        ("map {host} {path} {\na b\n}", "is taken"),
        ("map {host} backend {\na b\n}", "sets names"),
        ("map {host} {b} {\na b c\n}", "needs 1 value"),
        ("map {host} {b} {\n~( c\n}", "bad regex"),
        (
            "map {host} {b} {\na {query.x}\n}\nreverse_proxy {b}",
            "only fixed values",
        ),
        (
            "map {host} {b} {\na b\n}\nreverse_proxy {b}:3000",
            "more than a name",
        ),
        ("replace a", "usage"),
        ("secure_link short", "shorter than 16"),
        ("secure_link \"\"", "environment variable"),
        ("accel_redirect /a /b", "/protected/*"),
        ("circuit_breaker 150%", "a share of errors"),
        ("uwsgi", "needs an address"),
        ("scgi app", "is not an address"),
    ] {
        let e = load(&format!("http://:80 {{\n{text}\n}}")).err();
        let e = e.unwrap_or_else(|| panic!("{text} was taken"));
        assert!(e.contains(want), "{text}: {e}");
    }
}

#[tokio::test]
async fn other_text() {
    let seen = Arc::new(Mutex::new(String::new()));
    let log = seen.clone();
    let up = http(move |r| {
        *log.lock().unwrap() = r.to_ascii_lowercase();
        if r.starts_with("GET /cut") {
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<a href=http://o";
            return vec![head.to_vec(), b"ld.te".to_vec(), b"st/x>v12</a>".to_vec()];
        }
        let kind = if r.starts_with("GET /pic") { "image/png" } else { "text/html" };
        vec![answer(kind, "http://old.test v12")]
    })
    .await;
    let (port, re) = (free_port(), free_port());
    let _s = start(&format!(
        "http://:{port} {{
	encode gzip {{
		minimum_length 1
	}}
	replace http://old.test https://{{host}}
	reverse_proxy 127.0.0.1:{up}
}}
http://:{re} {{
	replace {{
		http://old.test /new
		re v([0-9]+) version-$1
	}}
	reverse_proxy 127.0.0.1:{up}
}}"
    ))
    .await;
    let r = get(port, "/", "Range: bytes=0-3\r\n").await;
    assert_eq!(joined(&r), "https://site.test v12", "{r}");
    assert!(r.to_ascii_lowercase().contains("etag: w/\"a\""), "{r}");
    assert!(!r.to_ascii_lowercase().contains("content-length"), "{r}");
    assert!(!seen.lock().unwrap().contains("range:"));
    let r = get(port, "/cut", "").await;
    assert_eq!(joined(&r), "<a href=https://site.test/x>v12</a>");
    assert_eq!(body(&get(port, "/pic", "").await), "http://old.test v12");
    assert_eq!(body(&get(re, "/", "").await), "/new version-12");
    assert_eq!(
        body(&get(re, "/cut", "").await),
        "<a href=/new/x>version-12</a>"
    );
    // the app is asked for plain text, the client still gets it packed
    let r = get(port, "/", "Accept-Encoding: gzip\r\n").await;
    assert!(r.to_ascii_lowercase().contains("content-encoding: gzip"));
    assert!(!seen.lock().unwrap().contains("accept-encoding"));
}

#[tokio::test]
async fn links_that_run_out() {
    let port = free_port();
    let secret = "a-secret-for-this-test";
    let _s = start(&format!(
        "http://:{port} {{
	handle /old/* {{
		secure_link {{
			md5 \"{{query.expires}}{{path}} secret\"
		}}
		respond old
	}}
	handle /short/* {{
		secure_link {{
			md5 \"{{?expires}}{{path}} secret\"
		}}
		respond old
	}}
	secure_link /files/* {secret}
	respond open
}}"
    ))
    .await;
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let status = async |p: &str| get(port, p, "").await[9..12].to_string();
    assert_eq!(status("/").await, "200");
    assert_eq!(status("/files/a").await, "403");
    let link = |path: &str, until| nginr::http::handlers::secure_link::sign(secret, path, until);
    let good = link("/files/a b", now + 60);
    assert_eq!(status(&format!("/files/a%20b?{good}")).await, "200");
    assert_eq!(status(&format!("/files/a%20b?x=1&{good}")).await, "200");
    assert_eq!(status(&format!("/files/b?{good}")).await, "403");
    let later = good.replacen("expires=1", "expires=2", 1);
    assert_eq!(status(&format!("/files/a%20b?{later}")).await, "403");
    let over = link("/files/a", now - 60);
    assert_eq!(status(&format!("/files/a?{over}")).await, "410");
    // as `echo -n '…/old/x secret' | openssl md5 -binary | base64 | tr +/ -_ | tr -d =`
    use base64::Engine;
    let old_at = |at: &str, t: u64| {
        let sum = md5::compute(format!("{t}{at} secret")).0;
        let sum = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sum);
        format!("{at}?md5={sum}&expires={t}")
    };
    let old = |t| old_at("/old/x", t);
    assert_eq!(status(&old_at("/short/x", now + 60)).await, "200");
    assert_eq!(status(&old_at("/short/x", now - 60)).await, "410");
    assert_eq!(status(&old(now + 60)).await, "200");
    assert_eq!(status(&old(now - 60)).await, "410");
    assert_eq!(status("/old/x?md5=abc&expires=9999999999").await, "403");
}

#[test]
fn a_link_by_command() {
    let run = |url: &str, secret: &str| {
        let mut c = common::nginr();
        c.args(["sign", url, "--for", "1h"]);
        c.env("NGINR_LINK_SECRET", secret);
        let o = c.output().unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        )
    };
    let (ok, link) = run("https://example.com/a.zip?x=1", "0123456789abcdef");
    assert!(ok && link.starts_with("https://example.com/a.zip?x=1&expires="));
    let until = link.split("expires=").nth(1).unwrap();
    let until: u64 = until.split('&').next().unwrap().parse().unwrap();
    let want = nginr::http::handlers::secure_link::sign("0123456789abcdef", "/a.zip", until);
    assert!(link.trim().ends_with(&want));
    // signed again, and only the new signature is there
    let (_, again) = run(link.trim(), "0123456789abcdef");
    assert_eq!(again.matches("sig=").count(), 1, "{again}");
    assert_eq!(again.matches("expires=").count(), 1);
    assert!(again.starts_with("https://example.com/a.zip?x=1&expires="));
    assert!(!run("https://example.com/a", "short").0);
    assert!(!run("/a.zip", "0123456789abcdef").0);
}

#[tokio::test]
async fn files_the_app_decides_about() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("files")).unwrap();
    std::fs::write(dir.path().join("files/a b.txt"), "0123456789").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "no").unwrap();
    let up = http(|r| {
        let to = match r.split(' ').nth(1).unwrap() {
            "/ok" => "/protected/a%20b.txt",
            "/up" => "/protected/../secret.txt",
            "/up2" => "/protected/%2e%2e/secret.txt",
            "/dir" => "/protected/",
            "/none" => "/protected/none",
            "/else" => "/other/a",
            _ => return vec![answer("text/plain", "plain")],
        };
        vec![format!("HTTP/1.1 200 OK\r\nX-Accel-Redirect: {to}\r\nContent-Type: application/x-mine\r\nSet-Cookie: a=1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody").into_bytes()]
    })
    .await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{\n\taccel_redirect /protected/* {}\n\treverse_proxy 127.0.0.1:{up}\n}}",
        dir.path().join("files").display()
    ))
    .await;
    assert_eq!(body(&get(port, "/", "").await), "plain");
    let r = get(port, "/ok", "").await;
    let low = r.to_ascii_lowercase();
    assert!(
        r.starts_with("HTTP/1.1 200") && body(&r) == "0123456789",
        "{r}"
    );
    assert!(low.contains("application/x-mine") && low.contains("set-cookie: a=1"));
    assert!(!low.contains("x-accel") && low.contains("content-length: 10"));
    let r = get(port, "/ok", "Range: bytes=2-4\r\n").await;
    assert!(r.starts_with("HTTP/1.1 206") && body(&r) == "234", "{r}");
    for bad in ["/up", "/up2", "/dir", "/none", "/else"] {
        let r = get(port, bad, "").await;
        assert!(r.starts_with("HTTP/1.1 404"), "{bad} {r}");
        assert!(!r.to_ascii_lowercase().contains("x-accel"));
    }
}

#[tokio::test]
async fn a_rest_for_the_app() {
    let status = Arc::new(AtomicU16::new(500));
    let asked = Arc::new(AtomicUsize::new(0));
    let (s, a) = (status.clone(), asked.clone());
    let up = http(move |_| {
        a.fetch_add(1, Ordering::Relaxed);
        let s = s.load(Ordering::Relaxed);
        vec![format!("HTTP/1.1 {s} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into()]
    })
    .await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{\n\tcircuit_breaker 50% {{\n\t\tmin 5\n\t\trest 1s\n\t}}\n\treverse_proxy 127.0.0.1:{up}\n}}"
    ))
    .await;
    for _ in 0..5 {
        assert!(get(port, "/", "").await.starts_with("HTTP/1.1 500"));
    }
    let r = get(port, "/", "").await;
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.to_ascii_lowercase().contains("retry-after: "), "{r}");
    assert_eq!(asked.load(Ordering::Relaxed), 5);
    status.store(200, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for _ in 0..8 {
        assert!(get(port, "/", "").await.starts_with("HTTP/1.1 200"));
    }
}

#[tokio::test]
async fn python_apps() {
    // the answer names what the app was told
    let uwsgi = app(
        |b| {
            b.len() > 4 && b.len() >= 4 + u16::from_le_bytes([b[1], b[2]]) as usize && {
                let post = b.windows(4).any(|w| w == b"POST");
                !post || b.ends_with(b"hello")
            }
        },
        |b| {
            let mut at = &b[4..4 + u16::from_le_bytes([b[1], b[2]]) as usize];
            let mut part = || {
                let n = u16::from_le_bytes([at[0], at[1]]) as usize;
                let v = String::from_utf8_lossy(&at[2..2 + n]).into_owned();
                at = &at[2 + n..];
                (v, at.is_empty())
            };
            let mut all = String::new();
            loop {
                let (k, (v, end)) = (part().0, part());
                all += &format!("{k}={v}\n");
                if end {
                    break;
                }
            }
            let head = b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\n\r\n".to_vec();
            vec![head, all.into_bytes(), b"end".to_vec()]
        },
    )
    .await;
    let scgi = app(
        |b| {
            // `<length>:<head>,` and then as much as the head says
            let Some(i) = b.iter().position(|c| *c == b':') else {
                return false;
            };
            let head: usize = std::str::from_utf8(&b[..i]).unwrap().parse().unwrap();
            let Some(all) = b.get(i + 1..i + 1 + head) else {
                return false;
            };
            let mut parts = all.split(|c| *c == 0);
            assert_eq!(parts.next(), Some(&b"CONTENT_LENGTH"[..]));
            let len = std::str::from_utf8(parts.next().unwrap()).unwrap();
            b.len() == i + 1 + head + 1 + len.parse::<usize>().unwrap()
        },
        |b| {
            let text = String::from_utf8_lossy(b).replace('\0', "|");
            vec![format!("Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\n{text}").into()]
        },
    )
    .await;
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{\n\thandle_path /s/* {{\n\t\tscgi 127.0.0.1:{scgi}\n\t}}\n\tuwsgi 127.0.0.1:{uwsgi} {{\n\t\tenv SCRIPT_NAME /app\n\t}}\n}}"
    ))
    .await;
    let more = "User-Agent: me\r\nProxy: evil\r\nX-Forwarded-For: 1.2.3.4\r\n";
    let r = joined(&get(port, "/a%20b?c=d", more).await);
    for want in [
        "PATH_INFO=/a b\n",
        "REQUEST_URI=/a%20b?c=d\n",
        "QUERY_STRING=c=d\n",
        "SCRIPT_NAME=/app\n",
        "HTTP_USER_AGENT=me\n",
        "REMOTE_ADDR=127.0.0.1\n",
    ] {
        assert!(r.contains(want), "{want}{r}");
    }
    assert!(r.ends_with("end") && !r.contains("HTTP_PROXY") && !r.contains("1.2.3.4"));
    let post = "Content-Length: 5\r\n";
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for (path, code) in [("/x", "201"), ("/s/y", "404")] {
        let r = format!("POST {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{post}\r\nhello");
        s.write_all(r.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {code}")), "{out}");
        assert!(out.contains("CONTENT_LENGTH") && out.contains('5'), "{out}");
        if path == "/s/y" {
            assert!(joined(&out).ends_with(",hello"), "{out}");
        }
        s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    }
    let r = joined(&get(port, "/s/y", "").await);
    assert!(
        r.contains(":CONTENT_LENGTH|0|") && r.contains("|PATH_INFO|/y|"),
        "{r}"
    );
}

/// What was chosen for one visitor before a `cache` is not for the next one.
#[tokio::test(flavor = "multi_thread")]
async fn a_cache_after_a_choice() {
    let dir = tempfile::tempdir().unwrap();
    for n in ["a", "b"] {
        std::fs::create_dir(dir.path().join(n)).unwrap();
        std::fs::write(dir.path().join(n).join("f"), n).unwrap();
    }
    let d = dir.path().display();
    let end = "cache {\n ttl 1m\n }\n file_server";
    let text = |t: &str| format!("cache {{\n ttl 1m\n }}\n respond \"{t}\"");
    // with the field the first is right, without it the second
    let all = [
        (format!("root * {d}/b\n root @in {d}/a\n {end}"), "a", "b"),
        (format!("root * {d}/a\n root @out {d}/b\n {end}"), "a", "b"),
        (
            format!("vars t a\n vars @out t b\n {}", text("{vars.t}")),
            "a",
            "b",
        ),
        (format!("vars @out t b\n {}", text("{vars.t}.")), ".", "b."),
        (
            format!(
                "map @in {{path}} {{l}} {{\n default a\n }}\n {}",
                text("{l}.")
            ),
            "a.",
            ".",
        ),
        (
            format!("request_header @in X-T a\n {}", text("{header.X-T}.")),
            "a.",
            ".",
        ),
        (
            format!("request_header @out X-T b\n {}", text("{header.X-T}.")),
            ".",
            "b.",
        ),
        (
            format!("root * {d}/b\n route {{\n route @in {{\n root * {d}/a\n }}\n {end}\n }}"),
            "a",
            "b",
        ),
        (
            format!("root * {d}/a\n route {{\n route @out {{\n root * {d}/b\n }}\n {end}\n }}"),
            "a",
            "b",
        ),
        (
            format!("root * {d}/b\n route {{\n handle @in {{\n root * {d}/a\n }}\n {end}\n }}"),
            "a",
            "b",
        ),
        (
            format!(
                "root * {d}/b\n root @in {d}/a\n cache {{\n ttl 1m\n key {{path}}{{header.Accept-Language}}\n }}\n file_server"
            ),
            "a",
            "b",
        ),
    ];
    for (rules, yes, no) in all {
        for turn in [[true, false], [false, true]] {
            let port = free_port();
            let _s = start(&format!(
                "http://:{port} {{\n @in header X-In 1\n @out not header X-In 1\n {rules}\n}}"
            ))
            .await;
            for inside in turn.into_iter().chain(turn) {
                let r = get(port, "/f", if inside { "X-In: 1\r\n" } else { "" }).await;
                assert_eq!(body(&r), if inside { yes } else { no }, "{rules}\n{r}");
            }
        }
    }
    // these are the same for all who have the same key
    for rules in [
        format!(
            "root * {d}/{{header.X-In}}\n cache {{\n ttl 1m\n key {{path}}{{header.X-In}}\n }}\n file_server"
        ),
        "vars t a\n vars @in t b\n cache {\n ttl 1m\n key {path}{vars.t}\n }\n respond {vars.t}"
            .to_string(),
        format!(
            "request_header X-Real-IP {{remote_host}}\n map {{header.Host}} {{x}} {{\n default a\n }}\n root * {d}/{{x}}\n {end}"
        ),
    ] {
        let port = free_port();
        let _s = start(&format!(
            "http://:{port} {{\n @in header X-In b\n {rules}\n}}"
        ))
        .await;
        get(port, "/f", "X-In: b\r\n").await;
        let r = get(port, "/f", "X-In: b\r\n").await.to_ascii_lowercase();
        assert!(r.contains("x-cache: hit"), "{rules}\n{r}");
    }
}

/// The app sees who it is, so the page is for them alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_cache_after_forward_auth() {
    let auth = http(|r| {
        let who = if r.contains("x-in: 1") { "ann" } else { "bob" };
        vec![format!("HTTP/1.1 200 OK\r\nRemote-User: {who}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()]
    })
    .await;
    for (key, hit) in [("{path}", false), ("{path}{header.Remote-User}", true)] {
        let port = free_port();
        let _s = start(&format!(
            "http://:{port} {{\n forward_auth 127.0.0.1:{auth} {{\n uri /\n copy_headers Remote-User\n }}\n cache {{\n ttl 1m\n key {key}\n }}\n respond \"{{header.Remote-User}}\"\n}}"
        ))
        .await;
        for (field, want) in [
            ("X-In: 1\r\n", "ann"),
            ("X-In: 2\r\n", "bob"),
            ("X-In: 1\r\n", "ann"),
        ] {
            let r = get(port, "/", field).await;
            assert_eq!(body(&r), want, "{r}");
        }
        let r = get(port, "/", "X-In: 1\r\n").await.to_ascii_lowercase();
        assert_eq!(r.contains("x-cache: hit"), hit, "{r}");
    }
}

#[test]
fn many_that_wait_for_each_other() {
    let pads: String = (0..90).map(|i| format!("header X-P-{i} ok\n")).collect();
    // both load, and neither goes round for ever
    for rules in [
        "vars {\na 1\nc 2\n}\nvars {\na 3\nb 4\n}\nmap {vars.c} {m} {\ndefault x\n}\nvars {\nb 5\nd {m}\n}",
        "map {vars.a} {m} {\ndefault x\n}\nvars a {m}\nvars a {vars.a}",
    ] {
        assert!(load(&format!("http://:80 {{\n{pads}{rules}\nrespond ok\n}}")).is_ok());
    }
    // the port of the CA
    let mail = "mail/mail.example.com {\nproxy 127.0.0.1\nlisten imap:80\n}";
    assert!(load(mail).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_written_last_counts() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("one/last")).unwrap();
    std::fs::write(dir.path().join("one/f"), "first").unwrap();
    std::fs::write(dir.path().join("one/last/f"), "last").unwrap();
    let d = dir.path().display();
    let pads: String = (0..90).map(|i| format!(" header X-P-{i} ok\n")).collect();
    let port = free_port();
    let _s = start(&format!(
        "http://:{port} {{\n handle /f {{\n vars base one\n map {{vars.base}} {{mapped}} {{\n default one\n }}\n vars folder {{mapped}}\n root * {d}/{{vars.folder}}\n root * {d}/{{mapped}}/last\n file_server\n }}\n \
         handle {{\n{pads} vars {{\n a first-a\n c source\n }}\n vars {{\n a last-a\n b first-b\n }}\n map {{vars.c}} {{m}} {{\n default mapped\n }}\n vars {{\n b last-b\n d {{m}}\n }}\n respond \"{{vars.a}}:{{vars.b}}:{{vars.d}}\"\n }}\n}}"
    ))
    .await;
    assert_eq!(body(&get(port, "/f", "").await), "last");
    assert_eq!(body(&get(port, "/", "").await), "last-a:last-b:mapped");
}
