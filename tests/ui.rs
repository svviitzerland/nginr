//! `ui` and `site`: who gets in, and what somebody who is in can not do.
#![cfg(unix)]

use reqwest::{Client, Method, Response};
use serde_json::{Value, json};
use std::time::Duration;

mod common;
use common::{Start, free_port};

const PASSWORD: &str = "correct horse battery";

/// A plugin as `pack.js` of nginr-plugins makes it.
fn plugin(sections: &[(&str, &str)]) -> Vec<u8> {
    fn number(mut n: usize) -> Vec<u8> {
        let mut out = vec![];
        loop {
            let more = n > 127;
            out.push((n & 127) as u8 | if more { 128 } else { 0 });
            n >>= 7;
            if !more {
                return out;
            }
        }
    }
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    for (name, data) in sections {
        let body = [&number(name.len()), name.as_bytes(), data.as_bytes()].concat();
        out.push(0);
        out.extend(number(body.len()));
        out.extend(body);
    }
    out
}

struct Real {
    dir: tempfile::TempDir,
    port: u16,
    admin: u16,
    child: std::process::Child,
    http: Client,
}

impl Real {
    async fn new() -> Real {
        let dir = tempfile::tempdir().unwrap();
        let (port, admin) = (free_port(), free_port());
        let plugins = dir.path().join("data/plugins");
        std::fs::create_dir_all(&plugins).unwrap();
        let about = r#"{"api":1,"name":"ui","version":"9.9.9","hosts":[]}"#;
        let all = [
            ("nginr", about),
            ("page:index.html", "<p>hello</p>"),
            ("page:app.js", "1"),
            ("page:odd.exe", "x"),
        ];
        std::fs::write(plugins.join("ui.wasm"), plugin(&all)).unwrap();
        let src = format!(
            "{{\n\tadmin localhost:{admin}\n}}\n:{port} {{\n\tui\n}}\nhttp://file.localhost:{port} {{\n\trespond file\n}}\n"
        );
        std::fs::write(dir.path().join("Nginrfile"), src).unwrap();
        let child = Real::start(dir.path());
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let r = Real {
            dir,
            port,
            admin,
            child,
            http,
        };
        r.up().await;
        r
    }
    fn start(dir: &std::path::Path) -> std::process::Child {
        common::nginr()
            .args(["run", "--config"])
            .arg(dir.join("Nginrfile"))
            .env("NGINR_DATA", dir.join("data"))
            .env("NGINR_PLUGINS", dir.join("none"))
            .stdout(std::fs::File::create(dir.join("log")).unwrap())
            .start()
    }
    async fn up(&self) {
        for _ in 0..200 {
            let on = |p: u16| tokio::net::TcpStream::connect(("127.0.0.1", p));
            if on(self.admin).await.is_ok() && on(self.port).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("it does not start");
    }
    fn stop(&mut self) {
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        self.child.wait().unwrap();
    }
    fn command(&self, args: &[&str], input: &str) -> (bool, String) {
        use std::io::Write;
        use std::process::Stdio;
        let mut c = common::nginr();
        c.args(args)
            .arg("--address")
            .arg(format!("localhost:{}", self.admin));
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut p = c.start();
        let _ = writeln!(p.stdin.take().unwrap(), "{input}");
        let o = p.wait_with_output().unwrap();
        let all = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8(all).unwrap())
    }
    /// As a page of the interface asks.
    async fn api(&self, m: Method, path: &str, cookie: &str, body: Value) -> Response {
        let r = self
            .http
            .request(m, format!("http://localhost:{}/api{path}", self.port))
            .header("x-nginr", "ui")
            .header("cookie", cookie);
        r.body(body.to_string()).send().await.unwrap()
    }
    async fn sign_in(&self, password: &str) -> Response {
        self.api(
            Method::POST,
            "/login",
            "",
            json!({"user": "Admin", "password": password}),
        )
        .await
    }
    async fn cookie(&self) -> String {
        let r = self.sign_in(PASSWORD).await;
        assert_eq!(r.status(), 200);
        let c = r.headers()["set-cookie"].to_str().unwrap().to_string();
        assert!(
            c.contains("HttpOnly") && c.contains("SameSite=Strict"),
            "{c}"
        );
        c.split(';').next().unwrap().to_string()
    }
    async fn get(&self, host: &str) -> (u16, String) {
        let r = self.http.get(format!("http://localhost:{}/", self.port));
        let r = r.header("host", format!("{host}:{}", self.port));
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }
}

impl Drop for Real {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_with_the_password() {
    let n = Real::new().await;
    // the page itself is no secret, and comes with a strict policy
    let r = n.http.get(format!("http://localhost:{}/", n.port));
    let r = r.send().await.unwrap();
    let policy = r.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("default-src 'none'") && !policy.contains("unsafe"));
    assert_eq!(r.text().await.unwrap(), "<p>hello</p>");
    let r = n.http.get(format!("http://localhost:{}/odd.exe", n.port));
    assert_eq!(r.send().await.unwrap().status(), 404);

    // nobody can take the first password
    let r = n.api(Method::GET, "/session", "", Value::Null).await;
    let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(
        v,
        json!({"in": false, "ready": false, "name": null, "look": null, "second": null})
    );
    assert_eq!(n.sign_in("").await.status(), 400);
    let set = json!({"old": "", "new": "somebody else was here"});
    assert_eq!(
        n.api(Method::POST, "/password", "", set.clone())
            .await
            .status(),
        401
    );
    assert_eq!(n.api(Method::POST, "/people", "", set).await.status(), 401);

    let (ok, out) = n.command(&["ui", "password"], "short");
    assert!(!ok && out.contains("at least"), "{out}");
    let (ok, out) = n.command(&["ui", "password"], PASSWORD);
    assert!(
        ok && out.contains(&format!("http://localhost:{}", n.port)),
        "{out}"
    );

    // everything but the login wants a session
    for (m, p) in [
        (Method::GET, "/state"),
        (Method::GET, "/sites"),
        (Method::POST, "/sites"),
        (Method::GET, "/ai"),
        (Method::POST, "/ai/keys"),
        (Method::DELETE, "/bans"),
        (Method::DELETE, "/cache"),
        (Method::GET, "/nothing"),
    ] {
        for c in ["", "nginr=", "nginr=x", "__Host-nginr=x"] {
            assert_eq!(n.api(m.clone(), p, c, json!({})).await.status(), 401, "{p}");
        }
    }
    let cookie = n.cookie().await;
    let r = n.api(Method::GET, "/state", &cookie, Value::Null).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    // what the admin API can do and this can not
    for p in [
        "/config",
        "/config.json",
        "/load",
        "/reload",
        "/stop",
        "/upgrade",
        "/ui/people",
    ] {
        for m in [Method::GET, Method::POST] {
            assert_eq!(n.api(m, p, &cookie, json!({})).await.status(), 404, "{p}");
        }
    }

    // a page of another site, with the cookie
    let url = format!("http://localhost:{}/api/cache", n.port);
    let ask = |k: &'static str, v: &'static str| {
        let r = n.http.delete(&url).header("cookie", &cookie);
        r.header(k, v).header("x-nginr", "ui").send()
    };
    assert_eq!(
        ask("origin", "https://evil.test").await.unwrap().status(),
        403
    );
    assert_eq!(ask("origin", "null").await.unwrap().status(), 403);
    assert_eq!(
        ask("sec-fetch-site", "cross-site").await.unwrap().status(),
        403
    );
    assert_eq!(
        ask("sec-fetch-site", "same-site").await.unwrap().status(),
        403
    );
    assert_eq!(
        ask("sec-fetch-site", "same-origin").await.unwrap().status(),
        200
    );
    let bare = n.http.delete(&url).header("cookie", &cookie).send().await;
    assert_eq!(bare.unwrap().status(), 403, "without the header");
    // another name without https, as a page that points its own name here would use
    let r = n
        .http
        .get(format!("http://localhost:{}/api/session", n.port));
    let r = r.header("host", "admin.test").send().await.unwrap();
    assert_eq!(r.status(), 403);

    // out is out, and so is everybody after a new password
    let other = n.cookie().await;
    n.api(Method::POST, "/logout", &cookie, Value::Null).await;
    assert_eq!(
        n.api(Method::GET, "/state", &cookie, Value::Null)
            .await
            .status(),
        401
    );
    assert_eq!(
        n.api(Method::GET, "/state", &other, Value::Null)
            .await
            .status(),
        200
    );
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    assert_eq!(
        n.api(Method::GET, "/state", &other, Value::Null)
            .await
            .status(),
        401
    );

    // guessing ends, for the right one too
    for _ in 0..5 {
        assert_eq!(n.sign_in("wrong").await.status(), 401);
    }
    let r = n.sign_in(PASSWORD).await;
    assert_eq!(r.status(), 429);
    assert!(r.headers().contains_key("retry-after"));

    let log = std::fs::read_to_string(n.dir.path().join("log")).unwrap();
    let saved = std::fs::read_to_string(n.dir.path().join("data/saved.json")).unwrap();
    assert!(!log.contains(PASSWORD) && !saved.contains(PASSWORD));
    assert!(log.contains("a wrong password from"));
}

#[tokio::test(flavor = "multi_thread")]
async fn sites_without_the_config() {
    let mut n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let cookie = n.cookie().await;
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = app.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = app.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while s.read(&mut b).await.is_ok_and(|n| n > 0) {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\napp")
                        .await;
                }
            });
        }
    });
    let a = format!("http://a.localhost:{}", n.port);
    let put = |v: Value| n.api(Method::POST, "/sites", &cookie, v);
    let r = put(json!({"address": a, "kind": "proxy", "to": [to]})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert_eq!(n.get("a.localhost").await, (200, "app".into()));
    // the ones in the file are as they were
    assert_eq!(n.get("file.localhost").await.1, "file");

    let bad = |k: &str, v: Value| {
        let mut b = json!({"address": format!("http://b.localhost:{}", n.port), "kind": "proxy", "to": [to]});
        b[k] = v;
        b
    };
    for b in [
        bad("to", json!([format!("localhost:{}", n.admin)])),
        bad("to", json!(["unix//var/run/docker.sock"])),
        bad("to", json!(["a:1 {\n}\nrespond x"])),
        bad("to", json!([])),
        bad("address", json!(a)),
        bad(
            "address",
            json!(format!("http://file.localhost:{}", n.port)),
        ),
        bad("address", json!("x {\n\tfile_server browse\n}")),
        bad("kind", json!("files")),
        json!({"address": format!("http://b.localhost:{}", n.port), "kind": "files", "to": ["/"]}),
        bad("more", json!({"paths": [{"path": "/a", "to": to}]})),
        bad("rate", json!("lots")),
        bad("allow", json!(["everybody"])),
        bad("login", json!({"user": "a", "password": ""})),
        bad("login", json!({"user": "a {", "password": "x"})),
        bad("root", json!("/")),
    ] {
        let r = put(b.clone()).await;
        assert_eq!(r.status(), 400, "{b}");
    }
    assert_eq!(
        n.get("a.localhost").await.0,
        200,
        "a refused one changes nothing"
    );

    // a folder from the command line: the page can turn it off and not point it elsewhere
    let www = n.dir.path().join("www");
    std::fs::create_dir(&www).unwrap();
    std::fs::write(www.join("index.html"), "the page").unwrap();
    let www = www.to_str().unwrap();
    let f = format!("http://folder.localhost:{}", n.port);
    let (ok, out) = n.command(&["site", "add", &f, www, "--spa"], "");
    assert!(ok, "{out}");
    assert_eq!(n.get("folder.localhost").await, (200, "the page".into()));
    let mut v = json!({"address": f, "was": f, "kind": "files", "to": ["/"]});
    assert_eq!(put(v.clone()).await.status(), 400);
    v["to"] = json!([www]);
    v["firewall"] = true.into();
    assert_eq!(put(v).await.status(), 200);
    let saved = std::fs::read_to_string(n.dir.path().join("data/saved.json")).unwrap();
    assert!(saved.contains("\"spa\": true"), "{saved}");

    // an app behind a router: the key is in the one answer that makes it
    let t = format!("http://t.localhost:{}", n.port);
    let mut v = json!({"address": t, "kind": "proxy", "to": ["tunnel/t"]});
    assert_eq!(put(v.clone()).await.status(), 400);
    v["shows_key"] = true.into();
    let r = put(v).await.text().await.unwrap();
    let r: Value = serde_json::from_str(&r).unwrap();
    let key = r["tunnels"][0]["key"].as_str().unwrap();
    let r = n.api(Method::GET, "/sites", &cookie, Value::Null).await;
    let text = r.text().await.unwrap();
    assert!(
        text.contains(r#"{"name":"t","up":false}"#) && !text.contains(key),
        "{text}"
    );
    // a port is for the command line
    let v =
        json!({"address": format!("tcp/:{}", free_port()), "kind": "stream", "to": ["tunnel/t"]});
    assert_eq!(put(v).await.status(), 400);

    // the interface at another address, and who hears of trouble, are for the command line
    let i = format!("http://i.localhost:{}", n.port);
    let v = json!({"address": i, "kind": "ui"});
    assert_eq!(put(v).await.status(), 400);
    for (m, p) in [(Method::GET, "/notify"), (Method::POST, "/notify/test")] {
        assert_eq!(n.api(m, p, &cookie, json!({})).await.status(), 404);
    }
    let (ok, out) = n.command(&["ui", "open", &i], "");
    assert!(ok, "{out}");
    assert!(n.get("i.localhost").await.1.contains("hello"));
    assert!(n.command(&["ui", "open", &i, "--remove"], "").0);
    let l = format!("http://l.localhost:{}", n.port);
    let (ok, out) = n.command(&["site", "add", &l, &to, "--login", "bob"], "open sesame");
    assert!(ok, "{out}");
    assert_eq!(n.get("l.localhost").await.0, 401);

    // a login, whose password can not be read and stays when something else changes
    let mut v = json!({"address": a, "was": a, "kind": "proxy", "to": [to],
        "login": {"user": "me", "password": "open sesame"}});
    assert_eq!(put(v.clone()).await.status(), 200);
    assert_eq!(n.get("a.localhost").await.0, 401);
    v["login"]["password"] = "".into();
    v["firewall"] = true.into();
    assert_eq!(put(v.clone()).await.status(), 200);
    let me = n.http.get(format!("http://localhost:{}/", n.port));
    let me = me.header("host", format!("a.localhost:{}", n.port));
    let me = me.basic_auth("me", Some("open sesame"));
    assert_eq!(me.send().await.unwrap().status(), 200);
    let r = n.api(Method::GET, "/sites", &cookie, Value::Null).await;
    let text = r.text().await.unwrap();
    assert!(
        text.contains("\"user\":\"me\"") && !text.contains("$2"),
        "{text}"
    );

    // by command, and still there after a restart
    let old = format!("http://old.localhost:{}", n.port);
    let (ok, out) = n.command(&["site", "add", &old, "https://new.test", "--redirect"], "");
    assert!(ok, "{out}");
    n.stop();
    n.child = Real::start(n.dir.path());
    n.up().await;
    assert_eq!(n.get("a.localhost").await.0, 401);
    let r = n.http.get(format!("http://localhost:{}/x?y=1", n.port));
    let r = r.header("host", format!("old.localhost:{}", n.port));
    let r = r.send().await.unwrap();
    assert_eq!(r.headers()["location"], "https://new.test/x?y=1");
    assert_eq!(
        n.api(Method::GET, "/state", &cookie, Value::Null)
            .await
            .status(),
        401
    );
    let (_, out) = n.command(&["site", "list"], "");
    assert!(out.contains(&a) && out.contains("(Nginrfile)"), "{out}");
    assert!(n.command(&["site", "remove", &a], "").0);
    assert!(!n.command(&["site", "remove", &a], "").0);
    assert!(
        n.get("a.localhost").await.1.contains("hello"),
        "falls to the one for all names"
    );
}

/// An app that says its name on every request.
async fn named(name: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                while s.read(&mut b).await.is_ok_and(|n| n > 0) {
                    let r = format!("HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\n{name}");
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
        }
    });
    to
}

#[tokio::test(flavor = "multi_thread")]
async fn how_apps_share_the_requests() {
    let n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let cookie = n.cookie().await;
    let (a, b) = (named("a").await, named("b").await);
    let site = format!("http://two.localhost:{}", n.port);
    let put = async |to: &[&String], balance: Value, new: bool| {
        let mut v = json!({"address": site, "kind": "proxy", "to": to, "balance": balance});
        if !new {
            v["was"] = json!(site);
        }
        let r = n.api(Method::POST, "/sites", &cookie, v).await;
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let saved = async || {
        let r = n.api(Method::GET, "/sites", &cookie, Value::Null).await;
        let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
        assert_eq!(v["balance"], json!(["smart", "round_robin", "sticky"]));
        v["sites"][0]["balance"].clone()
    };
    let first = async || {
        let r = n.http.get(format!("http://localhost:{}/", n.port));
        let r = r.header("host", format!("two.localhost:{}", n.port));
        r.send().await.unwrap()
    };

    let (code, text) = put(&[&a, &b], "random {".into(), true).await;
    assert_eq!(code, 400);
    assert!(text.contains("is not a way to share requests"), "{text}");
    assert_eq!(put(&[&a], "least_conn".into(), true).await.0, 400);

    // none is as before
    assert_eq!(put(&[&a, &b], Value::Null, true).await.0, 200);
    assert_eq!(saved().await, Value::Null);
    assert!(!first().await.headers().contains_key("set-cookie"));

    assert_eq!(put(&[&a, &b], "round_robin".into(), false).await.0, 200);
    assert_eq!(saved().await, "round_robin");
    let mut seen = std::collections::HashSet::new();
    for _ in 0..8 {
        seen.insert(first().await.text().await.unwrap());
    }
    assert_eq!(seen.len(), 2);

    assert_eq!(put(&[&a, &b], "sticky".into(), false).await.0, 200);
    assert_eq!(saved().await, "sticky");
    let r = first().await;
    let c = r.headers()["set-cookie"].to_str().unwrap().to_string();
    let c = c.split(';').next().unwrap().to_string();
    let same = r.text().await.unwrap();
    for _ in 0..8 {
        let r = n.http.get(format!("http://localhost:{}/", n.port));
        let r = r.header("host", format!("two.localhost:{}", n.port));
        let r = r.header("cookie", &c).send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), same);
    }

    // one app shares with nobody
    assert_eq!(put(&[&a], "sticky".into(), false).await.0, 200);
    assert_eq!(saved().await, Value::Null);
    assert!(!first().await.headers().contains_key("set-cookie"));
}

#[tokio::test(flavor = "multi_thread")]
async fn apps_share_the_requests_smart() {
    let n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let cookie = n.cookie().await;
    let site = format!("http://two.localhost:{}", n.port);
    let to = [named("a").await, named("b").await];
    let v = json!({"address": site, "kind": "proxy", "to": to, "balance": "smart"});
    let r = n.api(Method::POST, "/sites", &cookie, v).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let r = n.api(Method::GET, "/sites", &cookie, Value::Null).await;
    let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["sites"][0]["balance"], "smart");
    assert_eq!(n.get("two.localhost").await.0, 200);
}

#[test]
fn a_plugin_with_pages_has_no_code() {
    let about = |hosts: &str| format!(r#"{{"api":1,"name":"ui","version":"1","hosts":[{hosts}]}}"#);
    let load = |s: &[(&str, &str)]| nginr::plugins::Plugin::load(&plugin(s));
    assert!(load(&[("nginr", &about("")), ("page:index.html", "x")]).is_ok());
    // no pages and nobody to talk to, or pages and somebody
    assert!(load(&[("nginr", &about(""))]).is_err());
    assert!(load(&[("nginr", &about("\"a.com\"")), ("page:index.html", "x")]).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn people_and_what_they_may() {
    let n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let admin = n.cookie().await;
    let status =
        async |m: Method, p: &str, c: &str, v: Value| n.api(m, p, c, v).await.status().as_u16();
    let (get, post, delete) = (Method::GET, Method::POST, Method::DELETE);
    let bob = json!({"name": "bob", "password": "another long one", "look": true, "new": true});
    assert_eq!(
        status(post.clone(), "/people", &admin, bob.clone()).await,
        200
    );
    assert_eq!(
        status(post.clone(), "/people", &admin, bob).await,
        400,
        "twice"
    );
    let short = json!({"name": "eve", "password": "short"});
    assert_eq!(status(post.clone(), "/people", &admin, short).await, 400);

    let sign_in = async |user: &str, p: &str| {
        let r = n.api(
            Method::POST,
            "/login",
            "",
            json!({"user": user, "password": p}),
        );
        let r = r.await;
        let code = r.status().as_u16();
        let c = r.headers().get("set-cookie").and_then(|c| c.to_str().ok());
        let c = c
            .and_then(|c| c.split(';').next())
            .unwrap_or("")
            .to_string();
        (code, c, r.text().await.unwrap())
    };
    // one name with the password of the other, and a name that is not there, look the same
    let a = sign_in("bob", PASSWORD).await;
    let b = sign_in("nobody", PASSWORD).await;
    assert_eq!((a.0, &a.2), (401, &b.2));
    assert_eq!(b.0, 401);
    let (code, bob, _) = sign_in("bob", "another long one").await;
    assert_eq!(code, 200);

    // bob looks
    for p in ["/state", "/sites", "/ai", "/session", "/plugins"] {
        assert_eq!(status(get.clone(), p, &bob, Value::Null).await, 200, "{p}");
    }
    // and does nothing else
    for (m, p) in [
        (&get, "/people"),
        (&post, "/people"),
        (&delete, "/people?name=admin"),
        (&post, "/sites"),
        (&delete, "/sites?name=x"),
        (&post, "/ai/providers"),
        (&delete, "/ai/providers?name=x"),
        (&post, "/ai/keys"),
        (&delete, "/ai/keys?name=x"),
        (&post, "/ai/models"),
        (&delete, "/ai/models?name=x"),
        (&post, "/plugins"),
        (&delete, "/plugins?name=ui"),
        (&delete, "/bans"),
        (&delete, "/cache"),
    ] {
        assert_eq!(status(m.clone(), p, &bob, json!({})).await, 403, "{m} {p}");
    }
    // no hash for anybody
    let r = n.api(get.clone(), "/people", &admin, Value::Null).await;
    let text = r.text().await.unwrap();
    assert!(text.contains("bob") && !text.contains("$2"), "{text}");

    // plugins can be seen, and nobody gets one in or out from here
    let r = n.api(get.clone(), "/plugins", &admin, Value::Null).await;
    let v: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["plugins"][0]["name"], "ui");
    assert_eq!(v["plugins"][0]["sites"], json!([format!(":{}", n.port)]));
    for m in [&post, &delete] {
        let p = "/plugins?name=ui";
        assert_eq!(
            status(m.clone(), p, &admin, json!({"name": "geoip"})).await,
            404
        );
    }

    // what he may changes, and he has to sign in again
    let more = json!({"name": "bob", "look": false});
    assert_eq!(status(post.clone(), "/people", &admin, more).await, 200);
    assert_eq!(status(get.clone(), "/state", &bob, Value::Null).await, 401);
    let (_, bob, _) = sign_in("bob", "another long one").await;
    assert_eq!(
        status(delete.clone(), "/cache", &bob, Value::Null).await,
        200
    );
    // nobody locks himself out, and one who can change things stays
    assert_eq!(
        status(delete.clone(), "/people?name=bob", &bob, Value::Null).await,
        400
    );
    assert_eq!(
        status(delete.clone(), "/people?name=bob", &admin, Value::Null).await,
        200
    );
    assert_eq!(status(get.clone(), "/state", &bob, Value::Null).await, 401);
    let (ok, out) = n.command(&["ui", "remove", "admin"], "");
    assert!(!ok && out.contains("has to stay"), "{out}");
    let last = json!({"name": "admin", "look": true});
    assert_eq!(status(post.clone(), "/people", &admin, last).await, 400);
    assert_eq!(status(get, "/state", &admin, Value::Null).await, 200);
    assert_eq!(n.command(&["ui", "list"], "").1.trim(), "admin");

    let log = std::fs::read_to_string(n.dir.path().join("log")).unwrap();
    assert!(
        log.contains("admin from") && log.contains("DELETE /people bob"),
        "{log}"
    );
    assert!(!log.contains("another long one"));
}

/// A key goes in once. After that it is in no answer, no log and no file, and it goes to
/// nobody but the address it was given for.
#[tokio::test(flavor = "multi_thread")]
async fn keys_stay_where_they_are() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const SECRET: &str = "sk-very-secret-0123456789-abcdefgh";
    let n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let c = n.cookie().await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = format!("http://{}", l.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let all = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let all = all.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 8192];
                while let Ok(n @ 1..) = s.read(&mut b).await {
                    all.lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&b[..n]));
                    let body = r#"{"data":[{"id":"m"}],"choices":[]}"#;
                    let r = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
        }
    });
    let mut answers = String::new();
    let mut send = async |m: Method, p: &str, v: Value| {
        let r = n.api(m, p, &c, v).await;
        let code = r.status().as_u16();
        let t = r.text().await.unwrap();
        answers.push_str(&t);
        (code, serde_json::from_str::<Value>(&t).unwrap_or_default())
    };
    let site = format!("http://ai.localhost:{}", n.port);
    let v = json!({"address": site, "kind": "ai"});
    assert_eq!(send(Method::POST, "/sites", v).await.0, 200);
    let v = json!({"name": "gpu", "urls": [to], "key": SECRET});
    assert_eq!(send(Method::POST, "/ai/providers", v).await.0, 200);
    // a change that keeps the key, with the address as typed and as shown
    for to in [to.clone(), format!("{to}/v1")] {
        let v = json!({"name": "gpu", "urls": [to], "keep": true, "format": ["openai"]});
        assert_eq!(send(Method::POST, "/ai/providers", v).await.0, 200);
    }
    // and one that would send it to somebody else
    for v in [
        json!({"name": "gpu", "urls": ["http://127.0.0.1:9"], "keep": true}),
        json!({"name": "gpu", "kind": "openai", "urls": [to], "keep": true}),
    ] {
        let (code, v) = send(Method::POST, "/ai/providers", v).await;
        assert_eq!(code, 400);
        assert!(v["error"].as_str().unwrap().contains("needed again"), "{v}");
    }
    // a request that is wrong does not repeat what was in it
    let v = json!({"name": "gpu", "urls": SECRET, "key": SECRET});
    assert_eq!(send(Method::POST, "/ai/providers", v).await.0, 400);

    let (_, v) = send(
        Method::POST,
        "/ai/keys",
        json!({"name": "web", "limits": ["5/m"]}),
    )
    .await;
    let mine = v["key"].as_str().unwrap().to_string();
    let v = json!({"name": "web", "limits": ["9/m"], "models": ["gpu/*"], "change": true});
    assert_eq!(send(Method::POST, "/ai/keys", v).await.0, 200);
    let v = json!({"name": "other", "change": true});
    assert_eq!(send(Method::POST, "/ai/keys", v).await.0, 400);
    seen.lock().unwrap().clear();
    let r = n
        .http
        .post(format!("http://localhost:{}/v1/chat/completions", n.port));
    let r = r
        .header("host", format!("ai.localhost:{}", n.port))
        .bearer_auth(&mine);
    let r = r
        .header("cookie", "session=private")
        .header("x-api-key", &mine);
    let r = r.body(json!({"model": "gpu/m", "messages": []}).to_string());
    let r = r.send().await.unwrap();
    assert_eq!(r.status(), 200);
    let out = format!("{:?}{}", r.headers().clone(), r.text().await.unwrap());
    {
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&format!("Bearer {SECRET}")));
        assert!(!seen.contains(&mine) && !seen.contains("private"), "{seen}");
        assert!(
            !seen.lines().next().unwrap().contains(SECRET),
            "in the path"
        );
    }
    for p in ["/ai", "/sites", "/state"] {
        send(Method::GET, p, Value::Null).await;
    }
    send(Method::POST, "/ai/check?name=gpu", Value::Null).await;
    assert!(!answers.contains(SECRET) && !out.contains(SECRET));
    assert_eq!(answers.matches(&mine).count(), 1, "the new key, one time");
    for f in ["log", "data/saved.json"] {
        let t = std::fs::read_to_string(n.dir.path().join(f)).unwrap();
        assert!(
            !t.contains(SECRET) && !t.contains(&mine) && !t.contains(PASSWORD),
            "{f}"
        );
    }
}

/// A site that leads to the admin API by a name that nobody can see through beforehand.
#[tokio::test(flavor = "multi_thread")]
async fn no_way_around_to_the_admin_api() {
    let n = Real::new().await;
    let admin = |name: &str, value: &str| {
        let r = n.http.get(format!("http://127.0.0.1:{}/config", n.admin));
        r.header(name, value).send()
    };
    assert_eq!(admin("x-a", "1").await.unwrap().status(), 200);
    assert_eq!(
        admin("x-forwarded-for", "1.2.3.4").await.unwrap().status(),
        403
    );
    // the file may name it, and even then it does not answer visitors
    let (port, to) = (free_port(), n.admin);
    let src =
        format!("{{\n\tadmin localhost:{to}\n}}\n:{port} {{\n\treverse_proxy localhost:{to}\n}}\n");
    let r = n.http.post(format!("http://127.0.0.1:{to}/load")).body(src);
    assert_eq!(r.send().await.unwrap().status(), 200);
    for connection in ["close", "x-forwarded-for", "keep-alive, X-Forwarded-For"] {
        let r = n.http.get(format!("http://127.0.0.1:{port}/config"));
        let r = r
            .header("host", "localhost")
            .header("connection", connection);
        assert_eq!(r.send().await.unwrap().status(), 403, "{connection}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_code_too() {
    let n = Real::new().await;
    assert!(n.command(&["ui", "password"], PASSWORD).0);
    let cookie = n.cookie().await;
    let json =
        |r: Response| async { serde_json::from_str::<Value>(&r.text().await.unwrap()).unwrap() };
    let post = async |c: &str, v: Value| n.api(Method::POST, "/second", c, v).await;
    // the password again, so that an open browser is not enough
    assert_eq!(post("", json!({"password": PASSWORD})).await.status(), 401);
    assert_eq!(
        post(&cookie, json!({"password": PASSWORD.to_uppercase()}))
            .await
            .status(),
        400
    );
    assert_eq!(post(&cookie, json!({"code": "123456"})).await.status(), 400);
    let v = json(post(&cookie, json!({"password": PASSWORD})).await).await;
    let secret = v["secret"].as_str().unwrap().to_string();
    assert!(v["uri"].as_str().unwrap().contains(&secret));
    // nothing has changed until a code was right
    let old = n.cookie().await;
    assert_eq!(
        post(&cookie, json!({"code": "nonsense"})).await.status(),
        400
    );
    let now = || {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        t.unwrap().as_secs()
    };
    let used = nginr::totp::show(&secret, now()).unwrap();
    let r = post(&cookie, json!({"code": used})).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let state = async |c: &str| n.api(Method::GET, "/state", c, Value::Null).await.status();
    assert_eq!(state(&old).await, 401, "signed out elsewhere");

    let login = async |c: &str| {
        let v = json!({"user": "admin", "password": PASSWORD, "code": c});
        n.api(Method::POST, "/login", "", v).await
    };
    let r = login("").await;
    assert_eq!(r.status(), 401);
    assert_eq!(json(r).await["code"], true);
    assert_eq!(login(&used).await.status(), 401, "used already");
    // a wrong password does not say that there is a code
    let r = n.sign_in(&PASSWORD.to_uppercase()).await;
    assert_eq!(json(r).await.get("code"), None);
    // the next one is good, and a session comes with it
    let next = nginr::totp::show(&secret, now() + 30).unwrap();
    let r = login(&next).await;
    assert_eq!(r.status(), 200);
    let c = r.headers()["set-cookie"].to_str().unwrap();
    let c = c.split(';').next().unwrap().to_string();
    assert_eq!(state(&c).await, 200);
    // after a restart it is still known which ones were used
    let kept = std::fs::read_to_string(n.dir.path().join("data/codes.json")).unwrap();
    assert!(kept.contains("admin"), "{kept}");
    // the right password alone does not start the count again
    for _ in 0..5 {
        assert_eq!(login("000000x").await.status(), 401);
    }
    assert_eq!(login("").await.status(), 429);

    let saved = || std::fs::read_to_string(n.dir.path().join("data/saved.json")).unwrap();
    assert!(!saved().contains(&secret), "sealed");
    let (ok, out) = n.command(&["ui", "list"], "");
    assert!(ok && out.contains("with a code"), "{out}");
    // a lost phone
    assert!(!n.command(&["ui", "password", "nobody", "--no-app"], "").0);
    let (ok, out) = n.command(&["ui", "password", "--no-app"], "");
    assert!(ok, "{out}");
    let c = n.cookie().await;
    let r = n.api(Method::GET, "/session", &c, Value::Null).await;
    assert_eq!(json(r).await["second"], false);
    let log = std::fs::read_to_string(n.dir.path().join("log")).unwrap();
    assert!(!log.contains(&secret) && log.contains("needs a code now"));
}
