//! Plugins: what they can do, what they can not, and how they get here.

mod common;
use common::Start;

use nginr::plugins::Plugin;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

const ABOUT: &str = r#"{"api":1,"name":"demo","version":"1.0.0","about":"A test","hosts":["api.example.com"],"args":["api token"],"wait":5}"#;

/// A plugin that sends `req` and answers what it got, after running `before`.
fn wasm(about: &str, req: &str, before: &str) -> Vec<u8> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let text = format!(
        r#"(module
            (import "nginr" "fetch" (func $fetch (param i32 i32) (result i64)))
            (memory (export "memory") 2)
            (global $top (mut i32) (i32.const 65536))
            (func (export "alloc") (param i32) (result i32)
                (global.get $top)
                (global.set $top (i32.add (global.get $top) (local.get 0))))
            (func (export "present") (param i32 i32) (result i64)
                {before}
                (call $fetch (i32.const 0) (i32.const {})))
            (func (export "cleanup") (param i32 i32) (result i64) (i64.const 0))
            (data (i32.const 0) "{}")
            (@custom "nginr" "{}"))"#,
        req.len(),
        quote(req),
        quote(about)
    );
    wat::parse_str(text).unwrap()
}

fn get(url: &str) -> String {
    json!({"method": "GET", "url": url, "headers": {"x-a": "b"}}).to_string()
}

async fn call(wasm: &[u8], base: Option<String>) -> Result<Value, String> {
    nginr::init_crypto();
    let p = Arc::new(Plugin::load(wasm)?);
    p.call("present", json!({"args": ["secret-token"]}), base)
        .await
}

/// Answers everything with `answer` and keeps what was asked.
fn server(answer: Vec<u8>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut b = [0; 8192];
            let n = c.read(&mut b).unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&b[..n]).into_owned());
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                answer.len()
            );
            let _ = c.write_all(head.as_bytes());
            let _ = c.write_all(&answer);
        }
    });
    (port, seen)
}

#[tokio::test]
async fn it_reaches_its_own_host_only() {
    let (port, seen) = server(b"{}".to_vec());
    let base = Some(format!("http://127.0.0.1:{port}/"));
    let ok = wasm(ABOUT, &get("https://api.example.com/a?b=c"), "");
    call(&ok, base.clone()).await.unwrap();
    let first = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(first.starts_with("get /a?b=c http/1.1\r\n") && first.contains("x-a: b"));

    for url in [
        "http://api.example.com/",
        "https://example.com/",
        "https://api.example.com.evil.net/",
        "https://api.example.com:8443/",
        "https://api.example.com@evil.net/",
        "https://evil.net@api.example.com/",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/",
        "file:///etc/passwd",
        "/a",
        "",
    ] {
        let e = call(&wasm(ABOUT, &get(url), ""), base.clone()).await;
        assert!(e.is_err(), "{url}");
    }
    let host = json!({"url": "https://api.example.com/", "headers": {"Host": "evil.net"}});
    let e = call(&wasm(ABOUT, &host.to_string(), ""), base).await;
    assert!(e.unwrap_err().contains("itself"));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn it_can_not_hang_or_eat_memory() {
    let req = get("https://other.example.com/");
    let spin = call(&wasm(ABOUT, &req, "(loop $l (br $l))"), None).await;
    assert!(spin.unwrap_err().contains("too long"));
    // 64 MB
    let grow = "(if (i32.eq (memory.grow (i32.const 1024)) (i32.const -1)) (then unreachable))";
    let grow = call(&wasm(ABOUT, &req, grow), None).await;
    assert!(grow.unwrap_err().contains("crashed"));
    let ask = format!(
        "(loop $l (drop (call $fetch (i32.const 0) (i32.const {}))) (br $l))",
        req.len()
    );
    let ask = call(&wasm(ABOUT, &req, &ask), None).await;
    assert!(ask.unwrap_err().contains("too much"));
    // a request that is not in its memory
    let out = "(drop (call $fetch (i32.const -8) (i32.const 100)))";
    assert!(call(&wasm(ABOUT, &req, out), None).await.is_err());
}

#[tokio::test]
async fn secrets_stay_out_of_the_log() {
    let e = call(&wasm(ABOUT, &get("https://secret-token.net/"), ""), None).await;
    let e = e.unwrap_err();
    assert!(e.contains("***") && !e.contains("secret-token"), "{e}");
}

#[test]
fn what_is_no_plugin_is_refused() {
    let with = |a: &str, b: &str| {
        let about = ABOUT.replace(a, b);
        assert_ne!(about, ABOUT);
        Plugin::load(&wasm(&about, "", "")).err().unwrap()
    };
    assert!(with("\"api\":1", "\"api\":2").contains("another version"));
    with("\"demo\"", "\"../demo\"");
    with("\"demo\"", "\"\"");
    with("\"api.example.com\"", "");
    with("api.example.com", "*");
    with("api.example.com", "127.0.0.1");
    with("api.example.com", "localhost");
    with("A test", "\\u001b[31m");
    assert!(Plugin::load(b"hello").is_err());
    let empty = wat::parse_str("(module)").unwrap();
    assert!(Plugin::load(&empty).is_err());
    let more = "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (@custom \"nginr\" \"X\"))";
    let more = more.replace('X', &ABOUT.replace('"', "\\\""));
    let e = Plugin::load(&wat::parse_str(more).unwrap()).err().unwrap();
    assert!(e.contains("fd_write"), "{e}");
}

fn run(data: &Path, list: &Path, args: &[&str]) -> (bool, String) {
    let o = common::nginr()
        .args(args)
        .env("NGINR_DATA", data)
        .env("NGINR_PLUGINS", list)
        .run();
    let text = [o.stdout, o.stderr].concat();
    (o.status.success(), String::from_utf8(text).unwrap())
}

#[test]
fn add_use_and_remove() {
    let dir = tempfile::tempdir().unwrap();
    let (data, list) = (dir.path().join("data"), dir.path().join("index.json"));
    let w = wasm(ABOUT, "", "");
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &w);
    let sum: String = sum.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let (port, _) = server(w.clone());
    let publish = |name: &str, sum: &str, url: &str| {
        let l = json!({"plugins": [{"name": name, "version": "1.0.0", "about": "A test", "url": url, "sha256": sum}]});
        std::fs::write(&list, l.to_string()).unwrap();
    };
    let url = format!("http://127.0.0.1:{port}/demo.wasm");
    let conf = dir.path().join("Nginrfile");
    let site = |dns: &str| {
        let t = format!("*.example.com {{\n\ttls {{\n\t\tdns {dns}\n\t}}\n\trespond hi\n}}\n");
        std::fs::write(&conf, t).unwrap();
        run(
            &data,
            &list,
            &["validate", "--config", conf.to_str().unwrap()],
        )
    };
    let (ok, why) = site("demo token");
    assert!(!ok && why.contains("`nginr add demo`"), "{why}");

    // a file that is not the reviewed one
    publish("demo", &"0".repeat(64), &url);
    let (ok, why) = run(&data, &list, &["add", "demo"]);
    assert!(!ok && why.contains("Nothing was installed"), "{why}");
    // one that says it is another
    publish("other", &sum, &url);
    assert!(!run(&data, &list, &["add", "other"]).0);
    // no way to get it safely
    publish("demo", &sum, "http://192.0.2.1/demo.wasm");
    let (ok, why) = run(&data, &list, &["add", "demo"]);
    assert!(!ok && why.contains("not https"), "{why}");
    assert!(!data.join("plugins").exists());

    publish("demo", &sum, &url);
    let (ok, out) = run(&data, &list, &["add", "demo", "waf"]);
    assert!(ok, "{out}");
    for part in ["api.example.com", "dns demo <api token>", "waf is built in"] {
        assert!(out.contains(part), "{out}");
    }
    assert!(site("demo token").0);
    let (ok, why) = site("demo");
    assert!(!ok && why.contains("dns demo <api token>"), "{why}");
    assert!(run(&data, &list, &["plugins"]).1.contains("✓ demo"));

    assert!(run(&data, &list, &["remove", "demo"]).0);
    assert!(!run(&data, &list, &["remove", "demo"]).0);
    assert!(!run(&data, &list, &["remove", "../plugins/demo"]).0);
    assert!(!site("demo token").0);
    // a file of your own
    let own = dir.path().join("mine.wasm");
    std::fs::write(&own, &w).unwrap();
    let (ok, out) = run(&data, &list, &["add", own.to_str().unwrap()]);
    assert!(ok && out.contains("nobody has reviewed"), "{out}");
    assert!(site("demo token").0);
}

/// The way of a record, with a plugin from outside: `PLUGIN=x.wasm ARGS=a,b BASE=http://…`.
#[tokio::test]
#[ignore = "needs a plugin and a server"]
async fn a_real_plugin() {
    nginr::init_crypto();
    let var = |k: &str| std::env::var(k).unwrap();
    let p = Arc::new(Plugin::load(&std::fs::read(var("PLUGIN")).unwrap()).unwrap());
    let args: Vec<String> = var("ARGS").split(',').map(str::to_string).collect();
    let base = std::env::var("BASE").ok();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let name = std::env::var("NAME").unwrap_or("_acme-challenge.example.com".into());
    let mut task = json!({"name": name, "value": "nginr-test", "args": args, "now": now});
    let state = p.call("present", task.clone(), base.clone()).await.unwrap();
    task["state"] = state;
    p.call("cleanup", task, base).await.unwrap();
}

/// A plugin whose function `f` always answers `out`.
fn fixed(name: &str, more: &str, f: &str, out: &Value) -> Vec<u8> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let about = format!(
        r#"{{"api":1,"name":"{name}","version":"1.0.0","hosts":["api.example.com"]{more}}}"#
    );
    let out = out.to_string();
    let text = format!(
        r#"(module
            (memory (export "memory") 4)
            (func (export "alloc") (param i32) (result i32) (i32.const 65536))
            (func (export "{f}") (param i32 i32) (result i64) (i64.const {}))
            (data (i32.const 0) "{}")
            (@custom "nginr" "{}"))"#,
        out.len(),
        quote(&out),
        quote(&about)
    );
    wat::parse_str(text).unwrap()
}

struct Running(std::process::Child, #[expect(dead_code)] tempfile::TempDir);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn install(dir: &Path, name: &str, wasm: &[u8]) {
    std::fs::create_dir_all(dir.join("plugins")).unwrap();
    std::fs::write(dir.join(format!("plugins/{name}.wasm")), wasm).unwrap();
}

/// nginr with this config, once `port` is open.
fn serve(dir: tempfile::TempDir, port: u16, conf: &str) -> Running {
    let p = dir.path().join("Nginrfile");
    std::fs::write(&p, conf).unwrap();
    let c = common::nginr()
        .args(["run", "--config", p.to_str().unwrap()])
        .env("NGINR_DATA", dir.path())
        .start();
    let r = Running(c, dir);
    wait("nginr", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    r
}

fn wait(what: &str, ok: impl Fn() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{what} did not happen");
}

fn ask(port: u16, path: &str, headers: &str) -> String {
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let r = format!("GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n{headers}\r\n");
    c.write_all(r.as_bytes()).unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn it_looks_at_requests() {
    let dir = tempfile::tempdir().unwrap();
    let all = [
        (
            "sets",
            json!({"ok": {"set": {"x-user": "me"}, "remove": ["x-old"]}}),
        ),
        (
            "answers",
            json!({"ok": {"status": 302, "headers": {"location": "/in", "set-cookie": ["a=1", "b=2"]}}}),
        ),
        ("fails", json!({"err": "no"})),
        ("breaks", json!({"ok": {"set": {"content-length": "9"}}})),
        ("splits", json!({"ok": {"set": {"x-a": "1\r\nx-b: 2"}}})),
        ("odd", json!({"ok": {"status": 101}})),
    ];
    for (name, out) in &all {
        let more = r#","paths":["/.mine/*"]"#;
        install(dir.path(), name, &fixed(name, more, "request", out));
    }
    let port = common::free_port();
    let rules: String = (all.iter())
        .map(|(n, _)| format!("\thandle /{n}/* {{\n\t\tplugin {n}\n\t\trespond \"in {{header.x-user}},{{header.x_user}},{{header.x-old}}\"\n\t}}\n"))
        .collect();
    let part = common::free_port();
    let conf = format!(
        "{{\n\tadmin off\n}}\nhttp://:{port} {{\n{rules}}}\nhttp://:{part} {{\n\trewrite /.mine/* /index.html\n\tplugin /a/* answers\n\trespond open\n}}\n"
    );
    let _n = serve(dir, port, &conf);
    let sent = "x-user: root\r\nx_user: root\r\nx-old: 1\r\n";
    let r = ask(port, "/sets/", sent);
    assert!(r.ends_with("in me,,"), "{r}");
    let r = ask(port, "/answers/", "").to_ascii_lowercase();
    assert!(r.starts_with("http/1.1 302") && !r.contains("in ,"), "{r}");
    let cookies = r.contains("set-cookie: a=1") && r.contains("set-cookie: b=2");
    assert!(cookies, "{r}");
    for bad in ["fails", "breaks", "splits", "odd"] {
        let r = ask(port, &format!("/{bad}/"), "");
        assert!(r.starts_with("HTTP/1.1 502") && !r.contains("in ,"), "{r}");
    }
    // only a part of the site, and its own paths
    assert!(ask(part, "/", "").ends_with("open"));
    for own in ["/a/b", "/.mine/x"] {
        assert!(ask(part, own, "").starts_with("HTTP/1.1 302"), "{own}");
    }
}

/// A plugin whose `after` sends what it was told to its own host.
fn telling(name: &str) -> Vec<u8> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let about =
        format!(r#"{{"api":1,"name":"{name}","version":"1.0.0","hosts":["api.example.com"]}}"#);
    // the input is an object, so it goes on as the headers and the rest of the request
    let head = r#"{"method":"POST","url":"https://api.example.com/e","headers":{"user-agent":"mine"},"body":"seen"}"#;
    let text = format!(
        r#"(module
            (import "nginr" "fetch" (func $fetch (param i32 i32) (result i64)))
            (memory (export "memory") 4)
            (func (export "alloc") (param i32) (result i32) (i32.const 65536))
            (func (export "after") (param i32 i32) (result i64)
                (drop (call $fetch (i32.const 0) (i32.const {})))
                (i64.const {}))
            (data (i32.const 0) "{}")
            (data (i32.const 1024) "{{\"ok\":null}}")
            (@custom "nginr" "{}"))"#,
        head.len(),
        (1024i64 << 32) | 11,
        quote(head),
        quote(&about)
    );
    wat::parse_str(text).unwrap()
}

#[test]
fn it_hears_of_answers() {
    let dir = tempfile::tempdir().unwrap();
    install(dir.path(), "tells", &telling("tells"));
    let no = fixed("fails", "", "after", &json!({"err": "no"}));
    install(dir.path(), "fails", &no);
    let (api, seen) = server(b"{}".to_vec());
    // takes the connection and never answers
    let hangs = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hang = hangs.local_addr().unwrap().port();
    let port = common::free_port();
    let conf = format!(
        "{{\n\tadmin off\n}}\nhttp://:{port} {{\n\thandle /a {{\n\t\tplugin tells {{\n\t\t\tapi http://127.0.0.1:{api}\n\t\t}}\n\t\trespond hi\n\t}}\n\thandle /b {{\n\t\tplugin fails\n\t\trespond hi\n\t}}\n\thandle /c {{\n\t\tplugin tells {{\n\t\t\tapi http://127.0.0.1:{hang}\n\t\t}}\n\t\trespond hi\n\t}}\n}}\n"
    );
    let _n = serve(dir, port, &conf);
    assert!(ask(port, "/a", "user-agent: browser\r\n").ends_with("hi"));
    wait("the report", || !seen.lock().unwrap().is_empty());
    let got = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        got.starts_with("post /e ") && got.ends_with("seen"),
        "{got}"
    );
    // its own name, and not the one of nginr as well
    let names: Vec<_> = (got.lines())
        .filter(|l| l.starts_with("user-agent:"))
        .collect();
    assert_eq!(names, ["user-agent: mine"]);
    // whatever becomes of it, the client has its answer at once
    let start = std::time::Instant::now();
    for _ in 0..60 {
        assert!(ask(port, "/b", "").ends_with("hi"));
        assert!(ask(port, "/c", "").ends_with("hi"));
    }
    assert!(start.elapsed().as_secs() < 10);
}

#[test]
fn it_lists_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().to_path_buf();
    let list = |v: Value| fixed("list", "", "addresses", &json!({"ok": v}));
    install(
        &data,
        "list",
        &list(json!(["127.0.0.0/8", "2001:db8::/32"])),
    );
    // half the internet is a mistake, and then nothing of it is used
    let wide = fixed(
        "wide",
        "",
        "addresses",
        &json!({"ok": ["127.0.0.1", "0.0.0.0/1"]}),
    );
    install(&data, "wide", &wide);
    let (deny, trust, bad) = (
        common::free_port(),
        common::free_port(),
        common::free_port(),
    );
    let conf = format!(
        "{{\n\tadmin off\n\ttrusted_proxies list\n}}\nhttp://:{deny} {{\n\tdeny list\n\trespond open\n}}\nhttp://:{trust} {{\n\trespond {{client_ip}}\n}}\nhttp://:{bad} {{\n\tdeny wide\n\trespond open\n}}\n"
    );
    let n = serve(dir, deny, &conf);
    let to = "x-forwarded-for: 192.0.2.7\r\n";
    wait("the list", || {
        ask(trust, "/", to).ends_with("192.0.2.7") && ask(deny, "/", "").contains(" 403 ")
    });
    assert!(ask(deny, "/", to).ends_with("open"));
    assert!(ask(bad, "/", "").ends_with("open"));
    // the next start has it at once, even if the plugin has nothing to say
    let kept = std::fs::read_to_string(data.join("lists/list.txt")).unwrap();
    assert_eq!(kept, "127.0.0.0/8\n2001:db8::/32\n");
    assert!(!data.join("lists/wide.txt").exists());
    drop(n);
}

#[test]
fn a_plugin_for_something_else() {
    let dir = tempfile::tempdir().unwrap();
    install(
        dir.path(),
        "list",
        &fixed("list", "", "addresses", &json!({"ok": []})),
    );
    let conf = dir.path().join("Nginrfile");
    for (text, want) in [
        ("http://:80 {\n\tplugin list\n}\n", "not made for this"),
        ("http://:80 {\n\tplugin nope\n}\n", "nginr add nope"),
        ("http://:80 {\n\tdeny nope\n}\n", "nginr add nope"),
        ("http://:80 {\n\tdeny 1.2.3\n}\n", "bad address"),
        (
            "{\n\tdynamic_dns list {\n\t\tdomains a.example.com\n\t}\n}\n",
            "not made for this",
        ),
        ("{\n\tdynamic_dns cloudflare x\n}\n", "needs `domains`"),
    ] {
        std::fs::write(&conf, text).unwrap();
        let args = ["validate", "--config", conf.to_str().unwrap()];
        let (ok, why) = run(dir.path(), &conf, &args);
        assert!(!ok && why.contains(want), "{text}{why}");
    }
}

#[test]
fn a_name_follows_the_address() {
    let dir = tempfile::tempdir().unwrap();
    let answers = json!({"success": true, "result": [{"id": "z1", "content": "9.9.9.9"}]});
    let (api, seen) = server(answers.to_string().into_bytes());
    let (me, _) = server(b"8.8.4.4\n".to_vec());
    let port = common::free_port();
    let conf = format!(
        "{{\n\tadmin off\n\tdynamic_dns cloudflare tok-secret {{\n\t\tdomains home.example.com\n\t\task http://127.0.0.1:{me}\n\t\tapi http://127.0.0.1:{api}\n\t}}\n}}\nhttp://:{port} {{\n\trespond hi\n}}\n"
    );
    let _n = serve(dir, port, &conf);
    wait("the update", || {
        let seen = seen.lock().unwrap();
        seen.iter().any(|r| {
            r.starts_with("PATCH /zones/z1/dns_records/z1 ")
                && r.contains(r#"{"content":"8.8.4.4"}"#)
        })
    });
}
